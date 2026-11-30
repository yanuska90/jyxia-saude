"""Subprocess-isolated execution boundary for untrusted PDF text extraction (JYXIA-AUD-003).

Executes `extract_pdf_document` in a clean child Python process with:
- minimal OS environment (zero database DSNs, zero OIDC/session/CSRF secrets);
- POSIX OS resource limits (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`) when available;
- hard wall-clock preemption with process-group termination on timeout;
- bounded stdout deserialization preventing memory amplification back to the worker.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
from typing import Any

from app.core.constants import ExtractedFieldStatus
from app.core.processing_contracts import NormalizedBoundingBox
from app.services.pdf_extraction import (
    DocumentTextExtractionResult,
    EvidenceCandidatePayload,
    ExtractedBlockElement,
    ExtractedFieldPayload,
    ExtractedLineElement,
    ExtractedPageData,
    ExtractedWordElement,
    PdfExtractionError,
    PdfExtractionLimits,
    extract_pdf_document,
)

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_MAX_STDOUT_BYTES = 32 * 1024 * 1024  # 32 MiB hard ceiling on serialized extraction JSON
_CHILD_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "HOME",
)


def _bbox_to_list(bbox: NormalizedBoundingBox | None) -> list[float] | None:
    if bbox is None:
        return None
    return [bbox.x, bbox.y, bbox.w, bbox.h]


def _list_to_bbox(raw: list[float] | None) -> NormalizedBoundingBox | None:
    if raw is None:
        return None
    return NormalizedBoundingBox(x=float(raw[0]), y=float(raw[1]), w=float(raw[2]), h=float(raw[3]))


def serialize_extraction_result(result: DocumentTextExtractionResult) -> dict[str, Any]:
    """Losslessly serialize DocumentTextExtractionResult to JSON-compatible dict."""
    return {
        "extractor_version": result.extractor_version,
        "engine_name": result.engine_name,
        "engine_version": result.engine_version,
        "source_sha256_hex": result.source_sha256_hex,
        "mime_type": result.mime_type,
        "outcome": result.outcome,
        "reason_code": result.reason_code,
        "readable": result.readable,
        "partial": result.partial,
        "abstained": result.abstained,
        "ocr_available": result.ocr_available,
        "page_count": result.page_count,
        "readable_page_count": result.readable_page_count,
        "abstained_pages": list(result.abstained_pages),
        "total_chars": result.total_chars,
        "total_words": result.total_words,
        "total_lines": result.total_lines,
        "present_field_keys": list(result.present_field_keys),
        "absent_field_keys": list(result.absent_field_keys),
        "unrecognized_prefixed_labels": list(result.unrecognized_prefixed_labels),
        "administrative_only": result.administrative_only,
        "clinical_approval": result.clinical_approval,
        "pages": [
            {
                "page_number": pg.page_number,
                "mediabox": list(pg.mediabox),
                "cropbox": list(pg.cropbox),
                "rotation": pg.rotation,
                "viewport_width": pg.viewport_width,
                "viewport_height": pg.viewport_height,
                "status": pg.status,
                "reason_code": pg.reason_code,
                "has_image_objects": pg.has_image_objects,
                "char_count": pg.char_count,
                "word_count": pg.word_count,
                "line_count": pg.line_count,
                "block_count": pg.block_count,
                "invalid_bbox_count": pg.invalid_bbox_count,
                "full_text": pg.full_text,
                "blocks": [
                    {
                        "page_number": b.page_number,
                        "block_index": b.block_index,
                        "text": b.text,
                        "raw_bbox": list(b.raw_bbox),
                        "normalized_bbox": _bbox_to_list(b.normalized_bbox),
                        "bbox_valid": b.bbox_valid,
                        "bbox_error": b.bbox_error,
                    }
                    for b in pg.blocks
                ],
                "lines": [
                    {
                        "page_number": ln.page_number,
                        "block_index": ln.block_index,
                        "reading_order": ln.reading_order,
                        "text": ln.text,
                        "raw_text": ln.raw_text,
                        "raw_bbox": list(ln.raw_bbox),
                        "normalized_bbox": _bbox_to_list(ln.normalized_bbox),
                        "bbox_valid": ln.bbox_valid,
                        "bbox_error": ln.bbox_error,
                        "words": [
                            {
                                "text": w.text,
                                "raw_bbox": list(w.raw_bbox),
                                "normalized_bbox": _bbox_to_list(w.normalized_bbox),
                                "bbox_valid": w.bbox_valid,
                                "bbox_error": w.bbox_error,
                                "reading_order": w.reading_order,
                            }
                            for w in ln.words
                        ],
                    }
                    for ln in pg.lines
                ],
            }
            for pg in result.pages
        ],
        "fields": [
            {
                "field_key": f.field_key,
                "status": f.status.value,
                "abstained": f.abstained,
                "raw_value": f.raw_value,
                "normalized_value": f.normalized_value,
                "metadata_json": f.metadata_json,
                "evidences": [
                    {
                        "page_number": ev.page_number,
                        "bbox": _bbox_to_list(ev.bbox),
                        "quote_excerpt": ev.quote_excerpt,
                        "extraction_method": ev.extraction_method,
                    }
                    for ev in f.evidences
                ],
            }
            for f in result.fields
        ],
    }


def _to_box4(raw: list[Any]) -> tuple[float, float, float, float]:
    return (float(raw[0]), float(raw[1]), float(raw[2]), float(raw[3]))


def deserialize_extraction_result(data: dict[str, Any]) -> DocumentTextExtractionResult:
    """Reconstruct DocumentTextExtractionResult from subprocess JSON payload."""
    pages: list[ExtractedPageData] = []
    for pg in data["pages"]:
        blocks = [
            ExtractedBlockElement(
                page_number=int(b["page_number"]),
                block_index=int(b["block_index"]),
                text=str(b["text"]),
                raw_bbox=_to_box4(b["raw_bbox"]),
                normalized_bbox=_list_to_bbox(b["normalized_bbox"]),
                bbox_valid=bool(b["bbox_valid"]),
                bbox_error=b.get("bbox_error"),
            )
            for b in pg["blocks"]
        ]
        lines = [
            ExtractedLineElement(
                page_number=int(ln["page_number"]),
                block_index=int(ln["block_index"]),
                reading_order=int(ln["reading_order"]),
                text=str(ln["text"]),
                raw_text=str(ln["raw_text"]),
                raw_bbox=_to_box4(ln["raw_bbox"]),
                normalized_bbox=_list_to_bbox(ln["normalized_bbox"]),
                bbox_valid=bool(ln["bbox_valid"]),
                bbox_error=ln.get("bbox_error"),
                words=[
                    ExtractedWordElement(
                        text=str(w["text"]),
                        raw_bbox=_to_box4(w["raw_bbox"]),
                        normalized_bbox=_list_to_bbox(w["normalized_bbox"]),
                        bbox_valid=bool(w["bbox_valid"]),
                        bbox_error=w.get("bbox_error"),
                        reading_order=int(w["reading_order"]),
                    )
                    for w in ln.get("words", [])
                ],
            )
            for ln in pg["lines"]
        ]
        pages.append(
            ExtractedPageData(
                page_number=int(pg["page_number"]),
                mediabox=_to_box4(pg["mediabox"]),
                cropbox=_to_box4(pg["cropbox"]),
                rotation=int(pg["rotation"]),
                viewport_width=float(pg["viewport_width"]),
                viewport_height=float(pg["viewport_height"]),
                status=str(pg["status"]),
                reason_code=pg.get("reason_code"),
                has_image_objects=bool(pg["has_image_objects"]),
                char_count=int(pg["char_count"]),
                word_count=int(pg["word_count"]),
                line_count=int(pg["line_count"]),
                block_count=int(pg["block_count"]),
                invalid_bbox_count=int(pg["invalid_bbox_count"]),
                blocks=blocks,
                lines=lines,
                full_text=str(pg["full_text"]),
            )
        )

    fields: list[ExtractedFieldPayload] = []
    for f in data["fields"]:
        evidences: list[EvidenceCandidatePayload] = []
        for ev in f.get("evidences", []):
            bbox = _list_to_bbox(ev["bbox"])
            if bbox is None:
                raise ValueError("Evidence payload missing normalized bounding box.")
            evidences.append(
                EvidenceCandidatePayload(
                    page_number=int(ev["page_number"]),
                    bbox=bbox,
                    quote_excerpt=str(ev["quote_excerpt"]),
                    extraction_method=str(ev["extraction_method"]),
                )
            )
        fields.append(
            ExtractedFieldPayload(
                field_key=str(f["field_key"]),
                status=ExtractedFieldStatus(str(f["status"])),
                abstained=bool(f["abstained"]),
                raw_value=f.get("raw_value"),
                normalized_value=f.get("normalized_value"),
                metadata_json=dict(f.get("metadata_json") or {}),
                evidences=evidences,
            )
        )

    return DocumentTextExtractionResult(
        extractor_version=str(data["extractor_version"]),
        engine_name=str(data["engine_name"]),
        engine_version=str(data["engine_version"]),
        source_sha256_hex=data.get("source_sha256_hex"),
        mime_type=str(data["mime_type"]),
        outcome=str(data["outcome"]),
        reason_code=data.get("reason_code"),
        readable=bool(data["readable"]),
        partial=bool(data["partial"]),
        abstained=bool(data["abstained"]),
        ocr_available=bool(data["ocr_available"]),
        page_count=int(data["page_count"]),
        readable_page_count=int(data["readable_page_count"]),
        abstained_pages=[int(x) for x in data["abstained_pages"]],
        total_chars=int(data["total_chars"]),
        total_words=int(data["total_words"]),
        total_lines=int(data["total_lines"]),
        pages=pages,
        fields=fields,
        present_field_keys=[str(x) for x in data["present_field_keys"]],
        absent_field_keys=[str(x) for x in data["absent_field_keys"]],
        unrecognized_prefixed_labels=[str(x) for x in data["unrecognized_prefixed_labels"]],
        administrative_only=bool(data.get("administrative_only", True)),
        clinical_approval=bool(data.get("clinical_approval", False)),
    )


def _build_minimal_child_env() -> dict[str, str]:
    """Construct a sanitized environment for the PDF parser child with zero application secrets."""
    child_env: dict[str, str] = {}
    for key in _CHILD_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is not None:
            child_env[key] = val
    child_env["PYTHONPATH"] = str(_BACKEND_DIR)
    child_env["PYTHONSAFEPATH"] = "1"
    child_env["PYTHONUNBUFFERED"] = "1"
    child_env["PYTHONIOENCODING"] = "utf-8"
    return child_env


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    try:
        if sys.platform != "win32" and os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def extract_pdf_document_isolated(
    pdf_bytes: bytes,
    *,
    limits: PdfExtractionLimits | None = None,
    extractor_version: str,
    source_sha256_hex: str | None = None,
    max_memory_mb: int = 512,
    hard_timeout_seconds: float | None = None,
    command_override: list[str] | None = None,
) -> DocumentTextExtractionResult:
    """Execute PDF extraction inside an isolated child process with hard wall-clock preemption."""
    cfg = limits or PdfExtractionLimits()
    header_obj = {
        "extractor_version": extractor_version,
        "source_sha256_hex": source_sha256_hex,
        "max_memory_mb": int(max_memory_mb),
        "limits": {
            "max_pages": cfg.max_pages,
            "max_extracted_chars": cfg.max_extracted_chars,
            "max_words": cfg.max_words,
            "max_blocks_per_page": cfg.max_blocks_per_page,
            "timeout_seconds": cfg.timeout_seconds,
            "max_complexity_objects": cfg.max_complexity_objects,
        },
    }
    header_bytes = json.dumps(header_obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    stdin_payload = struct.pack("!I", len(header_bytes)) + header_bytes + pdf_bytes

    effective_timeout = (
        float(hard_timeout_seconds)
        if hard_timeout_seconds is not None
        else max(3.0, float(cfg.timeout_seconds) + 2.0)
    )
    cmd = command_override or [sys.executable, "-m", "app.services.pdf_extraction_subprocess"]

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": _build_minimal_child_env(),
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        stdout_bytes, _stderr_bytes = proc.communicate(
            input=stdin_payload,
            timeout=effective_timeout,
        )
    except subprocess.TimeoutExpired as exc:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=2.0)
        except Exception:
            pass
        raise PdfExtractionError(
            "PDF_EXTRACTION_TIMEOUT",
            f"PDF extraction subprocess exceeded wall-clock timeout ({effective_timeout:.1f}s) and was terminated.",
        ) from exc

    if len(stdout_bytes) > _MAX_STDOUT_BYTES:
        raise PdfExtractionError(
            "PDF_EXTRACTION_OUTPUT_LIMIT",
            "PDF extraction subprocess output exceeded safety ceiling.",
        )

    if proc.returncode != 0:
        raise PdfExtractionError(
            "PDF_EXTRACTION_SUBPROCESS_FAILED",
            f"PDF extraction subprocess terminated abnormally (exit_code={proc.returncode}).",
        )

    try:
        envelope = json.loads(stdout_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PdfExtractionError(
            "PDF_EXTRACTION_SUBPROCESS_FAILED",
            "PDF extraction subprocess returned malformed JSON envelope.",
        ) from exc

    if not isinstance(envelope, dict):
        raise PdfExtractionError(
            "PDF_EXTRACTION_SUBPROCESS_FAILED",
            "PDF extraction subprocess returned unexpected envelope type.",
        )

    if not envelope.get("ok"):
        raise PdfExtractionError(
            str(envelope.get("error_code") or "PDF_EXTRACTION_FAILED"),
            str(envelope.get("error_detail") or "PDF extraction failed inside isolated subprocess."),
        )

    try:
        return deserialize_extraction_result(envelope["result"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PdfExtractionError(
            "PDF_EXTRACTION_SUBPROCESS_FAILED",
            "Failed to reconstruct PDF extraction result from isolated subprocess.",
        ) from exc


def _apply_posix_resource_limits(*, max_memory_mb: int, timeout_seconds: float) -> None:
    """Apply OS-enforced memory, CPU, and FD ceilings in POSIX child processes."""
    if sys.platform == "win32" or os.name != "posix":
        return
    try:
        import resource

        mem_bytes = max(128, int(max_memory_mb)) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        cpu_secs = max(2, math.ceil(float(timeout_seconds)) + 2)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_secs, cpu_secs))
        soft_nofile, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
        target_nofile = min(64, hard_nofile) if hard_nofile != resource.RLIM_INFINITY else 64
        if soft_nofile == resource.RLIM_INFINITY or soft_nofile > target_nofile:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_nofile, target_nofile))
    except Exception:
        # Best-effort on constrained container runtimes where hard rlimits may already be tighter.
        pass


def _child_main() -> int:
    raw = sys.stdin.buffer.read()
    if len(raw) < 4:
        sys.stdout.buffer.write(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "PDF_SUBPROCESS_BAD_INPUT",
                    "error_detail": "Incomplete subprocess input header.",
                }
            ).encode("utf-8")
        )
        return 0

    (header_len,) = struct.unpack("!I", raw[:4])
    if header_len <= 0 or (4 + header_len) > len(raw):
        sys.stdout.buffer.write(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "PDF_SUBPROCESS_BAD_INPUT",
                    "error_detail": "Invalid subprocess input header length.",
                }
            ).encode("utf-8")
        )
        return 0

    header = json.loads(raw[4 : 4 + header_len].decode("utf-8"))
    pdf_bytes = raw[4 + header_len :]
    lim_raw = header.get("limits") or {}
    limits = PdfExtractionLimits(
        max_pages=int(lim_raw["max_pages"]),
        max_extracted_chars=int(lim_raw["max_extracted_chars"]),
        max_words=int(lim_raw["max_words"]),
        max_blocks_per_page=int(lim_raw["max_blocks_per_page"]),
        timeout_seconds=float(lim_raw["timeout_seconds"]),
        max_complexity_objects=int(lim_raw["max_complexity_objects"]),
    )
    _apply_posix_resource_limits(
        max_memory_mb=int(header.get("max_memory_mb", 512)),
        timeout_seconds=limits.timeout_seconds,
    )

    try:
        result = extract_pdf_document(
            pdf_bytes,
            limits=limits,
            extractor_version=str(header["extractor_version"]),
            source_sha256_hex=header.get("source_sha256_hex"),
        )
        payload = {"ok": True, "result": serialize_extraction_result(result)}
    except PdfExtractionError as exc:
        payload = {
            "ok": False,
            "error_code": exc.error_code,
            "error_detail": exc.error_detail,
        }
    except MemoryError:
        payload = {
            "ok": False,
            "error_code": "PDF_MEMORY_LIMIT_EXCEEDED",
            "error_detail": "PDF extraction exceeded subprocess memory limit.",
        }
    except Exception as exc:
        payload = {
            "ok": False,
            "error_code": "PDF_EXTRACTION_UNEXPECTED_ERROR",
            "error_detail": f"Unexpected PDF extraction error ({type(exc).__name__}).",
        }

    sys.stdout.buffer.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(_child_main())
