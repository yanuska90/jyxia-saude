"""Regression tests for Etapa 4 findings (JYXIA-AUD-003 subprocess isolation & JYXIA-AUD-004 ingestion hardening)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import struct
import sys
import time
from urllib.parse import parse_qs, urlparse
import zlib

from fastapi.testclient import TestClient
import pytest

from app.core.constants import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, OrganizationRole
from app.core.multipart import MultipartUploadError, parse_multipart_document_upload
from app.core.oidc import StandardOidcProviderAdapter
from app.db.session import create_session_factory
from app.main import create_app
from app.repositories.identity import IdentityAndSessionRepository
from app.repositories.institutional import OrganizationRepository
from app.schemas.tenant import DocumentCaseCreateInput, TenantContext
from app.services.institutional_service import InstitutionalService
from app.services.pdf_extraction import PdfExtractionError, PdfExtractionLimits, extract_pdf_document
from app.services.pdf_extraction_subprocess import (
    _build_minimal_child_env,
    extract_pdf_document_isolated,
)
from app.services.storage import LocalControlledSyntheticStorage, StorageValidationError
from tests.backend.oidc_test_support import (
    MockOidcProviderState,
    _base_claims,
    _oidc_settings,
    _sign_id_token,
)
from tests.backend.test_human_review_and_institutional_ui import _build_synthetic_selectable_pdf


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", crc)


def _build_custom_png(
    *,
    width: int = 2,
    height: int = 2,
    bit_depth: int = 8,
    color_type: int = 2,
    compression: int = 0,
    filter_method: int = 0,
    interlace: int = 0,
    include_idat: bool = True,
) -> bytes:
    ihdr = struct.pack("!IIBBBBB", width, height, bit_depth, color_type, compression, filter_method, interlace)
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    if include_idat:
        raw_row = b"\x00" + (b"\x00\x00\x00" * max(1, min(width, 4)))
        parts.append(_png_chunk(b"IDAT", zlib.compress(raw_row)))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def test_aud003_pdf_subprocess_isolation_roundtrip_timeout_crash_and_clean_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Isolated PDF extraction matches in-process output, preempts hangs, contains crashes, and strips secrets."""
    pdf_bytes = _build_synthetic_selectable_pdf(
        [
            "Tipo: laudo",
            "Paciente: Teste Isolamento Subprocesso",
            "Nascimento: 1988-03-14",
            "Identificador: CPF-SYN-ISO-01",
            "Emissao: 2026-11-20",
            "Procedimento: Facoemulsificacao",
            "Sistema: TUSS",
            "Codigo: 31309054",
            "Lateralidade: OD",
        ]
    )
    limits = PdfExtractionLimits()
    in_proc = extract_pdf_document(
        pdf_bytes,
        limits=limits,
        extractor_version="test-iso-v1",
        source_sha256_hex="a" * 64,
    )
    isolated = extract_pdf_document_isolated(
        pdf_bytes,
        limits=limits,
        extractor_version="test-iso-v1",
        source_sha256_hex="a" * 64,
    )
    assert isolated.outcome == in_proc.outcome == "executed"
    assert isolated.readable is True
    assert isolated.present_field_keys == in_proc.present_field_keys
    assert isolated.total_chars == in_proc.total_chars
    assert len(isolated.fields) == len(in_proc.fields)
    assert isolated.to_derived_artifact_json_bytes() == in_proc.to_derived_artifact_json_bytes()

    # Preemptive hard wall-clock kill on hanging parser child
    t0 = time.monotonic()
    with pytest.raises(PdfExtractionError) as exc_to:
        extract_pdf_document_isolated(
            pdf_bytes,
            limits=limits,
            extractor_version="test-iso-v1",
            hard_timeout_seconds=0.4,
            command_override=[sys.executable, "-c", "import time; time.sleep(20)"],
        )
    elapsed = time.monotonic() - t0
    assert exc_to.value.error_code == "PDF_EXTRACTION_TIMEOUT"
    assert elapsed < 5.0

    # Child crash is cleanly mapped without bringing down parent worker
    with pytest.raises(PdfExtractionError) as exc_crash:
        extract_pdf_document_isolated(
            pdf_bytes,
            limits=limits,
            extractor_version="test-iso-v1",
            command_override=[sys.executable, "-c", "import sys; sys.exit(137)"],
        )
    assert exc_crash.value.error_code == "PDF_EXTRACTION_SUBPROCESS_FAILED"

    # Child environment strips all JYXIA secrets and DB URLs
    monkeypatch.setenv("JYXIA_DATABASE_URL", "postgresql+psycopg://u:TOPSECRET@postgres/jyxia")
    monkeypatch.setenv("JYXIA_SESSION_SECRET", "TOPSECRET_SESSION_KEY")
    monkeypatch.setenv("JYXIA_OIDC_CLIENT_SECRET", "TOPSECRET_OIDC_KEY")
    child_env = _build_minimal_child_env()
    assert "JYXIA_DATABASE_URL" not in child_env
    assert "JYXIA_SESSION_SECRET" not in child_env
    assert "JYXIA_OIDC_CLIENT_SECRET" not in child_env
    assert child_env.get("PYTHONSAFEPATH") == "1"


def test_aud004_pdf_active_constructs_and_png_hardening_in_buffer_and_streaming(
    tmp_path: Path,
) -> None:
    """Dangerous PDF active/embedded constructs (including hex-obfuscated and split chunks) and hostile PNGs fail closed."""
    storage = LocalControlledSyntheticStorage(tmp_path / "aud004_storage", enabled=True)

    dangerous_pdfs = [
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /S /J#61vaScript >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /AA << /O 2 0 R >> >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /Type /EmbeddedFile >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /XFA 3 0 R >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /Subtype /RichMedia >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /S /SubmitForm >>\nendobj\n%%EOF\n",
        b"%PDF-1.4\n1 0 obj\n<< /S /ImportData >>\nendobj\n%%EOF\n",
    ]
    for bad_pdf in dangerous_pdfs:
        with pytest.raises(StorageValidationError, match="prohibited active or embedded construct"):
            storage.store_synthetic_bytes(
                organization_id="org-aud004",
                mime_type="application/pdf",
                content=bad_pdf,
                original_filename="hostile.pdf",
            )
        # Streaming chunk-by-chunk (4 bytes at a time) MUST ALSO block split tokens like /Java + Script!
        with pytest.raises(StorageValidationError, match="prohibited active or embedded construct"):
            storage.store_synthetic_chunks(
                organization_id="org-aud004",
                chunks=[bad_pdf[i : i + 4] for i in range(0, len(bad_pdf), 4)],
                declared_mime_type="application/pdf",
                original_filename="hostile.pdf",
            )

    hostile_pngs = [
        # Pixel bomb (> 16384 dim / > 64M pixels)
        _build_custom_png(width=20_000, height=20_000),
        _build_custom_png(width=10_000, height=10_000),
        # Invalid color_type=7
        _build_custom_png(color_type=7, bit_depth=8),
        # Unsupported (color_type=2, bit_depth=4)
        _build_custom_png(color_type=2, bit_depth=4),
        # Invalid compression=1, filter=1, interlace=2
        _build_custom_png(compression=1),
        _build_custom_png(filter_method=1),
        _build_custom_png(interlace=2),
        # Missing mandatory IDAT chunk
        _build_custom_png(include_idat=False),
    ]
    for bad_png in hostile_pngs:
        with pytest.raises(StorageValidationError):
            storage.store_synthetic_bytes(
                organization_id="org-aud004",
                mime_type="image/png",
                content=bad_png,
                original_filename="hostile.png",
            )
        with pytest.raises(StorageValidationError):
            storage.store_synthetic_chunks(
                organization_id="org-aud004",
                chunks=[bad_png[i : i + 7] for i in range(0, len(bad_png), 7)],
                declared_mime_type="image/png",
                original_filename="hostile.png",
            )

    # Valid small PNG still succeeds cleanly
    meta = storage.store_synthetic_bytes(
        organization_id="org-aud004",
        mime_type="image/png",
        content=_build_custom_png(width=4, height=4),
        original_filename="valid.png",
    )
    assert meta.mime_type == "image/png"


def test_aud004_download_csp_sandbox_and_multipart_epilogue_cap(
    migrated_engine, app_engine, auth_engine, tmp_path: Path
) -> None:
    """Download endpoint emits CSP sandbox header and multipart parser caps post-boundary epilogue."""
    storage_dir = tmp_path / "aud004_http_storage"
    storage = LocalControlledSyntheticStorage(storage_dir, enabled=True)

    # 1. Multipart epilogue > 1024 bytes after --boundary-- MUST raise MultipartUploadError
    boundary = "----JyxiaEpilogueTest"
    valid_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    raw_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="ok.pdf"\r\n'
        "Content-Type: application/pdf\r\n\r\n"
    ).encode("utf-8") + valid_pdf + f"\r\n--{boundary}--\r\n".encode("utf-8") + (b"Z" * 2048)

    async def _chunk_gen():
        for i in range(0, len(raw_body), 256):
            yield raw_body[i : i + 256]

    with pytest.raises(MultipartUploadError, match="epilogue"):
        asyncio.run(
            parse_multipart_document_upload(
                content_type=f"multipart/form-data; boundary={boundary}",
                body_stream=_chunk_gen(),
                storage=storage,
                organization_id="org-epilogue",
            )
        )

    # 2. HTTP /content download emits Content-Security-Policy: sandbox
    idp = MockOidcProviderState()
    settings = _oidc_settings(storage_root=str(storage_dir), allow_local_synthetic_storage=True)
    adapter = StandardOidcProviderAdapter(settings, transport=idp.transport())
    factory = create_session_factory(migrated_engine)
    with factory() as db:
        org = OrganizationRepository.create_organization(db, slug="aud004-org", name="AUD004 Org")
        user = OrganizationRepository.create_user(
            db, email="aud004@jyxia.local", display_name="AUD004 Admin", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            db, TenantContext(organization_id=org.id), user_id=user.id, role=OrganizationRole.ORG_ADMIN.value
        )
        IdentityAndSessionRepository.bind_external_identity(
            db, user_id=user.id, issuer=idp.issuer, subject="sub-aud004"
        )
        ctx = TenantContext(organization_id=org.id, actor_user_id=user.id)
        case = InstitutionalService.create_case(
            db, ctx, DocumentCaseCreateInput(case_code="CASE-04-1")
        )
        db.commit()
        org_id, case_id = org.id, case.id

    app = create_app(
        settings,
        engine=app_engine,
        auth_engine=auth_engine,
        oidc_adapter=adapter,
        storage=storage,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        login_resp = client.get("/api/v1/auth/login", follow_redirects=False)
        params = parse_qs(urlparse(login_resp.headers["location"]).query)
        idp.issued_codes["c-04"] = {
            "code_challenge": params["code_challenge"][0],
            "id_token": _sign_id_token(
                idp.rsa_priv,
                alg="RS256",
                kid=idp.rsa_jwk["kid"],
                claims=_base_claims(issuer=idp.issuer, sub="sub-aud004", nonce=params["nonce"][0]),
            ),
        }
        assert (
            client.get(
                f"/api/v1/auth/callback?code=c-04&state={params['state'][0]}",
                follow_redirects=False,
            ).status_code
            == 302
        )
        csrf = client.cookies.get(CSRF_COOKIE_NAME)
        assert csrf
        headers = {"Origin": "http://127.0.0.1:8000", CSRF_HEADER_NAME: csrf}
        up = client.post(
            f"/api/v1/organizations/{org_id}/cases/{case_id}/documents",
            headers=headers,
            files={"file": ("clean.pdf", valid_pdf, "application/pdf")},
        )
        assert up.status_code == 201
        body = up.json()
        doc_id = body["document_id"]
        ver_id = body["current_version"]["version_id"]

        dl = client.get(
            f"/api/v1/organizations/{org_id}/documents/{doc_id}/versions/{ver_id}/content"
        )
        assert dl.status_code == 200
        csp = dl.headers.get("content-security-policy", "")
        assert "sandbox" in csp
        assert "script-src 'none'" in csp
        assert dl.headers.get("x-content-type-options") == "nosniff"
