"""Targeted regression tests for Etapa 2 (JYXIA-AUD-015, 017, 018, 019, 020, 022, 026, 027)."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.core.config import Settings
from app.core.constants import (
    AxisName,
    AxisStatus,
    CaseReadinessState,
    DocumentKind,
    ExtractedFieldStatus,
    HumanReviewAction,
    OrganizationRole,
    ProcessingStatus,
    ProcessingStepType,
)
from app.db.base import new_uuid, utc_now
from app.db.session import create_session_factory
from app.models.entities import ProcessingRun
from app.repositories.institutional import (
    AuditEventRepository,
    CaseAndDocumentRepository,
    OrganizationRepository,
    ProcessingQueueRepository,
)
from app.schemas.tenant import DocumentCaseCreateInput, TenantContext
from app.services.consistency_engine import (
    CaseConsistencyInput,
    CaseDocumentInput,
    DocumentVersionInput,
    EvidenceInput,
    ExtractedFieldInput,
    HumanReviewInput,
    evaluate_case_consistency,
)
from app.services.institutional_service import InstitutionalService
from app.services.pdf_extraction import extract_pdf_document
from app.services.processing_worker import ProcessingWorker
from app.services.storage import LocalControlledSyntheticStorage
from tests.backend.test_human_review_and_institutional_ui import _build_synthetic_selectable_pdf


def _ev(org_id: str, ver_id: str, field_id: str, quote: str) -> EvidenceInput:
    return EvidenceInput(
        evidence_id=new_uuid(),
        organization_id=org_id,
        document_version_id=ver_id,
        extracted_field_id=field_id,
        page_number=1,
        bbox=(0.1, 0.1, 0.3, 0.04),
        quote_excerpt=quote,
        extraction_method="pdf_text_geometry_pdfminer",
    )


def _field(
    org_id: str,
    ver_id: str,
    run_id: str,
    key: str,
    val: str,
    *,
    status: str = ExtractedFieldStatus.EXTRACTED.value,
    abstained: bool = False,
    metadata: dict[str, Any] | None = None,
    with_evidence: bool = True,
) -> ExtractedFieldInput:
    fid = new_uuid()
    evs = (_ev(org_id, ver_id, fid, f"{key}: {val}"),) if with_evidence else ()
    return ExtractedFieldInput(
        extracted_field_id=fid,
        organization_id=org_id,
        document_version_id=ver_id,
        processing_run_id=run_id,
        field_key=key,
        raw_value=val,
        normalized_value=val,
        status=status,
        abstained=abstained,
        metadata_json=metadata or {},
        evidences=evs,
    )


def _doc_input(
    org_id: str,
    doc_id: str,
    kind: str,
    fields: list[ExtractedFieldInput],
    *,
    reviews: tuple[HumanReviewInput, ...] = (),
) -> CaseDocumentInput:
    ver_id = fields[0].document_version_id if fields else new_uuid()
    run_id = fields[0].processing_run_id if fields else new_uuid()
    return CaseDocumentInput(
        document_id=doc_id,
        document_kind=kind,
        document_subfamily="oftalmologia",
        source_label=f"src-{doc_id}",
        quarantined=False,
        discarded_at=None,
        versions=(
            DocumentVersionInput(
                version_id=ver_id,
                document_id=doc_id,
                version_number=1,
                sha256_hex="a" * 64,
                mime_type="application/pdf",
                created_at=utc_now(),
                is_current=True,
                superseded_by_version_id=None,
                integrity_status=ProcessingStatus.SUCCEEDED.value,
                extraction_run_id=run_id,
                extraction_status=ProcessingStatus.SUCCEEDED.value,
                extractor_version="pdfminer-deterministic-3.3.3",
                extraction_readable=True,
                extraction_outcome="executed",
                extracted_fields=tuple(fields),
                human_reviews=reviews,
            ),
        ),
    )


def _coherent_fields(
    org_id: str,
    ver_id: str,
    run_id: str,
    *,
    include_code: bool = True,
    include_procedure: bool = True,
    laterality: str = "OD",
    issue_date: str = "2026-11-15",
) -> list[ExtractedFieldInput]:
    out = [
        _field(org_id, ver_id, run_id, "patient", "Pessoa Sintetica Regressao"),
        _field(org_id, ver_id, run_id, "birth_date", "1980-05-10"),
        _field(org_id, ver_id, run_id, "identifier", "SYN-REG-01"),
        _field(org_id, ver_id, run_id, "laterality", laterality),
        _field(org_id, ver_id, run_id, "issue_date", issue_date),
    ]
    if include_procedure:
        out.append(_field(org_id, ver_id, run_id, "procedure", "Facoemulsificacao"))
    if include_code:
        out.append(_field(org_id, ver_id, run_id, "procedure_code_system", "TUSS"))
        out.append(
            _field(
                org_id,
                ver_id,
                run_id,
                "procedure_code",
                "31309054",
                metadata={"system_identified": True, "code_system": "TUSS"},
            )
        )
    return out


def _build_form_xobject_pdf(lines: list[str]) -> bytes:
    """Build a valid minimal PDF whose selectable text resides inside a Form XObject (LTFigure)."""
    escaped = []
    y = 700
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        escaped.append(f"BT /F1 11 Tf 60 {y} Td ({safe}) Tj ET")
        y -= 20
    form_stream = "\n".join(escaped).encode("latin-1")
    page_stream = b"q /Fm1 Do Q"

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /XObject << /Fm1 5 0 R >> >> /Contents 4 0 R >> endobj\n"
        ),
        (
            f"4 0 obj << /Length {len(page_stream)} >> stream\n".encode("ascii")
            + page_stream
            + b"\nendstream endobj\n"
        ),
        (
            f"5 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 595 842] "
            f"/Resources << /Font << /F1 6 0 R >> >> /Length {len(form_stream)} >> stream\n".encode("ascii")
            + form_stream
            + b"\nendstream endobj\n"
        ),
        b"6 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for obj in objs:
        offs.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("ascii"))
    for o in offs[1:]:
        out.extend(f"{o:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def test_aud018_negative_human_reviews_never_promote_case_to_conferida() -> None:
    """AUD-018: not_observed and date_correction must keep human_review_completed=False and block CONFERIDA."""
    org_id = new_uuid()
    case_id = new_uuid()
    v1, v2 = new_uuid(), new_uuid()
    r1, r2 = new_uuid(), new_uuid()

    for blocking_action in (
        HumanReviewAction.NOT_OBSERVED.value,
        HumanReviewAction.DATE_CORRECTION.value,
    ):
        d1 = _doc_input(
            org_id,
            "doc-1",
            DocumentKind.PEDIDO.value,
            _coherent_fields(org_id, v1, r1),
            reviews=(
                HumanReviewInput(
                    review_id=new_uuid(),
                    document_version_id=v1,
                    action_type=HumanReviewAction.OBSERVED.value,
                    field_key=None,
                    policy_version="3.3.4",
                    created_at=utc_now(),
                ),
            ),
        )
        d2 = _doc_input(
            org_id,
            "doc-2",
            DocumentKind.LAUDO.value,
            _coherent_fields(org_id, v2, r2),
            reviews=(
                HumanReviewInput(
                    review_id=new_uuid(),
                    document_version_id=v2,
                    action_type=HumanReviewAction.OBSERVED.value,
                    field_key=None,
                    policy_version="3.3.4",
                    created_at=utc_now(),
                ),
                HumanReviewInput(
                    review_id=new_uuid(),
                    document_version_id=v2,
                    action_type=blocking_action,
                    field_key="issue_date" if blocking_action == "date_correction" else None,
                    policy_version="3.3.4",
                    created_at=utc_now(),
                ),
            ),
        )
        res = evaluate_case_consistency(
            CaseConsistencyInput(
                organization_id=org_id,
                case_id=case_id,
                case_code="AUD018-CASE",
                reference_date=date(2026, 11, 20),
                documents=(d1, d2),
            )
        )
        assert res.human_review_completed is False
        assert res.readiness_state == CaseReadinessState.PENDENTE
        assert "NEGATIVE_HUMAN_REVIEW_OR_CORRECTION_UNRESOLVED" in res.limitations
        assert v2 in res.summary["human_review_status"]["unresolved_review_version_ids"]


def test_aud019_partial_2_of_3_procedure_code_match_never_returns_ok() -> None:
    """AUD-019: 2/3 matching codes + 3rd doc lacking code/description must be PENDENTE, never OK."""
    org_id = new_uuid()
    d1 = _doc_input(
        org_id,
        "doc-1",
        DocumentKind.PEDIDO.value,
        _coherent_fields(org_id, new_uuid(), new_uuid(), include_code=True, include_procedure=False),
    )
    d2 = _doc_input(
        org_id,
        "doc-2",
        DocumentKind.LAUDO.value,
        _coherent_fields(org_id, new_uuid(), new_uuid(), include_code=True, include_procedure=False),
    )
    d3 = _doc_input(
        org_id,
        "doc-3",
        DocumentKind.TERMO.value,
        _coherent_fields(org_id, new_uuid(), new_uuid(), include_code=False, include_procedure=True),
    )
    res = evaluate_case_consistency(
        CaseConsistencyInput(
            organization_id=org_id,
            case_id=new_uuid(),
            case_code="AUD019-CASE",
            reference_date=date(2026, 11, 20),
            documents=(d1, d2, d3),
        )
    )
    proc_axis = res.axes[AxisName.PROCEDIMENTO_CODIGO]
    assert proc_axis.status == AxisStatus.PENDENTE
    assert proc_axis.rule_code == "PROCEDURE_INCOMPLETE_ACROSS_DOCUMENTS"


def test_aud027_engine_and_pdf_edge_cases() -> None:
    """AUD-027 #1, #2, #3, #5, #6: ambiguous date without ev, abstained flag, declared lat, LTFigure, CI system."""
    org_id = new_uuid()

    # #1 Ambiguous issue_date with zero evidences must not raise IndexError
    v1, r1 = new_uuid(), new_uuid()
    v2, r2 = new_uuid(), new_uuid()
    f1 = [
        f for f in _coherent_fields(org_id, v1, r1) if f.field_key != "issue_date"
    ] + [
        _field(
            org_id,
            v1,
            r1,
            "issue_date",
            "2026-11-10 | 2026-11-12",
            status=ExtractedFieldStatus.AMBIGUOUS.value,
            abstained=True,
            with_evidence=False,
        )
    ]
    res1 = evaluate_case_consistency(
        CaseConsistencyInput(
            organization_id=org_id,
            case_id=new_uuid(),
            case_code="AUD027-1",
            documents=(
                _doc_input(org_id, "d1", DocumentKind.PEDIDO.value, f1),
                _doc_input(org_id, "d2", DocumentKind.LAUDO.value, _coherent_fields(org_id, v2, r2)),
            ),
        )
    )
    assert res1.axes[AxisName.TEMPORALIDADE].status == AxisStatus.ABSTENCAO
    assert res1.axes[AxisName.TEMPORALIDADE].rule_code == "TEMPORALITY_INVALID_EVIDENCE"

    # Also verify _evaluate_temporality_axis directly handles AMBIGUOUS issue_date with empty evidences without IndexError
    from app.services.consistency_engine import _ActiveVersionContext, _evaluate_temporality_axis

    d1_raw = _doc_input(org_id, "d1-direct", DocumentKind.PEDIDO.value, f1)
    d2_raw = _doc_input(org_id, "d2-direct", DocumentKind.LAUDO.value, _coherent_fields(org_id, v2, r2))
    ctx1 = _ActiveVersionContext(
        doc=d1_raw,
        version=d1_raw.versions[0],
        superseded_versions=(),
        fields_by_key={item.field_key: item for item in f1},
        valid_evidences_by_field_id={},
        invalid_evidence_reasons=[],
        extraction_state="ready",
    )
    ctx2 = _ActiveVersionContext(
        doc=d2_raw,
        version=d2_raw.versions[0],
        superseded_versions=(),
        fields_by_key={item.field_key: item for item in d2_raw.versions[0].extracted_fields},
        valid_evidences_by_field_id={
            item.extracted_field_id: item.evidences for item in d2_raw.versions[0].extracted_fields
        },
        invalid_evidence_reasons=[],
        extraction_state="ready",
    )
    direct_temp = _evaluate_temporality_axis(
        [ctx1, ctx2], max_spread_days=30, reference_date=date(2026, 11, 20), engine_version="3.3.4.1"
    )
    assert direct_temp.status == AxisStatus.CONFLITO
    assert direct_temp.rule_code == "TEMPORALITY_AMBIGUOUS_INTRA_DOCUMENT"

    # #2 ExtractedField with status='extracted' and abstained=True must produce ABSTENCAO on laterality & temporality
    v3, r3 = new_uuid(), new_uuid()
    v4, r4 = new_uuid(), new_uuid()
    f3 = [
        f for f in _coherent_fields(org_id, v3, r3) if f.field_key not in ("laterality", "issue_date")
    ] + [
        _field(org_id, v3, r3, "laterality", "OD", status=ExtractedFieldStatus.EXTRACTED.value, abstained=True),
        _field(org_id, v3, r3, "issue_date", "2026-11-15", status=ExtractedFieldStatus.EXTRACTED.value, abstained=True),
    ]
    res2 = evaluate_case_consistency(
        CaseConsistencyInput(
            organization_id=org_id,
            case_id=new_uuid(),
            case_code="AUD027-2",
            reference_date=date(2026, 11, 20),
            documents=(
                _doc_input(org_id, "d3", DocumentKind.PEDIDO.value, f3),
                _doc_input(org_id, "d4", DocumentKind.LAUDO.value, _coherent_fields(org_id, v4, r4)),
            ),
        )
    )
    assert res2.axes[AxisName.LATERALIDADE].status == AxisStatus.ABSTENCAO
    assert res2.axes[AxisName.TEMPORALIDADE].status == AxisStatus.ABSTENCAO

    # #3 Unrecognized declared_laterality fails closed (ABSTENCAO), and 'Olho Direito' matches 'OD'
    v5, r5 = new_uuid(), new_uuid()
    v6, r6 = new_uuid(), new_uuid()
    res3_bad_decl = evaluate_case_consistency(
        CaseConsistencyInput(
            organization_id=org_id,
            case_id=new_uuid(),
            case_code="AUD027-3A",
            declared_laterality="LATERALIDADE_INVALIDA_XYZ",
            reference_date=date(2026, 11, 20),
            documents=(
                _doc_input(org_id, "d5", DocumentKind.PEDIDO.value, _coherent_fields(org_id, v5, r5, laterality="Olho Direito")),
                _doc_input(org_id, "d6", DocumentKind.LAUDO.value, _coherent_fields(org_id, v6, r6, laterality="OD")),
            ),
        )
    )
    assert res3_bad_decl.axes[AxisName.LATERALIDADE].status == AxisStatus.ABSTENCAO
    assert res3_bad_decl.axes[AxisName.LATERALIDADE].rule_code == "LATERALITY_UNRECOGNIZED_CASE_DECLARATION"

    res3_unified = evaluate_case_consistency(
        CaseConsistencyInput(
            organization_id=org_id,
            case_id=new_uuid(),
            case_code="AUD027-3B",
            declared_laterality="Olho Direito",
            reference_date=date(2026, 11, 20),
            documents=(
                _doc_input(org_id, "d5", DocumentKind.PEDIDO.value, _coherent_fields(org_id, v5, r5, laterality="Olho Direito")),
                _doc_input(org_id, "d6", DocumentKind.LAUDO.value, _coherent_fields(org_id, v6, r6, laterality="OD")),
            ),
        )
    )
    assert res3_unified.axes[AxisName.LATERALIDADE].status == AxisStatus.OK

    # #5 LTFigure Form XObject without images extracts text cleanly and sets has_image_objects=False
    xobj_pdf = _build_form_xobject_pdf(
        [
            "Paciente: Helena Form XObject",
            "Nascimento: 1980-01-15",
            "Identificador: SYN-XOBJ-01",
            "Lateralidade: Olho Direito",
        ]
    )
    xobj_ext = extract_pdf_document(xobj_pdf)
    assert xobj_ext.outcome == "executed"
    assert xobj_ext.readable is True
    assert xobj_ext.pages[0].has_image_objects is False
    by_key = {f.field_key: f for f in xobj_ext.fields}
    assert by_key["patient"].normalized_value == "Helena Form XObject"
    assert by_key["laterality"].normalized_value == "OD"

    # #6 Case-insensitive procedure_code_system match
    ci_pdf = _build_synthetic_selectable_pdf(
        [
            "Paciente: Teste Case System",
            "Sistema: tuss",
            "Codigo: [TUSS] 31309054",
        ]
    )
    ci_ext = extract_pdf_document(ci_pdf)
    ci_by_key = {f.field_key: f for f in ci_ext.fields}
    assert ci_by_key["procedure_code"].status == ExtractedFieldStatus.EXTRACTED
    assert ci_by_key["procedure_code"].normalized_value == "31309054"


def test_aud015_020_022_026_027_worker_and_repository_regressions(
    migrated_engine, app_engine, worker_engine, tmp_path: Path
) -> None:
    """Validate AUD-015, AUD-018 repo parity, AUD-020 worker reference_date, AUD-022 replay, AUD-026, AUD-027 #4."""
    storage_root = tmp_path / "storage_s2"
    storage_root.mkdir(parents=True, exist_ok=True)
    storage = LocalControlledSyntheticStorage(storage_root, enabled=True, max_bytes=20 * 1024 * 1024)
    settings = Settings(
        env="test",
        database_url=app_engine.url.render_as_string(hide_password=False),
        storage_root=storage_root.as_posix(),
        consistency_temporality_max_age_days=30,
    )
    owner_factory = create_session_factory(migrated_engine)
    app_factory = create_session_factory(app_engine)
    worker_factory = create_session_factory(worker_engine)

    # Seed Org + User + Active MFA Session (required by PG16 session-bound FORCE RLS)
    sess_token_hash = "b" * 64
    db = owner_factory()
    try:
        from app.models.entities import AuthSession, ExternalIdentity

        org = OrganizationRepository.create_organization(db, slug="org-s2", name="Org Stage 2")
        user = OrganizationRepository.create_user(
            db, email="rev.s2@jyxia.local", display_name="Reviewer S2", mfa_enrolled=True
        )
        OrganizationRepository.assign_membership(
            db,
            TenantContext(organization_id=org.id),
            user_id=user.id,
            role=OrganizationRole.ORG_ADMIN.value,
        )
        ext_id = ExternalIdentity(
            id=new_uuid(),
            user_id=user.id,
            issuer="https://idp.s2.example",
            subject="sub-s2-admin",
            email_at_binding=user.email,
            status="active",
        )
        db.add(ext_id)
        db.flush()
        now = utc_now()
        db.add(
            AuthSession(
                id=new_uuid(),
                user_id=user.id,
                external_identity_id=ext_id.id,
                active_organization_id=org.id,
                session_token_hash=sess_token_hash,
                csrf_token_hash="c" * 64,
                auth_method="oidc_pkce_mfa",
                acr="urn:jyxia:loa:mfa",
                amr_json='["pwd","otp"]',
                mfa_verified_at=now,
                oidc_auth_time=now,
                idle_expires_at=now + timedelta(hours=1),
                absolute_expires_at=now + timedelta(hours=4),
                last_seen_at=now,
            )
        )
        db.commit()
        org_id, user_id = org.id, user.id
    finally:
        db.close()

    ctx = TenantContext(
        organization_id=org_id,
        actor_user_id=user_id,
        session_token_hash=sess_token_hash,
        source="test",
    )
    app_db = app_factory()
    try:
        case_obj = InstitutionalService.create_case(
            app_db,
            ctx,
            DocumentCaseCreateInput(case_code="CASO-S2-FULL"),
        )
        app_db.commit()
        case_id = case_obj.id

        pdf1 = _build_synthetic_selectable_pdf(
            [
                "Tipo: solicitacao",
                "Paciente: Clara Sintetica S2",
                "Nascimento: 1982-03-11",
                "Identificador: SYN-S2-01",
                "Emissao: 2026-11-10",
                "Procedimento: Facoemulsificacao",
                "Sistema: TUSS",
                "Codigo: 31309054",
                "Lateralidade: OD",
            ]
        )
        pdf2 = _build_synthetic_selectable_pdf(
            [
                "Tipo: laudo",
                "Paciente: Clara Sintetica S2",
                "Nascimento: 1982-03-11",
                "Identificador: SYN-S2-01",
                "Emissao: 2026-11-12",
                "Procedimento: Facoemulsificacao",
                "Sistema: TUSS",
                "Codigo: 31309054",
                "Lateralidade: OD",
            ]
        )
        ing1 = InstitutionalService.ingest_case_document(
            app_db,
            ctx,
            storage=storage,
            case_id=case_id,
            content=pdf1,
            mime_type="application/pdf",
            original_filename="s2-doc1.pdf",
            document_kind=DocumentKind.PEDIDO,
            source_label="Doc 1",
        )
        ing2 = InstitutionalService.ingest_case_document(
            app_db,
            ctx,
            storage=storage,
            case_id=case_id,
            content=pdf2,
            mime_type="application/pdf",
            original_filename="s2-doc2.pdf",
            document_kind=DocumentKind.LAUDO,
            source_label="Doc 2",
        )
        app_db.commit()
        doc1_id, ver1_id = ing1.document.id, ing1.version.id
        doc2_id, ver2_id = ing2.document.id, ing2.version.id
    finally:
        app_db.close()

    # Drain pipeline with pinned fresh reference_date = 2026-11-20 (within 30 days)
    worker = ProcessingWorker(
        worker_factory,
        storage,
        settings,
        worker_id="s2-worker",
        reference_date_provider=lambda: date(2026, 11, 20),
    )
    for _ in range(6):
        if worker.process_one_cycle(max_jobs=10).claimed == 0:
            break

    # AUD-026: Chained extract_pdf_text runs MUST have case_id populated directly
    check_db = owner_factory()
    try:
        extract_runs = list(
            check_db.scalars(
                select(ProcessingRun).where(
                    ProcessingRun.organization_id == org_id,
                    ProcessingRun.step_type == ProcessingStepType.EXTRACT_PDF_TEXT.value,
                )
            )
        )
        assert len(extract_runs) == 2
        assert all(r.case_id == case_id for r in extract_runs)
    finally:
        check_db.close()

    # AUD-018 repository + service parity: record 'not_observed' on ver1 and 'observed' on ver2 -> NOT completed
    app_db = app_factory()
    try:
        InstitutionalService.record_document_version_human_review(
            app_db,
            ctx,
            document_id=doc1_id,
            version_id=ver1_id,
            action_type=HumanReviewAction.NOT_OBSERVED,
            justification="Elemento obrigatorio nao observado na revisao administrativa.",
            enqueue_comparison=False,
        )
        rev2 = InstitutionalService.record_document_version_human_review(
            app_db,
            ctx,
            document_id=doc2_id,
            version_id=ver2_id,
            action_type=HumanReviewAction.OBSERVED,
            justification="Documento 2 observado e conferido.",
            enqueue_comparison=True,
        )
        case_revs = InstitutionalService.list_case_human_reviews(app_db, ctx, case_id=case_id)
        assert case_revs.human_review_completed is False
        assert case_revs.reviewed_active_versions_count == 1
        summary_map = CaseAndDocumentRepository.summarize_cases_operational_state(
            app_db, ctx, cases=[case_revs.case]
        )
        assert summary_map[case_id]["human_review_completed"] is False
    finally:
        app_db.close()

    # Drain the post-review compare run and verify AUD-022 replay idempotency
    worker.process_one_cycle(max_jobs=10)

    app_db = app_factory()
    try:
        assert ProcessingQueueRepository.case_has_assessment_reflecting_review(
            app_db, ctx, case_id=case_id, review_id=rev2.review.id
        ) is True
        replay_res = InstitutionalService.record_document_version_human_review(
            app_db,
            ctx,
            document_id=doc2_id,
            version_id=ver2_id,
            action_type=HumanReviewAction.OBSERVED,
            justification="Documento 2 observado e conferido.",
            enqueue_comparison=True,
        )
        assert replay_res.idempotent_replay is True
        assert replay_res.comparison_processing_run is None
    finally:
        app_db.close()

    # AUD-020: Worker propagates reference_date -> stale 2026-11-10 PDFs become CONFLITO on 2026-12-31
    app_db = app_factory()
    try:
        InstitutionalService.enqueue_case_consistency_comparison(
            app_db, ctx, case_id=case_id
        )
    finally:
        app_db.close()

    stale_worker = ProcessingWorker(
        worker_factory,
        storage,
        settings,
        worker_id="s2-worker-stale",
        reference_date_provider=lambda: date(2026, 12, 31),
    )
    stale_worker.process_one_cycle(max_jobs=10)

    app_db = app_factory()
    try:
        assessments, _ = ProcessingQueueRepository.list_case_consistency_assessments(
            app_db, ctx, case_id=case_id, limit=5, offset=0
        )
        latest_assess, latest_axes = assessments[0]
        assert latest_assess.readiness_state == CaseReadinessState.BLOQUEADO.value
        assert latest_axes[AxisName.TEMPORALIDADE.value] == AxisStatus.CONFLITO.value
    finally:
        app_db.close()

    # AUD-015: Running compare_consistency + newer queued compare_consistency -> retry & expired reclaim supersede to cancelled
    for mode in ("retry_wait", "expired_reclaim"):
        app_db = app_factory()
        try:
            comp_run_a = InstitutionalService.enqueue_case_consistency_comparison(
                app_db, ctx, case_id=case_id
            ).processing_run
            run_a_id = comp_run_a.id
        finally:
            app_db.close()

        # Worker claims Run A -> status='running'
        w_sess = worker_factory()
        try:
            _, lease_hash = ProcessingQueueRepository.generate_lease_proof()
            claimed_a = ProcessingQueueRepository.claim_next_run(
                w_sess,
                worker_id="s2-w-a",
                lease_token_hash=lease_hash,
                lease_seconds=60,
                step_type=ProcessingStepType.COMPARE_CONSISTENCY.value,
            )
            assert claimed_a is not None and claimed_a.run_id == run_a_id
        finally:
            w_sess.close()

        # Enqueue newer compare Run B while Run A is running (allowed by 0010 partial unique index)
        app_db = app_factory()
        try:
            run_b = CaseAndDocumentRepository.create_processing_run(
                app_db,
                ctx,
                document_version_id=ver2_id,
                case_id=case_id,
                step_type=ProcessingStepType.COMPARE_CONSISTENCY.value,
                policy_version="3.3.4",
                extractor_version="3.3.4.1",
                idempotency_key=f"aud015-run-b-{mode}-{new_uuid()[:8]}",
                status=ProcessingStatus.QUEUED.value,
                readable=False,
                readiness_state=None,
                axes_summary=None,
                started_at=None,
                finished_at=None,
            )
            app_db.commit()
            run_b_id = run_b.id
        finally:
            app_db.close()

        if mode == "retry_wait":
            w_sess = worker_factory()
            try:
                ProcessingQueueRepository.fail_or_retry_run(
                    w_sess,
                    run_id=run_a_id,
                    worker_id="s2-w-a",
                    lease_token_hash=lease_hash,
                    target_status=ProcessingStatus.RETRY_WAIT.value,
                    available_at=utc_now() + timedelta(seconds=5),
                    error_code="TRANSIENT_IO",
                    error_detail="Simulated transient error while newer compare is queued.",
                )
            finally:
                w_sess.close()
        else:
            # Expire Run A lease and reclaim -> must supersede cleanly to cancelled instead of UniqueViolation
            o_db = owner_factory()
            try:
                o_db.execute(
                    text("UPDATE processing_runs SET lease_expires_at = :past WHERE id = :rid"),
                    {"past": utc_now() - timedelta(seconds=10), "rid": run_a_id},
                )
                o_db.commit()
            finally:
                o_db.close()
            reclaimed = ProcessingQueueRepository.reclaim_expired_leases(
                worker_factory, reclaimer_worker_id="s2-reclaimer", limit=5
            )
            assert reclaimed == 1

        # Verify Run A is cleanly cancelled and Run B completes normally
        o_db = owner_factory()
        try:
            row_a = o_db.scalar(select(ProcessingRun).where(ProcessingRun.id == run_a_id))
            assert row_a is not None
            assert row_a.status == ProcessingStatus.CANCELLED.value
            assert row_a.last_error_code == "SUPERSEDED_BY_NEWER_QUEUED_COMPARE"
        finally:
            o_db.close()

        stats_b = worker.process_one_cycle(max_jobs=5)
        assert stats_b.succeeded == 1
        o_db = owner_factory()
        try:
            row_b = o_db.scalar(select(ProcessingRun).where(ProcessingRun.id == run_b_id))
            assert row_b is not None and row_b.status == ProcessingStatus.SUCCEEDED.value
        finally:
            o_db.close()

    # AUD-027 #4: Newer queued extract_pdf_text run must NOT return stale fields from older succeeded extract
    app_db = app_factory()
    try:
        newer_ext = CaseAndDocumentRepository.create_processing_run(
            app_db,
            ctx,
            document_version_id=ver1_id,
            case_id=case_id,
            step_type=ProcessingStepType.EXTRACT_PDF_TEXT.value,
            policy_version="3.3.2",
            extractor_version="pdfminer-deterministic-3.3.3",
            idempotency_key=f"aud027-newer-ext-{new_uuid()[:8]}",
            status=ProcessingStatus.QUEUED.value,
            readable=False,
            readiness_state=None,
            axes_summary=None,
            started_at=None,
            finished_at=None,
        )
        future_ts = utc_now() + timedelta(seconds=5)
        newer_ext.created_at = future_ts
        newer_ext.updated_at = future_ts
        app_db.commit()
        comp_run_c = InstitutionalService.enqueue_case_consistency_comparison(
            app_db, ctx, case_id=case_id
        ).processing_run
    finally:
        app_db.close()

    w_sess = worker_factory()
    try:
        _, lease_hash_c = ProcessingQueueRepository.generate_lease_proof()
        claimed_c = ProcessingQueueRepository.claim_next_run(
            w_sess,
            worker_id="s2-w-c",
            lease_token_hash=lease_hash_c,
            lease_seconds=60,
            step_type=ProcessingStepType.COMPARE_CONSISTENCY.value,
        )
        assert claimed_c is not None and claimed_c.run_id == comp_run_c.id
        snap_in, _ = ProcessingQueueRepository.prepare_case_comparison_input(
            w_sess,
            run_id=claimed_c.run_id,
            worker_id="s2-w-c",
            lease_token_hash=lease_hash_c,
        )
        doc1_snap = next(d for d in snap_in.documents if d.document_id == doc1_id)
        ver1_snap = doc1_snap.versions[0]
        assert ver1_snap.extraction_status == ProcessingStatus.QUEUED.value
        assert ver1_snap.extracted_fields == ()
    finally:
        w_sess.close()

    # AUD-026: Unreadable PNG extract with status='succeeded' & result_json.outcome='abstained' -> processing_status='abstained'
    import base64

    png_bytes = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    )
    app_db = app_factory()
    try:
        case_png = InstitutionalService.create_case(
            app_db, ctx, DocumentCaseCreateInput(case_code="CASO-S2-PNG-ABST")
        )
        app_db.commit()
        InstitutionalService.ingest_case_document(
            app_db,
            ctx,
            storage=storage,
            case_id=case_png.id,
            content=png_bytes,
            mime_type="image/png",
            original_filename="imagem-ilegivel.png",
            document_kind=DocumentKind.IMAGEM,
            source_label="PNG Ilegivel",
        )
        app_db.commit()
        png_case_id = case_png.id
    finally:
        app_db.close()

    for _ in range(4):
        if worker.process_one_cycle(max_jobs=10).claimed == 0:
            break

    app_db = app_factory()
    try:
        c_row = CaseAndDocumentRepository.get_case(app_db, ctx, png_case_id)
        assert c_row is not None
        png_summary = CaseAndDocumentRepository.summarize_cases_operational_state(
            app_db, ctx, cases=[c_row]
        )
        assert png_summary[png_case_id]["processing_status"] == "abstained"
        assert AuditEventRepository.verify_chain(app_db, ctx) is True
    finally:
        app_db.close()


def test_aud015_worker_run_loop_isolates_unexpected_cycle_error(
    migrated_engine, tmp_path: Path
) -> None:
    """AUD-015: ProcessingWorker.run_loop must survive unexpected per-cycle exceptions and continue."""
    storage_root = tmp_path / "storage_loop"
    storage_root.mkdir(parents=True, exist_ok=True)
    storage = LocalControlledSyntheticStorage(storage_root, enabled=True)
    settings = Settings(
        env="test",
        database_url=migrated_engine.url.render_as_string(hide_password=False),
        storage_root=storage_root.as_posix(),
        worker_poll_interval_seconds=0.05,
    )
    worker = ProcessingWorker(create_session_factory(migrated_engine), storage, settings)
    calls = {"n": 0}
    orig_cycle = worker.process_one_cycle

    def _flaky_cycle(*args: Any, **kwargs: Any):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("Simulated poison-pill error")
        return orig_cycle(*args, **kwargs)

    worker.process_one_cycle = _flaky_cycle  # type: ignore[method-assign]
    stats = worker.run_loop(max_cycles=2, handle_signals=False)
    assert calls["n"] == 2
    assert stats.claimed == 0


def test_aud017_audit_append_atomic_retries_sequence_mismatch_and_0012_renders_advisory_locks(
    migrated_engine,
) -> None:
    """AUD-017: verify retry on sequence mismatch DBAPIError and offline PG SQL for migration 0012."""
    # 1. Verify offline PostgreSQL render of 20261129_0012 contains 15 unified advisory locks
    buf: list[str] = []
    cfg = Config(str(Path(__file__).resolve().parents[2] / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "backend" / "migrations"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg://u:p@localhost/db")
    cfg.output_buffer = type(
        "_Buf",
        (),
        {"write": staticmethod(lambda s: buf.append(str(s))), "flush": staticmethod(lambda: None)},
    )()
    mp_env = pytest.MonkeyPatch()
    try:
        mp_env.setenv("JYXIA_MIGRATION_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")
        command.upgrade(cfg, "20261129_0011:20261129_0012", sql=True)
    finally:
        mp_env.undo()
    rendered_sql = "".join(buf)
    assert rendered_sql.count("pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('audit:' ||") == 15
    assert "SUPERSEDED_BY_NEWER_QUEUED_COMPARE" in rendered_sql

    # 2. Verify append_event_atomic retries transient DBAPIError ('Audit sequence mismatch')
    factory = create_session_factory(migrated_engine)
    db = factory()
    try:
        org = OrganizationRepository.create_organization(db, slug="org-s2-aud017", name="Org AUD017")
        db.commit()
        org_id = org.id
    finally:
        db.close()

    ctx = TenantContext(organization_id=org_id, actor_user_id=None, source="test")
    attempts = {"count": 0}
    orig_append = AuditEventRepository.append_event

    def _flaky_append(*args: Any, **kwargs: Any):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise DBAPIError("SELECT jyxia_append_audit_event(...)", {}, Exception("Audit sequence mismatch: expected 2, got 1"))
        return orig_append(*args, **kwargs)

    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(AuditEventRepository, "append_event", staticmethod(_flaky_append))
        ev = AuditEventRepository.append_event_atomic(
            factory,
            ctx,
            event_type="test.retry",
            target_entity_type="organization",
            target_entity_id=org_id,
            payload_json={"ok": True},
        )
        assert attempts["count"] == 2
        assert ev.sequence_number == 1

        # Non-retryable DBAPIError propagates immediately without retrying
        perm_attempts = {"count": 0}

        def _perm_fail(*args: Any, **kwargs: Any):
            perm_attempts["count"] += 1
            raise DBAPIError("SELECT ...", {}, Exception("permission denied for relation audit_events"))

        monkeypatch.setattr(AuditEventRepository, "append_event", staticmethod(_perm_fail))
        with pytest.raises(DBAPIError):
            AuditEventRepository.append_event_atomic(
                factory,
                ctx,
                event_type="test.perm_fail",
                target_entity_type="organization",
                target_entity_id=org_id,
                payload_json={"ok": False},
                max_attempts=4,
            )
        assert perm_attempts["count"] == 1
    finally:
        monkeypatch.undo()
