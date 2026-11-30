"""Regression tests for Etapa 6 findings (AUD-006, AUD-007, AUD-008, AUD-014, AUD-024)."""

from __future__ import annotations

from pathlib import Path
import re
import time

import pytest

from app.core.config import ConfigurationError, Settings, load_worker_settings
from app.db.session import create_session_factory
from app.services.processing_worker import ProcessingWorker
from app.services.storage import LocalControlledSyntheticStorage

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_aud024_load_worker_settings_boots_in_staging_and_production_without_api_secrets() -> None:
    """Worker loads cleanly in staging/production with ONLY worker DB URL and zero OIDC/session/API secrets."""
    for env_name in ("staging", "production"):
        ws = load_worker_settings(
            {
                "JYXIA_ENV": env_name,
                "JYXIA_WORKER_DATABASE_URL": "postgresql+psycopg://jyxia_worker:StrongWkrSecret987654!@db.internal:5432/jyxia",
                "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "false",
                "JYXIA_WORKER_HEARTBEAT_PATH": "/tmp/jyxia_worker.heartbeat",
            }
        )
        assert ws.runtime_role == "worker"
        assert ws.env == env_name
        assert ws.database_url is None
        assert ws.auth_database_url is None
        assert ws.oidc_enabled is False
        assert ws.worker_heartbeat_path == "/tmp/jyxia_worker.heartbeat"

    # Fail-closed checks still hold for worker in production
    with pytest.raises(ConfigurationError, match="JYXIA_WORKER_DATABASE_URL"):
        load_worker_settings(
            {
                "JYXIA_ENV": "production",
                "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "false",
            }
        )

    with pytest.raises(ConfigurationError, match="Local synthetic disk storage"):
        load_worker_settings(
            {
                "JYXIA_ENV": "production",
                "JYXIA_WORKER_DATABASE_URL": "postgresql+psycopg://jyxia_worker:StrongWkrSecret987654!@db.internal:5432/jyxia",
                "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "true",
            }
        )

    with pytest.raises(ConfigurationError, match="privileged/default role"):
        load_worker_settings(
            {
                "JYXIA_ENV": "production",
                "JYXIA_WORKER_DATABASE_URL": "postgresql+psycopg://postgres:StrongWkrSecret987654!@db.internal:5432/jyxia",
                "JYXIA_ALLOW_LOCAL_SYNTHETIC_STORAGE": "false",
            }
        )


def test_aud006_worker_writes_heartbeat_during_run_loop(migrated_engine, tmp_path: Path) -> None:
    """ProcessingWorker writes a fresh Unix timestamp heartbeat file for container liveness checks."""
    hb_path = tmp_path / "worker.heartbeat"
    storage = LocalControlledSyntheticStorage(tmp_path / "storage", enabled=True)
    settings = Settings(
        env="test",
        runtime_role="worker",
        storage_root=str(tmp_path / "storage"),
        allow_local_synthetic_storage=True,
        worker_heartbeat_path=str(hb_path),
        worker_poll_interval_seconds=0.05,
    )
    factory = create_session_factory(migrated_engine)
    worker = ProcessingWorker(factory, storage, settings)
    before = time.time()
    worker.run_loop(max_cycles=1, handle_signals=False)
    after = time.time()

    assert hb_path.is_file()
    ts = float(hb_path.read_text(encoding="utf-8").strip())
    assert before - 1.0 <= ts <= after + 1.0


def test_aud006_aud014_compose_and_dockerfiles_enforce_isolation_and_least_privilege() -> None:
    """Compose separates migrator/backend/auth/worker roles and Dockerfiles enforce numeric UID + read-only /app."""
    compose = (REPO_ROOT / "compose.institutional.yaml").read_text(encoding="utf-8")
    assert "migrator:" in compose
    assert "service_completed_successfully" in compose
    assert "JYXIA_AUTH_DB_PASSWORD" in compose
    assert "JYXIA_AUTH_DATABASE_URL" in compose
    assert "JYXIA_WORKER_HEARTBEAT_PATH" in compose
    assert "jyxia_internal:" in compose
    assert "internal: true" in compose

    # Backend service block MUST NOT receive JYXIA_MIGRATION_DATABASE_URL
    backend_block = compose.split("\n  backend:\n", 1)[1].split("\n  worker:\n", 1)[0]
    assert "JYXIA_MIGRATION_DATABASE_URL" not in backend_block
    assert "JYXIA_AUTH_DATABASE_URL" in backend_block

    # Worker service block MUST have its own heartbeat healthcheck
    worker_block = compose.split("\n  worker:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    assert "healthcheck:" in worker_block
    assert "jyxia_worker.heartbeat" in worker_block

    backend_df = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in backend_df
    assert "chmod -R a-w /app" in backend_df
    assert "--no-access-log" in backend_df

    doc_df = (REPO_ROOT / "Dockerfile.documental").read_text(encoding="utf-8")
    assert "PYTHONSAFEPATH=1" in doc_df
    assert "USER 10001:10001" in doc_df
    assert "HEALTHCHECK" in doc_df


def test_aud007_aud008_workflows_pin_all_actions_by_sha_and_scope_secrets() -> None:
    """All GitHub Actions uses: are pinned by 40-hex commit SHA and CI avoids GITHUB_ENV secret fan-out."""
    uses_pattern = re.compile(r"uses:\s+([^\s#]+)")
    sha_pattern = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

    for wf_name in ("security.yml", "pages.yml"):
        wf_text = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        uses_matches = uses_pattern.findall(wf_text)
        assert uses_matches, f"Expected at least one action in {wf_name}"
        for action_ref in uses_matches:
            assert sha_pattern.match(action_ref), f"Action not pinned to 40-char SHA in {wf_name}: {action_ref}"

    sec_yml = (REPO_ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "GITHUB_ENV" not in sec_yml
    assert "GITHUB_OUTPUT" in sec_yml
    assert "JYXIA_TEST_AUTH_DATABASE_URL" in sec_yml
    assert "JYXIA_AUTH_DATABASE_URL" in sec_yml
    assert "verify_pages_package.py" in sec_yml
    assert "test_documental_e2e.mjs" in sec_yml
    assert "3A88402882CFA3E7E72C2C9B5149F52F0F88BAF1C5B62AA11A41ABDBC2072440" in sec_yml

    # Third-party setup-chrome in backend-checks MUST precede Keycloak secret provisioning
    backend_job = sec_yml.split("backend-checks:", 1)[1]
    assert backend_job.index("setup-chrome") < backend_job.index("ci_setup_keycloak_e2e.py")

    pages_yml = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "check_publication.py" in pages_yml
    assert "test_documental.mjs" in pages_yml
    assert "3A88402882CFA3E7E72C2C9B5149F52F0F88BAF1C5B62AA11A41ABDBC2072440" in pages_yml
