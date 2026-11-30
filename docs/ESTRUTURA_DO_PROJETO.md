# Estrutura Canônica do Repositório JYXIA (Atualizada até Alembic `20261129_0013` em `develop`)

Organização definitiva mantida sem criação de novas pastas de etapa ou cópias paralelas.

## Árvore do repositório ativo (`jyxia-saude-trabalho`)

| Caminho | Responsabilidade principal | Publicado no GitHub Pages? |
| --- | --- | --- |
| `README.md` | Ponto de entrada com resumo, modalidades A/B/C, evidências e links para `docs/` e demo pública | Não |
| `docs/` | Documentação canônica única (`ARQUITETURA.md`, `ARQUITETURA_INSTITUCIONAL.md`, `IDENTIDADE_E_AUTORIZACAO.md`, `SEGURANCA.md`, `VALIDACAO_DOCUMENTAL.md`, `DEPENDENCIAS.md`, `ESTRUTURA_DO_PROJETO.md`, `DADOS_FICTICIOS.md`, `INTEGRACOES.md`, `AGENTS.md`, `CHANGELOG.md`, `Submissao_e_video_JYXIA.txt`) | Não |
| `frontend/public/` | **Modalidade A — Demonstração pública (`v3.2.0`):** exatos `31` arquivos estáticos publicados via `.github/workflows/pages.yml` (`index.html`, `demo.html`, núcleo ES modules, `documental-manifest.json`, `assets/`, `vendor/` e `fixtures/`) | **Sim (exclusivamente)** |
| `frontend/lab/` | **Modalidade B — Laboratório experimental local (`lab-local.html`, `lab-local.mjs`, `lab-extractor.mjs`):** restrito a `127.0.0.1` / `localhost`, HTTP `404` em `tools/serve_documental.py` (`/` redireciona via `302` para `/lab/lab-local.html` em `tools/serve_lab.py`) | Não |
| `frontend/institutional/` | **Modalidade C — Interface institucional de revisão humana (`index.html`, `institutional.css`, `institutional-core.mjs`, `institutional-ui.mjs`):** servida same-origin pelo FastAPI em `/institutional/` com sessão BFF OIDC + MFA, CSRF, PDF.js local (`disableFontFace: true`), destaque espacial de evidências, comparação lado a lado, limpeza completa de estado/DOM e logout RP-initiated (fora do GitHub Pages e fora de `tools/serve_documental.py`) | Não |
| `backend/` | **Modalidade C — Backend institucional (`0.2.0`):** FastAPI com BFF OIDC PKCE `S256` + MFA obrigatório (`acr` + `amr`) + anti-SSRF com pinning de IP com TTL + rate limiting, `auth_sessions` com rotação e núcleo imutável, matriz RBAC de 5 papéis, `18` modelos SQLAlchemy 2.x, **`13` migrations (`0001`–`0013`, cabeça única `20261129_0013`)** com `FORCE ROW LEVEL SECURITY` em `16` tabelas, separação em **4 papéis** (`migration_owner`, `jyxia_app`, `jyxia_auth`, `jyxia_worker`), `30` funções `SECURITY DEFINER` com verificação SHA-256 canônica em SQL e `16` triggers append-only/imutabilidade, ingestão documental `multipart/form-data` endurecida, worker assíncrono independente (`python -m app.worker` com `load_worker_settings()`, heartbeat e extração PDF em subprocesso isolado `pdf_extraction_subprocess.py`), motor determinístico dos 4 eixos (`3.3.4.1`) e revisão humana administrativa append-only | Não |
| `tests/backend/` | Suíte `pytest` institucional (`99` testes coletados em `19` arquivos — `94` locais em SQLite + `5` integrados PG16/Keycloak = `99/99` no CI sem skips) | Não |
| `tests/frontend/` | Suítes JavaScript Node v3 (`test_documental.mjs`, `test_documental_pdfjs.mjs`, `test_lab_and_benchmark.mjs`, `test_institutional_ui.mjs` — `43` testes) | Não |
| `tests/e2e/` | Testes E2E automatizados com Chromium/Edge via CDP (`test_documental_e2e.mjs` para Modalidades A/B e `test_institutional_e2e.mjs` para Modalidade C) | Não |
| `tests/benchmark/` | Gerador e executor determinístico do benchmark sintético separado (`8` casos artificiais) | Não |
| `tests/legacy/` | Testes históricos preservados da fase `v2.x` (`test_security.cjs`, `test_synthetic_import.cjs`, `test_integration.py` — `18` JS + `11` Python) | Não |
| `tools/` | Servidores locais restritos e scripts de verificação/CI (`serve_documental.py`, `serve_lab.py`, `serve_institutional_e2e_harness.py`, `check_publication.py`, `verify_pages_package.py`, `sync_backend_deps.py`, `ci_setup_keycloak_e2e.py`) | Não |
| `legacy/v2/` | Arquivo histórico isolado da fase `v2.x` (sem reutilização em `frontend/public/` nem em `backend/`) | Não |
| `.github/workflows/` | Pipelines `security.yml` e `pages.yml` com todas as Actions fixadas por SHA de 40 caracteres, verificação SHA-256 do PDF.js vendored, `mypy`, Ruff com regras de segurança, `pip-audit`, segredos isolados em `GITHUB_OUTPUT`, PostgreSQL 16 (4 papéis), Keycloak `26.8.2` real e E2E CDP | Não |
| `compose.documental.yaml` / `Dockerfile.documental` | Empacotamento local isolado exclusivo da Modalidade A (`USER 10001:10001`, `/app` somente leitura, `PYTHONSAFEPATH=1`, `HEALTHCHECK`) | Não |
| `compose.institutional.yaml` / `backend/Dockerfile` | Compose local institucional endurecido com rede `jyxia_internal` (`internal: true`), serviço one-shot `migrator`, `postgres:16-alpine`, `keycloak:26.8.2`, backend (`jyxia_app` + `jyxia_auth`, sem credencial de migração) e worker (`jyxia_worker`, healthcheck por heartbeat, sem acesso à internet) | Não |

## Justificativa explícita para manutenção de `legacy/v2/`

O diretório [`legacy/v2/`](../legacy/v2/) preserva os artefatos da versão `v2.x` exclusivamente para execução das regressões históricas em [`tests/legacy/`](../tests/legacy/) (`18` JS + `11` Python), sem mistura com `frontend/public/` e sem qualquer import ou reutilização no [`backend/`](../backend/).

## Política de pastas fora do Git (`JYXIA_LOCAL_WORK/`)

Backups (incluindo bundles Git pré-Etapa 3.0 e pré-Etapa 3.1 com manifestos SHA-256), pacotes históricos arquivados, registros de proveniência Hack Brasil 2026 e o diretório padrão de armazenamento sintético (`JYXIA_STORAGE_ROOT=../JYXIA_LOCAL_WORK/synthetic_storage`) residem exclusivamente fora do repositório em `JYXIA_LOCAL_WORK/`.
