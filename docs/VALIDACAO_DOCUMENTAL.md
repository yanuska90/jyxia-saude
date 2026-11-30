# Validação Técnica e Documental da JYXIA (`v3.2.0` + Backend `0.2.0`)

## 1. Execução técnica e verificação em repositório (`develop` · Alembic `20261129_0013`)

- **Frontend v3.2.0, Interface Institucional, PDF.js real, Laboratório, Benchmark e Regressão v2.x (`61` testes Node — `61/61` pass, `0` fail, `0` skipped + `11/11` Python legado):**
  - `28` testes unitários em [`tests/frontend/test_documental.mjs`](../tests/frontend/test_documental.mjs);
  - `6` testes reais com `frontend/public/vendor/pdf.min.mjs` em [`tests/frontend/test_documental_pdfjs.mjs`](../tests/frontend/test_documental_pdfjs.mjs);
  - `3` testes do laboratório localhost e benchmark sintético (`8/8` casos artificiais) em [`tests/frontend/test_lab_and_benchmark.mjs`](../tests/frontend/test_lab_and_benchmark.mjs);
  - `6` testes unitários da interface institucional de revisão humana (incluindo `createPdfLoadSequencer`, mapeamento dos 5 desfechos canônicos de `automated_axes_outcome` e não-conflito de campos complementares) em [`tests/frontend/test_institutional_ui.mjs`](../tests/frontend/test_institutional_ui.mjs);
  - `18` testes JS + `11` Python preservados isoladamente em `tests/legacy/`.
- **E2E em navegador real (`Microsoft Edge` / `Google Chrome` via CDP) e pacote GitHub Pages:**
  - `node tests/e2e/test_documental_e2e.mjs` (`E2E_ALL_PASSED`): abertura de `index.html`, `demo.html` e laboratório Modalidade B (incluindo redirecionamento `302` de `/` para `/lab/lab-local.html`), `0` erros de console/exceções/requisições/CSP fora do proxy esperado e zero overflow horizontal com alvos `>= 44 px` em `320`, `390`, `768`, `1024` e `1280 px`;
  - `node tests/e2e/test_institutional_e2e.mjs` (`INSTITUTIONAL_E2E_ALL_PASSED`): verificação ponta a ponta em navegador real da interface `/institutional/` conectada ao BFF FastAPI e ao `ProcessingWorker` (localmente com fallback SQLite e sessão BFF pré-semeada; em CI com PostgreSQL 16 + Keycloak `26.8.2` OIDC/PKCE/TOTP real), validando limpeza integral de estado e DOM no logout (incluindo `#case-pipeline-stepper`, `#pdf-highlight-banner`, `#btn-pdf-download`, `#kv-case-id`, `#metric-total-cases` e `0` erros de console/exceções JS);
  - `python tools/verify_pages_package.py`: `31/31` arquivos públicos válidos em `_site`, verificação SHA-256 do PDF.js vendored, `0` vazamentos e E2E estático completo aprovado (`E2E_ALL_PASSED`).
- **Qualidade estática, tipagem, higiene e esquema:** `tools/check_publication.py` aprovado, `tools/sync_backend_deps.py --check` aprovado, `ruff check` com regras de segurança (`0` erros), `mypy` aprovado nos `12` módulos de núcleo/serviços verificados (`Success: no issues found in 12 source files`; checagem local em módulos ORM limitada por incompatibilidade do `mypy 1.10.0` local com SQLAlchemy `2.1.1`, com `mypy==2.4.1` fixado em `backend/pyproject.toml` para CI) e `alembic -c backend/alembic.ini heads` = `20261129_0013 (head)` (cabeça única, `13` migrations).
- **Backend Institucional `0.2.0` (`tests/backend/` — `99` testes coletados em `19` arquivos):**
  - **Execução local em SQLite (padrão sem variáveis PG/Keycloak):** `94 passed, 5 skipped, 0 failed` (os `5` skips correspondem aos `4` testes exclusivos de PostgreSQL 16 e `1` teste de Keycloak real);
  - **Execução local contra PostgreSQL 16 real em Docker (`postgres:16-alpine` com roles `jyxia`, `jyxia_app`, `jyxia_auth` e `jyxia_worker` + migrations `0001`–`0013`):** **`98 passed, 1 skipped, 0 failed`** em rodada única isolada (validando em PG 16 real todos os Testes A–L de RLS vinculado à sessão, `FORCE ROW LEVEL SECURITY` em `16` tabelas, worker `SKIP LOCKED` e upgrade/downgrade incremental); o único `skipped` local é `test_real_keycloak_oidc_pkce_totp_mfa_and_pg_runtime_e2e`;
  - **Validação complementar Docker Compose (`compose.documental.yaml` e `compose.institutional.yaml`):** imagens construídas com sucesso, `postgres:16-alpine`, `migrator` one-shot (`20261129_0013`), `keycloak:26.8.2` (`jyxia-dev`), `backend` (`/api/v1/health/live` e `/health/ready` `200 OK`) e `worker` (heartbeat ativo) todos saudáveis em ambiente isolado;
  - **Execução completa em CI ([`.github/workflows/security.yml`](../.github/workflows/security.yml)):** todos os `99` casos configurados para execução contra **`postgres:16-alpine`** e **`quay.io/keycloak/keycloak:26.8.2`** reais com falha automática em qualquer `SKIPPED`, além de E2E em navegador com Keycloak TOTP e `pip-audit` (validação pendente no runner Linux do GitHub Actions após publicação humana do estado atual da `develop`).

## 2. Registro histórico da entrega pública `3.1.0` (`22/11/2026` em `main`)

- Execução dos `13` testes unitários então existentes para o núcleo documental `3.0`/`3.1.0`, verificação de sintaxe e higiene básica de publicação (`tools/check_publication.py`);
- Inspeção em navegador de `index.html` e `demo.html` com catálogo fechado, motivo/próximo passo/documento das pendências, atalho `Abrir documento` com foco no título, destaque visual da emissão na página e quarentena sem formulário para identidade divergente;
- Emulação de larguras `320 px`, `390 px` e `1280 px` sem rolagem horizontal (emulação de tela, **não** certificação WCAG nem teste exaustivo em dispositivos físicos).
- **Atualização da `3.2.0` e do backend `0.2.0`:** os cenários de divergência de procedimento e lateralidade — então apontados como candidatos futuros na `3.1.0` — passaram a contar com avaliação determinística na `v3.2.0` (`frontend/public/`) e no motor `3.3.4`/`3.3.4.1` (`backend/`), preservando as melhorias de acessibilidade, roteiro e orientação da `3.1.0` após a integração de `24/11/2026`. Isso **não** constitui evidência de desempenho clínico ou operacional em ambiente hospitalar.

## 3. Plano qualitativo e de avaliação empírica (revisão de `19/11/2026` — em planejamento)

As atividades abaixo são **propostas ainda não executadas** (`0` entrevistas realizadas, `0` testes com usuários finais, `0` pilotos hospitalares):

1. **Entrevistas iniciais em campo (`3–5` profissionais):** observar tarefas reais, pontos de retrabalho e ferramentas usadas em conferência documental e preparação de pedidos para convênios, comparando as duas hipóteses sem assumir previamente qual gera maior valor; escolher o setor piloto com base em acesso à equipe, frequência e custo observado do problema.
2. **Conjunto exploratório independente (~`30` casos sintéticos adicionais):** separar inteiramente os exemplos usados no desenvolvimento desse conjunto reservado, criando gabarito revisado por duas pessoas com registro explícito de divergências.
3. **Métricas e comparação com processo manual:** medir exatidão por campo, significado do dado, localização da evidência na página, recusas corretas, falsos vínculos, alertas indevidos, taxa de correção humana e tempo ponta a ponta frente ao fluxo manual equivalente (relatando denominadores, amostra e incerteza, sem converter amostra sem erro observado em garantia de risco zero).
4. **Acessibilidade e atendimento assistido:** testar o fluxo por teclado, celular e com pessoas com diferentes necessidades de acesso, considerando alternativa de atendimento assistido quando o envio digital não for viável.
5. **Requisitos operacionais e regulatórios pendentes antes de dados reais:** OCR auditado para scans, object storage com KMS, auditoria externa WORM, antivírus/CDR, recuperação de backup demonstrada, contratos LGPD (Controlador/Operadora, DPA, RIPD), enquadramento regulatório (ANVISA/CFM) e pentest independente autorizado.

> **Importante:** os `9` cenários da demonstração pública e os `8` casos do benchmark local são artefatos sintéticos construídos pelo desenvolvimento; **não** representam amostragem hospitalar nem validação clínica ou comercial.
