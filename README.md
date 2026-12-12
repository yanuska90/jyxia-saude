# JYXIA — Inteligência Documental em Saúde

![HTML5 / ES Modules](https://img.shields.io/badge/HTML5%20%2F%20ES%20Modules-E34F26?style=for-the-badge)
![PDF.js 6.5.438](https://img.shields.io/badge/PDF.js-6.5.438-1D4ED8?style=for-the-badge)
![Python 3.13 / FastAPI](https://img.shields.io/badge/Python%203.13%20%2F%20FastAPI-009688?style=for-the-badge)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791?style=for-the-badge)
![Keycloak 26.8.2](https://img.shields.io/badge/Keycloak-26.8.2-4D4D4D?style=for-the-badge)
![Status: Protótipo Sintético](https://img.shields.io/badge/Status-Prot%C3%B3tipo%20Sint%C3%A9tico-0F766E?style=for-the-badge)

A **JYXIA** é uma camada de *Clinical Document Intelligence* focada em *Preoperative Document Readiness*, projetada para atuar de forma **complementar ao Prontuário Eletrônico do Paciente (PEP)** sem substituir sistemas como MV ou Tasy. Criada para equipes de navegação cirúrgica e administração pré-operatória, a solução organiza documentos externos recebidos antes de procedimentos eletivos, vincula cada campo extraído à sua coordenada exata na página original do PDF e exige **revisão humana administrativa obrigatória**, operando exclusivamente com **dados 100% sintéticos**.

---

## Acesso ao Projeto

- **Site Explicativo:** https://yanuska90.github.io/jyxia-saude/frontend/public/index.html
- **Demonstração Interativa (sem login):** https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html
- **Repositório Público:** https://github.com/yanuska90/jyxia-saude

*Nota:* Na publicação via branch `main` no GitHub Pages, o site público é servido em `/frontend/public/` (com `robots.txt`, `sitemap.xml` e `llms.txt` espelhados também na raiz do repositório). Os 18 arquivos sintéticos de teste também estão disponíveis em [`frontend/public/assets/fixtures-jyxia.zip`](frontend/public/assets/fixtures-jyxia.zip).

---

## O Problema

Antes de procedimentos eletivos, pacientes acumulam exames e documentos espalhados por diferentes clínicas, enquanto equipes de navegação cirúrgica e administração pré-operatória recebem dossiês externos fragmentados (solicitações, laudos, avaliações e termos) em múltiplos arquivos e formatos. A conferência manual exige localizar e cruzar informações críticas entre documentos — como identidade do paciente, procedimento, lateralidade e prazos — gerando retrabalho, baixa rastreabilidade de pendências e risco operacional de divergências ou documentos faltantes só serem percebidos na véspera do procedimento.

---

## Funcionalidades Principais

- **Extração determinística com origem clicável ("Ver fonte"):** lê texto real dos PDFs sintéticos via Mozilla PDF.js `6.5.438` local e destaca as coordenadas espaciais normalizadas `[x, y, w, h]` diretamente sobre a página original, respeitando rotação e caixa de recorte.
- **Cruzamento automático em quatro eixos:** compara todos os documentos ativos do caso em **Identidade**, **Procedimento e Código** (exigindo sistema de codificação explícito, sem equivalências inventadas), **Lateralidade** e **Temporalidade e Versões**, utilizando taxonomia determinística de **6 estados por eixo** (`ok`, `conflito`, `abstencao`, `nao_avaliado`, `nao_aplicavel`, `pendente`) e **5 estados gerais** (`pendente`, `bloqueado`, `abstencao`, `conferida_com_escopo_limitado`, `conferida`).
- **Detecção de conflitos críticos e bloqueio automático:** divergências objetivas — como lateralidade conflitante (`OD` na solicitação versus `OE` no termo) ou identidade divergente — travam o caso em `bloqueado`, isolam documentos em quarentena e geram um **resumo administrativo copiável de pendências** para devolução ao emissor.
- **Abstenção explícita sem caixa-preta:** quando faltam dados obrigatórios, quando um código aparece sem sistema declarado ou quando o arquivo é uma imagem sem camada de texto selecionável, o sistema classifica explicitamente em `abstencao` — sem OCR e sem IA generativa inventada.
- **Revisão humana administrativa obrigatória:** invariantes gravadas no código e no banco (`administrative_only=true`, `clinical_approval=false`) impedem qualquer conclusão automática; a observação visual humana na página permanece separada do marcador textual sintético `MARCA FICTICIA`, que nunca é apresentado como autenticação de assinatura.
- **Rastreabilidade em sessão e protótipo institucional:** a demonstração pública oferece cadeia SHA-256 verificável em memória e exportação JSON/CSV higienizada contra injeção de fórmulas; no repositório, a Modalidade C adiciona um protótipo institucional multi-tenant com isolamento por organização (`FORCE ROW LEVEL SECURITY`), autenticação BFF OIDC/PKCE/MFA, worker assíncrono isolado e revisão humana append-only.

---

## Estrutura do Projeto

O repositório mantém separação explícita entre três modalidades funcionais e o arquivo histórico congelado:

- **Modalidade A (`frontend/public/`):** demonstração pública estática `v3.2.0` (`35` arquivos na allowlist de publicação do GitHub Pages, `18` fixtures sintéticos validados por SHA-256 e `9` cenários reproduzíveis 100% no navegador).
- **Modalidade B (`frontend/lab/` + `tests/benchmark/`):** laboratório experimental local restrito a `localhost` ([`tools/serve_lab.py`](tools/serve_lab.py), ausente do GitHub Pages) com extração geométrica invariante à rotação, aliases explícitos e benchmark sintético separado (`8` casos).
- **Modalidade C (`backend/` `v0.2.0` + `frontend/institutional/`):** protótipo institucional multi-tenant com FastAPI, PostgreSQL 16 (`13` migrations `0001`–`0013`, `4` roles separadas e `FORCE ROW LEVEL SECURITY` em `16` tabelas), Keycloak `26.8.2` (OIDC PKCE `S256` + MFA obrigatório), worker assíncrono com extração PDF em subprocesso isolado (`pdfminer.six`) e interface same-origin `/institutional/`.
- **Testes, Ferramentas e Legado:** [`tests/`](tests/) (`61` testes Node de frontend/PDF.js/legado, `11` testes Python legados, `8` casos de benchmark sintético, `99` testes Pytest no backend e suítes E2E via Chrome DevTools Protocol), [`tools/`](tools/) (servidores locais, higiene e verificação de pacote Pages) e [`legacy/v2/`](legacy/v2/) preservado isoladamente apenas para regressão histórica.
- **Documentação Técnica (`docs/`):**
  - [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md) — visão consolidada das Modalidades A, B e C.
  - [`docs/ARQUITETURA_INSTITUCIONAL.md`](docs/ARQUITETURA_INSTITUCIONAL.md) — detalhamento do backend `v0.2.0`, pipeline assíncrono e interface `/institutional/`.
  - [`docs/IDENTIDADE_E_AUTORIZACAO.md`](docs/IDENTIDADE_E_AUTORIZACAO.md) — fluxo BFF OIDC/PKCE/MFA, sessões, CSRF/Origin, RBAC em 5 papéis e PostgreSQL 16 RLS.
  - [`docs/SEGURANCA.md`](docs/SEGURANCA.md) — fronteiras de confiança, controles implementados, limitações e requisitos pré-produção.
  - [`docs/VALIDACAO_DOCUMENTAL.md`](docs/VALIDACAO_DOCUMENTAL.md) — evidências de testes automatizados e plano de pesquisa empírica em campo.
  - [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md) — licenças, versões fixadas e hashes de integridade de terceiros.
  - [`docs/ESTRUTURA_DO_PROJETO.md`](docs/ESTRUTURA_DO_PROJETO.md) — mapa de diretórios e política de isolamento do legado.
  - [`docs/INTEGRACOES.md`](docs/INTEGRACOES.md) — limites atuais de integração e contratos futuros planejados.
  - [`docs/CHANGELOG.md`](docs/CHANGELOG.md) — histórico de versões e entregas.

---

## Tecnologias Utilizadas

- **Frontend e Demonstração Pública:** HTML5 semântico, CSS3 responsivo (`320px`–`1280px`, suporte a `forced-colors`), JavaScript ES Modules nativo (zero CDN em runtime) e Mozilla PDF.js `6.5.438` local (`Apache-2.0`).
- **Backend Institucional (`backend/` `v0.2.0`):** Python `3.13`, FastAPI `0.142.2`, Uvicorn `0.54.0`, Pydantic `2.13.4`, SQLAlchemy `2.1.1`, Alembic `1.20.0`, Psycopg `3.3.6`, `pdfminer.six` `20260107`, PyJWT `2.15.1`, Cryptography `50.0.0`, HTTPX `0.28.1` e Certifi `2026.10.23`.
- **Banco de Dados e Identidade:** PostgreSQL `16` (`postgres:16-alpine`) e Keycloak `26.8.2` (`quay.io/keycloak/keycloak:26.8.2`).
- **Testes, Containers e CI/CD:** Node.js `24` (`node --test`), Pytest `9.2.0`, Ruff `0.17.6`, Mypy `2.4.1`, `pip-audit` `2.10.1`, Google Chrome / Microsoft Edge Headless via CDP, Docker / Docker Compose e GitHub Actions com todas as actions fixadas por SHA de 40 caracteres.

---

## Como Executar Localmente

### Pré-requisitos

- **Python `3.13+`**
- **Node.js `22` ou `24+`** (para suítes de teste e benchmark JavaScript)
- **Docker e Docker Compose** *(opcional — necessário apenas para subir a pilha completa da Modalidade C com PostgreSQL 16 e Keycloak `26.8.2`)*

### Passo a passo

1. **Clonar o repositório:**
   ```sh
   git clone https://github.com/yanuska90/jyxia-saude.git
   cd jyxia-saude
   ```

2. **Executar a Demonstração Pública (Modalidade A — apenas Python 3.13, sem dependências externas):**
   ```bash
   python tools/serve_documental.py --bind 127.0.0.1 --port 8000
   # Acesse http://127.0.0.1:8000/index.html e http://127.0.0.1:8000/demo.html
   ```
   (Opcional via container estático endurecido: `docker compose -f compose.documental.yaml up --build`.)

3. **Executar o Laboratório Experimental Local (Modalidade B — restrito a 127.0.0.1):**
   ```bash
   python tools/serve_lab.py --bind 127.0.0.1 --port 8099
   # Acesse http://127.0.0.1:8099/lab/lab-local.html
   ```

4. **Executar o Protótipo Institucional (Modalidade C):**

   Instalar dependências do backend:
   ```bash
   pip install -r backend/requirements-dev.txt
   ```

   Opção rápida local (SQLite + FastAPI + Worker em subprocesso + casos sintéticos):
   ```bash
   python tools/serve_institutional_e2e_harness.py --port 8001
   ```

   Opção completa em containers (PostgreSQL 16 + migrator one-shot + Keycloak 26.8.2 + Backend + Worker):
   ```bash
   docker compose -f compose.institutional.yaml up --build
   ```

5. **Executar testes e verificações de integridade:**
   ```bash
   # Frontend, PDF.js, laboratório e regressão legada (61 testes JS + 11 Python + 8 benchmark)
   node --test tests/frontend/*.mjs tests/legacy/*.cjs
   node tests/benchmark/run_benchmark.mjs
   python -m unittest discover -s tests/legacy -v

   # Higiene de publicação, pacote GitHub Pages (35 arquivos + E2E) e paridade de dependências
   python tools/check_publication.py
   python tools/verify_pages_package.py
   python tools/sync_backend_deps.py --check

   # Backend institucional (lint Ruff + suíte Pytest em SQLite local)
   ruff check --config backend/pyproject.toml backend tests/backend tools
   pytest -p no:cacheprovider -c backend/pyproject.toml tests/backend -v -rs
   ```

---

## Segurança, Validação e Limitações Atuais

**Resumo das validações automatizadas:**

- 61/61 testes JavaScript (Modalidade A, Mozilla PDF.js, Modalidade B, UI institucional e legado v2.x) e 11/11 testes Python legados aprovados;
- 8/8 casos aprovados no benchmark sintético separado (`development`, `regression` e `reserved_evaluation`);
- 35/35 arquivos validados no pacote GitHub Pages com 0 vazamentos e E2E completo em navegador headless (320px–1280px, 0 erros de console/rede);
- 94 passed, 5 skipped no Pytest em fallback SQLite local; 98 passed, 1 skipped em rodada única contra PostgreSQL 16 real via Docker (validando as 13 migrations 0001–0013, separação de 4 roles, `FORCE ROW LEVEL SECURITY` em 16 tabelas e Testes A–L); e 99/99 (zero skips) + Keycloak 26.8.2 TOTP + E2E institucional headless + pip-audit + mypy 2.4.1 aprovados no CI do GitHub Actions na branch `develop`.

**Nota de endurecimento pré-produção** (mapeada em `docs/SEGURANCA.md`): antes de qualquer implantação em ambiente real, está mapeada a migração da propriedade das tabelas e das 30 funções `SECURITY DEFINER` da conta administrativa de bootstrap (`POSTGRES_USER`, superusuária em dev/CI) para uma role dedicada `NOLOGIN NOSUPERUSER NOBYPASSRLS`, além da inclusão explícita de `pg_temp` ao final do `search_path` (`pg_catalog, public, pg_temp`).

**Limitações explícitas:**

- **Dados 100% sintéticos:** todos os exemplos, fixtures e testes são fictícios; nenhum dado real de paciente é utilizado ou aceito.
- **Escopo estritamente administrativo:** a JYXIA não substitui MV, Tasy ou prontuário eletrônico (PEP), e não realiza diagnóstico, prescrição, triagem ou liberação clínica (`administrative_only=true`, `clinical_approval=false`).
- **Fora do escopo atual (evolução futura):** sem OCR para imagens/scans, sem IA generativa/LLM, sem armazenamento S3/KMS, sem auditoria WORM/SIEM externa, sem antivírus/CDR, sem store distribuído de rate limit (Redis), sem conectores FHIR/RNDS/TISS/PEP ativos, sem pesquisa empírica em campo (0 entrevistas e 0 pilotos hospitalares realizados), sem arquivo LICENSE formal definido pelos titulares e não pronto para produção hospitalar.

---

## Autores

- **Yanuska** (@yanuska90) — Cofundadora e idealizadora da JYXIA.
- **João Emanuel** — Cofundador e coautor técnico da JYXIA.

---

## Propósito

A JYXIA foi desenvolvida para o **Hack Brasil 2026** (trilha Saúde & bem-estar) com o objetivo de oferecer uma camada complementar, verificável e transparente para a conferência documental pré-operatória, reduzindo a opacidade do cruzamento manual de arquivos externos enquanto mantém a evidência na página original e a decisão sempre sob revisão humana.
