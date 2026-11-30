# JYXIA — Inteligência Documental em Saúde (*Clinical Document Intelligence*)

> **Camada administrativa de inteligência documental em saúde para conferência pré-operatória com evidência na página original, comparação determinística em quatro eixos e revisão humana obrigatória.**

- **Primeiro módulo funcional:** *Preoperative Document Readiness* (Conferência e Prontidão Documental Administrativa para Procedimentos Eletivos)
- **Evento e Trilha:** **Hack Brasil 2026** · Trilha **Saúde & Bem-estar**
- **Versões no repositório:** Demonstração Pública Estática **`v3.2.0`** ([`frontend/public/`](frontend/public/)) · Laboratório Experimental Local ([`frontend/lab/`](frontend/lab/)) · Protótipo Institucional Multi-Tenant **`v0.2.0`** ([`backend/`](backend/) + [`frontend/institutional/`](frontend/institutional/), motor determinístico `3.3.4.1`, Alembic head `20261129_0013`)
- **Branches oficiais do repositório:** `main` (branch principal e estável) e `develop` (branch única de desenvolvimento, integração e testes)
- **Equipe:** Yanuska e João (João Emanuel Pessoa do Nascimento)
- **Dados:** **100% sintéticos** em todas as demonstrações, fixtures e testes (`administrative_only=true`, `clinical_approval=false`).

### Links Públicos Confirmados

- **Repositório GitHub (`HTTP 200`):** https://github.com/yanuska90/jyxia-saude
- **Demonstração Interativa Funcional `v3.2.0` (`HTTP 200` verificado):** https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html
- **Página Inicial Pública Funcional `v3.2.0` (`HTTP 200` verificado):** https://yanuska90.github.io/jyxia-saude/frontend/public/index.html
- **Evidências de CI no GitHub Actions (PostgreSQL 16 RLS + Keycloak 26.8.2 OIDC/MFA + Chrome Headless E2E):**
  - Execução do commit `3deb49b` (`HTTP 200` — execução histórica realizada na então denominada `jyxia-develop`, posteriormente renomeada para `develop`): https://github.com/yanuska90/jyxia-saude/actions/runs/46157150032
  - Execução na `main` pós-merge do PR #5 (commit `ad10d09`, `HTTP 200`): https://github.com/yanuska90/jyxia-saude/actions/runs/46159358889
- **Materiais sintéticos para download:** [18 exemplos fictícios em ZIP](frontend/public/assets/fixtures-jyxia.zip) · [Documento técnico v3.2.0 de 20/11/2026 em DOCX](frontend/public/assets/Projeto_JYXIA_Inteligencia_Documental_v3.docx)

> **Nota técnica sobre os endereços do GitHub Pages:** Os endereços funcionais comprovados da demonstração pública são https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html e https://yanuska90.github.io/jyxia-saude/frontend/public/index.html. Atualmente, a raiz https://yanuska90.github.io/jyxia-saude/ exibe este `README.md` renderizado pelo Jekyll e o caminho curto `/demo.html` na raiz não está ativo (`HTTP 404`), pois a configuração de publicação do repositório (*Settings -> Pages -> Source*) está vinculada à raiz da branch `main` em vez do artefato gerado por [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

---

## 1. Apresentação

A **JYXIA** é uma camada administrativa de organização, conferência e verificação de consistência de documentos externos em saúde, desenhada para operar de forma **complementar ao Prontuário Eletrônico do Paciente (PEP)**. Seu primeiro módulo (*Preoperative Document Readiness*) apoia equipes administrativas, de agendamento cirúrgico, central de guias e triagem pré-operatória na conferência de documentos recebidos antes de procedimentos eletivos.

Em vez de tratar PDFs como anexos opacos ou substituir o julgamento humano por resumos gerados sem rastreabilidade, a JYXIA extrai campos de forma **determinística**, vincula visualmente cada informação à sua **coordenada exata `[x, y, w, h]` na página original do PDF**, compara a consistência cruzada do dossiê em **quatro eixos documentais** (Identidade, Procedimento/Código, Lateralidade e Temporalidade/Versões), abstém-se explicitamente quando faltam dados ou camada textual e exige **revisão humana administrativa obrigatória** antes de concluir a conferência.

O projeto surgiu da observação de dificuldades de continuidade documental entre diferentes serviços de saúde e da parceria acadêmica e técnica entre seus cofundadores para construir uma solução com escopo delimitado, verificável e ético.

---

## 2. O Problema

Antes de um procedimento cirúrgico ou diagnóstico eletivo, equipes de clínicas e hospitais precisam reunir e conferir documentos externos que chegam de origens distintas e em momentos diferentes: **solicitação médica**, **laudos de exames**, **avaliação pré-operatória** e **termo de consentimento**.

A hipótese do produto parte de cinco desafios operacionais que motivam a proposta da JYXIA nesse fluxo manual de conferência documental e que ainda precisam de validação empírica de campo:

1. **Fragmentação documental:** abrir múltiplos arquivos PDF ou imagem separadamente para procurar nome, data de nascimento, data de emissão, código de procedimento e lateralidade.
2. **Duplicidade e controle de versões:** identificar se um arquivo recém-chegado é uma cópia idêntica já enviada ou um novo laudo que substitui uma versão anterior da mesma subfamília documental.
3. **Divergências críticas entre documentos do mesmo caso:**
   - Documento pertencente a um paciente homônimo ou terceiro anexado por engano ao caso;
   - Pedido médico solicitando um procedimento ou código divergente do restante do dossiê;
   - Divergência de lateralidade anatômica (por exemplo, solicitação para **Olho Direito — `OD`** acompanhada de laudo ou termo indicando **Olho Esquerdo — `OE`**);
   - Exames emitidos fora da janela administrativa de validade.
4. **Dificuldade de localizar a evidência na página original:** checklists manuais registram que um documento foi visto, mas não apontam a página e o trecho exato onde o dado foi lido.
5. **Falta de rastreabilidade da conferência e das pendências:** dificuldade de saber rapidamente o que falta, por qual motivo, em qual documento, quem revisou cada versão e qual resumo de pendências deve ser devolvido ao emissor.

---

## 3. A Solução

A JYXIA estrutura a conferência pré-operatória em uma mesa digital com fonte visível e travas determinísticas:

- **Origem clicável na página (`Ver fonte`):** cada campo extraído guarda o número da página, a caixa delimitadora normalizada `[x, y, w, h]` e o trecho literal (`quote_excerpt`), destacando o dado diretamente sobre o PDF original renderizado com Mozilla PDF.js.
- **Cruzamento multi-documento determinístico:** o motor de consistência compara automaticamente todos os documentos ativos do caso nos quatro eixos sem usar *fuzzy matching*, LLMs ou equivalências clínicas inventadas.
- **Diferenciação rigorosa entre compatibilidade, escopo limitado, abstenção e bloqueio:**
  - Quando falta um campo obrigatório ou o arquivo é uma imagem sem camada de texto selecionável (sem OCR nesta versão), o sistema entra em **`abstencao`** em vez de produzir falso positivo;
  - Quando há divergência objetiva de identidade, procedimento/código, lateralidade (`OD × OE`) ou janela temporal, o sistema trava o caso em **`bloqueado`**;
  - A detecção do marcador textual literal `MARCA FICTICIA` é mantida estritamente separada da **observação visual humana** na página e nunca é apresentada como autenticação de assinatura.
- **Revisão humana administrativa e histórico imutável:** nenhuma avaliação automatizada promove o caso sozinha a `conferida`; a conclusão exige revisão humana registrada sobre as versões ativas, preservando todas as avaliações anteriores em trilha append-only.

---

## 4. Como Funciona

O fluxo documental da JYXIA percorre sete etapas determinísticas:

1. **Entrada e validação de documentos:**
   - Na **Demonstração Pública (`Modalidade A`)**, os arquivos são validados no navegador contra o catálogo fechado de `18` fixtures SHA-256 ([`documental-manifest.json`](frontend/public/documental-manifest.json), até `512 KB`).
   - No **Protótipo Institucional (`Modalidade C`)**, o upload `multipart/form-data` é lido em streaming ([`multipart.py`](backend/app/core/multipart.py)) com verificação de limite de tamanho em tempo real (`20 MiB` padrão em [`constants.py`](backend/app/core/constants.py), configurável via `JYXIA_MAX_DOCUMENT_BYTES`), validação estrutural binária de PDF (`%PDF-1.x`/`2.0` + `%%EOF`) e PNG (`IHDR`..`IEND` com CRC-32), suporte a `Idempotency-Key` e criação atômica da execução inicial na fila `processing_runs`.
2. **Integridade SHA-256 e versionamento imutável:** arquivos idênticos duplicados são recusados; novas versões preservam integralmente as versões anteriores (`version_number`, `superseded_by_version_id`) sob triggers de imutabilidade no banco (`trg_document_versions_immutable_core`).
3. **Extração textual determinística e abstenção sem OCR:**
   - No navegador público, `extractPdfLines()` utiliza **Mozilla PDF.js `6.5.438`**.
   - No worker institucional, `extract_pdf_text` utiliza **`pdfminer.six==20260107`** offline sobre as `11` chaves da allowlist explícita (`document_type`, `subfamily`, `patient`, `birth_date`, `identifier`, `issue_date`, `origin`, `procedure`, `procedure_code_system`, `procedure_code`, `laterality`). PDFs sem texto selecionável e imagens PNG geram abstenção explícita (`NO_SELECTABLE_TEXT_OCR_REQUIRED`, `PARTIAL_TEXTUAL_COVERAGE_OCR_REQUIRED` e `OCR_NOT_IMPLEMENTED`).
4. **Mapeamento de evidências espaciais (`NormalizedBoundingBox`):** as coordenadas geométricas de cada linha/palavra são transformadas considerando `MediaBox`, `CropBox` e rotação (`0°/90°/180°/270°`) para `[x, y, w, h] ∈ [0, 1]` a partir do topo-esquerdo, rejeitando caixas inválidas sem *clipping* silencioso (`InvalidBoundingBoxError`).
5. **Comparação determinística dos quatro eixos:** após a barreira de extração de todos os documentos ativos do caso, o motor executa a comparação cruzada (`compare_consistency`), classificando cada eixo e derivando o estado geral do caso.
6. **Revisão humana administrativa:** o revisor inspeciona o documento original lado a lado com os campos extraídos e registra sua revisão (`HumanReview` append-only). No protótipo institucional, a gravação da revisão enfileira na mesma transação uma nova execução de `compare_consistency` (sem repetir a extração de PDF), promovendo casos coerentes de `pendente` para `conferida` e mantendo casos conflitantes como `bloqueado`.
7. **Rastreabilidade e exportação:** geração de resumo administrativo padronizado de pendências, exportação JSON/CSV higienizada contra injeção de fórmulas (na Modalidade A) e trilha de auditoria encadeada por SHA-256 no banco de dados (na Modalidade C).

---

## 5. Os Quatro Eixos de Análise e Estados do Caso

### 5.1 Quatro eixos determinísticos

| Eixo | O que é verificado entre os documentos ativos do caso | Comportamento conservador |
| :--- | :--- | :--- |
| **1. Identidade (`identidade`)** | Convergência de `patient` (nome), `birth_date` (data de nascimento) e `identifier` (identificador tipado/estruturado). | Não faz aproximação fonética nem distância de edição (*fuzzy matching*). Divergência cadastral coloca o documento em quarentena e bloqueia o vínculo automático. |
| **2. Procedimento e Código (`procedimento_codigo`)** | Convergência de `procedure`, `procedure_code_system` (`Sistema:`) e `procedure_code` (`Codigo:`), além da referência do caso. | Nome isolado sem código nunca basta; código sem sistema de codificação identificado gera **`abstencao`**; sistemas distintos (ex.: `TUSS` vs. `SIGTAP`) nunca são mapeados automaticamente; no motor institucional (`Modalidade C`), todos os documentos ativos avaliados precisam convergir integralmente (sem aprovação parcial `2` de `3`). |
| **3. Lateralidade (`lateralidade`)** | Convergência anatômica entre `OD` (Olho Direito), `OE` (Olho Esquerdo), `AO` (Bilateral) ou `NA` (Não aplicável declarado). | Campo ausente **nunca** é convertido em `nao_aplicavel` (gera `abstencao`). Divergência entre documentos (ex.: `OD` na solicitação e `OE` no laudo/termo) gera **`conflito`** e trava o caso em **`bloqueado`**. |
| **4. Temporalidade e Versões (`temporalidade`)** | Validade de calendário de `issue_date`, ausência de data futura e controle temporal configurável em dias UTC (padrão `30` dias), mais linhagem de versões. | Na **Modalidade A**, a janela ilustrativa aplica-se apenas a `laudo` frente à data sintética do procedimento; na **Modalidade C**, o motor verifica datas futuras e dispersão máxima (`max_issue_date_spread_days`) entre as datas de emissão dos documentos ativos do caso. Data ausente ou malformada gera `abstencao`. |

### 5.2 Taxonomia de estados
- **Seis estados por eixo (`AxisStatus`):** `ok`, `conflito`, `abstencao`, `nao_avaliado`, `nao_aplicavel`, `pendente`.
- **Cinco estados gerais do caso (`CaseReadinessState`):**
  - `pendente`: processamento em andamento ou aguardando revisão humana obrigatória;
  - `bloqueado`: conflito objetivo em qualquer eixo (identidade, procedimento/código, lateralidade ou temporalidade) ou documento em quarentena — **permanece `bloqueado` mesmo após revisão humana**;
  - `abstencao`: ausência de dado obrigatório, código sem sistema identificado ou arquivo sem camada de texto selecionável (sem OCR);
  - `conferida_com_escopo_limitado`: todos os documentos ativos revisados por humano e sem conflitos, com eixo explicitamente marcado como `nao_aplicavel`;
  - `conferida`: todos os quatro eixos em `ok` **e** revisão humana administrativa concluída em todas as versões ativas (`administrative_only=true`, `clinical_approval=false`).

---

## 6. Demonstração Pública e Roteiro Rápido para Avaliadores

A demonstração pública (`Modalidade A`, `v3.2.0`) roda 100% no navegador, sem login e sem envio de dados a servidores:

- **Abrir Demonstração Interativa Funcional (`HTTP 200`):** https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html
- **Abrir Página Inicial Pública Funcional (`HTTP 200`):** https://yanuska90.github.io/jyxia-saude/frontend/public/index.html

### Roteiro de 2 minutos sugerido para a banca avaliadora

1. **Testar um bloqueio crítico com evidência na página (`Cenário 8 · Lateralidade divergente OD × OE`):**
   - Na [demonstração interativa](https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html), selecione **`8 · Lateralidade divergente (OD × OE)`** e clique em **Adicionar cenário**.
   - Observe o estado geral **`Bloqueado`** e o eixo **Lateralidade** em `conflito`.
   - Selecione a solicitação ou o termo na lista à esquerda e clique em **`Ver fonte`** ao lado do campo Lateralidade para ver o PDF.js destacar na página original `Olho Direito (OD)` em um documento e `Olho Esquerdo (OE)` no outro.
   - Abra a caixa **Resumo administrativo de pendências** para ver o texto padronizado pronto para cobrança de correção.
2. **Testar a abstenção honesta (`Cenário 1 · Conjunto parcial histórico` ou `Cenário 6 · Imagem sem texto extraível`):**
   - Limpe a sessão fictícia e carregue o **Cenário 1** (que omite procedimento e lateralidade) ou o **Cenário 6** (`imagem-ilegivel.png`).
   - Verifique que o sistema **não inventa dados nem usa OCR inexistente**, classificando honestamente em **`Abstenção`**.
3. **Testar o fluxo completo até a conferência administrativa (`Cenário 9 · Conjunto completo — 4 eixos avaliados`):**
   - Limpe a sessão e carregue **`9 · Conjunto completo (4 eixos avaliados)`** (`solicitacao-completa.pdf`, `laudo-completo.pdf`, `avaliacao-completa.pdf`, `termo-completo.pdf`).
   - Em cada um dos 4 documentos, confira a origem com **`Ver fonte`**, marque a confirmação de identidade/data, selecione no termo a **Observação visual humana independente** (`Marca demonstrativa visualmente observada na página`, separada do marcador literal `MARCA FICTICIA`) e clique em **Registrar revisão humana**.
   - Veja o estado geral avançar para **`Documentação conferida (regras do exemplo)`** e teste os botões **Verificar encadeamento**, **Exportar JSON** e **Exportar CSV**.

---

## 7. Arquitetura

O repositório mantém uma separação arquitetural explícita entre as modalidades do projeto, sem apresentar a demonstração estática do GitHub Pages e o protótipo institucional como uma única implantação integrada em nuvem:

1. **Modalidade A — Demonstração Pública Estática ([`frontend/public/`](frontend/public/), `v3.2.0`):** exatos `31` arquivos estáticos empacotados via [`.github/workflows/pages.yml`](.github/workflows/pages.yml), 100% client-side, catálogo fechado de `18` fixtures SHA-256 (`15` PDFs, `1` PNG e `2` cadastros CSV/JSON), `9` cenários e Mozilla PDF.js `6.5.438` local.
2. **Modalidade B — Laboratório Experimental Local ([`frontend/lab/`](frontend/lab/) + [`tools/serve_lab.py`](tools/serve_lab.py)):** ambiente restrito a `127.0.0.1` / `localhost` (ausente do GitHub Pages e bloqueado com HTTP `404` em `tools/serve_documental.py`) para testes locais de agrupamento geométrico invariante à rotação (`0°/90°/180°/270°`) e aliases explícitos (`FIELD_ALIASES`), acompanhado de benchmark sintético separado com `8` casos ([`tests/benchmark/`](tests/benchmark/)).
3. **Modalidade C — Protótipo Institucional com Backend, PostgreSQL 16, Keycloak OIDC/MFA, Worker e Revisão Humana ([`backend/`](backend/) `v0.2.0` + [`frontend/institutional/`](frontend/institutional/)):** aplicação servidor FastAPI + PostgreSQL 16 + worker assíncrono em subprocesso independente + interface same-origin `/institutional/`, cujos principais fluxos críticos possuem cobertura automatizada no pipeline de CI do GitHub Actions ([`.github/workflows/security.yml`](.github/workflows/security.yml)).
4. **Arquivo Histórico Isolado ([`legacy/v2/`](legacy/v2/)):** artefatos congelados da fase exploratória `v2.x` mantidos exclusivamente para as `29` regressões históricas em [`tests/legacy/`](tests/legacy/) (`18` testes JS + `11` testes Python), sem conexão com `frontend/public/` nem importação em `backend/`.

### Contrato de Separação entre Modalidades (A vs. B vs. C)

| Dimensão | Modalidade A — Demo Pública (`frontend/public/`) | Modalidade B — Laboratório Local (`frontend/lab/`) | Modalidade C — Protótipo Institucional (`backend/` + `frontend/institutional/`) |
| :--- | :--- | :--- | :--- |
| **Execução e publicação** | Estática 100% no navegador (GitHub Pages · `31` arquivos allowlisted) | Localhost-only (`127.0.0.1` via `tools/serve_lab.py`; `404` na demo) | Servidor FastAPI + Worker em subprocesso + PostgreSQL 16 + Keycloak `26.8.2` |
| **Entrada aceita** | Catálogo fechado de `18` fixtures SHA-256 (`<= 512 KB`) | PDFs sintéticos locais com cabeçalho `%PDF-` (`<= 512 KB`, `<= 10` págs.) | Upload autenticado em streaming (`PDF`/`PNG` sintéticos sem construções ativas) |
| **Motor de extração** | Mozilla PDF.js `6.5.438` no navegador (sem OCR) | Mozilla PDF.js `6.5.438` + agrupamento geométrico invariante à rotação | `pdfminer.six==20260107` em subprocesso isolado no worker (sem OCR) |
| **Persistência e auditoria** | Memória volátil da aba + cadeia SHA-256 local (sem servidor) | Memória volátil da aba, sem gravação em disco | PostgreSQL 16 (`18` tabelas, `FORCE RLS` em `16` tabelas, trilha SHA-256 verificada em SQL) |
| **Autenticação / Multi-tenancy** | Sem login | Sem login (bloqueado fora de loopback) | BFF OIDC PKCE `S256` + MFA (`acr`+`amr`) + RBAC 5 papéis + `4` roles PG 16 |

### Diagrama da Arquitetura Institucional (Modalidade C)

```mermaid
flowchart TB
    subgraph Browser["Navegador Real (Operador / Revisor Documental)"]
        UI["Interface Institucional Same-Origin (/institutional/)\nPDF.js 6.5.438 Local + Sequenciador Monotônico + BBox Overlay"]
    end

    subgraph IdP["Provedor OpenID Connect"]
        KC["Keycloak 26.8.2 (Realm jyxia-dev)\nAuthorization Code + PKCE S256 + MFA TOTP (urn:jyxia:loa:mfa)"]
    end

    subgraph FastAPI["BFF & API Institucional FastAPI (v0.2.0 · Roles PG: jyxia_auth e jyxia_app)"]
        Auth["Autenticação BFF (/api/v1/auth/* · Role: jyxia_auth)\nRate Limit + Cookie HttpOnly + X-CSRF-Token + Origin\nAnti-SSRF com Pinning de IP + TTL (_PinnedOidcNetworkBackend)"]
        RBAC["Autorização Multi-Tenant & RBAC (5 Papéis · Role: jyxia_app)\norg_admin | admin_operator | document_reviewer\nauditor_readonly | read_only"]
        Service["Serviços Institucionais (/api/v1/organizations/*)\nCasos · Upload Streaming Endurecido · Download CSP Sandbox\nCampos/Evidências · Avaliações · Revisão Humana Append-Only"]
    end

    subgraph Storage["Armazenamento Local Controlado (Fora do Git)"]
        FS["LocalControlledSyntheticStorage\nBloqueio de PDFs Ativos / PNGs Anômalos + SHA-256 + Anti-Symlink"]
    end

    subgraph Postgres["PostgreSQL 16 (Alembic 0001..0013 · FORCE ROW LEVEL SECURITY em 16 Tabelas)"]
        Tables["18 Tabelas de Domínio/Identidade com FKs Compostas Multi-Tenant\n16 Tabelas com FORCE RLS vinculado à sessão ativa + 2 Catálogos SELECT-only\n16 Triggers Append-Only / Imutabilidade (incl. auth_sessions e consistency_*)"]
        RPCs["30 Funções SECURITY DEFINER (Owner: role de migração POSTGRES_USER)\nVerificação SHA-256 canônica em SQL + pg_advisory_xact_lock\nRPCs de Sessão/OIDC/Auditoria + 14 RPCs jyxia_worker_*"]
    end

    subgraph Worker["Subprocesso Worker Independente (python -m app.worker · Role PG: jyxia_worker)"]
        Pipeline["ProcessingWorker (load_worker_settings + Heartbeat + SKIP LOCKED)\n1. verify_object_integrity\n2. extract_pdf_text (pdfminer.six em subprocesso isolado)\n3. compare_consistency (Barreira · Motor 3.3.4.1)"]
    end

    UI <-->|"1. Login OIDC + PKCE S256 + TOTP MFA"| KC
    KC -->|"2. Authorization Code"| Auth
    Auth <-->|"3. Token Exchange + JWKS RS256/ES256"| KC
    UI <-->|"4. Sessão BFF (Cookie HttpOnly + CSRF)"| Auth
    UI <-->|"5. Operações Documentais e Revisão Humana"| RBAC
    RBAC --> Service
    Service -->|"set_config(app.current_organization_id / session_token_hash, true)"| Tables
    Auth -->|"Login/Callback/Sessão isolados (zero acesso operacional)"| RPCs
    Service -->|"Auditoria e rotação com prova de sessão"| RPCs
    Service -->|"Grava/Lê binários sintéticos"| FS
    Pipeline <-->|"Zero acesso direto a tabelas;\nopera exclusivamente via RPCs jyxia_worker_*"| RPCs
    RPCs --> Tables
    Pipeline <-->|"Verifica SHA-256 e extrai PDF em subprocesso isolado"| FS
```

---

## 8. Tecnologias Utilizadas

Todas as tecnologias listadas abaixo estão efetivamente presentes e fixadas no repositório (verificadas em [`backend/pyproject.toml`](backend/pyproject.toml), [`frontend/public/vendor/`](frontend/public/vendor/), [`.github/workflows/security.yml`](.github/workflows/security.yml) e [`compose.institutional.yaml`](compose.institutional.yaml)):

- **Frontend (Modalidades A, B e C):** HTML5 semântico, CSS3 responsivo (`@media (forced-colors: active)`, viewports `320px`–`1280px`), JavaScript ES Modules nativo (zero dependências de CDN em runtime) e **Mozilla PDF.js `6.5.438`** local (`vendor/pdf.min.mjs` e `pdf.worker.min.mjs`, Apache-2.0).
- **Backend Institucional (`backend/` `v0.2.0`):** **Python `>=3.13,<3.14`** (`3.13`), **FastAPI `0.142.2`**, **Uvicorn `0.54.0`**, **Pydantic `2.13.4`**, **SQLAlchemy `2.1.1`**, **Alembic `1.20.0`**, **Psycopg `3.3.6`** (`psycopg==3.3.6` + `psycopg-binary==3.3.6`), **`pdfminer.six==20260107`** (extração PDF pura em Python, offline e sem execução de JavaScript), **PyJWT `2.15.1`**, **Cryptography `50.0.0`** (AES-256-GCM e chaves assimétricas RSA/EC), **HTTPX `0.28.1`** e **Certifi `2026.10.23`**.
- **Banco de Dados e Identidade (Dev / CI):** **PostgreSQL `16`** (`postgres:16-alpine`) e **Keycloak `26.8.2`** (`quay.io/keycloak/keycloak:26.8.2`).
- **Qualidade, Auditoria e Testes:** **Pytest `9.2.0`**, **Ruff `0.17.6`** (com regras de segurança), **Mypy `2.4.1`**, **pip-audit `2.10.1`**, **Node.js `24`** (`node --test`) e **Google Chrome / Microsoft Edge Headless via Chrome DevTools Protocol (CDP)**.

---

## 9. Segurança, Governança e Rastreabilidade

Os controles abaixo estão implementados no código e verificados por testes automatizados no repositório (detalhes em [`docs/SEGURANCA.md`](docs/SEGURANCA.md) e [`docs/IDENTIDADE_E_AUTORIZACAO.md`](docs/IDENTIDADE_E_AUTORIZACAO.md)). Estes testes automatizados e verificações de CI **não equivalem a um pentest independente nem a uma certificação de segurança para produção hospitalar**:

- **Sessões BFF e Cookies `HttpOnly`:** tokens OIDC nunca são expostos ao navegador; a sessão utiliza cookie opaco `jyxia_session` (`HttpOnly`, `SameSite=Lax`, `Secure` obrigatório em `staging`/`production`) com digest HMAC-SHA256 no banco, expiração deslizante (`idle_expires_at`, `1800s`) e absoluta (`absolute_expires_at`, `28800s`), prevenção de *Session Fixation* no login e **rotação completa de sessão e CSRF a cada troca de organização ativa** (`POST /api/v1/auth/select-organization`).
- **Proteção CSRF e `Origin` Estruturada:** mutações autenticadas exigem correspondência simultânea entre header `X-CSRF-Token`, cookie `jyxia_csrf` e digest HMAC da sessão no banco, mais validação estrita de `(scheme, hostname, port)` do header `Origin` (sem fallback para `Referer` quando `Origin` está presente, rejeitando `Origin: null`).
- **OIDC Authorization Code + PKCE `S256` + Nonce + JWKS + Anti-SSRF com Pinning de IP:** `code_verifier` cifrado em repouso com AES-256-GCM; consumo atômico de `state` em uso único; verificação `RS256`/`ES256` com rejeição de Access Tokens (`at+jwt` / `token_use=access`); e transporte `_PinnedOidcNetworkBackend` que conecta o socket TCP diretamente ao IP validado pelo resolvedor anti-SSRF sem segunda resolução DNS (prevenindo janelas TOCTOU de DNS rebinding enquanto preserva SNI e validação X.509).
- **MFA Obrigatório (`acr` + Segundo Fator em `amr`):** exige comprovação simultânea de `acr` autorizado (`urn:jyxia:loa:mfa`, `2`, `aal2`) e método de segundo fator em `amr` (`otp`, `totp`, `webauthn`, `hwk`, `mfa`), recusando senhas isoladas (`["pwd"]`) ou métodos fracos (`["pwd", "email"]`, `["email", "sms"]`) com HTTP `401`.
- **Vinculação `(issuer, subject)` e RBAC Administrativo em 5 Papéis:** resolução de identidade exclusivamente por `UNIQUE(issuer, subject)` sem autoprovisionamento e sem fallback por e-mail; matriz RBAC centralizada ([`rbac.py`](backend/app/core/rbac.py)) para `org_admin`, `admin_operator`, `document_reviewer`, `auditor_readonly` e `read_only` (onde `document:upload` é restrito a `org_admin`/`admin_operator` e `field:review` é restrito a `org_admin`/`document_reviewer`).
- **Separação de 4 Roles no PostgreSQL 16, `30` Funções `SECURITY DEFINER`, `16` Triggers Append-Only e `FORCE ROW LEVEL SECURITY` em `16` Tabelas (Alembic `0001`–`0013`):**
  - **Credencial administrativa proprietária das migrações (`POSTGRES_USER` / `JYXIA_MIGRATION_DATABASE_URL`):** executada apenas pelo serviço one-shot `migrator` em [`compose.institutional.yaml`](compose.institutional.yaml) (removida do container `backend`), proprietária das **`30` funções `SECURITY DEFINER`** e das `13` migrações Alembic. O uso de roles privilegiadas em runtime é bloqueado fail-closed em `staging` e `production`. (Endurecimento pré-produção mapeado em [docs/SEGURANCA.md](docs/SEGURANCA.md): separar a propriedade das funções SECURITY DEFINER da conta superusuária de bootstrap para uma role dedicada NOLOGIN NOSUPERUSER e incluir pg_temp ao final do search_path.)
  - **Role de runtime operacional da API (`jyxia_app`):** `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`, sem DDL, sem `DELETE`/`TRUNCATE`, **sem acesso a `oidc_auth_states`**, sem `INSERT`/`UPDATE`/`DELETE` diretos em `auth_sessions` (operando via `jyxia_touch_auth_session` e `jyxia_rotate_auth_session` sob `trg_auth_sessions_immutable_core`) e sem `INSERT` direto em auditoria ou consistência.
  - **Role dedicada de autenticação OIDC/sessão (`jyxia_auth`):** utilizada exclusivamente pelos endpoints `/api/v1/auth/login` e `/api/v1/auth/callback` (gerenciamento de `oidc_auth_states`, emissão de sessão e auditoria de segurança), com **zero privilégios em tabelas operacionais** e sem `SELECT` em `audit_events`.
  - **Role de runtime do worker (`jyxia_worker`):** **zero privilégios diretos em tabelas**, operando exclusivamente via RPCs `SECURITY DEFINER` com `session_user = 'jyxia_worker'` e prova criptográfica `lease_token_hash`.
  - **`FORCE ROW LEVEL SECURITY` ativo em todas as `16` tabelas** de domínio, auditoria e identidade (`organization_memberships`, `document_cases`, `documents`, `document_versions`, `processing_runs`, `extracted_fields`, `evidence_references`, `consistency_assessments`, `consistency_axis_results`, `consistency_axis_evidences`, `human_reviews`, `audit_events`, `security_auth_events`, `external_identities`, `oidc_auth_states` e `auth_sessions`), além das `2` tabelas de catálogo `SELECT`-only (`organizations`, `users`).
- **Auditoria Verificada em SQL e Revisão Humana Append-Only:** `audit_events` (`jyxia.audit.v1`) e `security_auth_events` (`jyxia.sec_audit.v1`) encadeados por SHA-256 **recalculado e verificado diretamente no PostgreSQL via `jyxia_canonical_json_ascii(jsonb)`**, serializados com `pg_advisory_xact_lock` (sem deadlocks entre API e worker), e protegidos juntamente com `human_reviews` e `consistency_*` por `16` triggers `BEFORE UPDATE / DELETE / TRUNCATE` e imutabilidade.
- **Isolamento de Parser PDF, Ingestão Endurecida, Rate Limiting e Hardening HTTP/Containers:** extração PDF no worker executada em subprocesso isolado (`pdf_extraction_subprocess.py`) com ambiente mínimo, limites POSIX e timeout preemptivo; bloqueio de construções PDF ativas/embarcadas (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/RichMedia`, `/SubmitForm`, `/ImportData`) e PNGs anômalos; `Content-Security-Policy: sandbox` no download `/content`; `SlidingWindowRateLimiter` nas rotas `/api/v1/auth/*` (in-memory por processo; store distribuído pendente para múltiplas réplicas); middleware ASGI puro `_SecurityHeadersAndBodyLimitMiddleware`; `SanitizingFilter` também em `uvicorn*` e `exc_info`; e containers `USER 10001:10001` com `/app` somente leitura, rede `jyxia_internal` e todas as GitHub Actions fixadas por SHA de 40 caracteres.

### Fronteira RLS Vinculada à Sessão (Migrations `20261129_0011`–`20261129_0013`)

A limitação histórica em que uma conexão direta `jyxia_app` podia manipular manualmente `app.current_organization_id` sem sessão válida foi **corrigida nas migrations `20261129_0011` a `20261129_0013`**: todas as policies operacionais e de membership exigem prova de sessão ativa não revogada com MFA e vínculo ativo via `jyxia_is_current_session_authorized_for_organization(...)`, `auth_sessions` teve mutação direta revogada de `jyxia_app` e `oidc_auth_states` foi isolada na role `jyxia_auth`. Essa fronteira (incluindo os Testes A–L de isolamento por sessão, a separação das 4 roles e o ciclo completo das `13` migrações) foi **validada localmente contra PostgreSQL 16 real em Docker** (`98 passed, 1 skipped` no Pytest), restando apenas a validação do fluxo completo com **Keycloak `26.8.2` TOTP E2E** (`1` teste Pytest + E2E em navegador com IdP real) e `pip-audit` na execução do pipeline CI no GitHub Actions.

---

## 10. Escopo, Limites e Exclusões Explícitas

- **Apenas dados sintéticos:** todos os documentos, nomes (`Pessoa Sintetica Alfa`, `SYN-P01`), códigos e marcadores (`MARCA FICTICIA`) utilizados na demonstração pública e nos testes são 100% fictícios, em estrita conformidade com o **item 6.9 do Regulamento do Hack Brasil 2026**.
- **Invariantes de escopo no código e no banco de dados:**
  - `administrative_only = true`
  - `clinical_approval = false`
- **A JYXIA NÃO realiza diagnóstico médico, NÃO faz triagem clínica, NÃO prescreve, NÃO determina aptidão clínica ou cirúrgica, NÃO autoriza procedimentos junto a convênios e NÃO substitui o Prontuário Eletrônico do Paciente (PEP).**
- **Sem OCR, sem IA generativa e sem autenticação de assinatura:** PDFs escaneados sem camada de texto e imagens PNG entram em abstenção; o marcador textual `MARCA FICTICIA` não valida assinatura digital ICP-Brasil nem CRM.
- **Não validado para uso assistencial com dados reais:** o projeto não realizou entrevistas de campo (`0`), ensaios com usuários finais (`0`) ou pilotos hospitalares (`0`). Ganhos de tempo, redução de erros, redução de cancelamentos ou impacto em glosas são hipóteses ainda não medidas empiricamente. O sistema ainda não possui infraestrutura externa de produção (S3/KMS, WORM externo, antivírus/CDR, contratos LGPD/DPA/RIPD, parecer ANVISA/CFM ou pentest independente).

---

## 11. Evidências Técnicas e Testes Automatizados

As tabelas abaixo separam rigorosamente o que é executado no pipeline oficial do **GitHub Actions** ([`.github/workflows/security.yml`](.github/workflows/security.yml)) do que é executado complementarmente em **ambiente local Windows**.

### 11.1 Testes e Verificações Executados no GitHub Actions (Ubuntu CI)

Comprovados na execução [#46157150032](https://github.com/yanuska90/jyxia-saude/actions/runs/46157150032) (commit `3deb49bd341d5888e3bed19db0ef6a19f23ad158`, disparada na então denominada branch `jyxia-develop`, posteriormente renomeada para `develop`) e na execução [#46159358889](https://github.com/yanuska90/jyxia-saude/actions/runs/46159358889) (commit `ad10d0900ee9024911e6d9c3d5a129a3f2e50144` na branch `main` após o merge do PR #5):

| Job do Workflow | Etapa / Comando Executado no Runner Ubuntu | Serviços Reais e Escopo | Resultado no CI |
| :--- | :--- | :--- | :---: |
| **`synthetic-checks`** | `node --test tests/frontend/test_documental.mjs tests/frontend/test_documental_pdfjs.mjs tests/frontend/test_lab_and_benchmark.mjs tests/frontend/test_institutional_ui.mjs tests/legacy/test_security.cjs tests/legacy/test_synthetic_import.cjs` | Node.js `24` + Mozilla PDF.js `6.5.438` local: `28` testes em `test_documental.mjs`, `6` em `test_documental_pdfjs.mjs`, `3` em `test_lab_and_benchmark.mjs` (`8/8` casos do benchmark), `5` em `test_institutional_ui.mjs`, `11` em `test_security.cjs` e `7` em `test_synthetic_import.cjs` | **`60 passed, 0 failed, 0 skipped`** |
| **`synthetic-checks`** | `python3 -m unittest discover -s tests/legacy -v` + `python3 tools/check_publication.py` + `python3 tools/sync_backend_deps.py --check` | Python `3.13`: `11` testes legados de integração sintética (`legacy/v2/`), higiene de publicação e paridade entre `pyproject.toml` e `requirements*.txt` | **`11 passed` + `OK`** |
| **`backend-checks`** | `ruff check --config backend/pyproject.toml backend tests/backend tools` + `pip-audit` | Lint estático Python (`Ruff 0.17.6`) e auditoria de dependências Python (`pip-audit 2.10.1`) | **`0 erros no Ruff` · Nenhuma vulnerabilidade conhecida reportada nas dependências examinadas pelo `pip-audit`.** |
| **`backend-checks`** | Provisionamento das roles `jyxia_app` e `jyxia_worker` + ciclo Alembic `upgrade head` -> `downgrade base` (`0010`..`0001`) -> `upgrade head` | **PostgreSQL 16 (`postgres:16-alpine`)** com role de migração `jyxia` e roles restritas `jyxia_app` / `jyxia_worker` (`NOBYPASSRLS`) | **`10/10 migrações reversíveis aprovadas` (`20261125_0010`)** |
| **`backend-checks`** | `python -u -m pytest tests/backend -v -rs` (com falha automática caso ocorra qualquer `SKIPPED`) | **PostgreSQL 16 real (`FORCE RLS` em 15 tabelas) + Keycloak `26.8.2` real (realm `jyxia-dev` + TOTP efêmero)** cobrindo os `15` arquivos de teste em `tests/backend/` | **`77 passed, 0 failed, 0 skipped`** |
| **`backend-checks`** | `python tools/serve_institutional_e2e_harness.py --self-test-fail-closed` e `--self-test-process-shutdown` | Autotestes de rejeição fail-closed, validadores `SQLSTATE P0001`/`42501` da matriz RLS e encerramento multiprocesso `SIGTERM` sem worker órfão ou zumbi | **`HARNESS_FAIL_CLOSED_SELF_TEST_OK` + `HARNESS_PROCESS_SHUTDOWN_SELF_TEST_OK`** |
| **`backend-checks`** | `node tests/e2e/test_institutional_e2e.mjs` + `python tools/serve_institutional_e2e_harness.py --verify-report /tmp/jyxia_inst_e2e_report.json` | **Chrome Headless via CDP + Keycloak `26.8.2` OIDC/PKCE/TOTP + FastAPI (`jyxia_app`) + Worker em subprocesso (`jyxia_worker`) + PostgreSQL 16**: login MFA no navegador, troca de organização, criação de caso e upload de PDF pela UI, processamento pelo worker, revisão humana nos Cenários A e B, PDF.js `bbox`, logout e matriz de 7 cenários RLS | **`INSTITUTIONAL_E2E_ALL_PASSED` + `POST_E2E_VERIFICATION_PASSED`** (`revoked_session_rls_blocked=true`, `passed_with_documented_limitation`) |
| **`backend-checks`** | `docker build -f backend/Dockerfile -t jyxia-institutional:ci .` + verificação de isolamento e rotas HTTP em container descartável | Container institucional: `8/8` assets obrigatórios presentes, `9/9` caminhos proibidos ausentes, `9/9` rotas `/institutional/*` retornando `200 OK` com `no-store`/`nosniff`/CSP e `2/2` rotas bloqueadas retornando `404` | **`DOCKER_IMAGE_FILES_AND_ISOLATION_OK` + `DOCKER_CONTAINER_HTTP_ROUTES_OK`** |

### 11.2 Testes e Verificações Executados Localmente na `develop` (Windows + Docker Engine / PostgreSQL 16)

> **Nota de honestidade sobre CI vs. árvore atual `develop`:** As execuções de GitHub Actions citadas na Seção 11.1 (`#46157150032` e `#46159358889`) correspondem ao estado publicado em `main` (`ad10d09`, com `10` migrações até `20261125_0010`, `60` testes Node e `77` testes Pytest). O estado candidato atual na branch local `develop` (`13` migrações até `20261129_0013`, `4` roles PG 16, `61` testes Node e `99` testes Pytest) foi validado localmente nos comandos abaixo — **incluindo PostgreSQL 16 real e stack Docker Compose completo** — e aguarda publicação humana e execução do pipeline CI no GitHub Actions para o teste E2E completo com Keycloak `26.8.2` TOTP provisionado e `pip-audit`.

| Comando Local | Escopo e Diferença em Relação ao CI | Resultado Local Observado |
| :--- | :--- | :---: |
| `node --test tests/frontend/*.mjs tests/legacy/*.cjs` | `61` testes JavaScript (Modalidade A, PDF.js, Modalidade B/benchmark, UI institucional e legado `v2.x`). | **`61 passed, 0 failed, 0 skipped`** |
| `node tests/benchmark/run_benchmark.mjs` | Benchmark sintético interno separado (`development`, `regression` e `reserved_evaluation`; não é holdout hospitalar). | **`8/8 casos aprovados`** |
| `pytest -p no:cacheprovider -c backend/pyproject.toml tests/backend -v -rs` (SQLite padrão) | Executa sobre SQLite local e mocks criptográficos RSA/EC/AES-GCM reais; os `5` testes que exigem PG 16 ou Keycloak reais ficam `skipped`. | **`94 passed, 5 skipped, 0 failed`** |
| `pytest -p no:cacheprovider -c backend/pyproject.toml tests/backend -v -rs` (**PostgreSQL 16 real em Docker**) | Execução única isolada contra `postgres:16-alpine` com as `4` roles reais (`jyxia`, `jyxia_app`, `jyxia_auth`, `jyxia_worker`), `FORCE RLS` em `16` tabelas, Testes A–L e ciclo Alembic `0001`–`0013`; único `skipped`: `test_real_keycloak_oidc_pkce_totp_mfa_and_pg_runtime_e2e` (Keycloak TOTP E2E do CI). | **`98 passed, 1 skipped, 0 failed`** |
| `docker compose -f compose.institutional.yaml` e `compose.documental.yaml` (Docker Desktop) | Build de `Dockerfile.documental` e `backend/Dockerfile`, inicialização isolada de `postgres:16-alpine`, `migrator` one-shot (`20261129_0013`), `keycloak:26.8.2` (realm `jyxia-dev`), `backend` (`/health/live` e `/health/ready` `200 OK`) e `worker` (heartbeat ativo). | **`Todos os serviços healthy` / `migrator Exited (0)`** |
| `ruff check` + `sync_backend_deps.py --check` + `check_publication.py` + `verify_pages_package.py` | Lint Ruff, paridade de dependências, higiene pública e pacote `_site` (`31/31` arquivos, `0` vazamentos, E2E Edge headless `320px`–`1280px`). *(Nota: `mypy 1.10.0` local é incompatível com stubs internos de SQLAlchemy `2.1.1`; `mypy==2.4.1` está fixado para CI.)* | **`0 erros` / `31/31` / `E2E_ALL_PASSED`** |

---

## 12. Instalação, Execução e Verificação Local

### 12.1 Demonstração Pública Estática (Modalidade A — Python 3.13, sem dependências externas)

```sh
python tools/serve_documental.py --bind 127.0.0.1 --port 8000
# Acesse http://127.0.0.1:8000/index.html e http://127.0.0.1:8000/demo.html
# Ou via Docker estático endurecido (read_only, 127.0.0.1:8000):
docker compose -f compose.documental.yaml up --build
```

### 12.2 Laboratório Experimental Local (Modalidade B — restrito a `127.0.0.1`)

```sh
python tools/serve_lab.py --bind 127.0.0.1 --port 8099
# Acesse http://127.0.0.1:8099/lab/lab-local.html (a raiz / redireciona via 302 para /lab/lab-local.html)
```

### 12.3 Protótipo Institucional Completo (Modalidade C — Backend + Worker + UI `/institutional/`)

```sh
# Instalação das dependências canônicas do backend (Python 3.13):
pip install -r backend/requirements-dev.txt

# Opção 1: Execução rápida do harness institucional autocontido em SQLite local (FastAPI + Worker subprocesso + casos sintéticos):
python tools/serve_institutional_e2e_harness.py --port 8001

# Opção 2: Pilha completa em containers (PostgreSQL 16 + Keycloak 26.8.2 + Backend jyxia_app + Worker jyxia_worker):
docker compose -f compose.institutional.yaml up --build
```

### 12.4 Comandos de Teste e Verificação

#### A. Execução local sem PostgreSQL 16 e sem Keycloak 26.8.2 (SQLite local e sessão BFF pré-semeada)

Estes comandos podem ser executados localmente sem banco PostgreSQL e sem servidor Keycloak ativos:

- **O que exige apenas Node.js (`>= 22` / `24`) e Python `3.13`:** suítes unitárias JavaScript (`61` testes), testes Python legados (`11` testes), verificadores estáticos (`check_publication.py`, `sync_backend_deps.py --check`, `ruff check`, `mypy`), `pytest tests/backend` em fallback SQLite (`94 passed, 5 skipped`) e autotestes do harness (`--self-test-fail-closed`, `--self-test-process-shutdown`, `--self-test-sqlite-lifecycle`).
- **O que exige adicionalmente navegador Google Chrome, Chromium ou Microsoft Edge local com suporte a CDP:** `node tests/e2e/test_documental_e2e.mjs`, `python tools/verify_pages_package.py` e o modo local de `node tests/e2e/test_institutional_e2e.mjs`.
- **Limite explícito do Modo A para o E2E institucional:** quando `node tests/e2e/test_institutional_e2e.mjs` é executado localmente sem `JYXIA_E2E_REQUIRE_POSTGRES=1` e sem `JYXIA_E2E_REQUIRE_KEYCLOAK=1`, o harness ([`tools/serve_institutional_e2e_harness.py`](tools/serve_institutional_e2e_harness.py)) utiliza **SQLite local em arquivo temporário** e **sessão BFF previamente semeada** (`auth_mode=preseeded_bff_session`). Nesse modo, o relatório pós-E2E registra `revoked_session_rls_blocked: null` e `rls_proof_matrix.status: "not_applicable_sqlite"`. **Essa execução local valida o fluxo funcional da UI, do BFF e do subprocesso worker, mas NÃO comprova autenticação real OIDC/PKCE/MFA no Keycloak nem isolamento `FORCE ROW LEVEL SECURITY` no PostgreSQL 16.**

```sh
# 1. Testes JavaScript (Modalidades A, B, UI Institucional e regressão legada — 61 testes em Node.js >= 22 / 24):
node --test tests/frontend/test_documental.mjs tests/frontend/test_documental_pdfjs.mjs tests/frontend/test_lab_and_benchmark.mjs tests/frontend/test_institutional_ui.mjs tests/legacy/test_security.cjs tests/legacy/test_synthetic_import.cjs

# 2. Testes Python legados (11 testes), higiene de publicação, sincronização de dependências e lint Ruff:
python -m unittest discover -s tests/legacy -v
python tools/check_publication.py
python tools/sync_backend_deps.py --check
python -m ruff check --config backend/pyproject.toml backend tests/backend tools

# 3. Suíte Pytest do backend em fallback SQLite local (quando JYXIA_TEST_MIGRATION_DATABASE_URL não está definida, executa 94 testes em SQLite e marca os 5 testes exclusivos de PG16/Keycloak como skipped):
pytest tests/backend -v -rs

# 4. Autotestes do harness institucional (validação fail-closed, encerramento multiprocesso e ciclo SQLite com worker em subprocesso):
python tools/serve_institutional_e2e_harness.py --self-test-fail-closed
python tools/serve_institutional_e2e_harness.py --self-test-process-shutdown
python tools/serve_institutional_e2e_harness.py --self-test-sqlite-lifecycle

# 5. E2E da Demonstração Pública (Modalidade A) e verificação do pacote Pages (31 arquivos — exigem Chrome/Chromium/Edge local com CDP):
node tests/e2e/test_documental_e2e.mjs
python tools/verify_pages_package.py

# 6. E2E institucional em modo local (fallback SQLite + sessão BFF pré-semeada + worker em subprocesso — exige Chrome/Chromium/Edge local com CDP):
node tests/e2e/test_institutional_e2e.mjs
```

#### B. Execução institucional completa com PostgreSQL 16, Keycloak 26.8.2 (OIDC/PKCE + MFA/TOTP) e Chrome Headless (Modo B — Validado no GitHub Actions)

- **Provisionamento automatizado no CI:** o provisionamento completo do PostgreSQL 16 (com as roles `jyxia_app`, `jyxia_auth` e `jyxia_worker` e as migrações `0001`–`0013`), do container Keycloak `26.8.2` (com o realm `jyxia-dev` e credenciais MFA/TOTP efêmeras com escopo isolado em `GITHUB_OUTPUT`), da suíte Pytest (`99/99` testes com zero skips) e do E2E institucional completo em navegador headless é automatizado no job `backend-checks` do GitHub Actions ([`.github/workflows/security.yml`](.github/workflows/security.yml)).
- **Ausência de procedimento manual local validado nesta versão:** não há procedimento manual local completo validado nesta versão para reproduzir integralmente o Modo B fora do workflow de CI. Em particular, o utilitário [`tools/ci_setup_keycloak_e2e.py`](tools/ci_setup_keycloak_e2e.py) foi construído especificamente para o ambiente do runner do GitHub Actions: ele exige `KC_BOOTSTRAP_ADMIN_USERNAME` e `KC_BOOTSTRAP_ADMIN_PASSWORD`, grava as variáveis geradas em `GITHUB_OUTPUT` (ou `GITHUB_ENV` apenas em fallback) e emite linhas no formato `::add-mask::<valor>` na saída padrão (`stdout`). No GitHub Actions, `::add-mask::` é interceptado pelo runner para mascarar os valores nos logs, mas em um terminal local essa instrução não realiza mascaramento e exibiria os valores gerados no terminal.

- **Variáveis de ambiente utilizadas pelo workflow em cada fluxo (documentadas sem valores de credenciais):**
  - **Fluxo 1 — Suíte Pytest contra PostgreSQL 16 e Keycloak 26.8.2 (`pytest tests/backend -v -rs` via [`tests/backend/conftest.py`](tests/backend/conftest.py)):**
    - Conexões de banco PostgreSQL 16 lidas pelas fixtures `database_url`, `app_engine`, `auth_engine` e `worker_engine`:
      - `JYXIA_TEST_MIGRATION_DATABASE_URL` (conexão administrativa que executa migrações e limpeza de tabelas entre testes);
      - `JYXIA_TEST_APP_DATABASE_URL` (conexão de runtime da role `jyxia_app` sob `FORCE ROW LEVEL SECURITY`);
      - `JYXIA_TEST_AUTH_DATABASE_URL` (conexão dedicada da role `jyxia_auth` para OIDC/sessão);
      - `JYXIA_TEST_WORKER_DATABASE_URL` (conexão de runtime da role `jyxia_worker` restrita às RPCs `SECURITY DEFINER`).
    - Variáveis de integração OIDC/MFA com o Keycloak 26.8.2 (consumidas por [`tests/backend/test_keycloak_integration.py`](tests/backend/test_keycloak_integration.py)):
      - `JYXIA_KEYCLOAK_E2E_URL`, `JYXIA_KEYCLOAK_CLIENT_ID`, `JYXIA_KEYCLOAK_CLIENT_SECRET`, `JYXIA_KEYCLOAK_MFA_USER_SUB`, `JYXIA_KEYCLOAK_MFA_USERNAME`, `JYXIA_KEYCLOAK_MFA_PASSWORD`, `JYXIA_KEYCLOAK_MFA_TOTP_SECRET`, `JYXIA_KEYCLOAK_UNBOUND_USERNAME`, `JYXIA_KEYCLOAK_UNBOUND_PASSWORD`, `JYXIA_KEYCLOAK_UNBOUND_TOTP_SECRET`, `JYXIA_KEYCLOAK_PWD_ONLY_CLIENT_ID`, `JYXIA_KEYCLOAK_PWD_ONLY_CLIENT_SECRET`.
  - **Fluxo 2 — Harness e E2E Institucional em Navegador Headless (`node tests/e2e/test_institutional_e2e.mjs` e `python tools/serve_institutional_e2e_harness.py --verify-report`):**
    - Flags de exigência fail-closed (proíbem fallback SQLite ou sessão BFF pré-semeada):
      - `JYXIA_E2E_REQUIRE_POSTGRES` (`"1"`) e `JYXIA_E2E_REQUIRE_KEYCLOAK` (`"1"`).
    - Conexões de banco PostgreSQL 16 lidas pelo harness institucional:
      - `JYXIA_DATABASE_URL` (conexão da API FastAPI como `jyxia_app`);
      - `JYXIA_AUTH_DATABASE_URL` (conexão dos fluxos `/api/v1/auth/login` e `/callback` como `jyxia_auth`);
      - `JYXIA_WORKER_DATABASE_URL` (conexão do subprocesso `python -m app.worker` como `jyxia_worker`);
      - `JYXIA_MIGRATION_DATABASE_URL` (conexão administrativa usada apenas para bootstrap de identidades e verificação pós-E2E).
    - Variáveis OIDC/MFA do Keycloak 26.8.2 e artefato de relatório:
      - `JYXIA_KEYCLOAK_E2E_URL`, `JYXIA_KEYCLOAK_CLIENT_ID`, `JYXIA_KEYCLOAK_CLIENT_SECRET`, `JYXIA_KEYCLOAK_MFA_USER_SUB`, `JYXIA_KEYCLOAK_MFA_USERNAME`, `JYXIA_KEYCLOAK_MFA_PASSWORD`, `JYXIA_KEYCLOAK_MFA_TOTP_SECRET` e `JYXIA_E2E_REPORT_FILE`.

---

## 13. Documentação Canônica (`docs/`)

- [`docs/ESTRUTURA_DO_PROJETO.md`](docs/ESTRUTURA_DO_PROJETO.md) — Mapa completo de diretórios e justificativa de isolamento de `legacy/v2/`.
- [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md) — Visão consolidada das Modalidades A, B e C.
- [`docs/ARQUITETURA_INSTITUCIONAL.md`](docs/ARQUITETURA_INSTITUCIONAL.md) — Detalhamento do `backend/` `v0.2.0`, modelos relacionais, migrações `0001`–`0013`, fila assíncrona, subprocesso PDF isolado e interface `/institutional/`.
- [`docs/IDENTIDADE_E_AUTORIZACAO.md`](docs/IDENTIDADE_E_AUTORIZACAO.md) — Fluxo BFF OIDC PKCE `S256` + MFA obrigatório, sessões, CSRF/Origin, vinculação `(issuer, subject)`, RBAC em 5 papéis e PostgreSQL 16 `FORCE ROW LEVEL SECURITY`.
- [`docs/SEGURANCA.md`](docs/SEGURANCA.md) — Fronteiras de confiança, controles verificados, limitações arquiteturais e requisitos obrigatórios antes de dados reais.
- [`docs/VALIDACAO_DOCUMENTAL.md`](docs/VALIDACAO_DOCUMENTAL.md) — Resultados dos testes automatizados e plano de pesquisa empírica de campo.
- [`docs/DADOS_FICTICIOS.md`](docs/DADOS_FICTICIOS.md), [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md), [`docs/INTEGRACOES.md`](docs/INTEGRACOES.md), [`docs/AGENTS.md`](docs/AGENTS.md) e [`docs/CHANGELOG.md`](docs/CHANGELOG.md).

---

## 14. Proveniência, Equipe e Status do Projeto (Regulamento Hack Brasil 2026)

### 14.1 Proveniência e Conformidade (Itens 6.1, 6.2 e 6.9 do Regulamento de 27/11/2026)

- **Repositório novo e linha do tempo de commits (Item 6.1):** O repositório público https://github.com/yanuska90/jyxia-saude foi criado em **`14/11/2026 às 03:49:34 UTC`** (`00:49:34 BRT`, metadado verificável na API oficial do GitHub), após o encerramento da sessão de abertura oficial do Hack Brasil 2026 (`04/11/2026 às 21h00 BRT`). Não é fork (`fork: false`) e seu primeiro commit (`720b2e900d5b37a0bfd7a8df8098b996c5ec3622`) data de `14/11/2026 às 00:52:19 -0300`, com todos os commits subsequentes realizados durante o período do evento.
- **Continuidade conceitual vs. código desenvolvido no evento e bibliotecas públicas (Item 6.2):** O item 6.2 do Regulamento autoriza dar continuidade a uma ideia prévia, vedando a cópia de código privado anterior ao evento e permitindo o uso de bibliotecas e frameworks públicos. A equipe declara que, embora a concepção da ideia da JYXIA seja anterior ao evento, todo o código-fonte autoral entregue neste repositório foi desenvolvido após `04/11/2026 às 21h00 BRT`, sem reutilização de código privado prévio (tratando-se de declaração de autoria da equipe perante o Regulamento). Todas as dependências de terceiros utilizadas são pacotes públicos de código aberto sob suas respectivas licenças (documentadas em [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md) e [`frontend/public/vendor/PDFJS-LICENSE.txt`](frontend/public/vendor/PDFJS-LICENSE.txt)), sem restrições que impeçam a leitura, execução ou avaliação pelos jurados (Item 6.6). Em específico, os arquivos `pdf.min.mjs` e `pdf.worker.min.mjs` copiados para [`frontend/public/vendor/`](frontend/public/vendor/) correspondem à biblioteca pública **Mozilla PDF.js (`pdfjs-dist` `6.5.438`, Apache License 2.0)**, proveniente de `https://github.com/mozilla/pdf.js` / `https://registry.npmjs.org/pdfjs-dist/-/pdfjs-dist-6.5.438.tgz` (com hash SHA-512 registrado em [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md)); registra-se por transparência que o commit histórico `ecd911a4283954928c6cda6fc5ebc3f8cc2d4d4d` (`14/11/2026`), que adicionou `vendor/` ao repositório juntamente com `PDFJS-LICENSE.txt`, utilizou uma mensagem geral de entrega (`"Adota JYXIA 3.0 com demo documental, revisão com fonte e materiais alinhados"`) sem incluir o link do pacote na mensagem do commit.
- **Dados exclusivamente sintéticos em saúde (Itens 5.2 e 6.9):** Todas as demonstrações, fixtures (`18` arquivos em `frontend/public/fixtures/`), casos de benchmark (`8` casos em `tests/benchmark/`) e seeds de testes utilizam dados 100% fictícios, sem nenhum dado pessoal ou clínico de pacientes reais.

### 14.2 Equipe e Status Atual

- **Equipe:**
  - **Yanuska** — Cofundadora e idealizadora da JYXIA.
  - **João (João Emanuel Pessoa do Nascimento)** — Cofundador e coautor técnico da JYXIA.
- **Status do Projeto:**
  - Trata-se de uma **demonstração pública funcional (`v3.2.0`)** e de um **protótipo institucional multi-tenant em evolução (`v0.2.0`)**, desenvolvidos e validados exclusivamente com dados sintéticos durante o Hack Brasil 2026. **Não se trata de implantação hospitalar em produção.**
- **Licenciamento (pendência explícita):**
  - Este repositório ainda não inclui arquivo `LICENSE` na raiz; a escolha formal da licença do código autoral permanece pendente de decisão dos titulares (Yanuska e João). Todas as bibliotecas e ativos de terceiros mantêm suas licenças open-source originais registradas em [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md) e [`frontend/public/vendor/PDFJS-LICENSE.txt`](frontend/public/vendor/PDFJS-LICENSE.txt).

---

## 15. Hack Brasil 2026 — Resumo e Checklist de Submissão (Item 7.2)

> **Importante:** Este `README.md` é um documento técnico orientador para os jurados e **não substitui o envio formal no painel do time** em https://hackbrasil.com até **30 de novembro de 2026, às 23h59 (horário de Brasília)**.

| Requisito Obrigatório (Art. 7.2) | Informação Verificada do Projeto |
| :--- | :--- |
| **1. Nome do Projeto** | **JYXIA — Inteligência Documental em Saúde** (*Clinical Document Intelligence*) |
| **2. Frase de Apresentação** | Camada administrativa de inteligência documental em saúde para conferência pré-operatória com evidência na página original, comparação determinística em quatro eixos e revisão humana obrigatória. |
| **3. Descrição do Projeto** | Camada administrativa complementar ao Prontuário Eletrônico do Paciente (PEP) para conferência e prontidão documental antes de procedimentos eletivos (*Preoperative Document Readiness*). A JYXIA extrai campos de PDFs de forma determinística, liga cada dado à sua coordenada original `[x, y, w, h]` na página (`Ver fonte`), compara a consistência cruzada em quatro eixos (Identidade, Procedimento/Código, Lateralidade e Temporalidade/Versões), abstém-se quando faltam dados ou camada textual (sem OCR nem IA generativa) e exige revisão humana administrativa antes de concluir a conferência (`administrative_only=true`, `clinical_approval=false`). O projeto entrega uma demonstração pública funcional (`v3.2.0`, 100% no navegador com 18 exemplos sintéticos e 9 cenários), um laboratório experimental local (`Modalidade B`) e um protótipo institucional multi-tenant (`v0.2.0`, FastAPI, PostgreSQL 16 com isolamento por organização/RLS, worker assíncrono em subprocesso, autenticação OIDC/PKCE/MFA com Keycloak e interface `/institutional/`), tudo operando exclusivamente com dados sintéticos. |
| **4. Trilha Escolhida** | **Saúde & Bem-estar** (Item 5.2 e 5.4 — problema de conferência documental pré-operatória e público de equipes de apoio em clínicas e hospitais, sem diagnóstico/prescrição automáticos e sem dados reais de pacientes). |
| **5. Link do Repositório no GitHub** | https://github.com/yanuska90/jyxia-saude (`HTTP 200`, público) |
| **6. Link da Demonstração Funcionando** | https://yanuska90.github.io/jyxia-saude/frontend/public/demo.html (`HTTP 200` verificado) *(Página inicial pública `v3.2.0` em https://yanuska90.github.io/jyxia-saude/frontend/public/index.html)* |
| **7. Link do Vídeo (até 3 minutos, sem login)** | **PENDENTE — publicar vídeo de demonstração com duração máxima de três minutos e acesso sem login.** *(O link final deverá ser inserido diretamente no painel do time em `hackbrasil.com` antes do envio.)* |
| **8. Aceite do Regulamento e Autorização (Art. 7.2 e 13.1)** | **PENDENTE DE AÇÃO NO PAINEL —** a pessoa responsável pelo time deve acessar o painel oficial do Hack Brasil, revisar os dados da equipe e da submissão, inserir os links (incluindo o vídeo), aceitar o Regulamento e autorizar o compartilhamento de dados previsto no item 13.1. |

### Lembrete de Cronograma Oficial (Itens 2, 6.7, 7.1, 7.3 e 8.4 do Regulamento)

- **Prazo final de submissão e último commit considerado na fase online (Itens 2 e 7.1):** **30 de novembro de 2026, às 23h59 (BRT)**. Na fase online, o júri avalia o repositório no estado do último commit enviado ao GitHub até esse horário.
- **Congelamento do repositório aplicável aos times finalistas (Item 8.4):** Caso o time seja selecionado para a final presencial, o repositório entregue permanece congelado entre o fim do prazo de submissão (`30/11/2026 às 23h59`) e o início da final presencial em São Paulo (`12/12/2026`), período em que times finalistas não podem fazer commits nem alterar o código.
- **Disponibilidade pública do repositório (Item 6.7):** Os repositórios entregues precisam permanecer públicos e acessíveis até, pelo menos, **15 de dezembro de 2026** (se ficarem privados ou forem apagados antes dessa data, o projeto perde a avaliação e os prêmios).
- **Disponibilidade da demonstração funcional (Item 7.3):** A demonstração funcional deve continuar no ar durante o **período de avaliação** (caso esteja fora do ar, o júri pode avaliar o projeto apenas pelo vídeo e pelo código).
