# Identidade Institucional, Autenticação OIDC/MFA, Sessões, RBAC e Multi-Tenancy (`backend/` `0.2.0` · Alembic `20261129_0013`)

Documento técnico canônico da arquitetura de identidade e autorização da **Modalidade C (`backend/` `0.2.0`)**, mantendo a demonstração pública **Modalidade A (`frontend/public/` `v3.2.0`)** e o laboratório **Modalidade B (`frontend/lab/`)** integralmente estáticos e isolados.

## 1. Fronteira e princípio arquitetural BFF (Backend for Frontend)

- A autenticação institucional opera exclusivamente no modelo **confidential client + BFF no servidor (`backend/`)**.
- O navegador recebe apenas cookies de sessão opaca (`jyxia_session`: `HttpOnly`, `SameSite=Lax`, `Secure` obrigatório em produção) e de proteção CSRF (`jyxia_csrf`), nunca tokens OIDC (`id_token`, `access_token`, `refresh_token`) em `localStorage`, `sessionStorage` ou respostas HTTP.
- Toda resposta em `/api/v1/auth/*`, `/api/v1/me*` e `/api/v1/organizations/*` retorna `Cache-Control: no-store, no-cache, must-revalidate` e recusa tokens `Authorization: Bearer` diretos na API de aplicação.

## 2. Fluxo OIDC real, PKCE S256, JWKS e separação de tokens (`app/core/oidc.py`)

- **Adaptador desacoplado de provedor (`OidcProviderAdapter` / `StandardOidcProviderAdapter`):** compatível com qualquer provedor OpenID Connect padrão (validado continuamente contra **Keycloak `26.8.2`** em desenvolvimento e CI), sem dependência proprietária no domínio.
- **Authorization Code + PKCE `S256` (`oidc_auth_states`):**
  - `GET /api/v1/auth/login` gera `state`, `nonce` e `code_verifier` aleatórios; grava apenas digests HMAC-SHA256 de `state` e `nonce` no banco e **cifra `code_verifier` com AES-256-GCM** usando AAD vinculado ao `state_hash`; vincula adicionalmente um cookie `HttpOnly` de transação (`jyxia_oidc_tx`) contra Login CSRF.
  - `GET /api/v1/auth/callback` valida e **consome atomicamente** o registro `oidc_auth_states` em uso único (`consumed_at IS NULL AND expires_at > now`) para neutralizar replay.
- **Validação rigorosa do ID Token, proteção anti-SSRF com pinning de socket e cache JWKS:**
  - Discovery `.well-known/openid-configuration`, `jwks_uri`, `token_endpoint` e `end_session_endpoint` com pinning estrito de origem (`(scheme, hostname, port)` idênticos ao `oidc_issuer`), proibição de userinfo/redirects HTTP (`follow_redirects=False`), proibição de HTTP e de transports injetados em `production`/`staging`, rejeição de IPs literais ou resolvidos via DNS em faixas privadas/loopback/link-local/multicast/reservadas e **conexão TCP diretamente ao IP validado via `_PinnedOidcNetworkBackend` (`httpcore.NetworkBackend`)** sem segunda resolução DNS (eliminando janelas TOCTOU de DNS rebinding enquanto preserva SNI e verificação X.509 contra o hostname original).
  - Cache JWKS limitado (`ttl` padrão `300s`) com janela de **cooldown (`15s`)** para `kid` desconhecido, evitando tempestades/DoS de requisições contra o provedor, com suporte verificado à rotação positiva de chaves.
  - Assinatura verificada explicitamente para `RS256` / `ES256`, recusando `alg=none` e downgrade simétrico (`HS256`), além de validação de `iss`, `aud`, `azp` (quando `aud` múltiplo), `exp`, `nbf`, `iat`, skew limitado e `nonce`.
  - **Separação estrita entre ID Token e Access Token:** rejeição explícita de tokens com cabeçalho `typ: at+jwt` / `application/at+jwt` ou claim `token_use == "access"`.

## 3. Política MFA obrigatória (`acr`, `amr`, `auth_time`)

- O acesso autenticado exige evidência verificável de segundo fator no ID Token assinado (`oidc_require_both_acr_and_amr=True` por padrão e obrigatório em `production`/`staging`):
  - `auth_time` numérico obrigatório dentro da janela máxima (`oidc_max_auth_age_seconds`, padrão `3600s`).
  - Conferência obrigatória simultânea de `acr` autorizado (ex.: `urn:jyxia:loa:mfa`) **e** de `amr` não vazio contendo método MFA de segundo fator válido (`otp`, `totp`, `hwk`, `fido`, `webauthn`, `mfa`).
  - **Bloqueio explícito de senha isolada ou fatores fracos:** tokens com `amr: []`, `amr: ["pwd"]` ou apenas métodos não autorizados (como `["pwd", "email"]` ou `["email", "sms"]`) — mesmo que apresentem `acr` — são recusados com HTTP `401` (`OIDC_TOKEN_OR_MFA_REJECTED`) e auditados em `security_auth_events`.
  - Tentativas de bypass por cabeçalhos (`X-MFA-Verified`) ou query strings não produzem efeito e não autenticam sessões.

## 4. Vinculação estrita `(issuer, subject)` e bloqueio de autocriação (`external_identities`)

- A resolução do usuário institucional consulta **exclusivamente** `(external_identities.issuer, external_identities.subject)` com índice único (`uq_external_identities_iss_sub`).
- **Mudança de e-mail no IdP** preserva o vínculo ao usuário correto; **colisões de `subject` entre provedores distintos** não se misturam; **correspondência apenas por e-mail nunca autentica** e não existe autoprovisionamento de usuários ou organizações no login.
- Usuários inativos (`users.is_active = false`), identidades suspensas/revogadas (`external_identities.status <> 'active'`) ou usuários sem associação ativa em organização ativa são bloqueados com HTTP `403`.

## 5. Sessões server-side, rotação, timeouts, logout e proteção CSRF

- **Armazenamento seguro e rotação (`auth_sessions`):** apenas digests HMAC-SHA256 com chaves distintas e obrigatórias de sessão (`JYXIA_SESSION_SECRET`) e CSRF (`JYXIA_CSRF_SECRET`) são gravados no banco; todo novo login emite `session_id` e segredo inéditos (**prevenção de Session Fixation**), e toda troca de organização ativa (`POST /api/v1/auth/select-organization`) **revoga a sessão anterior (`rotated_on_organization_select`) e emite novos tokens/cookies de sessão e CSRF**, invalidando imediatamente os tokens antigos.
- **Expiração dual e revogação imediata:** expiração por ociosidade deslizante (`idle_expires_at`, padrão `1800s`) e teto absoluto (`absolute_expires_at`, padrão `28800s`). `POST /api/v1/auth/logout` revoga a sessão no banco (`revoked_at`), limpa cookies e retorna URL opcional de logout RP-initiated; invalidações mid-session de usuário ou identidade (`status` `suspended` ou `revoked`) revogam e rejeitam requisições seguintes imediatamente.
- **Proteção CSRF e Origin estruturada:** toda rota mutável autenticada (`POST /api/v1/auth/logout`, `POST /api/v1/auth/select-organization`) exige correspondência simultânea entre cabeçalho `X-CSRF-Token`, cookie `jyxia_csrf` e digest HMAC armazenado na sessão no banco, além de validação estruturada de `(scheme, hostname, port)` contra `JYXIA_APP_BASE_URL` e `JYXIA_CORS_ALLOWED_ORIGINS`. Quando o header `Origin` está presente (inclusive `Origin: null`, malformado, subdomínio ou porta divergente), ele é validado diretamente **sem jamais fazer fallback para `Referer`**; o `Referer` só é aceito quando `Origin` está completamente ausente.

## 6. Multi-tenancy operacional e matriz RBAC administrativa (`app/core/rbac.py`)

- **Derivação confiável de `TenantContext`:** `X-Organization-ID` conflitante é explicitamente recusado (`403` + auditoria `TENANT_HEADER_SPOOF_REJECTED`). Usuários com uma organização iniciam com ela ativa; usuários multi-tenant selecionam explicitamente a organização via `POST /api/v1/auth/select-organization`, validado contra associação `active` em `organization_memberships`.
- **Autoridade estritamente administrativa:** `AccessContext` retorna sempre `administrative_only: true` e `clinical_approval: false`. O identificador externo canônico na API JSON e no schema OpenAPI é **`document_reviewer`** (com leitura transparente de registros históricos `'clinical_reviewer'` no banco e aceitação dos aliases `'clinical_reviewer'` / `'administrative_reviewer'` na entrada), representando exclusivamente revisor documental administrativo de campos extraídos e evidências (zero decisão clínica).

| Papel (`OrganizationRole`) | Escopo principal | `/access-context` (`organization:read`) | `/cases` (`case:read`) | `/members` (`membership:read`) | `/audit-events` (`audit:read`) | Upload Documental (`document:upload`) | Consulta / Download (`document:read`) | Escrita / Gestão (`case:write`, `field:review`, `membership:manage`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `org_admin` | Administração institucional da organização | `200` | `200` | `200` | `200` | `201` / `200` | `200` | Conforme permissões administrativas da org |
| `admin_operator` | Preparação operacional e de dossiês administrativos | `200` | `200` | `200` | `403` | `201` / `200` | `200` | `case:write`, `document:prepare`, `document:upload` |
| `document_reviewer` (alias legado `clinical_reviewer` / `administrative_reviewer`) | Revisão administrativa de campos/evidências (zero aprovação ou decisão clínica) | `200` | `200` | `403` | `403` | `403` | `200` | `case:write`, `field:review` |
| `auditor_readonly` | Auditoria e conferência exclusivamente leitura | `200` | `200` | `200` | `200` | `403` | `200` | Nenhuma (somente leitura) |
| `read_only` | Consulta básica de contexto e lista administrativa | `200` | `200` | `403` | `403` | `403` | `200` | Nenhuma (somente leitura) |

## 7. Endurecimento PostgreSQL 16 (`migrations 0003` a `0013`): separação de 4 roles (`migration_owner`, `jyxia_app`, `jyxia_auth`, `jyxia_worker`), FORCE RLS em 16 tabelas e trilha verificada em SQL

- **Separação de privilégios em 4 papéis:**
  - `migration_owner` (`POSTGRES_USER` / `JYXIA_MIGRATION_DATABASE_URL`): executa DDL (serviço `migrator` one-shot no Compose) e é dona das `30` funções `SECURITY DEFINER`.
  - `jyxia_app` (`JYXIA_DATABASE_URL`): role exclusiva de runtime operacional da API HTTP (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`), sem DDL, sem `DELETE`/`TRUNCATE`, **sem acesso a `oidc_auth_states`**, sem `INSERT`/`UPDATE`/`DELETE` diretos em `auth_sessions` (operando via RPCs `jyxia_touch_auth_session` e `jyxia_rotate_auth_session` sob trigger `trg_auth_sessions_immutable_core`), sem `UPDATE`/`DELETE`/`TRUNCATE` em `human_reviews` e sem `INSERT` direto em auditoria ou consistência.
  - `jyxia_auth` (`JYXIA_AUTH_DATABASE_URL`, introduzida na migration `20261129_0013`): role dedicada estritamente ao fluxo `/api/v1/auth/login` e `/api/v1/auth/callback` (gerenciamento de `oidc_auth_states`, emissão de sessão em `auth_sessions`, resolução de `external_identities`, auditoria via `jyxia_append_security_event` / `jyxia_get_org_audit_head` e purga via `jyxia_purge_expired_oidc_auth_states`), com **zero privilégios em tabelas operacionais** e sem `SELECT` em `audit_events`.
  - `jyxia_worker` (`JYXIA_WORKER_DATABASE_URL`): role exclusiva do worker assíncrono com zero privilégios diretos em tabelas, operando exclusivamente por funções `SECURITY DEFINER SET search_path = pg_catalog, public` com verificação de `session_user` e prova criptográfica de lease (`lease_token_hash`).
- **Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY` em `16` tabelas):**
  - `FORCE ROW LEVEL SECURITY` ativo em todas as `16` tabelas multi-tenant, de auditoria e de identidade: `organization_memberships`, `document_cases`, `documents`, `document_versions`, `processing_runs`, `extracted_fields`, `evidence_references`, `consistency_assessments`, `consistency_axis_results`, `consistency_axis_evidences`, `human_reviews`, `audit_events`, `security_auth_events`, `external_identities`, `oidc_auth_states` e `auth_sessions`.
  - Desde a migration `20261129_0011`, todas as policies operacionais e de membership exigem comprovação de sessão ativa não revogada com MFA e vínculo ativo via `jyxia_is_session_authorized_for_org(...)` — eliminando a possibilidade de uma conexão `jyxia_app` forjar `app.current_organization_id` sem sessão válida.
  - As tabelas de catálogo `users` e `organizations` permanecem restritas a `SELECT`-only para `jyxia_app` / `jyxia_auth`.
  - Todo contexto é aplicado transacionalmente com `set_config(..., true)` (`is_local=true`), garantindo limpeza automática ao término da transação e zero vazamento no reuso de conexão do pool.
- **Trilha de auditoria verificada em SQL (`audit_events` e `security_auth_events`) e `16` triggers de imutabilidade:**
  - Triggers `BEFORE UPDATE`, `BEFORE DELETE` e `BEFORE TRUNCATE` em `audit_events`, `security_auth_events`, `human_reviews`, `consistency_assessments`, `consistency_axis_results` e `consistency_axis_evidences`, além de `trg_document_versions_immutable_core` e `trg_auth_sessions_immutable_core`;
  - Na migration `20261129_0013`, `jyxia_append_audit_event` e `jyxia_append_security_event` verificam a prova de sessão/transação OIDC, serializam por organização com `pg_advisory_xact_lock(hashtext('audit:' || org_id))` (migration `0012`) **e recalculam/validam o SHA-256 canônico diretamente em SQL via `jyxia_canonical_json_ascii(jsonb)`**, rejeitando eventos com hash forjado.

## 8. Verificação automatizada e limites declarados

- **Execução local (Windows + Docker Engine / PostgreSQL 16):** em fallback SQLite local, a suíte executa `94 passed, 5 skipped` (criptografia PKCE/AEAD, JWKS/RSA/EC/MFA com `httpx.MockTransport`, sessões, rate limiting, CSRF/Origin, vinculação `(issuer, subject)`, RBAC, subprocesso PDF e triggers); contra **`postgres:16-alpine` real em Docker** com as `4` roles (`jyxia`, `jyxia_app`, `jyxia_auth`, `jyxia_worker`) e migrations `0001`–`0013`, a suíte completa obteve **`98 passed, 1 skipped, 0 failed`** em rodada única (validando os Testes A–L de RLS vinculado à sessão e isolamento de roles), além do boot saudável de `compose.institutional.yaml` com `keycloak:26.8.2`.
- **Execução real em CI ([`.github/workflows/security.yml`](../.github/workflows/security.yml)):** provisiona **`postgres:16-alpine`** + **`quay.io/keycloak/keycloak:26.8.2`** com credenciais TOTP efêmeras em `GITHUB_OUTPUT`, exigindo `99/99` no Pytest sem skips e E2E institucional completo via CDP (incluindo login OIDC/MFA real e logout RP-initiated). A execução do CI com as migrations `0011`–`0013` permanece pendente de execução no runner do GitHub Actions após publicação humana da branch `develop`.
- **Fora desta entrega (`0.2.0`):** interface web de login na Modalidade A, autocadastro, store distribuído externo de rate limiting para múltiplas réplicas, S3/KMS, WORM/SIEM externo, OCR/LLM/FHIR/conectores hospitalares, antivírus/CDR e certificação/aprovação clínica ou pentest independente.
