# QuantAdmin — `quant-admin`

**QuantAdmin** is the isolated, Zero-Trust operations and admin control plane for the
Quantrinity ecosystem. It is a **standalone repository**, strictly outside
`quant-platform` (ADR-031), and consumes only published `@quant/*` spine contracts.

- **Pattern:** own app; `PINNED-LIB` Refine (MIT) for the future portal data
  layer only — Quantrinity owns the shell, routes, and all shipped UI.
- **Governance:** ADR-009, ADR-011, ADR-019, ADR-020, ADR-023, ADR-031.
- **This bootstrap (`QAD-01`):** repo governance + the zero-dependency
  `services/ops-gateway` control plane and its acceptance suite.

## Repository layout

```text
quant-admin/
├── .github/workflows/ci.yml       # pinned reusable quant-platform CI + ops-gateway tests
├── LICENSE                        # MIT
├── NOTICES.txt                    # third-party notices (no vendored runtime deps)
├── APPS_OSS_MAP.md                # per-row OSS/license record (ADR-023)
├── UPSTREAM_PIN.md                # upstream provenance and pin policy
├── REPO_MANIFEST.json             # ports / domains / upstreams (validated in CI)
├── package.json                   # test scripts (no dependencies)
└── services/ops-gateway/          # zero-dep Node 24 ESM service (ADR-011)
    ├── src/
    │   ├── index.mjs              # entrypoint
    │   ├── server.mjs             # HTTP surface, sessions, approvals, routing
    │   ├── headers.mjs            # host isolation + hardened security headers
    │   ├── rbac.mjs               # 5-role deny-by-default capability matrix
    │   ├── operators.mjs          # staff records + tokenVersion kill-switch
    │   ├── approvals.mjs          # Four-Eyes dual-approval persistence
    │   ├── plugins.mjs            # per-product admin plugin registry contract
    │   ├── audit.mjs              # append-only hash-chained audit log
    │   ├── store.mjs              # node:sqlite schema, WAL, immutability triggers
    │   └── util.mjs               # canonical JSON, redaction, PII masking
    └── tests/ops-gateway.test.mjs # acceptance suite (node --test)
```

## Run and test

Requires **Node.js 24+** (uses `node:sqlite`, `node:http`, `node:crypto`; no npm install).

```powershell
# from C:\antigravity\quant-os\quant-admin
node --test services/ops-gateway/tests/ops-gateway.test.mjs

# run the service locally (loopback, ops host allowlist enforced)
$env:QUANT_ADMIN_SESSION_SECRET = "<bootstrap-secret>"
node services/ops-gateway/src/index.mjs
```

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `QUANT_ADMIN_PORT` | `4300` | Listen port (REPO_MANIFEST `ops-gateway`) |
| `QUANT_ADMIN_BIND` | `127.0.0.1` | Bind address (behind the Zero Trust edge) |
| `QUANT_ADMIN_DB_PATH` | `.data/ops-gateway.db` | SQLite WAL path |
| `QUANT_ADMIN_SESSION_SECRET` | unset | Required to mint `quant.admin` staff sessions |
| `QUANTY_ADMIN_URL` | unset | Optional Quanty admin base URL for `GET /v1/ops/ai/users` proxy |
| `QUANTY_ADMIN_TOKEN` | unset | Optional bearer token for the Quanty admin user proxy |

## Zero-Trust security model (ADR-020)

### Host isolation

Only `admin.quantrinity.in` and `ops.quantrinity.in` (plus loopback for the local
proxy) are served. Every other `Host` — including all consumer hosts — receives a
generic **404** (`{"error":"not_found"}`), never a 403: there is no existence oracle.
`X-Forwarded-Host` is never trusted. Every response, including 404s, carries:

```
X-Robots-Tag: noindex, nofollow
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'
Cache-Control: no-store, max-age=0
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Cross-Origin-Opener-Policy / Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
```

### Sessions

Staff tokens are 256-bit random bearer values, returned once and also set as the
`__Host-quant.admin` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`). Sessions
have an 8h absolute lifetime and a 30m idle timeout. Session minting requires the
bootstrap secret and terminates behind the Cloudflare Zero Trust Access gate in
production; the gateway is never exposed on a consumer host.

### Five roles (deny-by-default)

| Role | Capabilities (explicit allowlist) |
|---|---|
| `super_admin` | all actions, including operator invite/offboard and plugin management |
| `l2_trust_safety` | case triage/enforcement, account inspect/suspend/ban/unban, verification decisions, approvals, audit read, api-key revoke |
| `l1_moderator` | case read/assign, account read/suspend, plugin read, approval read |
| `verification_ops` | case read, account read/inspect, verification approve/reject, approvals, plugin read |
| `support_agent` | case read/assign, account read, plugin read |

Unknown role or unknown action is denied by construction (`can()` only returns true
for an explicitly granted pair). The full 5 × 22 role/action matrix is asserted in
the test suite. `ai.read` / `ai.manage` are granted to `super_admin` only.

### Four-Eyes dual approval

Sensitive actions — `case.enforce`, `account.inspect_pii`, `account.suspend`,
`account.ban`, `verification.approve`, `verification.reject`, `api_key.revoke` —
return **`202 pending_approval`** with an approval id. Execution requires a second,
distinct operator who is authorized for that action:

- self-approval → **403 `self_approval_forbidden`**
- unauthorized approver → **403 `action_not_permitted`**
- pending requests are invisible to non-approvers and to the requester
- the executed audit row records **both** identities (`requestedBy`, `approvedBy`,
  `twoPerson: true`) plus the ticket reference

### 0ms offboard kill-switch

`POST /v1/ops/operators/:id/offboard` (super_admin) synchronously increments
`tokenVersion`, marks the operator `offboarded`, and purges every live session for
that operator. The very next request with any previously valid token is **401** —
no cache wait, no TTL. Session minting for an offboarded operator fails closed (403).

### Per-product admin plugin registry

Products (`gram`, `tube`, `max`, `ads`, `platform`) register an admin module
capability manifest. Connectors must declare an **OpenBao vault reference**
(`openbao://…`); the registry rejects raw credential fields (`secret`, `password`,
`token`, `clientSecret`, `privateKey`, …) at registration and never returns a raw
vault reference — API responses expose only a masked `vaultRefMasked`. AI gateway
tiers are constrained to `Crust` / `Mantle` / `Core` (ADR-026) with optional spend
caps. No vendor keys are handled here (ADR-027).

### Immutable audit log

SQLite is opened in **WAL** mode with `synchronous = FULL`. The `audit_log` table is
append-only: `BEFORE UPDATE` and `BEFORE DELETE` triggers raise `ABORT`. Each row is
SHA-256 hash-chained to the previous row (`prev_hash` + canonical record), so
out-of-band tampering is detectable. Credentials are redacted and email/phone PII is
masked before every write. `GET /v1/ops/audit/verify` re-walks and verifies the chain.
Operators, approvals, plugins, and audit rows persist across process restarts.

## HTTP surface

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/healthz` | host only | Liveness |
| POST | `/v1/ops/session` | bootstrap secret | Mint staff session |
| POST | `/v1/ops/session/logout` | staff | Revoke current session |
| GET | `/v1/ops/me` | staff | Identity + capabilities |
| GET | `/v1/ops/operators` | `operator.list` | List staff |
| POST | `/v1/ops/operators` | `operator.invite` | Invite staff |
| POST | `/v1/ops/operators/:id/offboard` | `operator.offboard` | 0ms kill-switch |
| GET | `/v1/ops/plugins` | `plugin.read` | List admin plugins (vault refs masked) |
| POST | `/v1/ops/plugins` | `plugin.manage` | Register a product admin module |
| POST | `/v1/ops/actions` | action capability | Execute or queue an admin action |
| GET | `/v1/ops/approvals` | `approval.approve` | Pending actions visible to approvers |
| POST | `/v1/ops/approvals/:id/approve` | `approval.approve` | Second-operator execution |
| POST | `/v1/ops/approvals/:id/reject` | `approval.approve` | Second-operator rejection |
| GET | `/v1/ops/audit` | `audit.read` | Audit tail |
| GET | `/v1/ops/audit/verify` | `audit.read` | Hash-chain verification |
| GET | `/v1/ops/ai/tiers` | `ai.read` | Quanty AI tiers (Crust / Mantle / Core + admin-only model binding) |
| PUT | `/v1/ops/ai/tiers/:id` | `ai.manage` | Update tier summary / enabled / model binding |
| GET | `/v1/ops/ai/providers` | `ai.read` | Workers AI + Bifrost config (API key masked `••••` + last 4) |
| PUT | `/v1/ops/ai/providers` | `ai.manage` | Update Bifrost base URL + API key (stored server-side) |
| POST | `/v1/ops/ai/providers/bifrost/check` | `ai.manage` | Probe `{base_url}/health` (3s timeout); `configured:false` if unset |
| GET | `/v1/ops/ai/users` | `ai.read` | Proxy `QUANTY_ADMIN_URL/admin/users?limit=50` when configured (honest `configured:false` otherwise) |

## Acceptance evidence

```text
node --test services/ops-gateway/tests/ops-gateway.test.mjs
✔ 1. host isolation: only the ops host is served, consumer hosts 404
✔ 2. staff session minting requires the bootstrap secret and a cookie-scoped token
✔ 3. five-role RBAC is deny-by-default across every role x action
✔ 3b. RBAC enforced on the wire: support denied, l1 sensitive request queued
✔ 4. Four-Eyes: self-approval 403, unauthorized approver 403, distinct approver executes
✔ 5. 0ms offboard kill-switch invalidates every live token immediately
✔ 6. per-product admin plugin registry never exposes raw secrets
✔ 7. audit log: WAL, immutable append-only rows, hash chain, survives restart
ℹ tests 8  ℹ pass 8  ℹ fail 0
```

## Offboarding runbook (operator)

1. `POST /v1/ops/operators/<id>/offboard` as `super_admin` — tokenVersion bumps,
   sessions are purged, and the next request is 401.
2. Remove the operator from the Cloudflare Access group (edge control).
3. Transfer open cases; archive the operator's queue.
4. Confirm the `operator.offboard` audit row (`purgedSessions`, `tokenVersion`) and
   run `GET /v1/ops/audit/verify`.

## Rollback

The service stores no schema migrations beyond idempotent `CREATE … IF NOT EXISTS`
and append-only audit rows. Roll back the deployment image/SHA; the SQLite file is
forward-compatible. Never delete or rewrite `audit_log` — the triggers and hash chain
reject it by design. Restore from the WAL-safe backup copy if the file is lost.

## Boundary and license posture

- No admin/consumer UI or app code lives in `quant-platform`; this repo owns it.
- Zero runtime npm dependencies in `services/ops-gateway` (ADR-011).
- No AGPL/GPL/SSPL/BSL/EUPL code; no FFmpeg/LGPL component in this repo.
- CI calls the pinned reusable `quant-platform` license/EE firewall workflow and
  runs the ops-gateway suite.
