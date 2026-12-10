# UPSTREAM_PIN — `quant-admin`

Upstream provenance and pin policy (REPO_ONBOARDING_PLAYBOOK §1/§3, ADR-009).

## Current state (QAD-01 bootstrap)

This repository currently **vendors no upstream code**. `services/ops-gateway`
is original Quantrinity code on Node 24 built-ins with zero runtime dependencies.
There is therefore no upstream base SHA to record yet, and no fabricated pin is
listed here.

## Pin policy (mandatory before any upstream is introduced)

Every dependency, GitHub Action, container image, reusable workflow, and upstream
base must be pinned to an exact version or full commit SHA. `latest` and moving
branches are prohibited.

| Upstream | License | Pattern | Pin | Audit date | Notes |
|---|---|---|---|---|---|
| `refinedev/refine` | MIT | `PINNED-LIB` | _record full SHA at web-shell introduction_ | — | Data provider/routing only. No forks. Zero Refine branding shipped. EE-path audit required before adoption. |
| `openbao/openbao` | MPL-2.0 | `SIDECAR` | _record image digest at QAS-04_ | — | Connector credential vault. Fail-closed startup if unreachable. |
| `quantrinitylab/quant-platform` (reusable CI) | MIT | `reusable-workflow` | `93ca0b49ba09013b070c06d13e6bb9a41b1f5d1f` | 2026-12-10 | `.github/workflows/reusable-quant-ci.yml` (license/EE firewall + manifest validation). |
| `actions/checkout` | MIT | GitHub Action | `11bd71901bbe5b1630ceea73d27597364c9af683` (v4.2.2) | 2026-12-10 | Pinned in `ci.yml`. |
| `actions/setup-node` | MIT | GitHub Action | `49933ea5288caeca8642d1e84afbd3f7d6820020` (v4.4.0) | 2026-12-10 | Pinned in `ci.yml`. |

## Rules

- A new restrictive license, banned component, EE dependency, or upstream brand is
  a **stop-ship HOLD**, not a conflict to accept.
- Regenerate `NOTICES.txt`, `APPS_OSS_MAP.md`, and the SBOM whenever an upstream is
  added or re-pinned, and rerun the license/EE firewall.
- Never direct-push `main`, force-push, or bypass the firewall.
