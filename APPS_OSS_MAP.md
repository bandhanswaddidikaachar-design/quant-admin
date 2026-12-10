# APPS_OSS_MAP — `quant-admin`

Per-repository OSS and license record (ADR-023). Every direct/transitive
dependency, codec, font, asset, and model must appear here before it ships.

| Component | Version / pin | License | Pattern | Status | Notes |
|---|---|---|---|---|---|
| Node.js built-ins (`node:http`, `node:crypto`, `node:sqlite`, `node:url`, `node:fs`, `node:path`) | Node 24.x | MIT | runtime | Shipped | Zero npm runtime dependencies (ADR-011). |
| Refine (`refinedev/refine`) | Pin at web-shell introduction | MIT | `PINNED-LIB` | Planned | Admin data provider/routing only; Quantrinity owns shell + all UI. Pin SHA recorded in `UPSTREAM_PIN.md` when vendored. Not present in this bootstrap. |
| `@quant/id-sdk` | Consumed contract | MIT (Quantrinity) | contract | Consumed | OIDC Authorization Code + PKCE against the single QuantID issuer. No source vendored. |
| `@quant/trust-sdk` | Consumed contract | MIT (Quantrinity) | contract | Consumed | Risk score / abuse report / KYC verification calls. |
| `@quant/ai-sdk` | Consumed contract | MIT (Quantrinity) | contract | Consumed | AI gateway tier/quota metadata via `https://ai.quantrinity.in/v1` (ADR-027). |
| `@quant/events` | Consumed contract | MIT (Quantrinity) | contract | Consumed | NATS event envelopes (at-least-once + idempotency keys). |
| Phosphor Icons | Pin at portal shell | MIT | asset | Planned | Portal icons; no assets in this bootstrap. |
| Lucide Icons | Pin at portal shell | MIT | asset | Planned | Portal icons; no assets in this bootstrap. |
| OpenBao (`openbao/openbao`) | Digest-pinned sidecar | MPL-2.0 | `SIDECAR` | Planned (QAS-04) | Connector credential vault references only; no secrets in this repo. |

## LGPL / copyleft record

- **FFmpeg:** not used by this repository. No LGPL dynamic-link exception applies.
- **AGPL / GPL / SSPL / BSL / EUPL:** zero. No `ee/` or `enterprise/` imports.

## Trademark posture

Shipped UI must carry zero upstream marks. Refine is an implementation detail only;
no Refine branding, and no `Minecraft-`, Prebid, Superset, Umami, Godot, Nakama, or
Owncast marks appear in QuantAdmin surfaces.
