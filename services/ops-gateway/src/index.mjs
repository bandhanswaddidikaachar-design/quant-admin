#!/usr/bin/env node
/**
 * QuantAdmin ops-gateway entrypoint.
 *
 * Local:  node services/ops-gateway/src/index.mjs
 * Env:    QUANT_ADMIN_PORT, QUANT_ADMIN_BIND, QUANT_ADMIN_DB_PATH,
 *         QUANT_ADMIN_SESSION_SECRET (required to mint staff sessions)
 */

import { createOpsGateway } from "./server.mjs";

const port = Number(process.env.QUANT_ADMIN_PORT || 4300);
const bind = process.env.QUANT_ADMIN_BIND || "127.0.0.1";

const gateway = createOpsGateway();

const { url } = await gateway.listen(port, bind);
// eslint-disable-next-line no-console
console.log(`quant-admin ops-gateway listening on ${url} (ops host allowlist enforced)`);

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, async () => {
    await gateway.close();
    process.exit(0);
  });
}
