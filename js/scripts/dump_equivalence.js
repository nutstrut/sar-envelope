import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { extractCore, receiptId, signingInput } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(here, "..", "fixtures");
const receipts = JSON.parse(
  readFileSync(path.join(fixturesDir, "portable-sar-fixtures.json"), "utf8")
);

const out = {};
for (const [name, receipt] of Object.entries(receipts)) {
  const core = extractCore(receipt);
  const id = await receiptId(core);
  const digest = await signingInput(core);
  out[name] = {
    receipt_id: id,
    signing_input_hex: Buffer.from(digest).toString("hex"),
  };
}

console.log(JSON.stringify(out, null, 2));
