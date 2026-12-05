// TUNABLE PARAMETERS
const TARGET = "es2020";                 // BigInt needed (viem); every current phone browser has it
const OUT = "../src/iceberg_engine/phone_page.html";   // the one file the app serves (phone_bridge.py)

// Build the phone page: bundle wallet/phone/app.js with its pinned packages (wallet/package-lock.json) and inline
// it into wallet/phone/index.html. Run from wallet/:   node scripts/build-phone.mjs
// The app never runs Node: it serves the built file. tests/test_phone_bridge.py fails while the recorded source
// hash differs from the sources, so a stale page cannot ship.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = join(dirname(fileURLToPath(import.meta.url)), "..");
const lf = (p) => readFileSync(join(here, p), "utf8").replace(/\r\n/g, "\n");
const js = lf("phone/app.js"), html = lf("phone/index.html");
const sourceHash = createHash("sha256").update(js).update(html).digest("hex");

const out = await build({ entryPoints: [join(here, "phone/app.js")], bundle: true, format: "esm", platform: "browser",
                          target: TARGET, minify: true, legalComments: "none", write: false });
const bundle = out.outputFiles[0].text.replace(/<\/script/gi, "<\\/script").replace(/<!--/g, "<\\!--");
if (bundle.includes("__NONCE__")) throw new Error("bundle contains the nonce placeholder");
const page = `<!-- built by wallet/scripts/build-phone.mjs; source-sha256: ${sourceHash} -->\n` + html.replace("/*__BUNDLE__*/", () => bundle);
writeFileSync(join(here, OUT), page, "utf8");
console.log(`phone page: ${page.length} bytes -> ${OUT} (source ${sourceHash.slice(0, 12)})`);
