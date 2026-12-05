// ---------------------------------------------------------------------------
// TUNABLE PARAMETERS
// TREE_DEPTH must match TREE_DEPTH() in src/spend.circom and the treeDepth
// constructor argument of the pool contract. ZERO_LEAF is the value of an
// empty tree leaf and must match ZERO_LEAF in contracts/src/MerkleTree.sol.
// ---------------------------------------------------------------------------
export const TREE_DEPTH = 20;
export const VALUE_BITS = 64;
export const ZERO_LEAF = 0n;

import { fileURLToPath } from "node:url";
import path from "node:path";

// BN254 scalar field modulus (the field the circuit works in).
export const FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const buildDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "build");

// Build outputs of scripts/build.mjs. The zkey comes from a TEST-ONLY setup.
export const ARTIFACTS = {
  wasm: path.join(buildDir, "spend_js", "spend.wasm"),
  zkey: path.join(buildDir, "spend_final.zkey"),
  vkey: path.join(buildDir, "verification_key.json"),
};
