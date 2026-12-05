// TUNABLE PARAMETERS
//   WASM, ZKEY - the private-vault project's withdraw circuit and proving key (wallet/vault/). They must match the
//                verifier of the deployed vault (wallet/vault/deployment.json); a wrong pair makes proofs that fail.
//
// Receiver side of the private vault: find the notes addressed to this wallet and build withdraw proofs.
// Reads ONE JSON object on stdin and writes one on stdout. It makes NO network call: python fetches the vault's
// events and passes them in. The secrets (sk, enc) arrive on stdin, never in the command line.
//
//   in:  { sk: "<decimal>", enc: "<64 hex>", deposits: [{commitment, leafIndex, ciphertext}], spent: ["<nullifier>"],
//          prove: bool, recipient: "0x..", max: int }
//   out: { pv1, notes: [{amount, leafIndex, spent}], proofs: [{leafIndex, a, b, c, root, nullifier}] }
//
// Note format, tree and proof inputs mirror the private-vault project's lib/vault-lib.mjs and lib/prover.mjs.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { poseidon1, poseidon2, poseidon3 } from "poseidon-lite";
import { x25519 } from "@noble/curves/ed25519";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

const HERE = dirname(fileURLToPath(import.meta.url));
const WASM = join(HERE, "..", "vault", "withdraw.wasm");
const ZKEY = join(HERE, "..", "vault", "withdraw_final.zkey");
const LEVELS = 20;
const INFO = new TextEncoder().encode("private-vault-note-v1");
const toBig = (b) => BigInt("0x" + Buffer.from(b).toString("hex"));

function tryDecrypt(encPriv, ciphertext) {
  try {
    const b = Buffer.from(ciphertext.replace(/^0x/, ""), "hex");
    if (b.length !== 136) return null;
    const ephPub = b.subarray(0, 32);
    const key = hkdf(sha256, x25519.getSharedSecret(encPriv, ephPub), ephPub, INFO, 32);
    const pt = xchacha20poly1305(key, b.subarray(32, 56)).decrypt(b.subarray(56));
    return { amount: toBig(pt.subarray(0, 32)), blinding: toBig(pt.subarray(32, 64)) };
  } catch { return null; }
}

class Tree {
  constructor(leaves) {
    this.zeros = [0n];
    for (let i = 1; i <= LEVELS; i++) this.zeros.push(poseidon2([this.zeros[i - 1], this.zeros[i - 1]]));
    this.layers = [leaves];
    for (let l = 0; l < LEVELS; l++) {
      const cur = this.layers[l], next = [];
      for (let i = 0; i < cur.length; i += 2) next.push(poseidon2([cur[i], i + 1 < cur.length ? cur[i + 1] : this.zeros[l]]));
      this.layers.push(next);
    }
  }
  path(index) {
    const pathElements = [], pathIndices = [];
    let idx = index;
    for (let l = 0; l < LEVELS; l++) {
      const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
      pathElements.push(sib < this.layers[l].length ? this.layers[l][sib] : this.zeros[l]);
      pathIndices.push(idx % 2);
      idx = Math.floor(idx / 2);
    }
    return { pathElements, pathIndices, root: this.layers[LEVELS][0] ?? this.zeros[LEVELS] };
  }
}

const input = JSON.parse(readFileSync(0, "utf8"));
const sk = BigInt(input.sk);
const encPriv = Buffer.from(input.enc, "hex");
const ownerHash = poseidon1([sk]);
const pv1 = "pv1" + ownerHash.toString(16).padStart(64, "0") + Buffer.from(x25519.getPublicKey(encPriv)).toString("hex");
const spent = new Set((input.spent ?? []).map(BigInt));
const deposits = (input.deposits ?? []).map((d) => ({ commitment: BigInt(d.commitment), leafIndex: Number(d.leafIndex), ciphertext: d.ciphertext }))
  .sort((a, b) => a.leafIndex - b.leafIndex);

const mine = [];
for (const d of deposits) {
  const n = tryDecrypt(encPriv, d.ciphertext);
  if (!n) continue;
  if (poseidon3([ownerHash, n.amount, n.blinding]) !== d.commitment) continue;   // the ciphertext lies: ignore it
  const nullifier = poseidon2([sk, d.commitment]);
  mine.push({ ...n, commitment: d.commitment, leafIndex: d.leafIndex, nullifier, spent: spent.has(nullifier) });
}
const out = { pv1, notes: mine.map((n) => ({ amount: n.amount.toString(), leafIndex: n.leafIndex, spent: n.spent })), proofs: [] };

if (input.prove) {
  const { default: snarkjs } = await import("snarkjs").then((m) => ({ default: m.default ?? m }));
  const tree = new Tree(deposits.map((d) => d.commitment));
  for (const n of mine.filter((x) => !x.spent).slice(0, Number(input.max ?? 1))) {
    const { pathElements, pathIndices, root } = tree.path(n.leafIndex);
    const { proof } = await snarkjs.groth16.fullProve({
      root: root.toString(), nullifier: n.nullifier.toString(), recipient: BigInt(input.recipient).toString(), amount: n.amount.toString(),
      sk: sk.toString(), blinding: n.blinding.toString(), pathElements: pathElements.map(String), pathIndices: pathIndices.map(String),
    }, WASM, ZKEY);
    out.proofs.push({   // Solidity wants the b coordinates swapped inside each pair
      leafIndex: n.leafIndex, root: root.toString(), nullifier: n.nullifier.toString(),
      a: [proof.pi_a[0], proof.pi_a[1]],
      b: [[proof.pi_b[0][1], proof.pi_b[0][0]], [proof.pi_b[1][1], proof.pi_b[1][0]]],
      c: [proof.pi_c[0], proof.pi_c[1]],
    });
  }
}
process.stdout.write(JSON.stringify(out));
process.exit(0);   // snarkjs leaves worker threads running
