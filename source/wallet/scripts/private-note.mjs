// TUNABLE PARAMETERS
//   NOTE_INFO       - HKDF info string; must equal the private-vault project's lib/vault-lib.mjs
//   CIPHERTEXT_LEN  - 136 bytes = 32 one-time key + 24 nonce + 64 data + 16 tag (PrivateVault.CIPHERTEXT_LENGTH)
//
// Private-vault note builder, ported unchanged from the pv branch (signer/privateNote.ts).
// HOLDS NO KEYS: it only needs the recipient's PUBLIC pv1 address. The Python session signer
// (src/policy_wallet/note.py) runs it as a subprocess so notes stay byte-for-byte compatible with
// the private-vault project's scan/withdraw tools.
//
//   node scripts/private-note.mjs build <pv1 address> <amount wei>   -> {"commitment": "<dec>", "ciphertext": "0x.."}
//   node scripts/private-note.mjs test-keys                          -> recipient keys + pv1 (TESTS ONLY)
//   node scripts/private-note.mjs decrypt <encPrivHex> <ciphertext>  -> {"amount","blinding"} or null (TESTS ONLY)
import { randomBytes } from "node:crypto";
import { poseidon1, poseidon3 } from "poseidon-lite";
import { x25519 } from "@noble/curves/ed25519";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

const NOTE_INFO = "private-vault-note-v1";
const CIPHERTEXT_LEN = 136;

const toBig = (b) => BigInt("0x" + Buffer.from(b).toString("hex"));
const toBytes32 = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
const INFO = new TextEncoder().encode(NOTE_INFO);
const randomField = () => toBig(randomBytes(31)); // 31 bytes is always below the BN254 field

function parseVaultAddress(addr) {
  if (!/^pv1[0-9a-f]{128}$/.test(addr)) throw new Error("not a valid pv1 vault address");
  return { ownerHash: BigInt("0x" + addr.slice(3, 67)), encPub: Buffer.from(addr.slice(67), "hex") };
}

function encryptNote(encPub, amount, blinding) {
  const ephPriv = x25519.utils.randomPrivateKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const key = hkdf(sha256, x25519.getSharedSecret(ephPriv, encPub), ephPub, INFO, 32);
  const nonce = randomBytes(24);
  const ct = xchacha20poly1305(key, nonce).encrypt(Buffer.concat([toBytes32(amount), toBytes32(blinding)]));
  return Buffer.concat([Buffer.from(ephPub), nonce, Buffer.from(ct)]);
}

function buildNote(vaultAddress, amount) {
  const { ownerHash, encPub } = parseVaultAddress(vaultAddress);
  const blinding = randomField();
  const ciphertext = encryptNote(encPub, amount, blinding);
  if (ciphertext.length !== CIPHERTEXT_LEN) throw new Error("bad ciphertext length");
  return { commitment: poseidon3([ownerHash, amount, blinding]).toString(), ciphertext: "0x" + ciphertext.toString("hex") };
}

function testKeys() {
  const sk = randomField();
  const encPriv = x25519.utils.randomPrivateKey();
  const ownerHash = poseidon1([sk]);
  const encPub = Buffer.from(x25519.getPublicKey(encPriv)).toString("hex");
  return { sk: sk.toString(), encPriv: Buffer.from(encPriv).toString("hex"), ownerHash: ownerHash.toString(),
    encPub, pv1: "pv1" + ownerHash.toString(16).padStart(64, "0") + encPub };
}

function tryDecrypt(encPrivHex, ciphertextHex) {
  try {
    const b = Buffer.from(ciphertextHex.replace(/^0x/, ""), "hex");
    if (b.length !== CIPHERTEXT_LEN) return null;
    const ephPub = b.subarray(0, 32);
    const key = hkdf(sha256, x25519.getSharedSecret(Buffer.from(encPrivHex, "hex"), ephPub), ephPub, INFO, 32);
    const pt = xchacha20poly1305(key, b.subarray(32, 56)).decrypt(b.subarray(56));
    return { amount: toBig(pt.subarray(0, 32)).toString(), blinding: toBig(pt.subarray(32, 64)).toString() };
  } catch { return null; }
}

const [cmd, a, b] = process.argv.slice(2);
try {
  let out;
  if (cmd === "build") {
    if (!/^[0-9]{1,30}$/.test(b ?? "")) throw new Error("amount must be a decimal wei string");
    out = buildNote(a, BigInt(b));
  } else if (cmd === "test-keys") out = testKeys();
  else if (cmd === "decrypt") out = tryDecrypt(a, b);
  else throw new Error("usage: build <pv1> <wei> | test-keys | decrypt <encPriv> <ciphertext>");
  process.stdout.write(JSON.stringify(out));
} catch (e) {
  process.stderr.write(String(e.message ?? e));
  process.exit(1);
}
