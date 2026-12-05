// Note model of spec section 6.2:
//   k  = Poseidon(s)        note key hash
//   cm = Poseidon(k, v)     note commitment
//   nf = Poseidon(s, 1)     nullifier
import { randomBytes } from "node:crypto";
import { buildPoseidon } from "circomlibjs";
import { FIELD_MODULUS } from "./params.mjs";

let poseidonInstance;

/** Poseidon over BN254 with circomlib parameters. Returns a bigint. */
export async function poseidonHash(inputs) {
  if (!poseidonInstance) poseidonInstance = await buildPoseidon();
  return poseidonInstance.F.toObject(poseidonInstance(inputs));
}

/** Uniform random field element (rejection sampling, no modulo bias). */
export function randomFieldElement() {
  for (;;) {
    const candidate = BigInt("0x" + randomBytes(32).toString("hex")) >> 2n;
    if (candidate < FIELD_MODULUS) return candidate;
  }
}

export const noteKeyHash = (s) => poseidonHash([s]);
export const noteCommitment = (k, v) => poseidonHash([k, v]);
export const noteNullifier = (s) => poseidonHash([s, 1n]);

/** Commitment of the note with secret `s` and value `v`. */
export async function commitmentFromSecret(s, v) {
  return noteCommitment(await noteKeyHash(s), v);
}
