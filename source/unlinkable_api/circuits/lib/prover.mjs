// Groth16 prover and verifier wrappers for the Spend circuit.
// The proving key comes from a TEST-ONLY trusted setup (spec A5, rule R6).
import { readFileSync } from "node:fs";
import * as snarkjs from "snarkjs";
import { ARTIFACTS } from "./params.mjs";
import { commitmentFromSecret, noteNullifier } from "./notes.mjs";

/**
 * Builds the full circuit input for a spend of the note (s, v) at `leafIndex`
 * of `tree`. Returned separately from proving so tests can tamper with it.
 */
export async function buildSpendInput({ s, v, leafIndex, tree, amountOut, sChange, extDataHash }) {
  const { pathElements, pathIndices } = tree.path(leafIndex);
  const publicSignals = {
    root: tree.root(),
    nf: await noteNullifier(s),
    amountOut,
    cmChange: await commitmentFromSecret(sChange, v - amountOut),
    extDataHash,
  };
  return { witnessInput: { s, v, pathElements, pathIndices, sChange, ...publicSignals }, publicSignals };
}

/**
 * Proves a spend. Returns the proof in the flat uint256[8] layout the pool
 * contract takes, the raw snarkjs proof, and the public signals.
 */
export async function proveSpend(request) {
  const { witnessInput, publicSignals } = await buildSpendInput(request);
  const rawProof = await proveWitnessInput(witnessInput);
  return { proof: toSolidityProof(rawProof), rawProof, publicSignals };
}

/** Runs witness generation and Groth16 proving on a raw circuit input. */
export async function proveWitnessInput(witnessInput) {
  const { proof } = await snarkjs.groth16.fullProve(witnessInput, ARTIFACTS.wasm, ARTIFACTS.zkey);
  return proof;
}

/**
 * Flattens a snarkjs proof into [a0, a1, b00, b01, b10, b11, c0, c1].
 * The two limbs of each G2 coordinate are swapped, as the EVM pairing
 * precompile expects.
 */
export function toSolidityProof(proof) {
  return [
    proof.pi_a[0], proof.pi_a[1],
    proof.pi_b[0][1], proof.pi_b[0][0],
    proof.pi_b[1][1], proof.pi_b[1][0],
    proof.pi_c[0], proof.pi_c[1],
  ].map(BigInt);
}

/** Public signals as the ordered array the verifier expects. */
export function publicSignalArray(signals) {
  return [signals.root, signals.nf, signals.amountOut, signals.cmChange, signals.extDataHash];
}

/** Off-chain verification with snarkjs (used by tests). */
export async function verifySpend(rawProof, signals) {
  const vkey = JSON.parse(readFileSync(ARTIFACTS.vkey, "utf8"));
  return snarkjs.groth16.verify(vkey, publicSignalArray(signals).map(String), rawProof);
}

/** snarkjs keeps worker threads alive; call this before a CLI exits. */
export async function shutdownProver() {
  await globalThis.curve_bn128?.terminate();
}
