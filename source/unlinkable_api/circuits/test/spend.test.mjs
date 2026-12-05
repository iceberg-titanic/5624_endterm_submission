// Spend circuit tests (spec section 6.4). Requires `npm run build` first.
// The reused-nullifier case is a contract rule and is tested in contracts/.
//
// ---------------------------------------------------------------------------
// TUNABLE PARAMETERS
// ---------------------------------------------------------------------------
const NOTE_VALUE = 5_000_000n; // 5 USD in micro-USD
const AMOUNT_OUT = 2_000_000n;
const EXT_DATA_HASH = 123456789n;
const DECOY_LEAVES = 3; // other deposits inserted around the spent note

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import {
  MerkleTree,
  VALUE_BITS,
  buildSpendInput,
  commitmentFromSecret,
  proveSpend,
  proveWitnessInput,
  randomFieldElement,
  shutdownProver,
  verifySpend,
} from "../lib/index.mjs";

let tree;
let request;

before(async () => {
  tree = await MerkleTree.create();
  const s = randomFieldElement();
  for (let i = 0; i < DECOY_LEAVES; i++) await tree.insert(randomFieldElement());
  const leafIndex = await tree.insert(await commitmentFromSecret(s, NOTE_VALUE));
  await tree.insert(randomFieldElement());
  request = {
    s,
    v: NOTE_VALUE,
    leafIndex,
    tree,
    amountOut: AMOUNT_OUT,
    sChange: randomFieldElement(),
    extDataHash: EXT_DATA_HASH,
  };
});

after(shutdownProver);

/** Proving must fail because the witness violates a constraint. */
async function assertUnprovable(mutate) {
  const { witnessInput } = await buildSpendInput(request);
  mutate(witnessInput);
  await assert.rejects(proveWitnessInput(witnessInput));
}

test("valid spend proves and verifies", async () => {
  const { rawProof, publicSignals } = await proveSpend(request);
  assert.equal(await verifySpend(rawProof, publicSignals), true);
});

test("spending the whole note (zero change) verifies", async () => {
  const { rawProof, publicSignals } = await proveSpend({ ...request, amountOut: NOTE_VALUE });
  assert.equal(await verifySpend(rawProof, publicSignals), true);
});

test("proof does not verify under a different extDataHash", async () => {
  const { rawProof, publicSignals } = await proveSpend(request);
  const tampered = { ...publicSignals, extDataHash: EXT_DATA_HASH + 1n };
  assert.equal(await verifySpend(rawProof, tampered), false);
});

test("proof does not verify under a different amountOut", async () => {
  const { rawProof, publicSignals } = await proveSpend(request);
  const tampered = { ...publicSignals, amountOut: AMOUNT_OUT + 1n };
  assert.equal(await verifySpend(rawProof, tampered), false);
});

test("wrong root is unprovable", () =>
  assertUnprovable((input) => {
    input.root += 1n;
  }));

test("amountOut greater than v is unprovable", async () => {
  // The honest builder computes cmChange over v - amountOut, which would be
  // negative here, so build a consistent input first and then raise amountOut.
  await assertUnprovable((input) => {
    input.amountOut = NOTE_VALUE + 1n;
  });
});

test("tampered cmChange is unprovable", () =>
  assertUnprovable((input) => {
    input.cmChange += 1n;
  }));

test("wrong nullifier is unprovable", () =>
  assertUnprovable((input) => {
    input.nf += 1n;
  }));

test("note value above the range bound is unprovable", async () => {
  // A note worth 2^VALUE_BITS is in the tree, but the range check rejects it.
  const s = randomFieldElement();
  const v = 1n << BigInt(VALUE_BITS);
  const leafIndex = await tree.insert(await commitmentFromSecret(s, v));
  const { witnessInput } = await buildSpendInput({ ...request, s, v, leafIndex });
  await assert.rejects(proveWitnessInput(witnessInput));
});
