export const TREE_DEPTH: number;
export const VALUE_BITS: number;
export const ZERO_LEAF: bigint;
export const FIELD_MODULUS: bigint;
export const ARTIFACTS: { wasm: string; zkey: string; vkey: string };

export function poseidonHash(inputs: bigint[]): Promise<bigint>;
export function randomFieldElement(): bigint;
export function noteKeyHash(s: bigint): Promise<bigint>;
export function noteCommitment(k: bigint, v: bigint): Promise<bigint>;
export function noteNullifier(s: bigint): Promise<bigint>;
export function commitmentFromSecret(s: bigint, v: bigint): Promise<bigint>;

export class MerkleTree {
  static create(depth?: number): Promise<MerkleTree>;
  readonly depth: number;
  readonly size: number;
  insert(leaf: bigint): Promise<number>;
  root(): bigint;
  path(leafIndex: number): { pathElements: bigint[]; pathIndices: number[] };
}

export interface SpendSignals {
  root: bigint;
  nf: bigint;
  amountOut: bigint;
  cmChange: bigint;
  extDataHash: bigint;
}
export interface SpendRequest {
  s: bigint;
  v: bigint;
  leafIndex: number;
  tree: MerkleTree;
  amountOut: bigint;
  sChange: bigint;
  extDataHash: bigint;
}
export function buildSpendInput(
  request: SpendRequest,
): Promise<{ witnessInput: Record<string, unknown>; publicSignals: SpendSignals }>;
export function proveSpend(
  request: SpendRequest,
): Promise<{ proof: bigint[]; rawProof: unknown; publicSignals: SpendSignals }>;
export function proveWitnessInput(witnessInput: Record<string, unknown>): Promise<unknown>;
export function toSolidityProof(proof: unknown): bigint[];
export function publicSignalArray(signals: SpendSignals): bigint[];
export function verifySpend(rawProof: unknown, signals: SpendSignals): Promise<boolean>;
export function shutdownProver(): Promise<void>;
