// View of the pool rebuilt from its events on every run: the Merkle tree, the
// spent nullifiers, how each session closed, and the delivery ciphertexts.
// Note status is derived from this view, never from a per-note RPC query,
// which would tell the RPC node which notes belong to one member.

import { Contract, getBytes } from 'ethers';
import type { JsonRpcProvider } from 'ethers';
import { MerkleTree, commitmentFromSecret, noteNullifier } from '@iceberg/circuits';
import { NO_LEAF, POOL_ABI, scanLogs } from './chain.ts';
import type { PoolLog } from './chain.ts';
import type { Config, Note, Wallet } from './store.ts';

export type Closure =
  /// `usage` is the attested spend; `sessionFee` (minter + treasurer fee) also left the cap.
  | { kind: 'settled'; usage: bigint; sessionFee: bigint }
  | { kind: 'refunded' }
  | { kind: 'forfeited' };

export interface ChainView {
  /// Block the view is complete up to.
  head: number;
  tree: MerkleTree;
  /// Leaf index by commitment.
  leafIndex: Map<bigint, number>;
  spentNullifiers: Set<bigint>;
  /// By session id (lower-case hex).
  closures: Map<string, Closure>;
  deliveries: Map<string, Uint8Array[]>;
  /// Micro-USD of every cap paid as fees at settle (minters + treasurer); a key may spend cap - sessionFee.
  sessionFee: bigint;
}

export type NoteStatus = 'pending' | 'spendable' | 'spent';

export interface NoteState {
  status: NoteStatus;
  /// Null while the commitment is not in the tree.
  leafIndex: number | null;
  nullifier: bigint;
}

/// Delivery ciphertexts by session id (lower-case hex).
export function collectDeliveries(logs: PoolLog[]): Map<string, Uint8Array[]> {
  const deliveries = new Map<string, Uint8Array[]>();
  for (const log of logs) {
    if (log.name !== 'Delivery') continue;
    const sessionId = (log.args.sessionId as string).toLowerCase();
    const list = deliveries.get(sessionId) ?? [];
    list.push(getBytes(log.args.ciphertext));
    deliveries.set(sessionId, list);
  }
  return deliveries;
}

export async function syncChain(provider: JsonRpcProvider, config: Config): Promise<ChainView> {
  const head = await provider.getBlockNumber();
  const logs = await scanLogs(provider, config.pool, config.deployBlock, head);
  // Fixed at deploy; read on every sync (one public call that says nothing about this member).
  const sessionFee: bigint = await new Contract(config.pool, POOL_ABI, provider).sessionFee();
  const tree = await MerkleTree.create();
  const leafIndex = new Map<bigint, number>();
  const spentNullifiers = new Set<bigint>();
  const closures = new Map<string, Closure>();

  for (const { name, args } of logs) {
    switch (name) {
      case 'LeafInserted': {
        const index = await tree.insert(args.commitment);
        if (BigInt(index) !== args.leafIndex) {
          throw new Error(`leaf events out of order at index ${args.leafIndex}; check --deploy-block`);
        }
        leafIndex.set(args.commitment, index);
        break;
      }
      case 'SessionRequested':
        spentNullifiers.add(BigInt(args.sessionId));
        break;
      case 'Withdrawn':
        spentNullifiers.add(args.nullifier);
        break;
      case 'Settled':
        closures.set(args.sessionId.toLowerCase(), { kind: 'settled', usage: args.usage, sessionFee });
        break;
      case 'Cancelled':
        closures.set(args.sessionId.toLowerCase(), { kind: 'refunded' });
        break;
      case 'SettleTimedOut':
        closures.set(args.sessionId.toLowerCase(), {
          kind: args.refundLeafIndex === NO_LEAF ? 'forfeited' : 'refunded',
        });
        break;
    }
  }
  return { head, tree, leafIndex, spentNullifiers, closures, deliveries: collectDeliveries(logs), sessionFee };
}

/// Value of the refund note the contract inserted when the session closed.
export function refundValue(cap: bigint, closure: Closure): bigint {
  switch (closure.kind) {
    case 'settled': {
      // Mirrors IcebergPool.settle: refund = (cap - sessionFee) - min(usage, cap - sessionFee).
      const budget = cap - closure.sessionFee;
      return budget - (closure.usage < budget ? closure.usage : budget);
    }
    case 'refunded':
      return cap;
    case 'forfeited':
      return 0n;
  }
}

/// Marks sessions closed and adds their refund notes. Returns true when the
/// wallet changed.
export function applyClosures(wallet: Wallet, closures: Map<string, Closure>): boolean {
  let changed = false;
  for (const session of wallet.sessions) {
    const closure = closures.get(session.sessionId.toLowerCase());
    if (session.closed || !closure) continue;
    const value = refundValue(BigInt(session.cap), closure);
    if (value > 0n) {
      wallet.notes.push({ secret: session.refundSecret, value: value.toString(), origin: 'refund' });
    }
    session.closed = true;
    changed = true;
  }
  return changed;
}

export async function noteStates(notes: Note[], view: ChainView): Promise<NoteState[]> {
  const states: NoteState[] = [];
  for (const note of notes) {
    const secret = BigInt(note.secret);
    const leafIndex = view.leafIndex.get(await commitmentFromSecret(secret, BigInt(note.value))) ?? null;
    const nullifier = await noteNullifier(secret);
    const status =
      leafIndex === null ? 'pending' : view.spentNullifiers.has(nullifier) ? 'spent' : 'spendable';
    states.push({ status, leafIndex, nullifier });
  }
  return states;
}
