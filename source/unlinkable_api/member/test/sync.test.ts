import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MerkleTree, commitmentFromSecret, noteNullifier } from '@iceberg/circuits';
import { applyClosures, noteStates, refundValue } from '../src/sync.ts';
import type { ChainView, Closure } from '../src/sync.ts';
import type { SessionRecord, Wallet } from '../src/store.ts';

const ID_A = '0x' + 'aa'.repeat(32);
const ID_B = '0x' + 'bb'.repeat(32);
const ID_C = '0x' + 'cc'.repeat(32);

function session(sessionId: string, cap: string, refundSecret: string): SessionRecord {
  return {
    sessionId,
    cap,
    refundSecret,
    deliverySecretKey: '0x00',
    deliveryPublicKey: '0x00',
    requestBlock: 1,
    apiKey: null,
    closed: false,
  };
}

test('refund value per closure', () => {
  assert.equal(refundValue(100n, { kind: 'settled', usage: 30n, sessionFee: 0n }), 70n);
  assert.equal(refundValue(100n, { kind: 'settled', usage: 100n, sessionFee: 0n }), 0n);
  assert.equal(refundValue(100n, { kind: 'settled', usage: 250n, sessionFee: 0n }), 0n);
  // The minters' fee also leaves the cap.
  assert.equal(refundValue(100n, { kind: 'settled', usage: 30n, sessionFee: 20n }), 50n);
  assert.equal(refundValue(100n, { kind: 'settled', usage: 80n, sessionFee: 20n }), 0n);
  assert.equal(refundValue(100n, { kind: 'refunded' }), 100n);
  assert.equal(refundValue(100n, { kind: 'forfeited' }), 0n);
});

test('closures add refund notes once', () => {
  const wallet: Wallet = {
    config: { rpcUrl: '', pool: '', deployBlock: 0 },
    notes: [],
    sessions: [session(ID_A, '100', '11'), session(ID_B, '100', '22'), session(ID_C, '100', '33')],
  };
  const closures = new Map<string, Closure>([
    [ID_A, { kind: 'settled', usage: 40n, sessionFee: 0n }],
    [ID_B, { kind: 'forfeited' }],
  ]);

  assert.equal(applyClosures(wallet, closures), true);
  assert.deepEqual(wallet.notes, [{ secret: '11', value: '60', origin: 'refund' }]);
  assert.deepEqual(
    wallet.sessions.map((entry) => entry.closed),
    [true, true, false],
  );
  assert.equal(applyClosures(wallet, closures), false);
  assert.equal(wallet.notes.length, 1);
});

test('note status follows the tree and the spent set', async () => {
  const tree = await MerkleTree.create();
  const leafIndex = new Map<bigint, number>();
  for (const [secret, value] of [
    [5n, 10n],
    [6n, 20n],
  ]) {
    const commitment = await commitmentFromSecret(secret, value);
    leafIndex.set(commitment, await tree.insert(commitment));
  }
  const view: ChainView = {
    sessionFee: 0n,
    head: 1,
    tree,
    leafIndex,
    spentNullifiers: new Set([await noteNullifier(6n)]),
    closures: new Map(),
    deliveries: new Map(),
  };
  const states = await noteStates(
    [
      { secret: '5', value: '10', origin: 'deposit' },
      { secret: '6', value: '20', origin: 'deposit' },
      { secret: '7', value: '30', origin: 'change' },
      // Right secret, wrong value: not the inserted commitment.
      { secret: '5', value: '11', origin: 'deposit' },
    ],
    view,
  );
  assert.deepEqual(
    states.map((state) => [state.status, state.leafIndex]),
    [
      ['spendable', 0],
      ['spent', 1],
      ['pending', null],
      ['pending', null],
    ],
  );
});
