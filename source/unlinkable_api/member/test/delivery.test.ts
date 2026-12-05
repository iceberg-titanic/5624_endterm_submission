import assert from 'node:assert/strict';
import { test } from 'node:test';
import sodium from 'libsodium-wrappers';
import { combineShares, newDeliveryKeypair, openShare } from '../src/delivery.ts';

const SESSION = new Uint8Array(32).fill(7);

/// What a minter does: seal version || minterIndex || sessionId || share.
async function seal(
  publicKey: Uint8Array,
  minterIndex: number,
  sessionId: Uint8Array,
  share: Uint8Array,
  version = 1,
): Promise<Uint8Array> {
  await sodium.ready;
  return sodium.crypto_box_seal(
    Uint8Array.from([version, minterIndex, ...sessionId, ...share]),
    publicKey,
  );
}

test('two sealed shares combine to the response', async () => {
  const keypair = await newDeliveryKeypair();
  const response = Buffer.from('HTTP/1.1 201 Created\r\n\r\n');
  const pad = Uint8Array.from(response, (_, index) => (index * 37 + 11) & 0xff);
  const masked = combineShares(response, pad);

  const first = await openShare(await seal(keypair.publicKey, 0, SESSION, pad), keypair, SESSION);
  const second = await openShare(await seal(keypair.publicKey, 1, SESSION, masked), keypair, SESSION);
  assert.equal(first?.minterIndex, 0);
  assert.equal(second?.minterIndex, 1);
  assert.deepEqual(Buffer.from(combineShares(first!.share, second!.share)), response);
});

test('a share for another key, session or version is ignored', async () => {
  const keypair = await newDeliveryKeypair();
  const other = await newDeliveryKeypair();
  const share = Uint8Array.from([1, 2, 3]);
  const sealed = await seal(keypair.publicKey, 0, SESSION, share);

  assert.equal(await openShare(sealed, other, SESSION), null);
  assert.equal(await openShare(sealed, keypair, new Uint8Array(32).fill(8)), null);
  assert.equal(
    await openShare(await seal(keypair.publicKey, 0, SESSION, share, 2), keypair, SESSION),
    null,
  );
  assert.equal(await openShare(Uint8Array.from([1, 2, 3]), keypair, SESSION), null);
});

test('fresh keypairs differ', async () => {
  const a = await newDeliveryKeypair();
  const b = await newDeliveryKeypair();
  assert.notDeepEqual(a.publicKey, b.publicKey);
});

test('shares of different length are rejected', () => {
  assert.throws(() => combineShares(new Uint8Array(2), new Uint8Array(3)));
});
