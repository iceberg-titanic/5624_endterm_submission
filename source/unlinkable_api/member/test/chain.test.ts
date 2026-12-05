// The equality of these hashes with the contract's is checked by the e2e run:
// a proof bound to a different extDataHash reverts with InvalidProof.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FIELD_MODULUS } from '@iceberg/circuits';
import { revertName, sessionExtDataHash, torAgent, withdrawExtDataHash, POOL_INTERFACE } from '../src/chain.ts';

const POOL = '0x' + '11'.repeat(20);
const OTHER = '0x' + '22'.repeat(20);
const DELIVERY_KEY = '0x' + '33'.repeat(32);

test('session extDataHash is a field element bound to every input', () => {
  const base = sessionExtDataHash(5n, DELIVERY_KEY, 31337n, POOL);
  assert.ok(base < FIELD_MODULUS);
  assert.equal(base, sessionExtDataHash(5n, DELIVERY_KEY, 31337n, POOL));
  const variants = [
    sessionExtDataHash(6n, DELIVERY_KEY, 31337n, POOL),
    sessionExtDataHash(5n, '0x' + '34'.repeat(32), 31337n, POOL),
    sessionExtDataHash(5n, DELIVERY_KEY, 1n, POOL),
    sessionExtDataHash(5n, DELIVERY_KEY, 31337n, OTHER),
  ];
  assert.equal(new Set([base, ...variants]).size, 5);
});

test('withdraw extDataHash is a field element bound to every input', () => {
  const base = withdrawExtDataHash(OTHER, 31337n, POOL);
  assert.ok(base < FIELD_MODULUS);
  const variants = [
    withdrawExtDataHash(POOL, 31337n, POOL),
    withdrawExtDataHash(OTHER, 1n, POOL),
    withdrawExtDataHash(OTHER, 31337n, OTHER),
  ];
  assert.equal(new Set([base, ...variants]).size, 4);
});

test('revertName names pool errors only for reverts', () => {
  const revert = Object.assign(new Error('execution reverted'), {
    code: 'CALL_EXCEPTION',
    data: POOL_INTERFACE.encodeErrorResult('UnknownRoot'),
  });
  assert.equal(revertName(revert), 'UnknownRoot');
  assert.equal(revertName(Object.assign(new Error('x'), { code: 'CALL_EXCEPTION', data: '0x1234' })), 'revert');
  assert.equal(revertName(new Error('socket hang up')), null);
});

test('Tor agents of different purposes or scopes get different SOCKS credentials (separate circuits)', () => {
  const proxy = 'socks5h://127.0.0.1:9050';
  const creds = (agent: ReturnType<typeof torAgent>) => `${agent.proxy.userId}:${agent.proxy.password}`;
  const rpc = torAgent(proxy, 'rpc', '', 'run1', 1_000);
  const api = torAgent(proxy, 'api', '', 'run1', 1_000);
  const apiA = torAgent(proxy, 'api', '0xaa', 'run1', 1_000);
  const apiB = torAgent(proxy, 'api', '0xbb', 'run1', 1_000);
  const rpcOtherRun = torAgent(proxy, 'rpc', '', 'run2', 1_000);
  assert.notEqual(rpc.proxy.userId, api.proxy.userId);
  assert.equal(new Set([rpc, api, apiA, apiB, rpcOtherRun].map(creds)).size, 5);
  assert.equal(creds(torAgent(proxy, 'api', '0xaa', 'run1', 1_000)), creds(apiA));
  assert.equal(rpc.proxy.host, '127.0.0.1');
  assert.equal(rpc.proxy.port, 9050);
});
