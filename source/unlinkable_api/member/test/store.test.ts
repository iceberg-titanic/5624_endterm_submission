import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadWallet, saveWallet, walletExists } from '../src/store.ts';
import type { Wallet } from '../src/store.ts';

const WALLET: Wallet = {
  config: { rpcUrl: 'http://127.0.0.1:8545', pool: '0x' + '11'.repeat(20), deployBlock: 3 },
  notes: [{ secret: '123456789', value: '5000000', origin: 'deposit' }],
  sessions: [],
};

function withDirectory(run: (path: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), 'member-store-'));
  try {
    run(join(directory, 'wallet.json'));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test('wallet survives a save and load', () => {
  withDirectory((path) => {
    assert.equal(walletExists(path), false);
    saveWallet(path, 'correct horse', WALLET);
    assert.equal(walletExists(path), true);
    assert.deepEqual(loadWallet(path, 'correct horse'), WALLET);
  });
});

test('wallet file does not hold the note secret in clear', () => {
  withDirectory((path) => {
    saveWallet(path, 'correct horse', WALLET);
    assert.equal(readFileSync(path, 'utf8').includes(WALLET.notes[0].secret), false);
  });
});

test('wrong password is rejected', () => {
  withDirectory((path) => {
    saveWallet(path, 'correct horse', WALLET);
    assert.throws(() => loadWallet(path, 'wrong horse'));
  });
});
