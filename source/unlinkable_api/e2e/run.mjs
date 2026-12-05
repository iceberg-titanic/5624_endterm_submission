// End-to-end run of milestone M1 on a local Anvil chain (spec section 12).
//
// TEST-ONLY: uses the plain minter (whole management key in one process), the
// mock OpenRouter and proving keys from a test trusted setup. Every key is
// generated fresh for the run; nothing secret is read from or written to the
// repository outside e2e/runs/, which is git-ignored.
//
// Covers: happy path, F1 (no mint, member cancels), F2 (no settle, timeout),
// F3 (minter stops between create and attest), withdraw, token conservation,
// and a scan of every captured log for secrets.
//
// Needs on PATH: anvil, forge, cast, cargo. Run: node e2e/run.mjs

// --- TUNABLE PARAMETERS ---
const ANVIL_PORT = 8545;
const MOCK_PORT = 8443;
const MOCK_HOST = `localhost:${MOCK_PORT}`;
const CHAIN_ID = 31337;
/// Must match the defaults of contracts/script/Deploy.s.sol.
const MINT_DEADLINE_SECONDS = 600;
const SESSION_LIFETIME_SECONDS = 86_400;
const SETTLE_DELAY_SECONDS = 600;
const SETTLE_DEADLINE_SECONDS = 7 * 86_400;
/// Added to every time jump so that a deadline is clearly passed.
const WARP_SLACK_SECONDS = 60;
const DEPOSIT_USD = 10;
const USAGE_USD = 0.5;
const WITHDRAW_USD = 3;
const STARTUP_TIMEOUT_MS = 30_000;
const EXIT_AFTER_CREATE_CODE = 3;

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const RUN_DIR = join(ROOT, 'e2e', 'runs', 'latest');
const RPC_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const EXE = process.platform === 'win32' ? '.exe' : '';
const MICRO = 1_000_000n;

/// Every captured output that must stay free of secrets.
const logs = [];
const children = [];

function step(text) {
  console.log(`\n== ${text}`);
}

function run(command, args, { env = {}, cwd = ROOT, expectCode = 0 } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.status !== expectCode) {
    throw new Error(
      `${command} ${args[0] ?? ''} exited with ${result.status}, expected ${expectCode}\n${result.stderr}`,
    );
  }
  return result;
}

function start(name, command, args, env = {}) {
  const entry = { name, text: '' };
  logs.push(entry);
  const child = spawn(command, args, { cwd: RUN_DIR, env: { ...process.env, ...env } });
  child.stdout.on('data', (chunk) => (entry.text += chunk));
  child.stderr.on('data', (chunk) => (entry.text += chunk));
  children.push(child);
  return entry;
}

async function waitFor(what, probe) {
  const deadline = Date.now() + STARTUP_TIMEOUT_MS;
  for (;;) {
    try {
      if (await probe()) return;
    } catch {
      // Not up yet.
    }
    if (Date.now() > deadline) throw new Error(`${what} did not start`);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

async function rpc(method, params = []) {
  const response = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = await response.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

async function warp(seconds) {
  await rpc('evm_increaseTime', [seconds + WARP_SLACK_SECONDS]);
  await rpc('evm_mine');
}

function newKey() {
  return '0x' + randomBytes(32).toString('hex');
}

function addressOf(key) {
  // `cast wallet address` does not read ETH_PRIVATE_KEY. The key is a
  // throwaway generated for this run, so the argument list is acceptable here.
  return run('cast', ['wallet', 'address', '--private-key', key]).stdout.trim();
}

function send(key, to, signature, ...args) {
  run('cast', ['send', '--rpc-url', RPC_URL, '--private-key', key, to, signature, ...args]);
}

function balance(token, holder) {
  const out = run('cast', ['call', '--rpc-url', RPC_URL, token, 'balanceOf(address)(uint256)', holder]);
  return BigInt(out.stdout.trim().split(/\s/)[0]);
}

function micro(usd) {
  return BigInt(Math.round(Number(String(usd).replace(/[^0-9.]/g, '')) * 1e6));
}

/// One request to the mock over verified TLS (the mock's own certificate as root).
function mock(method, path, { bearer, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const request = https.request(
      {
        host: 'localhost',
        port: MOCK_PORT,
        method,
        path,
        ca: readFileSync(join(RUN_DIR, 'mock-cert.pem')),
        headers: {
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
          ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}),
        },
      },
      (response) => {
        let text = '';
        response.on('data', (chunk) => (text += chunk));
        response.on('end', () => resolve({ status: response.statusCode, json: JSON.parse(text) }));
      },
    );
    request.on('error', reject);
    request.end(payload);
  });
}

async function main() {
  rmSync(RUN_DIR, { recursive: true, force: true });
  mkdirSync(RUN_DIR, { recursive: true });

  step('build');
  run('cargo', ['build', '--quiet', '-p', 'mock-openrouter', '-p', 'plain-minter']);
  const binary = (name) => join(ROOT, 'target', 'debug', name + EXE);

  // Fresh keys for this run only.
  const keys = {
    deployer: newKey(),
    relay: newKey(),
    minterSender: newKey(),
    minters: [newKey(), newKey(), newKey()],
  };
  const treasurer = addressOf(newKey());
  const withdrawTo = addressOf(newKey());
  const managementKey = 'sk-or-v1-mgmt-' + randomBytes(24).toString('hex');
  const password = randomBytes(16).toString('hex');
  const apiKeys = [];

  step('start anvil and mock-openrouter');
  start('anvil', 'anvil', ['--port', String(ANVIL_PORT), '--chain-id', String(CHAIN_ID), '--silent']);
  await waitFor('anvil', () => rpc('eth_blockNumber'));
  start(
    'mock-openrouter',
    binary('mock-openrouter'),
    ['--listen', `127.0.0.1:${MOCK_PORT}`, '--cert-out', 'mock-cert.pem', '--cert-name', 'localhost'],
    { MOCK_MANAGEMENT_KEY: managementKey },
  );
  await waitFor('mock-openrouter', async () => (await mock('GET', '/api/v1/key')).status === 401);

  step('deploy');
  for (const key of [keys.deployer, keys.relay, keys.minterSender]) {
    await rpc('anvil_setBalance', [addressOf(key), '0x56BC75E2D63100000']);
  }
  const depositor = addressOf(keys.deployer);
  // Throwaway key of this run; `forge script` takes it only as an argument.
  run('forge', ['script', 'script/Deploy.s.sol', '--rpc-url', RPC_URL, '--broadcast', '--private-key', keys.deployer], {
    cwd: join(ROOT, 'contracts'),
    env: {
      TREASURER: treasurer,
      MINTER_0: addressOf(keys.minters[0]),
      MINTER_1: addressOf(keys.minters[1]),
      MINTER_2: addressOf(keys.minters[2]),
      DEPOSITORS: depositor,
    },
  });
  const deployment = JSON.parse(
    readFileSync(join(ROOT, 'contracts', 'deployments', `${CHAIN_ID}.json`), 'utf8'),
  );
  const { pool, token } = deployment;
  send(keys.deployer, token, 'mint(address,uint256)', depositor, String(100n * MICRO));

  const memberBase = [
    join(ROOT, 'member', 'src', 'cli.ts'),
    '--store', join(RUN_DIR, 'wallet.json'),
    '--no-tor-i-understand',
    '--openrouter-host', MOCK_HOST,
    '--extra-root-ca', join(RUN_DIR, 'mock-cert.pem'),
  ];
  const member = (args, expectCode = 0) => {
    const result = run(process.execPath, [...memberBase, ...args], {
      cwd: RUN_DIR,
      expectCode,
      env: { MEMBER_STORE_PASSWORD: password, RELAY_KEY: keys.relay, DEPOSITOR_KEY: keys.deployer },
    });
    // stdout of `fetch` carries the API key by design; stderr must not.
    logs.push({ name: `member ${args[0]} (stderr)`, text: result.stderr });
    return result.stdout;
  };
  const minter = (extra = [], expectCode = 0) => {
    const result = run(
      binary('plain-minter'),
      ['--once', '--state-file', join(RUN_DIR, 'minter-state.json'),
        '--start-block', String(deployment.deployBlock),
        '--extra-root-ca', join(RUN_DIR, 'mock-cert.pem'), ...extra],
      {
        cwd: RUN_DIR,
        expectCode,
        env: {
          RPC_URL,
          POOL_ADDRESS: pool,
          SENDER_KEY: keys.minterSender,
          MINTER_SIGNING_KEYS: keys.minters.slice(0, 2).join(','),
          OPENROUTER_MANAGEMENT_KEY: managementKey,
          OPENROUTER_HOST: MOCK_HOST,
        },
      },
    );
    logs.push({ name: 'plain-minter', text: result.stdout + result.stderr });
    return result;
  };

  /// Parses `member notes`.
  const walletView = () => {
    const notes = [];
    const sessions = [];
    for (const line of member(['notes']).split('\n')) {
      const parts = line.trim().split(/\s+/);
      if (parts[0] === 'note') {
        notes.push({ index: Number(parts[1]), value: micro(parts[2]), origin: parts[3], status: parts[4] });
      } else if (parts[0] === 'session') {
        sessions.push({ id: parts[1], cap: micro(parts[3]), state: parts.slice(4).join(' ') });
      }
    }
    return { notes, sessions };
  };
  const spendable = () => walletView().notes.filter((note) => note.status === 'spendable');
  const lastSession = () => walletView().sessions.at(-1).id;
  const fetchKey = () => {
    const key = member(['fetch']).split('\n').map((line) => line.trim()).filter((line) => line.startsWith('sk-or-')).at(-1);
    assert.ok(key, 'fetch printed no API key');
    apiKeys.push(key);
    return key;
  };
  const sessionKeys = async (sessionId) => {
    const listed = await mock('GET', '/api/v1/keys', { bearer: managementKey });
    assert.equal(listed.status, 200);
    return listed.json.data.filter((key) => key.name === sessionId.replace(/^0x/, ''));
  };

  step('happy path: deposit, request, mint, fetch, use, settle');
  member(['init', '--rpc-url', RPC_URL, '--pool', pool, '--deploy-block', String(deployment.deployBlock)]);
  member(['deposit', '--amount', String(DEPOSIT_USD)]);
  assert.equal(balance(token, pool), micro(DEPOSIT_USD));
  member(['request', '--cap', '2', '--no-wait']);
  const first = lastSession();
  minter();
  const firstKey = fetchKey();
  const self = await mock('GET', '/api/v1/key', { bearer: firstKey });
  assert.equal(self.status, 200);
  assert.equal(micro(self.json.data.limit), micro(2));
  const firstHash = createHash('sha256').update(firstKey).digest('hex');
  assert.equal((await mock('POST', `/__mock/keys/${firstHash}/usage`, { body: { usage: USAGE_USD } })).status, 200);

  minter(); // Too early: nothing may change.
  assert.equal(balance(token, treasurer), 0n);
  await warp(SESSION_LIFETIME_SECONDS + SETTLE_DELAY_SECONDS);
  minter();
  assert.equal(balance(token, treasurer), micro(USAGE_USD));
  const refund = spendable().find((note) => note.origin === 'refund');
  assert.equal(refund?.value, micro(2 - USAGE_USD), 'refund note is cap minus usage');

  step('F1: request with the refund note, no mint, member cancels');
  member(['request', '--cap', '1', '--note', String(refund.index), '--no-wait']);
  const second = lastSession();
  assert.notEqual(second, first);
  member(['reclaim', '--session', second], 1); // Before the mint deadline.
  await warp(MINT_DEADLINE_SECONDS);
  minter(); // Past the deadline: must not mint.
  assert.equal((await sessionKeys(second)).length, 0);
  member(['reclaim', '--session', second]);
  assert.ok(
    spendable().some((note) => note.origin === 'refund' && note.value === micro(1)),
    'cancel refunds the whole cap',
  );
  minter();

  step('F2: minted, never settled, settle timeout');
  member(['request', '--cap', '2', '--no-wait']);
  const third = lastSession();
  minter();
  fetchKey();
  await warp(SESSION_LIFETIME_SECONDS + SETTLE_DEADLINE_SECONDS);
  const before = balance(token, treasurer);
  member(['reclaim', '--session', third]);
  // Deploy default TREASURER_TAKES_ALL: the cap goes to the treasurer.
  assert.equal(balance(token, treasurer) - before, micro(2));
  minter();

  step('F3: minter stops after create, next run replaces the key');
  member(['request', '--cap', '1', '--no-wait']);
  const fourth = lastSession();
  minter(['--exit-after-create'], EXIT_AFTER_CREATE_CODE);
  const stale = await sessionKeys(fourth);
  assert.equal(stale.length, 1);
  minter();
  const fresh = await sessionKeys(fourth);
  assert.equal(fresh.length, 1, 'exactly one key after recovery');
  assert.notEqual(fresh[0].hash, stale[0].hash, 'the stale key was deleted');
  const fourthKey = fetchKey();
  assert.equal(createHash('sha256').update(fourthKey).digest('hex'), fresh[0].hash);

  step('withdraw and token conservation');
  const note = spendable().find((entry) => entry.value >= micro(WITHDRAW_USD));
  member(['withdraw', '--note', String(note.index), '--to', withdrawTo, '--amount', String(WITHDRAW_USD)]);
  assert.equal(balance(token, withdrawTo), micro(WITHDRAW_USD));
  const total = spendable().reduce((sum, entry) => sum + entry.value, 0n);
  // Pool holds the spendable notes plus the cap of the one open session.
  assert.equal(balance(token, pool), total + micro(1));
  assert.equal(
    balance(token, pool) + balance(token, treasurer) + balance(token, withdrawTo),
    micro(DEPOSIT_USD),
  );

  step('no secrets in logs');
  const secrets = [managementKey, password, ...apiKeys, ...Object.values(keys).flat()];
  for (const entry of logs) {
    for (const secret of secrets) {
      const bare = secret.replace(/^0x/, '');
      assert.ok(!entry.text.includes(bare), `secret found in output of ${entry.name}`);
    }
  }
  writeFileSync(join(RUN_DIR, 'logs.txt'), logs.map((entry) => `--- ${entry.name}\n${entry.text}`).join('\n'));
  console.log('\nE2E PASS');
}

let failed = false;
try {
  await main();
} catch (error) {
  failed = true;
  console.error(`\nE2E FAIL: ${error.stack ?? error}`);
} finally {
  for (const child of children) child.kill();
}
process.exit(failed ? 1 : 0);
