// End-to-end run of milestone M5 on a local Anvil chain (spec section 11 M5 & section 12).
//
// Uses TWO SEPARATE REAL `minter` OS PROCESSES talking over the mutually authenticated,
// ephemeral-ECDH encrypted minter-to-minter TCP channel, plus `dealer split` offline
// 2-of-3 secret sharing. Neither minter process ever holds the whole management key,
// the whole TLS key, or any minted API key.
//
// Covers: happy path (pair 0+1), F1 + pair failover (pair 1+2 without minter 0),
// F2 + pair (pair 0+2), F3 (minter stops after create, next run deletes stale key & replaces),
// section 10.2 monitoring audit, withdraw, token conservation, and strict log/disk secret scan.
//
// Needs on PATH: anvil, forge, cast, cargo. Run: node e2e/run_mpc.mjs
//
// --demo: only the user flow (deposit, request, 2PC mint, fetch, one prompt, settle), for the
// iceberg UI's "cloud key" page. The prompt is read from stdin. Each stage prints one line
// `@@{"step":..,"state":"start"|"done"|"fail"|"info"|"reply","detail":..}` on stdout.

// --- TUNABLE PARAMETERS ---
const ANVIL_PORT = 8545;
const MOCK_PORT = 8443;
const MOCK_HOST = `localhost:${MOCK_PORT}`;
const MINTER_PORTS = [9100, 9101, 9102];
const CHAIN_ID = 31337;
/// Must match the defaults of contracts/script/Deploy.s.sol.
const MINT_DEADLINE_SECONDS = 600;
const SESSION_LIFETIME_SECONDS = 86_400;
const SETTLE_DELAY_SECONDS = 600;
const SETTLE_DEADLINE_SECONDS = 7 * 86_400;
const WARP_SLACK_SECONDS = 60;
const DEPOSIT_USD = 10;
const USAGE_USD = 0.5;
const WITHDRAW_USD = 3;
const STARTUP_TIMEOUT_MS = 30_000;
const EXIT_AFTER_CREATE_CODE = 3;
/// --demo: cap of the requested key (USD) and the prompt used when stdin is empty.
const DEMO_CAP_USD = 2;
const DEMO_DEFAULT_PROMPT = 'Say hello from an unlinkable API key.';
/// Prefix of a progress line for the UI.
const PROGRESS_PREFIX = '@@';

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const RUN_DIR = join(ROOT, 'e2e', 'runs', 'mpc');
const RPC_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const EXE = process.platform === 'win32' ? '.exe' : '';
const MICRO = 1_000_000n;
const TARGET_DIR = process.env.CARGO_TARGET_DIR || join(ROOT, 'target');

const DEMO = process.argv.includes('--demo');

const logs = [];
let currentStage = null;

/// Progress line for the UI (--demo). Never carries a secret: keys are shown only as a short label.
function emit(stage, state, detail = '') {
  if (!DEMO) return;
  console.log(PROGRESS_PREFIX + JSON.stringify({ step: stage, state, detail }));
}

function stage(id, detail = '') {
  if (currentStage) emit(currentStage, 'done');
  currentStage = id;
  emit(id, 'start', detail);
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8').trim();
}
const daemons = [];

function step(text) {
  console.log(`\n== ${text}`);
}

function run(command, args, { env = {}, cwd = ROOT, expectCode = 0, input = undefined } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    env: { ...process.env, ...env },
    input,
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

function startDaemon(name, command, args, env = {}) {
  const entry = { name, text: '' };
  logs.push(entry);
  const child = spawn(command, args, { cwd: RUN_DIR, env: { ...process.env, ...env } });
  child.stdout.on('data', (chunk) => (entry.text += chunk));
  child.stderr.on('data', (chunk) => (entry.text += chunk));
  daemons.push(child);
  return entry;
}

function spawnTracked(name, command, args, env = {}) {
  const entry = { name, text: '' };
  logs.push(entry);
  const child = spawn(command, args, { cwd: RUN_DIR, env: { ...process.env, ...env } });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => {
    stdout += chunk;
    entry.text += chunk;
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
    entry.text += chunk;
  });
  const done = new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
  return { child, done };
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
  const demoPrompt = DEMO ? (await readStdin()) || DEMO_DEFAULT_PROMPT : '';
  rmSync(RUN_DIR, { recursive: true, force: true });
  mkdirSync(RUN_DIR, { recursive: true });

  const binary = (name) => join(TARGET_DIR, 'debug', name + EXE);
  if (!process.env.SKIP_CARGO_BUILD) {
    stage('build', 'cargo build: mock-openrouter, dealer, minter');
    step('build');
    run('cargo', [
      'build',
      '--offline',
      '--frozen',
      '--target-dir',
      TARGET_DIR,
      '-p',
      'mock-openrouter',
      '-p',
      'dealer',
      '-p',
      'minter',
    ]);
  }

  const keys = {
    deployer: newKey(),
    relay: newKey(),
    minterSender: newKey(),
  };
  const minterPasswords = [
    randomBytes(16).toString('hex'),
    randomBytes(16).toString('hex'),
    randomBytes(16).toString('hex'),
  ];
  const treasurer = addressOf(newKey());
  const withdrawTo = addressOf(newKey());
  const managementKey = 'sk-or-v1-mgmt-mpc-' + randomBytes(24).toString('hex');
  const memberPassword = randomBytes(16).toString('hex');
  const apiKeys = [];

  stage('setup', '3 minter keystores, 2-of-3 split of the management key');
  step('init 3 real minter keystores');
  const publics = [];
  for (let i = 0; i < 3; i++) {
    const pubPath = join(RUN_DIR, `public-${i}.json`);
    const res = run(
      binary('minter'),
      ['init', '--index', String(i), '--store', join(RUN_DIR, `store-${i}.json`), '--out-publics', pubPath],
      { cwd: RUN_DIR, env: { MINTER_STORE_PASSWORD: minterPasswords[i] } },
    );
    logs.push({ name: `minter-${i} init`, text: res.stdout + res.stderr });
    const parsed = JSON.parse(readFileSync(pubPath, 'utf8'));
    assert.equal(parsed.index, i);
    publics.push({
      index: i,
      eth_address: parsed.eth_address,
      x25519_public_key: parsed.x25519_public_key,
      addr: `127.0.0.1:${MINTER_PORTS[i]}`,
    });
  }
  const peersPath = join(RUN_DIR, 'peers.json');
  writeFileSync(peersPath, JSON.stringify(publics, null, 2));

  step('dealer offline 2-of-3 split and import-shares');
  const bundlesDir = join(RUN_DIR, 'bundles');
  const dealerRes = run(
    binary('dealer'),
    [
      'split',
      '--pk0', publics[0].x25519_public_key,
      '--pk1', publics[1].x25519_public_key,
      '--pk2', publics[2].x25519_public_key,
      '--out-dir', bundlesDir,
    ],
    { cwd: RUN_DIR, input: `${managementKey}\n` },
  );
  logs.push({ name: 'dealer split', text: dealerRes.stdout + dealerRes.stderr });

  for (let i = 0; i < 3; i++) {
    const impRes = run(
      binary('minter'),
      ['import-shares', '--store', join(RUN_DIR, `store-${i}.json`), '--bundle', join(bundlesDir, `bundle-${i}.json`)],
      { cwd: RUN_DIR, env: { MINTER_STORE_PASSWORD: minterPasswords[i] } },
    );
    logs.push({ name: `minter-${i} import-shares`, text: impRes.stdout + impRes.stderr });
  }
  const stRes = run(
    binary('minter'),
    ['status', '--store', join(RUN_DIR, 'store-0.json')],
    { cwd: RUN_DIR, env: { MINTER_STORE_PASSWORD: minterPasswords[0] } },
  );
  const stJson = JSON.parse(stRes.stdout);
  assert.equal(stJson.has_shares, true);
  assert.deepEqual(stJson.peer_shares_held, [1, 2]);
  logs.push({ name: 'minter-0 status', text: stRes.stdout + stRes.stderr });

  stage('chain', 'local chain (anvil), mock OpenRouter, pool contract');
  step('start anvil and mock-openrouter');
  startDaemon('anvil', 'anvil', ['--port', String(ANVIL_PORT), '--chain-id', String(CHAIN_ID), '--silent']);
  await waitFor('anvil', () => rpc('eth_blockNumber'));
  startDaemon(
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
  // Deploy.s.sol writes deployments/<chain>.json; the folder is git-ignored, so absent on a fresh checkout.
  mkdirSync(join(ROOT, 'contracts', 'deployments'), { recursive: true });
  run('forge', ['script', 'script/Deploy.s.sol', '--rpc-url', RPC_URL, '--broadcast', '--private-key', keys.deployer], {
    cwd: join(ROOT, 'contracts'),
    env: {
      TREASURER: treasurer,
      MINTER_0: publics[0].eth_address,
      MINTER_1: publics[1].eth_address,
      MINTER_2: publics[2].eth_address,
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
  const member = (args, expectCode = 0, input = undefined) => {
    const result = run(process.execPath, [...memberBase, ...args], {
      cwd: RUN_DIR,
      expectCode,
      input,
      env: { MEMBER_STORE_PASSWORD: memberPassword, RELAY_KEY: keys.relay, DEPOSITOR_KEY: keys.deployer },
    });
    logs.push({ name: `member ${args[0]} (stderr)`, text: result.stderr });
    return result.stdout;
  };

  /// Spawns two separate `minter` OS processes `[lowIdx, highIdx]` with `--once`.
  const runPair = async ([lowIdx, highIdx], { leaderExtra = [], followerExtra = [], monitor = false, expectCrashF3 = false } = {}) => {
    const spawnOne = (idx, extra) => {
      const args = [
        'run',
        '--store', join(RUN_DIR, `store-${idx}.json`),
        '--state', join(RUN_DIR, `state-${idx}.json`),
        '--rpc-url', RPC_URL,
        '--pool', pool,
        '--deploy-block', String(deployment.deployBlock),
        '--openrouter-host', MOCK_HOST,
        '--extra-root-ca', join(RUN_DIR, 'mock-cert.pem'),
        '--peers', peersPath,
        '--listen', `127.0.0.1:${MINTER_PORTS[idx]}`,
        '--once',
        ...(monitor ? ['--monitor-once'] : []),
        ...extra,
      ];
      return spawnTracked(`minter-${idx}`, binary('minter'), args, {
        MINTER_STORE_PASSWORD: minterPasswords[idx],
        SENDER_KEY: keys.minterSender,
      });
    };

    const pLow = spawnOne(lowIdx, leaderExtra);
    const pHigh = spawnOne(highIdx, followerExtra);
    const [rLow, rHigh] = await Promise.all([pLow.done, pHigh.done]);
    if (expectCrashF3) {
      assert.equal(rLow.code, EXIT_AFTER_CREATE_CODE, `expected Leader exit ${EXIT_AFTER_CREATE_CODE}\n${rLow.stderr}`);
      return { rLow, rHigh };
    }
    assert.equal(rLow.code, 0, `minter-${lowIdx} failed (code ${rLow.code}):\n${rLow.stderr}`);
    assert.equal(rHigh.code, 0, `minter-${highIdx} failed (code ${rHigh.code}):\n${rHigh.stderr}`);
    return { rLow, rHigh };
  };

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

  if (DEMO) {
    await demoFlow({ member, runPair, fetchKey, lastSession, spendable, token, pool, treasurer, deployment, prompt: demoPrompt });
    return;
  }

  step('happy path (pair 0+1): deposit, request, 2PC mint, fetch, use, 2PC settle');
  member(['init', '--rpc-url', RPC_URL, '--pool', pool, '--deploy-block', String(deployment.deployBlock)]);
  member(['deposit', '--amount', String(DEPOSIT_USD)]);
  assert.equal(balance(token, pool), micro(DEPOSIT_USD));
  member(['request', '--cap', '2', '--no-wait']);
  const first = lastSession();
  await runPair([0, 1]);
  const firstKey = fetchKey();
  const self = await mock('GET', '/api/v1/key', { bearer: firstKey });
  assert.equal(self.status, 200);
  assert.equal(micro(self.json.data.limit), micro(2));
  const firstHash = createHash('sha256').update(firstKey).digest('hex');
  assert.equal((await mock('POST', `/__mock/keys/${firstHash}/usage`, { body: { usage: USAGE_USD } })).status, 200);

  await runPair([0, 1]); // Too early: nothing may change.
  assert.equal(balance(token, treasurer), 0n);
  await warp(SESSION_LIFETIME_SECONDS + SETTLE_DELAY_SECONDS);
  await runPair([0, 1]);
  assert.equal(balance(token, treasurer), micro(USAGE_USD));
  const refund = spendable().find((note) => note.origin === 'refund');
  assert.equal(refund?.value, micro(2 - USAGE_USD), 'refund note is cap minus usage');

  step('F1 + failover (pair 1+2 without minter 0): request, no mint, member cancels');
  member(['request', '--cap', '1', '--note', String(refund.index), '--no-wait']);
  const second = lastSession();
  assert.notEqual(second, first);
  member(['reclaim', '--session', second], 1); // Before the mint deadline.
  await warp(MINT_DEADLINE_SECONDS);
  await runPair([1, 2]); // Past deadline: minter 1=Leader, minter 2=Follower; must not mint.
  assert.equal((await sessionKeys(second)).length, 0);
  member(['reclaim', '--session', second]);
  assert.ok(
    spendable().some((note) => note.origin === 'refund' && note.value === micro(1)),
    'cancel refunds the whole cap',
  );
  await runPair([1, 2]);

  step('F2 + third pair (pair 0+2): minted via 2PC, never settled, settle timeout');
  member(['request', '--cap', '2', '--no-wait']);
  const third = lastSession();
  await runPair([0, 2]);
  fetchKey();
  await warp(SESSION_LIFETIME_SECONDS + SETTLE_DEADLINE_SECONDS);
  const before = balance(token, treasurer);
  member(['reclaim', '--session', third]);
  assert.equal(balance(token, treasurer) - before, micro(2));
  await runPair([0, 2]);

  step('F3 + section 10.2 audit (pair 0+1): crash after X1, recovery deletes stale key & mints');
  member(['request', '--cap', '1', '--no-wait']);
  const fourth = lastSession();
  await runPair([0, 1], { leaderExtra: ['--exit-after-create'], expectCrashF3: true });
  const stale = await sessionKeys(fourth);
  assert.equal(stale.length, 1);
  await runPair([0, 1], { monitor: true });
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
  assert.equal(balance(token, pool), total + micro(1));
  assert.equal(
    balance(token, pool) + balance(token, treasurer) + balance(token, withdrawTo),
    micro(DEPOSIT_USD),
  );

  step('no secrets or security alerts in minter/dealer logs or state');
  const stateFiles = [0, 1, 2].map((i) => readFileSync(join(RUN_DIR, `state-${i}.json`), 'utf8'));
  const bundleFiles = [0, 1, 2].map((i) => readFileSync(join(bundlesDir, `bundle-${i}.json`), 'utf8'));
  const storeFiles = [0, 1, 2].map((i) => readFileSync(join(RUN_DIR, `store-${i}.json`), 'utf8'));
  const secrets = [managementKey, memberPassword, ...minterPasswords, ...apiKeys, ...Object.values(keys)];
  for (const entry of logs) {
    assert.ok(!entry.text.includes('SECURITY ALERT'), `unexpected security alert in ${entry.name}`);
    for (const secret of secrets) {
      const bare = secret.replace(/^0x/, '');
      assert.ok(!entry.text.includes(bare), `secret leaked in log of ${entry.name}`);
    }
  }
  for (const [label, blob] of [
    ...stateFiles.map((t, i) => [`state-${i}.json`, t]),
    ...bundleFiles.map((t, i) => [`bundle-${i}.json`, t]),
    ...storeFiles.map((t, i) => [`store-${i}.json`, t]),
  ]) {
    for (const secret of secrets) {
      const bare = secret.replace(/^0x/, '');
      assert.ok(!blob.includes(bare), `secret leaked on disk in ${label}`);
    }
  }
  writeFileSync(join(RUN_DIR, 'logs.txt'), logs.map((entry) => `--- ${entry.name}\n${entry.text}`).join('\n'));
  console.log('\nMPC E2E PASS');
}

const label = (key) => `${key.slice(0, 14)}…`;
const usdText = (microUsd) => `$${(Number(microUsd) / 1e6).toFixed(2)}`;

/// --demo: the user flow only, one UI stage per protocol step.
async function demoFlow({ member, runPair, fetchKey, lastSession, spendable, token, pool, treasurer, deployment, prompt }) {
  stage('deposit', `member deposits $${DEPOSIT_USD} into the pool (public, from an allow-listed address)`);
  member(['init', '--rpc-url', RPC_URL, '--pool', pool, '--deploy-block', String(deployment.deployBlock)]);
  member(['deposit', '--amount', String(DEPOSIT_USD)]);
  assert.equal(balance(token, pool), micro(DEPOSIT_USD));

  stage('request', `zero-knowledge proof spends a hidden note; request for a $${DEMO_CAP_USD} key, sent from the shared relay wallet`);
  member(['request', '--cap', String(DEMO_CAP_USD), '--no-wait']);
  emit('request', 'info', `session ${lastSession().slice(0, 10)}…`);

  stage('mint', 'minters 0 and 1 jointly create the key (2PC TLS); neither sees the management key or the new key');
  await runPair([0, 1]);

  stage('fetch', 'member decrypts and combines the two delivery shares');
  const key = fetchKey();
  emit('fetch', 'info', `key ${label(key)} (limit $${DEMO_CAP_USD})`);

  stage('ask', 'one prompt with the new key; the provider sees the prompt, not which member sent it');
  const reply = member(['ask'], 0, prompt).trim();
  emit('ask', 'reply', reply);

  stage('settle', 'session ends; minters read the key usage and settle on-chain');
  await runPair([0, 1]); // Too early: nothing may change.
  await warp(SESSION_LIFETIME_SECONDS + SETTLE_DELAY_SECONDS);
  await runPair([0, 1]);
  const paid = balance(token, treasurer);
  const refund = spendable().find((note) => note.origin === 'refund');
  emit('settle', 'info', `treasurer paid ${usdText(paid)}, refund note ${usdText(refund?.value ?? 0n)}`);
  emit('settle', 'done');
  currentStage = null;
  console.log('\nMPC DEMO PASS');
}

let failed = false;
try {
  await main();
} catch (error) {
  failed = true;
  if (currentStage) emit(currentStage, 'fail', String(error?.message ?? error).split('\n')[0]);
  console.error(`\nMPC E2E FAIL: ${error.stack ?? error}`);
} finally {
  for (const child of daemons) child.kill();
}
process.exit(failed ? 1 : 0);
