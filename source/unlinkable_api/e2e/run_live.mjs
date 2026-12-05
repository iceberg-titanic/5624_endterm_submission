// Live demonstration runner for milestone M6 (spec section 11 M6):
//   - Public EVM testnet deployment (with short live-demo session lifetime & settle delay)
//   - Real OpenRouter test account (`https://openrouter.ai`)
//   - Tor SOCKS5 (`socks5h://...`) for member client and minter-to-minter peer channel
//   - Mints one small real key, sends one small completion request, settles, and writes
//     handshake/mint/settle timings to `e2e/runs/live/timings.json`.
//
// Required environment variables (pass via env, never commit secrets):
//   LIVE_RPC_URL              JSON-RPC endpoint of the chosen EVM testnet
//   LIVE_DEPLOYER_KEY         Hex private key with testnet gas (and ERC20 balance if LIVE_TOKEN is set)
//   LIVE_RELAY_KEY            Hex private key of the shared member relayer with testnet gas
//   LIVE_OPENROUTER_MGMT_KEY  Management key of the dedicated OpenRouter test account (rule R8)
//
// Optional environment variables:
//   LIVE_MINTER_SENDER_KEY    Gas-paying key for minter attestMint/settle (defaults to LIVE_DEPLOYER_KEY)
//   LIVE_TREASURER            Treasurer EVM address (defaults to deployer address)
//   LIVE_TOKEN                Existing ERC20 address (6 decimals); if unset, MockUSD is deployed
//   LIVE_TOR_PROXY            Tor SOCKS5 URL for member + minters (default socks5h://127.0.0.1:9050)
//   LIVE_PEER_0_ADDR          Minter 0 peer address (default 127.0.0.1:9100; set <.onion:port> for Tor)
//   LIVE_PEER_1_ADDR          Minter 1 peer address (default 127.0.0.1:9101; set <.onion:port> for Tor)
//   LIVE_PEER_2_ADDR          Minter 2 peer address (default 127.0.0.1:9102; set <.onion:port> for Tor)
//   LIVE_MODEL                OpenRouter model for the smoke completion (default openai/gpt-4o-mini)
//   NO_TOR=1                  Allow direct connection when Tor is absent (prints warning)
//
// Run:
//   node e2e/run_live.mjs --preflight-only
//   node e2e/run_live.mjs

// --- TUNABLE PARAMETERS ---
const DEFAULT_TOR_PROXY = 'socks5h://127.0.0.1:9050';
const DEFAULT_OPENROUTER_HOST = 'openrouter.ai';
const DEFAULT_MODEL = 'openai/gpt-4o-mini';
const DEFAULT_MAX_CAP_MICRO = 1_000_000; // $1.00
const DEFAULT_SESSION_CAP_USD = '0.05';
const DEFAULT_DEPOSIT_USD = '1';
const DEFAULT_MINT_DEADLINE_SECS = 4200;
const DEFAULT_SESSION_LIFETIME_SECS = 120;
const DEFAULT_TOR_PEER_SESSION_LIFETIME_SECS = 2700;
const DEFAULT_SETTLE_DELAY_SECS = 30;
const DEFAULT_SETTLE_DEADLINE_SECS = 7200;
const DEFAULT_RETRY_ATTEMPTS = 4;
const DEFAULT_RETRY_DELAY_MS = 4_000;
const MINTER_PORTS = [9100, 9101, 9102];

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SocksProxyAgent } from '../member/node_modules/socks-proxy-agent/dist/index.js';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const RUN_DIR = join(ROOT, 'e2e', 'runs', 'live');
const EXE = process.platform === 'win32' ? '.exe' : '';
const TARGET_DIR = process.env.CARGO_TARGET_DIR || join(ROOT, 'target');
const PROFILE_DIR = process.env.LIVE_DEBUG_BUILD ? 'debug' : 'release';

const logs = [];

function step(msg) {
  console.log(`\n== ${msg}`);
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

const TRANSIENT_RETRY_RE =
  /nonce too low|replacement transaction underpriced|timeout|Proxy connection timed out|socket hang up|ECONNRESET|ENOTFOUND|UND_ERR_CONNECT_TIMEOUT/i;

function runWithRetry(label, command, args, opts = {}) {
  for (let attempt = 0; attempt < DEFAULT_RETRY_ATTEMPTS; attempt++) {
    try {
      return run(command, args, opts);
    } catch (err) {
      const msg = String(err?.message ?? err);
      if (!TRANSIENT_RETRY_RE.test(msg) || attempt === DEFAULT_RETRY_ATTEMPTS - 1) throw err;
      console.log(`${label} transient RPC/network error (attempt ${attempt + 1}/${DEFAULT_RETRY_ATTEMPTS}), retrying...`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, DEFAULT_RETRY_DELAY_MS);
    }
  }
}

function spawnTracked(name, command, args, env = {}) {
  const entry = { name, text: '' };
  logs.push(entry);
  const logFile = join(RUN_DIR, `${name}.log`);
  const child = spawn(command, args, { cwd: RUN_DIR, env: { ...process.env, ...env } });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => {
    stdout += chunk;
    entry.text += chunk;
    appendFileSync(logFile, chunk);
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
    entry.text += chunk;
    appendFileSync(logFile, chunk);
  });
  const done = new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
  return { child, done };
}

function addressOf(rpcUrl, key) {
  return run('cast', ['wallet', 'address', '--private-key', key], { env: { ETH_RPC_URL: rpcUrl } }).stdout.trim();
}

function balance(rpcUrl, token, holder) {
  const out = run('cast', ['call', '--rpc-url', rpcUrl, token, 'balanceOf(address)(uint256)', holder]);
  return BigInt(out.stdout.trim().split(/\s/)[0]);
}

function httpsJson(url, { method = 'GET', bearer, body, agent } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      url,
      {
        method,
        agent,
        headers: {
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
          ...(payload
            ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }
            : {}),
        },
      },
      (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Non-JSON response preserved as raw text.
          }
          resolve({ status: res.statusCode ?? 0, text, json });
        });
      },
    );
    req.on('error', reject);
    req.end(payload);
  });
}

async function rpcLatestBlock(rpcUrl) {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getBlockByNumber', params: ['latest', false] }),
  });
  const body = await res.json();
  return {
    number: BigInt(body.result.number),
    timestamp: Number(BigInt(body.result.timestamp)),
  };
}

async function waitUntilBlock(rpcUrl, targetBlock) {
  for (;;) {
    const { number } = await rpcLatestBlock(rpcUrl);
    if (number >= targetBlock) return number;
    console.log(`waiting for chain block ${number} -> ${targetBlock} (6s)...`);
    await new Promise((r) => setTimeout(r, 6_000));
  }
}

async function waitUntilTimestamp(rpcUrl, targetTs) {
  for (;;) {
    const { timestamp: ts } = await rpcLatestBlock(rpcUrl);
    if (ts >= targetTs) return ts;
    const waitMs = Math.min(15_000, Math.max(2_000, (targetTs - ts) * 1000));
    console.log(`waiting for chain time ${ts} -> ${targetTs} (${Math.ceil(waitMs / 1000)}s)...`);
    await new Promise((r) => setTimeout(r, waitMs));
  }
}

async function preflight(preflightOnly) {
  const required = ['LIVE_RPC_URL', 'LIVE_DEPLOYER_KEY', 'LIVE_RELAY_KEY', 'LIVE_OPENROUTER_MGMT_KEY'];
  const missing = required.filter((k) => !process.env[k]);
  if (missing.length > 0) {
    console.error(`M6 live prerequisites missing environment variables: ${missing.join(', ')}`);
    console.error('See docs/M6_RUNBOOK.md for testnet, Tor, and OpenRouter test-account setup.');
    process.exit(preflightOnly ? 0 : 2);
  }
  for (const bin of ['forge', 'cast', 'cargo']) {
    run(bin, ['--version']);
  }
  if (preflightOnly) {
    console.log('M6 preflight OK: tools and environment variables present.');
    process.exit(0);
  }
}

async function main() {
  const preflightOnly = process.argv.includes('--preflight-only');
  await preflight(preflightOnly);

  const rpcUrl = process.env.LIVE_RPC_URL;
  const deployerKey = process.env.LIVE_DEPLOYER_KEY;
  const relayKey = process.env.LIVE_RELAY_KEY;
  const minterSenderKey = process.env.LIVE_MINTER_SENDER_KEY || deployerKey;
  const managementKey = process.env.LIVE_OPENROUTER_MGMT_KEY;
  const openrouterHost = process.env.OPENROUTER_HOST || DEFAULT_OPENROUTER_HOST;
  const model = process.env.LIVE_MODEL || DEFAULT_MODEL;
  const noTor = process.env.NO_TOR === '1';
  const torProxy = noTor ? null : process.env.LIVE_TOR_PROXY || DEFAULT_TOR_PROXY;
  const torAgent = torProxy ? new SocksProxyAgent(torProxy, { timeout: 60_000 }) : null;

  rmSync(RUN_DIR, { recursive: true, force: true });
  mkdirSync(RUN_DIR, { recursive: true });

  if (!process.env.SKIP_CARGO_BUILD) {
    step(`build (${PROFILE_DIR})`);
    const buildArgs = [
      'build',
      ...(PROFILE_DIR === 'release' ? ['--release'] : []),
      '--offline',
      '--frozen',
      '--target-dir',
      TARGET_DIR,
      '-p',
      'dealer',
      '-p',
      'minter',
    ];
    run('cargo', buildArgs);
  }
  const binary = (name) => join(TARGET_DIR, PROFILE_DIR, name + EXE);

  const minterPasswords = [0, 1, 2].map(() => randomBytes(16).toString('hex'));
  const memberPassword = randomBytes(16).toString('hex');
  const peerAddrs = [
    process.env.LIVE_PEER_0_ADDR || `127.0.0.1:${MINTER_PORTS[0]}`,
    process.env.LIVE_PEER_1_ADDR || `127.0.0.1:${MINTER_PORTS[1]}`,
    process.env.LIVE_PEER_2_ADDR || `127.0.0.1:${MINTER_PORTS[2]}`,
  ];
  const usePeerTor =
    Boolean(torProxy) &&
    process.env.LIVE_PEER_DIRECT !== '1' &&
    peerAddrs.some((addr) => addr.includes('.onion'));
  const sessionLifetimeSecs = usePeerTor
    ? DEFAULT_TOR_PEER_SESSION_LIFETIME_SECS
    : DEFAULT_SESSION_LIFETIME_SECS;

  step('init 3 minter keystores and offline 2-of-3 dealer split');
  const publics = [];
  for (let i = 0; i < 3; i++) {
    const pubPath = join(RUN_DIR, `public-${i}.json`);
    const res = run(
      binary('minter'),
      ['init', '--index', String(i), '--store', join(RUN_DIR, `store-${i}.json`), '--out-publics', pubPath],
      { cwd: RUN_DIR, env: { MINTER_STORE_PASSWORD: minterPasswords[i] } },
    );
    logs.push({ name: `minter-${i} init`, text: res.stdout + res.stderr });
    const p = JSON.parse(readFileSync(pubPath, 'utf8'));
    publics.push({
      index: i,
      eth_address: p.eth_address,
      x25519_public_key: p.x25519_public_key,
      addr: peerAddrs[i],
    });
  }
  const peersPath = join(RUN_DIR, 'peers.json');
  writeFileSync(peersPath, JSON.stringify(publics, null, 2));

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
    run(
      binary('minter'),
      ['import-shares', '--store', join(RUN_DIR, `store-${i}.json`), '--bundle', join(bundlesDir, `bundle-${i}.json`)],
      { cwd: RUN_DIR, env: { MINTER_STORE_PASSWORD: minterPasswords[i] } },
    );
  }

  step('deploy IcebergPool to testnet');
  const deployerAddr = addressOf(rpcUrl, deployerKey);
  const treasurer = process.env.LIVE_TREASURER || deployerAddr;
  run(
    'forge',
    [
      'script',
      'script/Deploy.s.sol',
      '--rpc-url',
      rpcUrl,
      '--broadcast',
      '--slow',
      '--timeout',
      '120',
      '--retries',
      '5',
      '--private-key',
      deployerKey,
    ],
    {
      cwd: join(ROOT, 'contracts'),
      env: {
        TREASURER: treasurer,
        MINTER_0: publics[0].eth_address,
        MINTER_1: publics[1].eth_address,
        MINTER_2: publics[2].eth_address,
        DEPOSITORS: deployerAddr,
        ...(process.env.LIVE_TOKEN ? { TOKEN: process.env.LIVE_TOKEN } : {}),
        MAX_CAP: String(DEFAULT_MAX_CAP_MICRO),
        MINT_DEADLINE_SECONDS: String(DEFAULT_MINT_DEADLINE_SECS),
        SESSION_LIFETIME_SECONDS: String(sessionLifetimeSecs),
        SETTLE_DELAY_SECONDS: String(DEFAULT_SETTLE_DELAY_SECS),
        SETTLE_DEADLINE_SECONDS: String(DEFAULT_SETTLE_DEADLINE_SECS),
      },
    },
  );
  const chainId = Number(run('cast', ['chain-id', '--rpc-url', rpcUrl]).stdout.trim());
  const deployment = JSON.parse(readFileSync(join(ROOT, 'contracts', 'deployments', `${chainId}.json`), 'utf8'));
  const { pool, token, deployBlock } = deployment;

  if (!process.env.LIVE_TOKEN) {
    runWithRetry('cast send mint', 'cast', [
      'send',
      '--rpc-url',
      rpcUrl,
      '--private-key',
      deployerKey,
      token,
      'mint(address,uint256)',
      deployerAddr,
      '10000000',
    ]);
    const mintHead = await rpcLatestBlock(rpcUrl);
    await waitUntilBlock(rpcUrl, mintHead.number + 1n);
  }

  const memberBase = [
    join(ROOT, 'member', 'src', 'cli.ts'),
    '--store', join(RUN_DIR, 'wallet.json'),
    '--openrouter-host', openrouterHost,
    ...(torProxy ? ['--tor-proxy', torProxy] : ['--no-tor-i-understand']),
  ];
  const member = (args) => {
    const res = runWithRetry(`member ${args[0]}`, process.execPath, [...memberBase, ...args], {
      cwd: RUN_DIR,
      env: { MEMBER_STORE_PASSWORD: memberPassword, RELAY_KEY: relayKey, DEPOSITOR_KEY: deployerKey },
    });
    logs.push({ name: `member ${args[0]} (stderr)`, text: res.stderr });
    return res.stdout;
  };

  const timingsPath = join(RUN_DIR, 'timings.jsonl');
  const PEER_DROP_RE = /peer connection closed|bytes remaining on stream|unexpected end of file|peer disconnected/i;
  const runMintersOnce = async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const launch = (idx) =>
        spawnTracked(
          `minter-${idx}`,
          binary('minter'),
          [
            'run',
            '--store', join(RUN_DIR, `store-${idx}.json`),
            '--state', join(RUN_DIR, `state-${idx}.json`),
            '--rpc-url', rpcUrl,
            '--pool', pool,
            '--deploy-block', String(deployBlock),
            '--openrouter-host', openrouterHost,
            '--peers', peersPath,
            '--listen', `127.0.0.1:${MINTER_PORTS[idx]}`,
            ...(usePeerTor ? ['--peer-tor-proxy', torProxy] : []),
            '--timings-file', timingsPath,
            '--once',
          ],
          { MINTER_STORE_PASSWORD: minterPasswords[idx], SENDER_KEY: minterSenderKey },
        );
      const p0 = launch(0);
      const p1 = launch(1);
      const [r0, r1] = await Promise.all([p0.done, p1.done]);
      if (r0.code === 0 && r1.code === 0) return;
      const errText = `${r0.stderr}\n${r1.stderr}`;
      if (attempt === 0 && PEER_DROP_RE.test(errText)) {
        console.log('transient Tor peer disconnect during minter pass; retrying --once with F3 recovery in 8s...');
        await new Promise((r) => setTimeout(r, 8_000));
        continue;
      }
      assert.equal(r0.code, 0, `minter-0 failed:\n${r0.stderr}`);
      assert.equal(r1.code, 0, `minter-1 failed:\n${r1.stderr}`);
    }
  };

  step('member init, deposit, request, and 2PC mint on live OpenRouter');
  member(['init', '--rpc-url', rpcUrl, '--pool', pool, '--deploy-block', String(deployBlock)]);
  member(['deposit', '--amount', DEFAULT_DEPOSIT_USD]);
  const depHead = await rpcLatestBlock(rpcUrl);
  await waitUntilBlock(rpcUrl, depHead.number + 1n);
  member(['request', '--cap', DEFAULT_SESSION_CAP_USD, '--no-wait']);
  const reqHead = await rpcLatestBlock(rpcUrl);
  await waitUntilBlock(rpcUrl, reqHead.number + 2n);

  const mintWallT0 = Date.now();
  await runMintersOnce();
  const mintWallMs = Date.now() - mintWallT0;

  const fetchOut = member(['fetch']);
  const apiKey = fetchOut
    .split('\n')
    .map((l) => l.trim())
    .find((l) => l.startsWith('sk-or-'));
  assert.ok(apiKey, 'member fetch did not recover OpenRouter API key');

  step(`send tiny completion request (${model}) through ${torProxy ? 'Tor' : 'direct'}`);
  const compT0 = Date.now();
  const compRes = await httpsJson(`https://${openrouterHost}/api/v1/chat/completions`, {
    method: 'POST',
    bearer: apiKey,
    agent: torAgent,
    body: { model, max_tokens: 8, messages: [{ role: 'user', content: 'Say hi' }] },
  });
  const completionMs = Date.now() - compT0;
  assert.equal(compRes.status, 200, `completion failed (${compRes.status}): ${compRes.text}`);

  const keyInfoRes = await httpsJson(`https://${openrouterHost}/api/v1/key`, {
    method: 'GET',
    bearer: apiKey,
    agent: torAgent,
  });
  assert.equal(keyInfoRes.status, 200);
  const observedExpiresIso = keyInfoRes.json?.data?.expires_at;
  const expiresUnix = observedExpiresIso
    ? Math.floor(new Date(observedExpiresIso).getTime() / 1000)
    : Math.floor(Date.now() / 1000) + DEFAULT_SESSION_LIFETIME_SECS;

  step('wait for settle window and settle on-chain via 2PC X3');
  await waitUntilTimestamp(rpcUrl, expiresUnix + DEFAULT_SETTLE_DELAY_SECS + 15);
  const balBefore = balance(rpcUrl, token, treasurer);
  const settleWallT0 = Date.now();
  await runMintersOnce();
  const settleWallMs = Date.now() - settleWallT0;
  const balAfter = balance(rpcUrl, token, treasurer);

  const timingEntries = existsSync(timingsPath)
    ? readFileSync(timingsPath, 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line))
    : [];
  const report = {
    chainId,
    pool,
    openrouterHost,
    torUsed: Boolean(torProxy),
    treasurerPaidMicroUsd: String(balAfter - balBefore),
    wallClock: { mintWallMs, completionMs, settleWallMs },
    minterTimings: timingEntries,
    keyHashSha256: createHash('sha256').update(apiKey).digest('hex'),
  };
  writeFileSync(join(RUN_DIR, 'timings.json'), JSON.stringify(report, null, 2));

  step('no secrets in logs or state');
  const secrets = [managementKey, memberPassword, ...minterPasswords, apiKey, deployerKey, relayKey, minterSenderKey];
  for (const entry of logs) {
    for (const s of secrets) {
      const bare = s.replace(/^0x/, '');
      assert.ok(!entry.text.includes(bare), `secret found in ${entry.name}`);
    }
  }
  console.log('\nLIVE M6 PASS\n' + JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error(`\nLIVE M6 FAIL: ${err.stack ?? err}`);
  process.exit(1);
});
