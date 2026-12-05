// Simulates the three-device live setup on one machine: each "device" is a folder driven only through
// e2e/device.mjs, exactly as the UI drives it on a real laptop. Minter links are direct TCP (no Tor).
// Device 0's minter stays OFF during the use phase, so the key must be minted by minters 1 and 2 alone
// (A10: any two online minters suffice).
//
// Default: chain = anvil, OpenRouter = the local mock. Run: node e2e/sim_devices.mjs
//   (needs anvil, forge, cast on PATH and the debug cargo binaries built)
// `--live`: chain = Sepolia (or LIVE_RPC_URL), OpenRouter = openrouter.ai. Spends real testnet ETH and a few
//   cents of OpenRouter credit, and sends SIM_PROMPT to OpenRouter. Needs, in the environment:
//     LIVE_FUNDER_KEY           one Sepolia key with ETH; it is device 0's gas key and deploys the pool
//     LIVE_OPENROUTER_MGMT_KEY  management (provisioning) key of the group's OpenRouter account
//     LIVE_RPC_URL              optional, default DEFAULT_LIVE_RPC
//   or the two keys in keys/wallet.key and keys/openrouter.key at the repository root (git-ignored, first line).
//   Devices 1 and 2 and the relay get fresh keys, funded from LIVE_FUNDER_KEY and kept in LIVE_KEYS_FILE
//   (git-ignored) so a rerun reuses them instead of stranding their ETH.
// `--tor` (with --live): each device runs its own Tor (own SOCKS port); the member reaches the RPC and
//   OpenRouter through it. Minters stay on direct encrypted TCP, as in the verified m6 Tor run (2PC over onion
//   circuits is too slow, docs/TOR_M6_LOG.md). Needs tor: TOR_BIN, else ~/.tor/tor/tor.exe, else `tor` on PATH.
// `--hold`: set up the group, start only minter 2 and keep everything running, so device 1 can be driven
//   from the iceberg UI (ICEBERG_DEVICE_DIR=<run folder>/device-1). Ctrl+C stops it.

// --- TUNABLE PARAMETERS ---
const ANVIL_PORT = 8555;
const MOCK_PORT = 8453;
const MINTER_BASE_PORT = 9610;
/// Anvil's default funded accounts 0..3: device gas keys 0..2, then the shared relay key.
const ANVIL_KEYS = [
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e1e8b9fde2c0a2a2c7c9ddb4b9',
  '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6',
];
/// Git-ignored files in the repository's keys/ folder that hold the two live secrets when they are not in the environment.
const LIVE_FUNDER_KEY_FILE = '../keys/wallet.key';
const LIVE_MGMT_KEY_FILE = '../keys/openrouter.key';
const DEFAULT_LIVE_RPC = 'https://ethereum-sepolia-rpc.publicnode.com';
/// ETH each generated key is topped up to (gas for deposits, minter attest/settle, relayed requests).
const LIVE_FUND_ETH = '0.01';
const LIVE_MIN_ETH_WEI = 5_000_000_000_000_000n; // top up below 0.005 ETH
/// Key lifetime on the live pool: long enough for a mint plus one prompt, short enough to see the settle.
const LIVE_SESSION_LIFETIME_SECS = 300;
/// Device 1 uses the group; the minters that must serve it.
const USER_DEVICE = 1;
const ONLINE_MINTERS = [1, 2];
const SIM_PROMPT = 'Hello from device 1 of the simulated group.';
const LIVE_PROMPT = 'Reply with one short sentence: what is 2 + 2?';
/// Seconds of anvil time to skip so the session can settle (settle delay + lifetime).
const SETTLE_SKIP_SECS = 2700 + 60;
const SETTLE_WAIT_MS = 120_000;
/// Live: real time until the settle (lifetime + settle delay + polling and chain lag); uses the Tor lifetime with --tor.
const settleWaitMs = (lifetime) => (lifetime + 30 + 300) * 1000;
const PAIR_WAIT_MS = 60_000;
/// Tor: first SOCKS port (device i uses TOR_SOCKS_BASE_PORT + i) and how long all three may take to bootstrap.
const TOR_SOCKS_BASE_PORT = 9150;
const TOR_BOOT_WAIT_MS = 300_000;
const TOR_HOME_PATH = '.tor/tor/tor.exe';
const CAST_READ_ATTEMPTS = 5;
const CAST_RETRY_MS = 3_000;

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { strict as assert } from 'node:assert';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const LIVE = process.argv.includes('--live');
const HOLD = process.argv.includes('--hold');
const TOR = process.argv.includes('--tor');
if (TOR && !LIVE) throw new Error('--tor needs --live (Tor will not connect to the local anvil and mock)');
const RUN = join(ROOT, 'e2e', 'runs', TOR ? 'sim-tor' : LIVE ? 'sim-live' : 'sim-devices');
const LIVE_KEYS_FILE = join(ROOT, 'e2e', 'runs', 'sim-live-keys.json');
const EXE = process.platform === 'win32' ? '.exe' : '';
const RPC = LIVE ? process.env.LIVE_RPC_URL || DEFAULT_LIVE_RPC : `http://127.0.0.1:${ANVIL_PORT}`;
let MGMT = LIVE ? null : 'sk-or-v1-mgmt-sim-' + randomBytes(8).toString('hex');
const DEVICE_SCRIPT = join(ROOT, 'e2e', 'device.mjs');
const dir = (i) => join(RUN, `device-${i}`);
/// Gas keys 0..2 and the relay key.
let KEYS = ANVIL_KEYS;
const SESSION_LIFETIME = LIVE_SESSION_LIFETIME_SECS;
const deviceEnv = (i) => ({
  DEVICE_PASSWORD: `sim-device-${i}`,
  GAS_KEY: KEYS[i],
  RELAY_KEY: KEYS[3],
  ...(LIVE ? { SESSION_LIFETIME_SECS: String(SESSION_LIFETIME) } : {}),
});
function torBin() {
  if (process.env.TOR_BIN) return process.env.TOR_BIN;
  const home = join(process.env.USERPROFILE || process.env.HOME || '', TOR_HOME_PATH);
  return existsSync(home) ? home : 'tor';
}

const daemons = [];
function daemon(name, command, args, env = {}) {
  const child = spawn(command, args, { cwd: RUN, env: { ...process.env, ...env } });
  const record = { name, child, lines: [] };
  const onData = (chunk) => {
    for (const line of String(chunk).split(/\r?\n/).filter(Boolean)) {
      record.lines.push(line);
      if (line.startsWith('@@')) console.log(`  [${name}] ${line.slice(2)}`);
    }
  };
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  daemons.push(record);
  return record;
}
function stopAll() {
  for (const { child } of daemons) {
    if (child.exitCode === null) {
      if (process.platform === 'win32') spawnSync('taskkill', ['/T', '/F', '/PID', String(child.pid)]);
      else child.kill();
    }
  }
}
process.on('exit', stopAll);

/// Runs one device.mjs command to completion and returns its parsed @@ events.
function device(i, args, input) {
  const result = spawnSync(process.execPath, [DEVICE_SCRIPT, ...args, '--dir', dir(i)], {
    env: { ...process.env, ...deviceEnv(i) },
    input,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const events = result.stdout.split('\n').filter((l) => l.startsWith('@@')).map((l) => JSON.parse(l.slice(2)));
  for (const e of events) console.log(`  [device ${i}] ${e.step} ${e.state} ${e.detail}`.trimEnd());
  if (result.status !== 0) {
    console.error(result.stderr);
    throw new Error(`device ${i} ${args[0]} failed`);
  }
  return events;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(what, check, ms = 30_000, pollMs = 300) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      if (await check()) return;
    } catch (error) {
      if (error?.fatal) throw error;
    }
    await sleep(pollMs);
  }
  throw new Error(`timed out waiting for ${what}`);
}
const cast = (...args) => spawnSync('cast', args, { encoding: 'utf8' });
/// Reads retry network blips (DNS, timeouts); `send` is not retried, so funding never goes out twice.
function castOk(...args) {
  for (let attempt = 1; ; attempt++) {
    const r = cast(...args);
    if (r.status === 0) return r.stdout.trim();
    const why = r.stderr.trim().split('\n').at(-1);
    if (args[0] === 'send' || attempt >= CAST_READ_ATTEMPTS) throw new Error(`cast ${args[0]} failed: ${why}`);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, CAST_RETRY_MS);
  }
}
const addressOf = (key) => castOk('wallet', 'address', '--private-key', key);
const balanceWei = (addr) => BigInt(castOk('balance', '--rpc-url', RPC, addr));

/// Live: device 0 is the funder; devices 1, 2 and the relay get (or reuse) generated keys topped up from it.
/// A secret from the environment, else from a git-ignored file relative to the project folder (first line, trimmed).
function secret(name, file) {
  if (process.env[name]) return process.env[name];
  const path = join(ROOT, file);
  if (existsSync(path)) process.env[name] = readFileSync(path, 'utf8').split(/\r?\n/)[0].trim();
  return process.env[name];
}

async function liveKeys() {
  secret('LIVE_OPENROUTER_MGMT_KEY', LIVE_MGMT_KEY_FILE);
  const funder = secret('LIVE_FUNDER_KEY', LIVE_FUNDER_KEY_FILE);
  const missing = ['LIVE_FUNDER_KEY', 'LIVE_OPENROUTER_MGMT_KEY'].filter((k) => !process.env[k]);
  if (missing.length) throw new Error(`--live needs ${missing.join(' and ')} in the environment`);
  const chain = Number(castOk('chain-id', '--rpc-url', RPC));
  const saved = existsSync(LIVE_KEYS_FILE) ? JSON.parse(readFileSync(LIVE_KEYS_FILE, 'utf8')) : null;
  const generated = saved?.keys?.length === 3 ? saved.keys : [0, 1, 2].map(() => '0x' + randomBytes(32).toString('hex'));
  writeFileSync(LIVE_KEYS_FILE, JSON.stringify({ note: 'testnet-only throwaway keys of e2e/sim_devices.mjs --live (devices 1, 2, relay)', chain, keys: generated }, null, 2));
  KEYS = [funder, ...generated];
  MGMT = process.env.LIVE_OPENROUTER_MGMT_KEY;
  const funderAddr = addressOf(funder);
  console.log(`chain ${chain}, funder ${funderAddr} has ${castOk('balance', '--rpc-url', RPC, '--ether', funderAddr)} ETH`);
  for (const [name, key] of [['device 1', generated[0]], ['device 2', generated[1]], ['relay', generated[2]]]) {
    const addr = addressOf(key);
    if (balanceWei(addr) >= LIVE_MIN_ETH_WEI) {
      console.log(`  ${name} ${addr} already funded`);
      continue;
    }
    castOk('send', '--rpc-url', RPC, '--private-key', funder, '--value', `${LIVE_FUND_ETH}ether`, addr);
    console.log(`  ${name} ${addr} funded with ${LIVE_FUND_ETH} ETH`);
  }
  await waitFor('funding visible', () => generated.every((k) => balanceWei(addressOf(k)) >= LIVE_MIN_ETH_WEI), 120_000, 3_000);
}

async function main() {
  const t0 = Date.now();
  rmSync(RUN, { recursive: true, force: true });
  mkdirSync(RUN, { recursive: true });

  let common;
  /// Per device: [--addr, --tor-proxy] arguments; without Tor every device shares `common`'s --no-tor.
  let perDevice = (i) => ['--addr', `127.0.0.1:${MINTER_BASE_PORT + i}`];
  if (LIVE) {
    console.log(`live: Sepolia and openrouter.ai, ${TOR ? 'over Tor' : 'no Tor'}`);
    await liveKeys();
    common = ['--rpc-url', RPC, ...(TOR ? [] : ['--no-tor']), '--openrouter-host', 'openrouter.ai'];
  } else {
    console.log('chain and mock OpenRouter');
    daemon('anvil', 'anvil', ['--port', String(ANVIL_PORT), '--silent']);
    await waitFor('anvil', () => cast('block-number', '--rpc-url', RPC).status === 0);
    daemon('mock', join(ROOT, 'target', 'debug', 'mock-openrouter' + EXE), [
      '--listen', `127.0.0.1:${MOCK_PORT}`, '--cert-out', 'mock-cert.pem', '--cert-name', 'localhost',
    ], { MOCK_MANAGEMENT_KEY: MGMT });
    await waitFor('mock', () => {
      try { return readFileSync(join(RUN, 'mock-cert.pem')).length > 0; } catch { return false; }
    });
    common = ['--rpc-url', RPC, '--no-tor', '--openrouter-host', `localhost:${MOCK_PORT}`, '--extra-root-ca', join(RUN, 'mock-cert.pem')];
  }

  if (TOR) {
    console.log(`S1: each device starts its own Tor for member traffic (${torBin()})`);
    const tors = [0, 1, 2].map((i) => {
      mkdirSync(dir(i), { recursive: true });
      return daemon(`tor ${i}`, process.execPath, [
        DEVICE_SCRIPT, 'tor', '--dir', dir(i), '--socks-port', String(TOR_SOCKS_BASE_PORT + i),
      ], { TOR_BIN: torBin() });
    });
    const ready = (t) => t.lines.some((l) => l.startsWith('@@') && l.includes('"ready"'));
    await waitFor('Tor bootstrapped on all three devices', () => {
      const dead = tors.find((t) => t.child.exitCode !== null);
      if (dead) throw Object.assign(new Error(`${dead.name} exited`), { fatal: true });
      return tors.every(ready);
    }, TOR_BOOT_WAIT_MS, 1_000);
    perDevice = (i) => ['--addr', `127.0.0.1:${MINTER_BASE_PORT + i}`, '--tor-proxy', `socks5h://127.0.0.1:${TOR_SOCKS_BASE_PORT + i}`];
  }

  console.log('S2: each device creates its keys and card');
  for (const i of [0, 1, 2]) device(i, ['init', '--index', String(i), ...perDevice(i), ...common]);

  console.log('S3/S4: device 0 founds the group from the three cards');
  device(0, ['found', '--cards', ...[0, 1, 2].map((i) => join(dir(i), `device-${i}.json`))], `${MGMT}\n`);

  console.log('S6: each device imports its join file');
  for (const i of [0, 1, 2]) device(i, ['join', '--file', join(dir(0), 'join', `join-${i}.json`)]);
  const status = device(1, ['status']);
  assert.equal(JSON.parse(status[0].detail).joined, true);

  if (HOLD) {
    daemon('minter 2', process.execPath, [DEVICE_SCRIPT, 'minter', '--dir', dir(2)], deviceEnv(2));
    console.log(`HOLD: minter 2 online, minter 0 off. Drive device 1 from the UI with ICEBERG_DEVICE_DIR=${dir(1)}`);
    console.log(`  password ${deviceEnv(1).DEVICE_PASSWORD}; gas and relay keys: ${LIVE ? LIVE_KEYS_FILE + ' (keys[0], keys[2])' : `${ANVIL_KEYS[1]}, ${ANVIL_KEYS[3]}`}`);
    await new Promise((r) => process.on('SIGINT', r));
    return;
  }

  console.log(`minters ${ONLINE_MINTERS.join(' + ')} online, minter 0 off`);
  const minters = ONLINE_MINTERS.map((i) => daemon(`minter ${i}`, process.execPath, [DEVICE_SCRIPT, 'minter', '--dir', dir(i)], deviceEnv(i)));
  await waitFor('minters paired', () => minters.every((m) => m.lines.some((l) => l.includes('"paired"'))), PAIR_WAIT_MS, 1_000);

  console.log(`device ${USER_DEVICE} uses the group`);
  const prompt = LIVE ? LIVE_PROMPT : SIM_PROMPT;
  const tUse = Date.now();
  const used = device(USER_DEVICE, ['use', '--cap', '0.05'], prompt);
  const reply = used.find((e) => e.state === 'reply');
  assert.ok(reply?.detail, 'no reply');
  if (!LIVE) assert.ok(reply.detail.includes(String(prompt.length)), 'mock reply should quote the prompt length');
  console.log(`  use took ${Math.round((Date.now() - tUse) / 1000)}s`);

  if (LIVE) {
    console.log(`settle: waiting in real time for the ${SESSION_LIFETIME}s key lifetime and the settle delay`);
    await waitFor('settled', () => minters.some((m) => m.lines.some((l) => l.includes('"settled"'))), settleWaitMs(SESSION_LIFETIME), 5_000);
  } else {
    console.log('settle: skip anvil time past the session lifetime');
    cast('rpc', '--rpc-url', RPC, 'evm_increaseTime', String(SETTLE_SKIP_SECS));
    cast('rpc', '--rpc-url', RPC, 'evm_mine');
    await waitFor('settled', () => minters.some((m) => m.lines.some((l) => l.includes('"settled"'))), SETTLE_WAIT_MS);
  }

  console.log(`PASS in ${Math.round((Date.now() - t0) / 1000)}s`);
}

try {
  await main();
} catch (error) {
  console.error(`FAIL: ${error.message}`);
  for (const d of daemons) console.error(`--- ${d.name} (last lines)\n${d.lines.slice(-15).join('\n')}`);
  process.exitCode = 1;
} finally {
  stopAll();
}
