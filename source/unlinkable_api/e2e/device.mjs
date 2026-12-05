// One device of a live group (spec section 4: setup S1-S6, then use). Three devices each run
// this script; device 0 is also the treasurer. There is no server: devices exchange only public
// "device cards", and the treasurer hands each device a "join file" holding the pool address, the
// peer list and that device's sealed share bundle. Used by the iceberg UI's "cloud key" page, which
// reads the `@@{"step","state","detail"}` progress lines this script prints on stdout.
//
// Commands (all take --dir <device folder>, default e2e/runs/device):
//   tor     [--socks-port <s>]              start Tor as this device's SOCKS proxy for the member (RPC and
//                                           OpenRouter); prints `ready` once bootstrapped, then keeps running.
//                                           Minters never use Tor: their 2PC peer link stays direct
//   init    --index <0|1|2> --rpc-url <u> --addr <host:port> [--tor-proxy <socks> | --no-tor]
//           [--openrouter-host <h>] [--extra-root-ca <pem>]
//                                           minter keys + this device's public card (device-<i>.json)
//   found   --cards <c0> <c1> <c2>          treasurer (device 0): split the management key (stdin),
//                                           deploy the pool, fund the depositors, write join-<i>.json
//   join    --file <join-<i>.json>          import this device's share bundle and the group config
//   minter                                  run this device's minter until stopped
//   use     [--cap <USD>] [--deposit <USD>] [--no-ask]
//                                           deposit if needed, request a key (ZK), wait for the mint,
//                                           fetch it and ask one prompt (stdin). --no-ask: stop once the key is
//                                           fetched (the iceberg app then plans a request with it, see `chat`)
//   chat    [--model <id>]                  one structured call with the newest key: stdin is
//                                           {"system","user","schema"} (the iceberg planner's call), stdout the
//                                           model's reply only. Through Tor when this device uses it
//   status                                  one @@ line describing this device's setup
//   solo    --rpc-url <u> [--tor-proxy <socks> | --no-tor] [--openrouter-host <h>] [--extra-root-ca <pem>]
//                                           TEST SETUP: this computer plays all three devices. --dir is device 0
//                                           (the one the app uses); devices 1 and 2 live in <dir>/solo/device-<i>,
//                                           with gas keys generated here, funded from GAS_KEY and kept encrypted
//                                           with DEVICE_PASSWORD (solo-keys.json). Runs init x3, found (stdin:
//                                           management key) and join x3; a rerun resumes where it stopped.
//                                           One machine holds every share, so the key is NOT unlinkable
//   solo-minters                            run the three minters of a solo group until stopped
//   views                                   one @@ line: what each party can see of this device's newest key
//                                           (public chain, a minter, the API provider, this member), built from
//                                           the pool's public events and this device's own files. Reads only
//
// Secrets come from the environment, never from arguments:
//   DEVICE_PASSWORD  encrypts this device's minter keystore and member wallet
//   GAS_KEY          this device's funded key: deposits, and gas for its minter's attest/settle
//                    (on device 0 it also deploys the pool)
//   RELAY_KEY        the account that sends requests, withdrawals and reclaims (spec S5). It must not be linkable
//                    to this member: the iceberg app passes the session key of a separate "gas wallet" (another
//                    Iceberg account, owned by another MetaMask account). Refused when it is GAS_KEY's account
// The OpenRouter management key is read from stdin by `found` and never written anywhere.

// --- TUNABLE PARAMETERS ---
/// Pool parameters (from run_live.mjs). Minters always talk directly (encrypted TCP), so one lifetime fits:
/// 2PC over onion links ran ~30x slower and tripped Cloudflare's handshake cutoffs (docs/TOR_M6_LOG.md).
const MAX_CAP_MICRO = 1_000_000; // $1.00
/// Paid out of every settled cap to the minters (half to mint signers, half to settle signers): covers their
/// gas plus a margin. It is in the pool's USD token, so it is a flat estimate, not an exact gas refund.
const MINTER_FEE_MICRO = 10_000; // $0.01
/// Paid out of every settled cap to the treasurer, on top of the usage it is paid back for.
const TREASURER_FEE_MICRO = 5_000; // $0.005; with the minter fee, the default $0.05 cap gives a $0.035 key
const MINT_DEADLINE_SECS = 4200;
const SESSION_LIFETIME_SECS = 600;
const SETTLE_DELAY_SECS = 30;
const SETTLE_DEADLINE_SECS = 7200;
/// MockUSD given to each depositor when the pool has no real token (6 decimals).
const FUND_MICRO = 10_000_000; // $10
const DEFAULT_CAP_USD = '0.05';
const DEFAULT_DEPOSIT_USD = '1';
const DEFAULT_TOR_PROXY = 'socks5h://127.0.0.1:9050';
/// Tor's own SOCKS port when this script starts Tor.
const TOR_SOCKS_PORT = 9050;
const TOR_BOOT_TIMEOUT_MS = 180_000;
/// How often `use` looks for the minted key, and when it gives up.
const FETCH_POLL_MS = 10_000;
const FETCH_TIMEOUT_MS = MINT_DEADLINE_SECS * 1000;
/// Minter poll interval (ms) in daemon mode.
const MINTER_POLL_MS = 5_000;
/// Listen address of the minter (peers dial this laptop's LAN address; the link is X25519-authenticated).
const LAN_LISTEN_HOST = '0.0.0.0';
/// Public RPC nodes are load-balanced replicas that lag 1-2 blocks: retry transient errors, and wait for
/// new blocks after a write before the next step reads it.
const RETRY_ATTEMPTS = 4;
const RETRY_DELAY_MS = 4_000;
const BLOCK_POLL_MS = 3_000;
const BLOCK_WAIT_TIMEOUT_MS = 120_000;
const LOCAL_CHAIN_ID = 31337;
/// cast and forge calls (reads, the pool deploy, signed sends) go through this device's Tor proxy when it answers,
/// one circuit per account they name and one for reads that name none (SOCKS username prefix, see chainEnv).
/// Without a running proxy they go direct, as before. The probe waits this long for the proxy.
const CHAIN_TOR_PREFIX = 'iceberg-chain';
const PROXY_PROBE_TIMEOUT_MS = 1_500;
/// Seconds to let RPC replicas catch up before checking whether a failed deploy broadcast anything.
const DEPLOY_NONCE_SETTLE_MS = 15_000;
/// Real chains: forge's local EVM under-prices contract creation on current Sepolia (2.16M vs 15.4M for Poseidon),
/// so gas comes from the node. Kept low because 1.3x of 15.4M would exceed the 2^24 per-transaction gas cap.
const DEPLOY_GAS_MULTIPLIER_PCT = 105;
/// Transactions this script signs itself (token mint, solo funding): gas price and gas limit over the node's
/// eth_gasPrice / eth_estimateGas, so a base-fee rise before inclusion does not strand the transaction.
const SEND_GAS_PRICE_PCT = 125;
const SEND_GAS_LIMIT_PCT = 120;
/// Errors raised before a transaction is accepted: safe to retry a write.
const PRESEND_RETRY_RE = /nonce too low|replacement transaction underpriced|already known|beyond current head|-32602|ECONNREFUSED|ENOTFOUND|UND_ERR_CONNECT_TIMEOUT/i;
/// Any transient network error: safe to retry a read.
const READ_RETRY_RE = /nonce too low|beyond current head|-32602|timeout|timed out|socket hang up|ECONNRESET|ECONNREFUSED|ENOTFOUND|UND_ERR|missing response|header not found|429/i;
const PROGRESS_PREFIX = '@@';
/// Solo group: devices 1 and 2 are folders under <dir>/SOLO_DIR; every minter listens on loopback only.
const SOLO_DIR = 'solo';
const SOLO_FILE = 'solo.json';
const SOLO_KEYS_FILE = 'solo-keys.json';
const SOLO_HOST = '127.0.0.1';
const SOLO_BASE_PORT = 9601; // device i listens on SOLO_BASE_PORT + i
/// ETH each generated solo gas key is topped up to from GAS_KEY, and the balance below which it is topped up.
const SOLO_FUND_ETH = '0.01';
const SOLO_MIN_WEI = 5_000_000_000_000_000n; // 0.005 ETH
const SOLO_FUND_WAIT_MS = 180_000;
/// `views`: how far back the pool's events are read (public RPCs cap eth_getLogs ranges), how many deposits and
/// requests are listed, and how many bytes of a sealed share are shown.
const VIEWS_LOG_BLOCKS = 45_000;
const VIEWS_MAX_ROWS = 12;
const VIEWS_CIPHER_BYTES = 24;
/// scrypt parameters of the solo keys file (encrypted with DEVICE_PASSWORD, AES-256-GCM).
const SOLO_SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

import { spawn, spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { SigningKey, Transaction, computeAddress, parseEther } from '../member/node_modules/ethers/lib.esm/index.js';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const EXE = process.platform === 'win32' ? '.exe' : '';
const TARGET_DIR = process.env.CARGO_TARGET_DIR || join(ROOT, 'target');
// Release binaries when built: the real OpenRouter (Cloudflare) drops a TLS handshake that takes more than
// ~15s, which a debug build of the 2PC does not meet. Debug is enough for the local mock.
const PROFILE =
  process.env.DEVICE_PROFILE || (existsSync(join(TARGET_DIR, 'release', 'minter' + EXE)) ? 'release' : 'debug');
const binary = (name) => join(TARGET_DIR, PROFILE, name + EXE);

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    dir: { type: 'string', default: join(ROOT, 'e2e', 'runs', 'device') },
    index: { type: 'string' },
    'rpc-url': { type: 'string' },
    addr: { type: 'string' },
    'socks-port': { type: 'string', default: String(TOR_SOCKS_PORT) },
    'tor-proxy': { type: 'string' },
    'no-tor': { type: 'boolean', default: false },
    'openrouter-host': { type: 'string', default: 'openrouter.ai' },
    'extra-root-ca': { type: 'string' },
    cards: { type: 'string', multiple: true },
    file: { type: 'string' },
    cap: { type: 'string', default: DEFAULT_CAP_USD },
    deposit: { type: 'string', default: DEFAULT_DEPOSIT_USD },
    model: { type: 'string' },
    'no-ask': { type: 'boolean', default: false },
  },
});
const DIR = resolve(values.dir);
const at = (name) => join(DIR, name);

// --- output ---

let currentStage = null;
function emit(step, state, detail = '') {
  console.log(PROGRESS_PREFIX + JSON.stringify({ step, state, detail }));
}
function stage(id, detail = '') {
  if (currentStage) emit(currentStage, 'done');
  currentStage = id;
  emit(id, 'start', detail);
}
function finish() {
  if (currentStage) emit(currentStage, 'done');
  currentStage = null;
}
const log = (text) => console.error(text);

// --- helpers ---

function env(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  checkKey(name, value);
  return value;
}

/// GAS_KEY / RELAY_KEY must be private keys: an account address pasted there fails deep inside cast otherwise.
function checkKey(name, value) {
  if (!name.endsWith('_KEY') || !value) return;
  const v = value.trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`${name} is an account address; enter that account's private key (0x + 64 hex characters)`);
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(v)) throw new Error(`${name} is not a private key (expected 0x + 64 hex characters)`);
}
for (const name of ['GAS_KEY', 'RELAY_KEY']) checkKey(name, process.env[name]);

const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/// `retry`: a regex of errors worth retrying (PRESEND_RETRY_RE for writes, READ_RETRY_RE for reads), matched
/// against the child's whole stderr (kept on the error as `.stderr`), or a function deciding from that text.
function run(command, args, opts = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      return runOnce(command, args, opts);
    } catch (error) {
      const text = `${error.message}
${error.stderr ?? ''}`;
      const again = typeof opts.retry === 'function' ? opts.retry(text) : opts.retry?.test(text);
      if (!again || attempt >= RETRY_ATTEMPTS) throw error;
      log(`transient error (attempt ${attempt}/${RETRY_ATTEMPTS}), retrying: ${error.message}`);
      sleepSync(RETRY_DELAY_MS);
    }
  }
}

function runOnce(command, args, { extraEnv = {}, cwd = DIR, input, expectCode = 0 } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    env: { ...process.env, NO_COLOR: '1', ...extraEnv },
    input,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.stderr) log(result.stderr.trimEnd());
  if (result.status !== expectCode) {
    const last = (result.stderr || result.stdout || '').trim().split('\n').filter(Boolean).at(-1) ?? '';
    const err = new Error(`${command.split(/[\\/]/).at(-1)} ${args[0] ?? ''} failed: ${last}`);
    throw Object.assign(err, { stderr: result.stderr ?? '' });
  }
  return result.stdout;
}

const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));
const writeJson = (path, value) => writeFileSync(path, JSON.stringify(value, null, 2));

function config() {
  if (!existsSync(at('config.json'))) throw new Error('this device has no keys yet; run init first');
  return readJson(at('config.json'));
}

function group() {
  if (!existsSync(at('group.json'))) throw new Error('this device has not joined a group yet; run join first');
  return readJson(at('group.json'));
}

// --- chain calls over Tor ---

/// Random per process: separate runs never share a circuit.
const RUN_ID = randomBytes(8).toString('hex');
/// The Tor proxy this command's cast/forge calls use: set once in main when the proxy answers, else null.
let chainProxy = null;

/// Environment that puts one cast/forge call on a Tor circuit of its own. Foundry honours ALL_PROXY (socks5h: the
/// RPC host is resolved by Tor), and Tor keeps streams with different SOCKS username/password on different circuits
/// (IsolateSOCKSAuth, on by default). `scope` is the account the call names (`acct-0x..`) or `public`, so the
/// relay account, the gas key and a deployer are never read over one circuit. A loopback or LAN RPC (a local
/// anvil, an own node) is not reachable through Tor and is called direct.
export function chainEnv(rpcUrl, scope, proxy = chainProxy, runId = RUN_ID) {
  if (!proxy || isLocalHost(new URL(rpcUrl).hostname)) return {};
  const url = new URL(proxy);
  url.username = encodeURIComponent(CHAIN_TOR_PREFIX);
  url.password = encodeURIComponent(`${runId}-${scope}`);
  const value = url.toString();
  return { ALL_PROXY: value, HTTPS_PROXY: value, HTTP_PROXY: value, NO_PROXY: '' };
}

export function isLocalHost(host) {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h === '::1' || /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)
    || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^169\.254\./.test(h) || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h);
}

/// `proxy` when something accepts a TCP connection at its host and port within PROXY_PROBE_TIMEOUT_MS, else null.
export function reachableProxy(proxy) {
  if (!proxy) return Promise.resolve(null);
  const { hostname, port } = new URL(proxy);
  return new Promise((done) => {
    const socket = connect({ host: hostname.replace(/^\[|\]$/g, ''), port: Number(port) || 1080 });
    const end = (ok) => { socket.destroy(); done(ok ? proxy : null); };
    socket.setTimeout(PROXY_PROBE_TIMEOUT_MS, () => end(false));
    socket.once('connect', () => end(true));
    socket.once('error', () => end(false));
  });
}

/// The proxy this device's member uses: --no-tor / --tor-proxy on the command line, else the device's config.
function configuredProxy() {
  if (values['no-tor']) return null;
  if (values['tor-proxy']) return values['tor-proxy'];
  if (existsSync(at('config.json'))) return readJson(at('config.json')).torProxy ?? null;
  return positionals[0] === 'solo' ? DEFAULT_TOR_PROXY : null;
}

const acct = (address) => `acct-${address.toLowerCase()}`;

// Private keys never go on a command line: arguments are visible to every local process and to process-audit
// logs, and cast/forge take a raw key only as `--private-key` (Foundry 1.5 has no environment variable for it).
// So addresses are derived and transactions signed here; cast only publishes the signed transaction, and forge
// gets the deployer key in its environment (DEPLOYER_KEY, read by Deploy.s.sol).
const hexKey = (key) => (key.trim().startsWith('0x') ? key.trim() : '0x' + key.trim());
export const addressOf = (key) => computeAddress(hexKey(key));

/// A signed legacy (EIP-155) transaction: `raw` to publish and its hash.
export function signTx(key, { chainId, nonce, gasPrice, gasLimit, to, data = '0x', value = 0n }) {
  const tx = Transaction.from({ type: 0, chainId, nonce, gasPrice, gasLimit, to, data, value });
  tx.signature = new SigningKey(hexKey(key)).sign(tx.unsignedHash);
  return { raw: tx.serialized, hash: tx.hash };
}

/// `cast send` without the key on the command line: signs here, publishes with cast and waits for the receipt.
/// Write errors from before acceptance (PRESEND_RETRY_RE) are retried with a fresh nonce.
function sendTx(rpcUrl, key, { to, sig = null, args = [], value = 0n }) {
  const from = addressOf(key);
  const extraEnv = chainEnv(rpcUrl, acct(from));
  const read = ([cmd, ...rest]) => BigInt(run('cast', [cmd, '--rpc-url', rpcUrl, ...rest], { retry: READ_RETRY_RE, extraEnv }).trim());
  const chainId = read(['chain-id']);
  const call = sig ? [sig, ...args] : [];
  const data = sig ? run('cast', ['calldata', ...call]).trim() : '0x';
  for (let attempt = 1; ; attempt++) {
    const { raw, hash } = signTx(key, {
      chainId,
      nonce: Number(read(['nonce', '--block', 'pending', from])),
      gasPrice: (read(['gas-price']) * BigInt(SEND_GAS_PRICE_PCT)) / 100n,
      gasLimit: (read(['estimate', '--from', from, '--value', String(value), to, ...call]) * BigInt(SEND_GAS_LIMIT_PCT)) / 100n,
      to,
      data,
      value,
    });
    try {
      return runOnce('cast', ['publish', '--rpc-url', rpcUrl, raw], { extraEnv });
    } catch (error) {
      const text = `${error.message}
${error.stderr ?? ''}`;
      // Already in the node's pool: wait for it rather than sign a second one with the next nonce.
      if (/already known/i.test(text)) return run('cast', ['receipt', '--rpc-url', rpcUrl, hash], { retry: READ_RETRY_RE, extraEnv });
      if (!PRESEND_RETRY_RE.test(text) || attempt >= RETRY_ATTEMPTS) throw error;
      log(`transient error (attempt ${attempt}/${RETRY_ATTEMPTS}), retrying: ${error.message}`);
      sleepSync(RETRY_DELAY_MS);
    }
  }
}

function memberArgs(cfg) {
  return [
    join(ROOT, 'member', 'src', 'cli.ts'),
    '--store', at('wallet.json'),
    '--openrouter-host', cfg.openrouterHost,
    ...(cfg.extraRootCa ? ['--extra-root-ca', cfg.extraRootCa] : []),
    ...(cfg.torProxy ? ['--tor-proxy', cfg.torProxy] : ['--no-tor-i-understand']),
  ];
}

const WRITES = new Set(['deposit', 'request', 'withdraw', 'reclaim', 'init', 'ask']);

/// Which env key signs each on-chain member write (the nonce guard below watches that account).
const WRITE_SIGNER_ENV = { deposit: 'GAS_KEY', request: 'RELAY_KEY', withdraw: 'RELAY_KEY', reclaim: 'RELAY_KEY' };

function member(cfg, args, input) {
  if (WRITE_SIGNER_ENV[args[0]] === 'RELAY_KEY') checkRelay();
  const signerKey = process.env[WRITE_SIGNER_ENV[args[0]]];
  const signer = signerKey ? addressOf(signerKey) : null;
  const nonce = () => run('cast', ['nonce', '--block', 'pending', '--rpc-url', cfg.rpcUrl, signer], { retry: READ_RETRY_RE, extraEnv: chainEnv(cfg.rpcUrl, acct(signer)) }).trim();
  const before = signer ? nonce() : null;
  // Writes: retry known pre-send errors, or a timeout/network error when the signer's nonce shows nothing was sent.
  const writeRetry = (text) => PRESEND_RETRY_RE.test(text)
    || (signer !== null && READ_RETRY_RE.test(text) && (sleepSync(DEPLOY_NONCE_SETTLE_MS), nonce() === before));
  return run(process.execPath, [...memberArgs(cfg), ...args], {
    input,
    retry: WRITES.has(args[0]) ? writeRetry : READ_RETRY_RE,
    extraEnv: {
      MEMBER_STORE_PASSWORD: env('DEVICE_PASSWORD'),
      DEPOSITOR_KEY: process.env.GAS_KEY ?? '',
      RELAY_KEY: process.env.RELAY_KEY ?? '',
    },
  });
}

/// The request sender is public: it must be set, and must not be this member's own depositor (GAS_KEY).
function checkRelay() {
  const relay = env('RELAY_KEY');
  if (process.env.GAS_KEY && addressOf(relay).toLowerCase() === addressOf(process.env.GAS_KEY).toLowerCase()) {
    throw new Error("RELAY_KEY is the gas key's account: requests sent from it are linked to this member");
  }
}

function notes(cfg) {
  const view = { notes: [], sessions: [] };
  for (const line of member(cfg, ['notes']).split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts[0] === 'note') {
      view.notes.push({ index: Number(parts[1]), usd: Number(parts[2].replace(/[^0-9.]/g, '')), status: parts[4] });
    } else if (parts[0] === 'session') {
      view.sessions.push({ id: parts[1], state: parts.slice(4).join(' ') });
    }
  }
  return view;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const blockNumber = (rpcUrl) => Number(run('cast', ['block-number', '--rpc-url', rpcUrl], { retry: READ_RETRY_RE, extraEnv: chainEnv(rpcUrl, 'public') }).trim());

const chainId = (rpcUrl) => Number(run('cast', ['chain-id', '--rpc-url', rpcUrl], { retry: READ_RETRY_RE, extraEnv: chainEnv(rpcUrl, 'public') }).trim());

/// Waits until the chain is `n` blocks past now, so a lagging replica has seen the last write.
/// Skipped on a local dev chain (anvil), which mines only when a transaction arrives and has no lagging replicas.
async function waitBlocks(rpcUrl, n) {
  if (chainId(rpcUrl) === LOCAL_CHAIN_ID) return;
  const target = blockNumber(rpcUrl) + n;
  const end = Date.now() + BLOCK_WAIT_TIMEOUT_MS;
  while (blockNumber(rpcUrl) < target) {
    if (Date.now() > end) throw new Error(`the chain did not reach block ${target} in time`);
    await sleep(BLOCK_POLL_MS);
  }
}

// --- commands ---

/// Starts Tor as this device's SOCKS proxy (member traffic only), prints `ready` with the proxy URL once the
/// circuit is up, and keeps Tor in the foreground until killed.
async function tor() {
  const socksPort = Number(values['socks-port']);
  const torBin = process.env.TOR_BIN || 'tor';
  const dataDir = at('tor-data');
  mkdirSync(dataDir, { recursive: true });
  const torrc = at('torrc');
  writeFileSync(
    torrc,
    [
      `SocksPort ${socksPort}`,
      `DataDirectory ${dataDir}`,
      'Log notice stdout',
      '',
    ].join('\n'),
  );
  stage('tor', 'starting Tor for this device\'s member traffic');
  const child = spawn(torBin, ['-f', torrc], { cwd: DIR });
  const killChild = () => child.kill();
  process.on('SIGTERM', killChild);
  process.on('SIGINT', killChild);
  let booted = false;
  const timer = setTimeout(() => {
    if (!booted) {
      emit('tor', 'fail', 'Tor did not finish bootstrapping in time');
      child.kill();
      process.exit(1);
    }
  }, TOR_BOOT_TIMEOUT_MS);
  const onLine = (line) => {
    log(line);
    const pct = /Bootstrapped (\d+)%/.exec(line);
    if (pct) emit('tor', 'info', `bootstrapped ${pct[1]}%`);
    if (pct && pct[1] === '100' && !booted) {
      booted = true;
      clearTimeout(timer);
      emit('tor', 'ready', `socks5h://127.0.0.1:${socksPort}`);
      finish();
    }
  };
  let buffer = '';
  const feed = (chunk) => {
    buffer += chunk;
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop();
    lines.forEach(onLine);
  };
  child.stdout.on('data', feed);
  child.stderr.on('data', feed);
  child.on('error', (error) => {
    emit('tor', 'fail', `could not start ${torBin}: ${error.message}`);
    process.exit(1);
  });
  const code = await new Promise((r) => child.on('close', r));
  if (!booted) emit('tor', 'fail', `Tor exited (code ${code})`);
  process.exit(booted ? 0 : 1);
}

/// S2: this device's minter keys and its public card.
async function init() {
  const index = Number(values.index);
  if (![0, 1, 2].includes(index)) throw new Error('--index must be 0, 1 or 2');
  const rpcUrl = values['rpc-url'];
  const addr = values.addr;
  if (!rpcUrl) throw new Error('--rpc-url is required');
  if (!addr || !/^[^:\s]+:\d+$/.test(addr)) throw new Error('--addr must be host:port (this laptop\'s LAN address)');
  if (addr.includes('.onion')) throw new Error('minters do not run over Tor; --addr must be a LAN host:port');
  if (existsSync(at('store.json'))) throw new Error(`${DIR} already holds a device; use another --dir or delete it`);
  mkdirSync(DIR, { recursive: true });
  const password = env('DEVICE_PASSWORD');
  const gasAddress = addressOf(env('GAS_KEY'));

  stage('keys', `minter ${index}: signing key and share-receiving key`);
  run(binary('minter'), ['init', '--index', String(index), '--store', at('store.json'), '--out-publics', at('public.json')], {
    extraEnv: { MINTER_STORE_PASSWORD: password },
  });
  const pub = readJson(at('public.json'));
  const cfg = {
    index,
    addr,
    rpcUrl,
    torProxy: values['no-tor'] ? null : values['tor-proxy'] || DEFAULT_TOR_PROXY,
    openrouterHost: values['openrouter-host'],
    extraRootCa: values['extra-root-ca'] ? resolve(values['extra-root-ca']) : null,
    gasAddress,
  };
  writeJson(at('config.json'), cfg);
  const cardPath = at(`device-${index}.json`);
  writeJson(cardPath, {
    kind: 'iceberg-device-card',
    index,
    eth_address: pub.eth_address,
    x25519_public_key: pub.x25519_public_key,
    addr,
    depositor: gasAddress,
  });
  emit('keys', 'info', cardPath);
  finish();
}

/// S3 + S4 on the treasurer's device: split the management key for the three cards, deploy the pool,
/// fund each depositor with MockUSD, and write one join file per device.
async function found() {
  const cfg = config();
  if (cfg.index !== 0) throw new Error('only device 0 (the treasurer) founds the group');
  const cards = [...(values.cards ?? []), ...positionals.slice(1)].map((path) => readJson(resolve(path)));
  if (cards.length !== 3) throw new Error('--cards needs the three device cards');
  cards.sort((a, b) => a.index - b.index);
  cards.forEach((card, i) => {
    if (card.kind !== 'iceberg-device-card' || card.index !== i) throw new Error(`need one card for each device 0, 1 and 2`);
  });
  const deployerKey = env('GAS_KEY');
  const managementKey = readFileSync(0, 'utf8').trim();
  if (!managementKey) throw new Error('the OpenRouter management key is expected on stdin');

  stage('split', '2-of-3 split of the management key, one sealed bundle per device');
  const bundles = at('bundles');
  rmSync(bundles, { recursive: true, force: true });
  run(binary('dealer'), [
    'split',
    '--pk0', cards[0].x25519_public_key,
    '--pk1', cards[1].x25519_public_key,
    '--pk2', cards[2].x25519_public_key,
    '--out-dir', bundles,
  ], { input: `${managementKey}\n` });

  stage('deploy', 'pool contract with the three minters, threshold 2 and the depositor allow-list');
  mkdirSync(join(ROOT, 'contracts', 'deployments'), { recursive: true });
  const deployer = addressOf(deployerKey);
  const deployEnv = chainEnv(cfg.rpcUrl, acct(deployer));
  const pendingNonce = () => run('cast', ['nonce', '--block', 'pending', '--rpc-url', cfg.rpcUrl, deployer], { retry: READ_RETRY_RE, extraEnv: deployEnv }).trim();
  const startNonce = pendingNonce();
  const local = chainId(cfg.rpcUrl) === LOCAL_CHAIN_ID;
  run('forge', [
    'script', 'script/Deploy.s.sol', '--rpc-url', cfg.rpcUrl, '--broadcast', '--slow',
    '--timeout', '120', '--retries', '5',
    ...(local ? [] : ['--skip-simulation', '--gas-estimate-multiplier', String(DEPLOY_GAS_MULTIPLIER_PCT)]),
  ], {
    cwd: join(ROOT, 'contracts'),
    // Retry only while the deployer's nonce has not moved, i.e. nothing was broadcast (no duplicate deploys).
    retry: () => {
      sleepSync(DEPLOY_NONCE_SETTLE_MS);
      return pendingNonce() === startNonce;
    },
    extraEnv: {
      ...deployEnv,
      DEPLOYER_KEY: hexKey(deployerKey),
      TREASURER: cfg.gasAddress,
      MINTER_0: cards[0].eth_address,
      MINTER_1: cards[1].eth_address,
      MINTER_2: cards[2].eth_address,
      DEPOSITORS: cards.map((c) => c.depositor).join(','),
      MAX_CAP: String(MAX_CAP_MICRO),
      MINTER_FEE: String(MINTER_FEE_MICRO),
      TREASURER_FEE: String(TREASURER_FEE_MICRO),
      MINT_DEADLINE_SECONDS: String(MINT_DEADLINE_SECS),
      SESSION_LIFETIME_SECONDS: String(process.env.SESSION_LIFETIME_SECS || SESSION_LIFETIME_SECS),
      SETTLE_DELAY_SECONDS: String(SETTLE_DELAY_SECS),
      SETTLE_DEADLINE_SECONDS: String(SETTLE_DEADLINE_SECS),
    },
  });
  const deployedOn = chainId(cfg.rpcUrl);
  const deployment = readJson(join(ROOT, 'contracts', 'deployments', `${deployedOn}.json`));
  emit('deploy', 'info', `pool ${deployment.pool} on chain ${deployedOn}`);

  stage('fund', `$${FUND_MICRO / 1e6} test tokens to each device's deposit address`);
  for (const card of cards) {
    sendTx(cfg.rpcUrl, deployerKey, { to: deployment.token, sig: 'mint(address,uint256)', args: [card.depositor, String(FUND_MICRO)] });
  }
  await waitBlocks(cfg.rpcUrl, 1);

  stage('export', 'one join file per device: group config and its sealed share bundle');
  const peers = cards.map(({ index, eth_address, x25519_public_key, addr }) => ({ index, eth_address, x25519_public_key, addr }));
  const out = at('join');
  mkdirSync(out, { recursive: true });
  for (const card of cards) {
    writeJson(join(out, `join-${card.index}.json`), {
      kind: 'iceberg-join',
      index: card.index,
      chainId: deployedOn,
      pool: deployment.pool,
      token: deployment.token,
      deployBlock: deployment.deployBlock,
      peers,
      bundle: readJson(join(bundles, `bundle-${card.index}.json`)),
    });
  }
  rmSync(bundles, { recursive: true, force: true });
  emit('export', 'info', out);
  finish();
}

/// S6 prerequisite on every device: import this device's bundle and the group config, create the member wallet.
async function join_() {
  const cfg = config();
  const file = values.file ? readJson(resolve(values.file)) : null;
  if (!file || file.kind !== 'iceberg-join') throw new Error('--file must be a join file from the treasurer');
  if (file.index !== cfg.index) throw new Error(`this join file is for device ${file.index}, this is device ${cfg.index}`);
  const password = env('DEVICE_PASSWORD');

  stage('shares', 'import this device\'s sealed shares into the minter keystore');
  writeJson(at('bundle.json'), file.bundle);
  try {
    run(binary('minter'), ['import-shares', '--store', at('store.json'), '--bundle', at('bundle.json')], {
      extraEnv: { MINTER_STORE_PASSWORD: password },
    });
  } finally {
    rmSync(at('bundle.json'), { force: true });
  }
  writeJson(at('peers.json'), file.peers);
  writeJson(at('group.json'), { chainId: file.chainId, pool: file.pool, token: file.token, deployBlock: file.deployBlock });

  stage('wallet', 'member wallet for this device');
  if (!existsSync(at('wallet.json'))) {
    member(cfg, ['init', '--rpc-url', cfg.rpcUrl, '--pool', file.pool, '--deploy-block', String(file.deployBlock)]);
  }
  finish();
}

/// A minter whose card names a loopback address (a solo group) listens there only; otherwise on the LAN.
export function listenHost(addr) {
  const host = addr.split(':').slice(0, -1).join(':');
  return host === SOLO_HOST || host === 'localhost' ? SOLO_HOST : LAN_LISTEN_HOST;
}

/// Runs this device's minter until killed. Its log lines are turned into progress lines for the UI.
async function minter() {
  const cfg = config();
  const grp = group();
  const port = cfg.addr.split(':').at(-1);
  const args = [
    'run',
    '--store', at('store.json'),
    '--state', at('state.json'),
    '--rpc-url', cfg.rpcUrl,
    '--pool', grp.pool,
    '--deploy-block', String(grp.deployBlock),
    '--openrouter-host', cfg.openrouterHost,
    ...(cfg.extraRootCa ? ['--extra-root-ca', cfg.extraRootCa] : []),
    '--peers', at('peers.json'),
    // Direct peer link even when the member uses Tor: 2PC over onion circuits is too slow (docs/TOR_M6_LOG.md).
    '--listen', `${listenHost(cfg.addr)}:${port}`,
    '--poll-ms', String(MINTER_POLL_MS),
  ];
  emit('minter', 'start', `minter ${cfg.index}`);
  const child = spawn(binary('minter'), args, {
    cwd: DIR,
    env: { ...process.env, NO_COLOR: '1', MINTER_STORE_PASSWORD: env('DEVICE_PASSWORD'), SENDER_KEY: env('GAS_KEY') },
  });
  const killChild = () => child.kill();
  process.on('SIGTERM', killChild);
  process.on('SIGINT', killChild);
  const watch = [
    [/waiting for peer/, 'waiting', 'waiting for another minter'],
    [/peer connected.*peer_index=(\d+).*role=(\w+)/, 'paired', (m) => `paired with minter ${m[1]} (${m[2] === 'Leader' ? 'this device leads' : 'the other device leads'})`],
    [/connecting OpenRouter joint-TLS/, 'working', 'joint TLS session with OpenRouter (2PC)'],
    [/"?minted \(2PC\)/, 'minted', 'minted a key and posted both delivery shares'],
    [/settled \(2PC\)/, 'settled', 'settled a session on-chain'],
    [/peer disconnected|follower loop disconnected/, 'waiting', 'peer left; waiting for another minter'],
  ];
  let buffer = '';
  child.stderr.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop();
    for (const line of lines) {
      log(line);
      for (const [re, state, text] of watch) {
        const m = re.exec(line);
        if (m) {
          emit('minter', state, typeof text === 'function' ? text(m) : text);
          break;
        }
      }
    }
  });
  child.stdout.on('data', (chunk) => log(String(chunk).trimEnd()));
  const code = await new Promise((r) => child.on('close', r));
  emit('minter', 'fail', `minter stopped (code ${code})`);
  process.exit(code ?? 1);
}

/// One use of the group: get a key without revealing which member asks, then ask one prompt.
async function use() {
  const cfg = config();
  group();
  const prompt = readFileSync(0, 'utf8').trim();
  const cap = Number(values.cap);

  stage('deposit', `a spendable note of at least $${values.cap}`);
  let view = notes(cfg);
  if (!view.notes.some((n) => n.status === 'spendable' && n.usd >= cap)) {
    member(cfg, ['deposit', '--amount', values.deposit]);
    await waitBlocks(cfg.rpcUrl, 1);
    emit('deposit', 'info', `deposited $${values.deposit} from ${cfg.gasAddress.slice(0, 10)}… (public)`);
  } else {
    emit('deposit', 'info', 'reusing an existing note; nothing public this time');
  }

  stage('request', `zero-knowledge spend of a hidden note; request for a $${values.cap} key, sent from the relay wallet`);
  member(cfg, ['request', '--cap', values.cap, '--no-wait']);
  await waitBlocks(cfg.rpcUrl, 2);
  view = notes(cfg);
  const session = view.sessions.at(-1);
  emit('request', 'info', `session ${session.id.slice(0, 10)}…`);

  stage('mint', 'waiting for two online minters to create the key together');
  const deadline = Date.now() + FETCH_TIMEOUT_MS;
  let key = null;
  while (!key) {
    const out = member(cfg, ['fetch']);
    key = out.split('\n').map((l) => l.trim()).find((l) => l.startsWith('sk-or-')) ?? null;
    if (key) break;
    if (Date.now() > deadline) throw new Error('no minters minted the key before the deadline; reclaim the deposit with member reclaim');
    await sleep(FETCH_POLL_MS);
  }

  stage('fetch', 'decrypted and combined the two delivery shares');
  emit('fetch', 'info', `key ${key.slice(0, 14)}… (cap $${values.cap}; the key may spend cap - fees)`);
  if (values['no-ask']) {
    finish();
    return;
  }

  stage('ask', 'one prompt with the new key; the provider sees the prompt, not which member sent it');
  const reply = member(cfg, ['ask', ...(values.model ? ['--model', values.model] : [])], prompt || 'Say hello.').trim();
  emit('ask', 'reply', reply);
  finish();
}

/// One planner call with the newest delivered key (the iceberg engine runs this once per model call).
/// Prints only the model's reply, so the caller reads stdout as the planner's raw output.
async function chat() {
  const cfg = config();
  group();
  const call = readFileSync(0, 'utf8');
  if (!call.trim()) throw new Error('no call on stdin');
  const reply = member(cfg, ['ask', '--json', ...(values.model ? ['--model', values.model] : [])], call);
  process.stdout.write(reply.trim());
}

async function status() {
  const out = { dir: DIR, keys: false, joined: false, wallet: false };
  if (existsSync(at('config.json'))) {
    const cfg = readJson(at('config.json'));
    Object.assign(out, { keys: true, index: cfg.index, addr: cfg.addr, rpcUrl: cfg.rpcUrl, tor: Boolean(cfg.torProxy), card: at(`device-${cfg.index}.json`) });
  }
  if (existsSync(at('group.json'))) Object.assign(out, { joined: true, ...readJson(at('group.json')) });
  out.wallet = existsSync(at('wallet.json'));
  if (existsSync(at('join'))) out.joinDir = at('join');
  out.solo = existsSync(at(SOLO_FILE));
  emit('status', 'info', JSON.stringify(out));
}

// --- solo group (test setup: one computer plays all three devices) ---

const soloDir = (i) => (i === 0 ? DIR : join(DIR, SOLO_DIR, `device-${i}`));

/// The generated gas keys of devices 1 and 2, encrypted with DEVICE_PASSWORD (never written in plaintext).
export function sealKeys(keys, password) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = scryptSync(password, salt, 32, SOLO_SCRYPT);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(keys), 'utf8'), c.final()]);
  return { kind: 'iceberg-solo-keys', kdf: 'scrypt', salt: salt.toString('hex'), iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), ct: ct.toString('hex') };
}

export function openKeys(sealed, password) {
  const key = scryptSync(password, Buffer.from(sealed.salt, 'hex'), 32, SOLO_SCRYPT);
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'hex'));
  d.setAuthTag(Buffer.from(sealed.tag, 'hex'));
  try {
    return JSON.parse(Buffer.concat([d.update(Buffer.from(sealed.ct, 'hex')), d.final()]).toString('utf8'));
  } catch {
    throw new Error('wrong device password (it does not open this sealed key file)');
  }
}

/// Gas keys of devices 0..2: device 0's from GAS_KEY, the others generated once and kept sealed.
function soloKeys() {
  const password = env('DEVICE_PASSWORD');
  const path = at(SOLO_KEYS_FILE);
  let peers;
  if (existsSync(path)) {
    peers = openKeys(readJson(path), password);
  } else {
    peers = [1, 2].map(() => '0x' + randomBytes(32).toString('hex'));
    writeJson(path, sealKeys(peers, password));
  }
  return [env('GAS_KEY'), ...peers];
}

/// Runs this script for one device folder of the solo group. Its progress lines go to the log (or on, with
/// `forward`), and a failure comes back as an error carrying the child's own reason.
/// Run this script as device `i` and pass its progress on line by line as it comes (a solo setup's deploy takes
/// minutes; buffering it would leave the UI with no news until the end).
function self(i, args, { gasKey, input, forward = false } = {}) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), ...args, '--dir', soloDir(i)], {
      env: { ...process.env, GAS_KEY: gasKey },
    });
    let failed = null;
    let buffer = '';
    const onLine = (line) => {
      if (!line) return;
      if (!line.startsWith(PROGRESS_PREFIX)) return log(line);
      const e = JSON.parse(line.slice(PROGRESS_PREFIX.length));
      if (e.state === 'fail') failed = e.detail;
      if (forward) console.log(line);
      else log(`[device ${i}] ${e.step} ${e.state} ${e.detail ?? ''}`.trimEnd());
    };
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop();
      lines.forEach(onLine);
    });
    child.stderr.on('data', (chunk) => process.stderr.write(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      onLine(buffer);
      if (code === 0) resolveRun();
      else reject(new Error(`device ${i} ${args[0]}: ${failed ?? `exit code ${code}`}`));
    });
    child.stdin.end(input ?? '');
  });
}

async function solo() {
  const rpcUrl = values['rpc-url'];
  if (!rpcUrl) throw new Error('--rpc-url is required');
  const marked = existsSync(at(SOLO_FILE));
  if (!marked && existsSync(at('group.json'))) throw new Error(`${DIR} already belongs to a real group; use another --dir`);
  if (!marked && existsSync(at('config.json'))) throw new Error(`${DIR} already has device keys; use another --dir for a solo group`);
  mkdirSync(DIR, { recursive: true });
  writeJson(at(SOLO_FILE), { kind: 'iceberg-solo-group', note: 'test setup: this computer runs all three minters', devices: [0, 1, 2].map(soloDir) });
  const managementKey = readFileSync(0, 'utf8').trim();

  stage('peers', "gas keys for devices 1 and 2, funded from this device's gas key");
  const keys = soloKeys();
  const balance = (addr) => BigInt(run('cast', ['balance', '--rpc-url', rpcUrl, addr], { retry: READ_RETRY_RE, extraEnv: chainEnv(rpcUrl, acct(addr)) }).trim());
  // One send at a time from one key, each waiting for its receipt, so the funder's nonces never collide.
  for (const i of [1, 2]) {
    const addr = addressOf(keys[i]);
    if (balance(addr) >= SOLO_MIN_WEI) continue;
    sendTx(rpcUrl, keys[0], { to: addr, value: parseEther(SOLO_FUND_ETH) });
    emit('peers', 'info', `device ${i} ${addr.slice(0, 10)}… funded with ${SOLO_FUND_ETH} ETH`);
  }
  const end = Date.now() + SOLO_FUND_WAIT_MS;
  while (![1, 2].every((i) => balance(addressOf(keys[i])) >= SOLO_MIN_WEI)) {
    if (Date.now() > end) throw new Error('the funding of devices 1 and 2 did not show up in time');
    await sleep(BLOCK_POLL_MS);
  }

  stage('cards', `keys and cards of the three devices (minters on ${SOLO_HOST}:${SOLO_BASE_PORT}-${SOLO_BASE_PORT + 2})`);
  const shared = [
    '--rpc-url', rpcUrl, '--openrouter-host', values['openrouter-host'],
    ...(values['extra-root-ca'] ? ['--extra-root-ca', resolve(values['extra-root-ca'])] : []),
  ];
  for (const i of [0, 1, 2]) {
    if (existsSync(join(soloDir(i), 'config.json'))) continue;
    // Only device 0's member asks for keys, so only it uses Tor; the others never reach the network as members.
    const tor = i === 0 && !values['no-tor'] ? ['--tor-proxy', values['tor-proxy'] || DEFAULT_TOR_PROXY] : ['--no-tor'];
    await self(i, ['init', '--index', String(i), '--addr', `${SOLO_HOST}:${SOLO_BASE_PORT + i}`, ...tor, ...shared], { gasKey: keys[i] });
  }

  if (!existsSync(join(DIR, 'join', 'join-2.json'))) {
    if (!managementKey) throw new Error('the OpenRouter management key is expected on stdin');
    finish();
    const cards = [0, 1, 2].map((i) => join(soloDir(i), `device-${i}.json`));
    await self(0, ['found', '--cards', ...cards], { gasKey: keys[0], input: `${managementKey}\n`, forward: true });
  }

  stage('join', 'each device imports its join file');
  for (const i of [0, 1, 2]) {
    if (existsSync(join(soloDir(i), 'group.json'))) continue;
    await self(i, ['join', '--file', join(DIR, 'join', `join-${i}.json`)], { gasKey: keys[i] });
  }
  finish();
}

/// The three minters of a solo group, each with its own gas key, until stopped. Their progress lines are passed
/// on with the minter's index; when one stops, the others are stopped too.
async function soloMinters() {
  if (!existsSync(at(SOLO_FILE))) throw new Error('this device is not a solo group; run solo first');
  const keys = soloKeys();
  const children = [0, 1, 2].map((i) => {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), 'minter', '--dir', soloDir(i)], {
      env: { ...process.env, GAS_KEY: keys[i] },
    });
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop();
      for (const line of lines.filter((l) => l.startsWith(PROGRESS_PREFIX))) {
        const e = JSON.parse(line.slice(PROGRESS_PREFIX.length));
        emit('minter', e.state, `minter ${i}: ${e.detail ?? ''}`);
      }
    });
    child.stderr.on('data', (chunk) => process.stderr.write(chunk));
    return child;
  });
  const stopAll = () => children.forEach((c) => c.exitCode === null && c.kill());
  process.on('SIGTERM', stopAll);
  process.on('SIGINT', stopAll);
  const [i, code] = await Promise.race(children.map((c, k) => new Promise((r) => c.on('close', (x) => r([k, x])))));
  stopAll();
  emit('minter', 'fail', `minter ${i} stopped (code ${code})`);
  process.exit(code || 1);
}

// --- who sees what (the cloud key page's privacy panel) ---

const EVENT_SIGS = {
  Deposit: 'Deposit(uint256,uint256,uint256)',
  SessionRequested: 'SessionRequested(bytes32,uint256,bytes32)',
  Minted: 'Minted(bytes32,bytes32)',
  Delivery: 'Delivery(bytes32,uint8,bytes)',
  Settled: 'Settled(bytes32,uint256,uint256)',
  Cancelled: 'Cancelled(bytes32,uint256)',
};
const word = (data, i) => data.slice(2 + 64 * i, 2 + 64 * (i + 1));
const uint = (w) => BigInt('0x' + (w || '0')).toString();
const usd = (micro) => `$${(Number(micro) / 1e6).toFixed(6).replace(/0+$/, '').replace(/\.$/, '')}`;

/// One pool log as a public observer reads it.
export function decodePoolLog(log, topics) {
  const name = Object.keys(topics).find((n) => topics[n] === log.topics[0]?.toLowerCase());
  if (!name) return null;
  const d = log.data;
  const base = { event: name, block: Number(log.blockNumber), tx: log.transactionHash };
  switch (name) {
    case 'Deposit':
      return { ...base, commitment: log.topics[1], leafIndex: Number(uint(word(d, 0))), amount: usd(uint(word(d, 1))) };
    case 'SessionRequested':
      return { ...base, sessionId: log.topics[1], cap: usd(uint(word(d, 0))), deliveryPubKey: '0x' + word(d, 1) };
    case 'Minted':
      return { ...base, sessionId: log.topics[1], keyHash: '0x' + word(d, 0) };
    case 'Delivery': {
      const len = Number(uint(word(d, 2)));
      const bytes = d.slice(2 + 64 * 3, 2 + 64 * 3 + 2 * VIEWS_CIPHER_BYTES);
      return { ...base, sessionId: log.topics[1], shareIndex: Number(uint(word(d, 0))), sealedShare: `0x${bytes}… (${len} bytes, sealed to the member's delivery key)` };
    }
    case 'Settled':
      return { ...base, sessionId: log.topics[1], usage: usd(uint(word(d, 0))), refundLeafIndex: Number(uint(word(d, 1))) };
    default:
      return { ...base, sessionId: log.topics[1] };
  }
}

async function views() {
  const cfg = config();
  const g = group();
  const rpc = cfg.rpcUrl;
  const topics = {};
  for (const [n, sig] of Object.entries(EVENT_SIGS)) topics[n] = run('cast', ['keccak', sig]).trim().toLowerCase();
  // Every event of the pool in the range, the same read for any member: nothing here points at this member's own
  // session. Only the senders of the listed deposits and requests are looked up, all of them alike.
  const head = blockNumber(rpc);
  const from = Math.max(Number(g.deployBlock || 0), head - VIEWS_LOG_BLOCKS);
  const raw = JSON.parse(run('cast', ['logs', '--rpc-url', rpc, '--from-block', String(from), '--to-block', String(head), '--address', g.pool, '--json'], { retry: READ_RETRY_RE, extraEnv: chainEnv(rpc, 'public') }) || '[]');
  const events = raw.map((l) => decodePoolLog(l, topics)).filter(Boolean);
  const sender = (tx) => run('cast', ['tx', '--rpc-url', rpc, tx, 'from'], { retry: READ_RETRY_RE, extraEnv: chainEnv(rpc, 'public') }).trim();
  const deposits = events.filter((e) => e.event === 'Deposit').slice(-VIEWS_MAX_ROWS).map((e) => ({ ...e, from: sender(e.tx) }));
  const requests = events.filter((e) => e.event === 'SessionRequested').slice(-VIEWS_MAX_ROWS).map((e) => ({ ...e, from: sender(e.tx) }));

  // This member's own view: its notes and sessions, from its encrypted wallet (needs DEVICE_PASSWORD).
  let mine = null;
  try {
    mine = notes(cfg);
  } catch (error) {
    log(`member notes: ${error.message}`);
  }
  const sid = mine?.sessions.at(-1)?.id?.toLowerCase();
  const of = (e) => sid && e.sessionId?.toLowerCase().startsWith(sid.slice(0, 18));
  const session = sid ? events.filter(of) : [];
  const req = requests.find(of) ?? session.find((e) => e.event === 'SessionRequested');
  const minted = session.find((e) => e.event === 'Minted');

  const minterDir = existsSync(at(SOLO_FILE)) ? soloDir(1) : DIR;
  const minterId = readJson(join(minterDir, 'public.json'));
  const store = existsSync(join(minterDir, 'store.json')) ? readJson(join(minterDir, 'store.json')) : null;
  const myShare = session.find((e) => e.event === 'Delivery' && e.shareIndex === minterId.index);

  const out = {
    session: sid ?? null,
    chain: {
      who: 'anyone: a block explorer, the RPC providers',
      pool: g.pool,
      deposits,
      requests,
      this_session: session,
      cannot_tell: `which of the ${deposits.length} deposits paid for any request: the request spends a hidden note with a zero-knowledge proof`,
    },
    minter: {
      who: `minter ${minterId.index} (one of 3; any 2 together mint a key)`,
      identity: minterId,
      holds: store ? { minter_keys: `sealed (${(store.sealed_hex.length / 2) | 0} bytes, opens only with that device's password)`, management_key: 'one 2-of-3 share, never the whole key' } : null,
      saw_request: req ? { sessionId: req.sessionId, cap: req.cap, deliveryPubKey: req.deliveryPubKey } : null,
      posted: myShare ? { shareIndex: myShare.shareIndex, sealedShare: myShare.sealedShare } : null,
      never_sees: ['the API key in clear (its share is sealed to the member)', 'which deposit or member asked', 'the prompt'],
    },
    provider: {
      who: 'OpenRouter (the API provider)',
      account: "the group's shared OpenRouter account",
      api_key: minted ? `a fresh key of that account; on chain only as keyHash ${minted.keyHash}` : 'a fresh key of that account',
      client_ip: cfg.torProxy ? 'a Tor exit relay' : "this computer's IP (Tor is off on this device)",
      prompt: 'the request text after local redaction (names, addresses, keys replaced by placeholders)',
      never_sees: ['which member holds the key', 'any wallet address or deposit'],
    },
    you: {
      who: 'this device (the member)',
      deposits_from: cfg.gasAddress,
      requests_from: req?.from ?? null,
      notes: mine?.notes ?? 'locked: enter the device password',
      sessions: mine?.sessions ?? [],
      knows: ['which note paid (its secret and nullifier stay on this device)', 'the API key (both shares opened with the delivery key)'],
    },
  };
  emit('views', 'info', JSON.stringify(out));
}

const COMMANDS = { tor, init, found, join: join_, minter, use, chat, status, solo, 'solo-minters': soloMinters, views };
const command = COMMANDS[positionals[0] ?? ''];
if (process.env.DEVICE_MJS_IMPORT) {
  // imported by a test for its helpers: no command runs
} else if (!command) {
  console.error(`usage: node e2e/device.mjs <${Object.keys(COMMANDS).join('|')}> [--dir <folder>] ...`);
  process.exit(2);
} else {
  try {
    if (command !== tor) {
      chainProxy = await reachableProxy(configuredProxy());
      if (configuredProxy() && !chainProxy) log('Tor proxy not running: cast/forge calls go direct to the RPC (this IP is visible to it)');
    }
    await command();
  } catch (error) {
    emit(currentStage ?? positionals[0], 'fail', String(error?.message ?? error).split('\n')[0]);
    console.error(error?.stack ?? error);
    process.exit(1);
  }
}
