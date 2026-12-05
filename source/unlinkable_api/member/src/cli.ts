// Member command line tool (spec section 10.1). Proof of concept: the proving
// keys come from a TEST-ONLY trusted setup, and nothing here is secure against
// malicious minters.
//
// Results go to stdout, progress and warnings to stderr. Secrets come from the
// environment or a hidden prompt, never from arguments.

// --- TUNABLE PARAMETERS ---
const DEFAULT_STORE = 'member-wallet.json';
const DEFAULT_TOR_PROXY = 'socks5h://127.0.0.1:9050';
const TOR_CONNECT_TIMEOUT_MS = 60_000;
/// Random bytes of the per-run part of the Tor SOCKS credentials (circuit isolation).
const TOR_RUN_ID_BYTES = 16;
const DEFAULT_OPENROUTER_HOST = 'openrouter.ai';
/// Decimals of the pool token and of every USD amount (micro-USD).
const USD_DECIMALS = 6;
/// Delay between scans while waiting for the two delivery shares.
const DELIVERY_POLL_MS = 3_000;
/// Retries for `pool.deposit` when a load-balanced RPC lags behind `token.approve`.
const DEPOSIT_LAG_RETRIES = 4;
const DEPOSIT_LAG_DELAY_MS = 3_000;
/// Create statuses that carry a key.
const CREATE_STATUSES = [200, 201];
/// Session states of IcebergPool.SessionState.
const STATE_REQUESTED = 1n;
const STATE_MINTED = 2n;
const ENV_PASSWORD = 'MEMBER_STORE_PASSWORD';
const ENV_RELAY_KEY = 'RELAY_KEY';
const ENV_DEPOSITOR_KEY = 'DEPOSITOR_KEY';
/// Model `ask` uses when --model is not given (OpenRouter model id).
const DEFAULT_ASK_MODEL = 'openai/gpt-4o-mini';
/// Longest prompt `ask` reads from stdin. `ask --json` carries a whole planner call (system prompt, input
/// and JSON schema), so it gets more.
const MAX_PROMPT_BYTES = 64 * 1024;
const MAX_JSON_PROMPT_BYTES = 512 * 1024;

const USAGE = `usage: member <command> [options]

commands
  init      --rpc-url <url> --pool <address> --deploy-block <n>
  deposit   --amount <USD>                       (${ENV_DEPOSITOR_KEY}; direct connection)
  request   --cap <USD> [--note <i>] [--no-wait] (${ENV_RELAY_KEY})
  fetch                                          collect keys of open requests
  notes     [--show-keys]
  withdraw  --note <i> --to <address> [--amount <USD>]  (${ENV_RELAY_KEY})
  reclaim   --session <id>                       (${ENV_RELAY_KEY}) refund after a missed deadline
  ask       [--model <id>] [--json]              prompt on stdin; uses the newest open key. --json: stdin is
                                                 {"system","user","schema"} and the reply follows the schema

options
  --store <file>            wallet file (default ${DEFAULT_STORE})
  --tor-proxy <url>         Tor SOCKS proxy (default ${DEFAULT_TOR_PROXY})
  --no-tor-i-understand     connect without Tor; the RPC node and OpenRouter see your address
  --openrouter-host <host>  default ${DEFAULT_OPENROUTER_HOST}
  --extra-root-ca <pem>     one more trusted root, for a local mock

The wallet password comes from ${ENV_PASSWORD} or a prompt.`;

import { parseArgs } from 'node:util';
import {
  Contract,
  Wallet as Signer,
  formatUnits,
  getAddress,
  getBytes,
  hexlify,
  parseUnits,
  randomBytes,
  toBeHex,
} from 'ethers';
import type { JsonRpcProvider } from 'ethers';
import type { SocksProxyAgent } from 'socks-proxy-agent';
import {
  noteKeyHash,
  proveSpend,
  randomFieldElement,
  shutdownProver,
} from '@iceberg/circuits';
import {
  POOL_ABI,
  TOKEN_ABI,
  makeProvider,
  proxyReachable,
  revertName,
  scanLogs,
  sendWithRetry,
  sessionExtDataHash,
  torAgent as torAgentFor,
  withdrawExtDataHash,
} from './chain.ts';
import type { TorPurpose } from './chain.ts';
import { SHARE_INDICES, combineShares, newDeliveryKeypair, openShare } from './delivery.ts';
import { extractApiKey, parseHttpResponse } from './http.ts';
import { ask } from './ask.ts';
import { checkKey } from './keycheck.ts';
import { loadWallet, saveWallet, walletExists } from './store.ts';
import type { SessionRecord, Wallet } from './store.ts';
import { applyClosures, collectDeliveries, noteStates, syncChain } from './sync.ts';
import type { ChainView, NoteState } from './sync.ts';

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    store: { type: 'string', default: DEFAULT_STORE },
    'tor-proxy': { type: 'string', default: DEFAULT_TOR_PROXY },
    'no-tor-i-understand': { type: 'boolean', default: false },
    'openrouter-host': { type: 'string', default: DEFAULT_OPENROUTER_HOST },
    'extra-root-ca': { type: 'string' },
    'rpc-url': { type: 'string' },
    pool: { type: 'string' },
    'deploy-block': { type: 'string' },
    amount: { type: 'string' },
    cap: { type: 'string' },
    note: { type: 'string' },
    to: { type: 'string' },
    session: { type: 'string' },
    model: { type: 'string', default: DEFAULT_ASK_MODEL },
    'no-wait': { type: 'boolean', default: false },
    json: { type: 'boolean', default: false },
    'show-keys': { type: 'boolean', default: false },
    help: { type: 'boolean', default: false },
  },
});

const log = (message: string) => console.error(message);
const usd = (microUsd: bigint | string) => `$${formatUnits(microUsd, USD_DECIMALS)}`;

function required(name: keyof typeof values): string {
  const value = values[name];
  if (typeof value !== 'string' || value === '') throw new Error(`missing --${name}`);
  return value;
}

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`environment variable ${name} is not set`);
  return value;
}

function parseUsd(text: string): bigint {
  const amount = parseUnits(text, USD_DECIMALS);
  if (amount <= 0n) throw new Error('the amount must be positive');
  return amount;
}

function promptHidden(question: string): Promise<string> {
  const { stdin } = process;
  if (!stdin.isTTY) {
    return Promise.reject(new Error(`no terminal for the password prompt; set ${ENV_PASSWORD}`));
  }
  return new Promise((resolve, reject) => {
    let value = '';
    const finish = (action: () => void) => {
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
      action();
    };
    const onData = (chunk: Buffer) => {
      for (const char of chunk.toString('utf8')) {
        if (char === '\r' || char === '\n') return finish(() => resolve(value));
        if (char === '\u0003') return finish(() => reject(new Error('cancelled')));
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1);
        else value += char;
      }
    };
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function readPassword(confirm: boolean): Promise<string> {
  const fromEnv = process.env[ENV_PASSWORD];
  if (fromEnv) return fromEnv;
  const password = await promptHidden('wallet password: ');
  if (password === '') throw new Error('the password must not be empty');
  if (confirm && (await promptHidden('repeat password: ')) !== password) {
    throw new Error('the passwords differ');
  }
  return password;
}

/// Random per run: part of every Tor credential, so two runs never share a circuit.
const TOR_RUN_ID = hexlify(randomBytes(TOR_RUN_ID_BYTES)).slice(2);
let torChecked = false;

/// A Tor agent with its own circuit for `purpose` (and `scope`, e.g. the session id), or null when the user
/// chose to connect without Tor. Refuses when Tor is wanted but the proxy is unreachable.
async function torAgent(purpose: TorPurpose, scope = ''): Promise<SocksProxyAgent | null> {
  if (values['no-tor-i-understand']) {
    if (!torChecked) log('WARNING: connecting without Tor; the RPC node and OpenRouter see your network address');
    torChecked = true;
    return null;
  }
  const proxy = values['tor-proxy'];
  if (!torChecked && !(await proxyReachable(proxy))) {
    throw new Error(
      `Tor proxy ${proxy} is unreachable; start Tor, or pass --no-tor-i-understand to connect without it`,
    );
  }
  torChecked = true;
  return torAgentFor(proxy, purpose, scope, TOR_RUN_ID, TOR_CONNECT_TIMEOUT_MS);
}

interface Opened {
  path: string;
  password: string;
  wallet: Wallet;
}

async function openWallet(): Promise<Opened> {
  const path = values.store;
  if (!walletExists(path)) throw new Error(`no wallet at ${path}; run init first`);
  const password = await readPassword(false);
  return { path, password, wallet: loadWallet(path, password) };
}

const save = (opened: Opened) => saveWallet(opened.path, opened.password, opened.wallet);

/// Reads the pool events, books closed sessions into the wallet and saves it.
async function refresh(opened: Opened, provider: JsonRpcProvider): Promise<ChainView> {
  const view = await syncChain(provider, opened.wallet.config);
  if (applyClosures(opened.wallet, view.closures)) save(opened);
  return view;
}

function pickNote(wallet: Wallet, states: NoteState[], needed: bigint): number {
  if (values.note !== undefined) {
    const index = Number(values.note);
    if (!Number.isInteger(index) || !wallet.notes[index]) throw new Error(`no note ${values.note}`);
    if (states[index].status !== 'spendable') throw new Error(`note ${index} is ${states[index].status}`);
    if (BigInt(wallet.notes[index].value) < needed) throw new Error(`note ${index} is too small`);
    return index;
  }
  let best = -1;
  wallet.notes.forEach((note, index) => {
    const value = BigInt(note.value);
    if (states[index].status !== 'spendable' || value < needed) return;
    if (best < 0 || value < BigInt(wallet.notes[best].value)) best = index;
  });
  if (best < 0) throw new Error(`no spendable note holds ${usd(needed)}; notes are not merged`);
  return best;
}

/// Opens the delivery ciphertexts of one session and returns the API key, or
/// null while a share is missing.
async function keyFromDeliveries(
  session: SessionRecord,
  ciphertexts: Uint8Array[],
): Promise<string | null> {
  const keypair = {
    publicKey: getBytes(session.deliveryPublicKey),
    secretKey: getBytes(session.deliverySecretKey),
  };
  const shares = new Map<number, Uint8Array>();
  for (const ciphertext of ciphertexts) {
    const opened = await openShare(ciphertext, keypair, getBytes(session.sessionId));
    if (opened) shares.set(opened.minterIndex, opened.share);
  }
  const [first, second] = SHARE_INDICES.map((index) => shares.get(index));
  if (!first || !second) return null;
  const response = parseHttpResponse(combineShares(first, second));
  if (!CREATE_STATUSES.includes(response.status)) {
    throw new Error(`the delivered create response has HTTP status ${response.status}`);
  }
  return extractApiKey(response.body);
}

/// Stores the key, checks it against OpenRouter and prints it.
async function acceptKey(
  opened: Opened,
  session: SessionRecord,
  apiKey: string,
  sessionFee: bigint,
): Promise<void> {
  session.apiKey = apiKey;
  save(opened);
  try {
    const info = await checkKey({
      host: values['openrouter-host'],
      apiKey,
      agent: await torAgent('api', session.sessionId),
      extraRootCa: values['extra-root-ca'] ?? null,
    });
    log(
      `key check: limit ${info.limitMicroUsd === null ? 'none' : usd(info.limitMicroUsd)}, ` +
        `expires ${info.expiresAt ?? 'never'}`,
    );
    // The minters keep their fee out of the cap, so the key may spend cap - fee.
    const expected = BigInt(session.cap) - sessionFee;
    if (info.limitMicroUsd !== expected) {
      log(`WARNING: the key limit differs from cap ${usd(session.cap)} - fees ${usd(sessionFee)}`);
    }
  } catch (error) {
    log(`WARNING: ${(error as Error).message}; the key is stored but unchecked`);
  }
  console.log(apiKey);
}

async function waitForKey(
  opened: Opened,
  session: SessionRecord,
  provider: JsonRpcProvider,
  sessionFee: bigint,
): Promise<void> {
  const { pool } = opened.wallet.config;
  const requestBlock = session.requestBlock as number;
  const contract = new Contract(pool, POOL_ABI, provider);
  const mintDeadline: bigint = await contract.mintDeadlineSeconds();
  const requested = await provider.getBlock(requestBlock);
  if (!requested) throw new Error(`block ${requestBlock} not found`);
  const deadline = BigInt(requested.timestamp) + mintDeadline;

  log('waiting for the two delivery shares');
  for (;;) {
    const head = await provider.getBlock('latest');
    if (!head) throw new Error('latest block not found');
    const logs = await scanLogs(provider, pool, requestBlock, head.number);
    const ciphertexts = collectDeliveries(logs).get(session.sessionId) ?? [];
    const apiKey = await keyFromDeliveries(session, ciphertexts);
    if (apiKey) return acceptKey(opened, session, apiKey, sessionFee);
    if (BigInt(head.timestamp) > deadline) {
      throw new Error(
        `mint deadline passed without a delivery; run: member reclaim --session ${session.sessionId}`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, DELIVERY_POLL_MS));
  }
}

// --- commands ---

async function init(): Promise<void> {
  const path = values.store;
  if (walletExists(path)) throw new Error(`${path} exists; refusing to overwrite a wallet`);
  const deployBlock = Number(required('deploy-block'));
  if (!Number.isInteger(deployBlock) || deployBlock < 0) throw new Error('invalid --deploy-block');
  const config = { rpcUrl: required('rpc-url'), pool: getAddress(required('pool')), deployBlock };
  saveWallet(path, await readPassword(true), { config, notes: [], sessions: [] });
  log(`wallet created at ${path}; losing this file or its password loses the notes`);
}

async function deposit(): Promise<void> {
  const amount = parseUsd(required('amount'));
  const opened = await openWallet();
  const { wallet } = opened;
  // The deposit is public by design (spec 10.1): it connects directly.
  const provider = makeProvider(wallet.config.rpcUrl, null);
  const signer = new Signer(requiredEnv(ENV_DEPOSITOR_KEY), provider);
  const pool = new Contract(wallet.config.pool, POOL_ABI, provider);
  const token = new Contract(await pool.token(), TOKEN_ABI, provider);

  const secret = randomFieldElement();
  // Saved before sending: a note whose secret is lost cannot be spent.
  const note = { secret: secret.toString(), value: amount.toString(), origin: 'deposit' as const };
  wallet.notes.push(note);
  save(opened);
  try {
    if ((await token.allowance(signer.address, wallet.config.pool)) < amount) {
      await sendWithRetry(signer, await token.approve.populateTransaction(wallet.config.pool, amount));
    }
    const keyHash = await noteKeyHash(secret);
    const depositTx = await pool.deposit.populateTransaction(amount, keyHash);
    for (let attempt = 0; attempt < DEPOSIT_LAG_RETRIES; attempt++) {
      try {
        await sendWithRetry(signer, depositTx);
        break;
      } catch (error) {
        if (revertName(error) !== 'Panic' || attempt + 1 === DEPOSIT_LAG_RETRIES) throw error;
        await new Promise((resolve) => setTimeout(resolve, DEPOSIT_LAG_DELAY_MS));
      }
    }
  } catch (error) {
    if (revertName(error)) {
      wallet.notes.splice(wallet.notes.indexOf(note), 1);
      save(opened);
    }
    throw error;
  }
  log(`deposited ${usd(amount)}`);
}

async function request(): Promise<void> {
  const cap = parseUsd(required('cap'));
  const relayKey = requiredEnv(ENV_RELAY_KEY);
  const opened = await openWallet();
  const { wallet } = opened;
  const provider = makeProvider(wallet.config.rpcUrl, await torAgent('rpc'));
  const view = await refresh(opened, provider);
  if (cap <= view.sessionFee) {
    throw new Error(`the cap must exceed the session fees ${usd(view.sessionFee)}; the key gets cap - fees`);
  }
  const states = await noteStates(wallet.notes, view);
  const index = pickNote(wallet, states, cap);
  const note = wallet.notes[index];

  const changeSecret = randomFieldElement();
  const refundSecret = randomFieldElement();
  const refundKeyHash = await noteKeyHash(refundSecret);
  const keypair = await newDeliveryKeypair();
  const deliveryPublicKey = hexlify(keypair.publicKey);
  const { chainId } = await provider.getNetwork();

  log('proving (TEST-ONLY trusted setup)');
  const { proof, publicSignals } = await proveSpend({
    s: BigInt(note.secret),
    v: BigInt(note.value),
    leafIndex: states[index].leafIndex as number,
    tree: view.tree,
    amountOut: cap,
    sChange: changeSecret,
    extDataHash: sessionExtDataHash(refundKeyHash, deliveryPublicKey, chainId, wallet.config.pool),
  });

  const session: SessionRecord = {
    sessionId: toBeHex(publicSignals.nf, 32),
    cap: cap.toString(),
    refundSecret: refundSecret.toString(),
    deliverySecretKey: hexlify(keypair.secretKey),
    deliveryPublicKey,
    requestBlock: null,
    apiKey: null,
    closed: false,
  };
  const change = BigInt(note.value) - cap;
  const changeNote = { secret: changeSecret.toString(), value: change.toString(), origin: 'change' as const };
  // Saved before sending: the refund, change and delivery secrets must survive a crash.
  wallet.sessions.push(session);
  if (change > 0n) wallet.notes.push(changeNote);
  save(opened);

  const pool = new Contract(wallet.config.pool, POOL_ABI, provider);
  try {
    const receipt = await sendWithRetry(
      new Signer(relayKey, provider),
      await pool.requestSession.populateTransaction(
        proof,
        publicSignals.root,
        publicSignals.nf,
        cap,
        publicSignals.cmChange,
        refundKeyHash,
        deliveryPublicKey,
      ),
    );
    session.requestBlock = receipt.blockNumber;
    save(opened);
  } catch (error) {
    if (revertName(error)) {
      wallet.sessions.splice(wallet.sessions.indexOf(session), 1);
      if (change > 0n) wallet.notes.splice(wallet.notes.indexOf(changeNote), 1);
      save(opened);
    }
    throw error;
  }
  log(`requested session ${session.sessionId} with cap ${usd(cap)} (key limit ${usd(cap - view.sessionFee)})`);
  if (!values['no-wait']) await waitForKey(opened, session, provider, view.sessionFee);
}

async function fetchKeys(): Promise<void> {
  const opened = await openWallet();
  const view = await refresh(opened, makeProvider(opened.wallet.config.rpcUrl, await torAgent('rpc')));
  const waiting = opened.wallet.sessions.filter((session) => !session.apiKey && !session.closed);
  if (waiting.length === 0) log('no open request waits for a key');
  for (const session of waiting) {
    const apiKey = await keyFromDeliveries(session, view.deliveries.get(session.sessionId) ?? []);
    if (apiKey) await acceptKey(opened, session, apiKey, view.sessionFee);
    else log(`session ${session.sessionId}: not delivered yet`);
  }
}

async function notes(): Promise<void> {
  const opened = await openWallet();
  const { wallet } = opened;
  const view = await refresh(opened, makeProvider(wallet.config.rpcUrl, await torAgent('rpc')));
  const states = await noteStates(wallet.notes, view);
  let spendable = 0n;
  wallet.notes.forEach((note, index) => {
    if (states[index].status === 'spendable') spendable += BigInt(note.value);
    console.log(`note ${index}  ${usd(note.value)}  ${note.origin}  ${states[index].status}`);
  });
  console.log(`spendable total ${usd(spendable)}`);
  for (const session of wallet.sessions) {
    const state = session.closed ? 'closed' : session.apiKey ? 'key delivered' : 'waiting for key';
    const key = values['show-keys'] && session.apiKey ? `  ${session.apiKey}` : '';
    console.log(`session ${session.sessionId}  cap ${usd(session.cap)}  ${state}${key}`);
  }
}

async function withdraw(): Promise<void> {
  required('note');
  const recipient = getAddress(required('to'));
  const relayKey = requiredEnv(ENV_RELAY_KEY);
  const opened = await openWallet();
  const { wallet } = opened;
  const provider = makeProvider(wallet.config.rpcUrl, await torAgent('rpc'));
  const view = await refresh(opened, provider);
  const states = await noteStates(wallet.notes, view);
  const index = pickNote(wallet, states, 1n);
  const note = wallet.notes[index];
  const amount = values.amount === undefined ? BigInt(note.value) : parseUsd(values.amount);
  if (amount > BigInt(note.value)) throw new Error(`note ${index} holds only ${usd(note.value)}`);

  const changeSecret = randomFieldElement();
  const { chainId } = await provider.getNetwork();
  log('proving (TEST-ONLY trusted setup)');
  const { proof, publicSignals } = await proveSpend({
    s: BigInt(note.secret),
    v: BigInt(note.value),
    leafIndex: states[index].leafIndex as number,
    tree: view.tree,
    amountOut: amount,
    sChange: changeSecret,
    extDataHash: withdrawExtDataHash(recipient, chainId, wallet.config.pool),
  });

  const change = BigInt(note.value) - amount;
  const changeNote = { secret: changeSecret.toString(), value: change.toString(), origin: 'change' as const };
  if (change > 0n) {
    wallet.notes.push(changeNote);
    save(opened);
  }
  const pool = new Contract(wallet.config.pool, POOL_ABI, provider);
  try {
    await sendWithRetry(
      new Signer(relayKey, provider),
      await pool.withdraw.populateTransaction(
        proof,
        publicSignals.root,
        publicSignals.nf,
        amount,
        publicSignals.cmChange,
        recipient,
      ),
    );
  } catch (error) {
    if (change > 0n && revertName(error)) {
      wallet.notes.splice(wallet.notes.indexOf(changeNote), 1);
      save(opened);
    }
    throw error;
  }
  log(`withdrew ${usd(amount)} to ${recipient}`);
}

async function reclaim(): Promise<void> {
  const sessionId = required('session').toLowerCase();
  const relayKey = requiredEnv(ENV_RELAY_KEY);
  const opened = await openWallet();
  const { wallet } = opened;
  if (!wallet.sessions.some((session) => session.sessionId === sessionId)) {
    throw new Error(`the wallet holds no session ${sessionId}`);
  }
  const provider = makeProvider(wallet.config.rpcUrl, await torAgent('rpc'));
  const pool = new Contract(wallet.config.pool, POOL_ABI, provider);
  // The transaction names the session anyway, so this query reveals nothing more.
  const { state } = await pool.sessions(sessionId);
  let transaction;
  if (state === STATE_REQUESTED) transaction = await pool.cancel.populateTransaction(sessionId);
  else if (state === STATE_MINTED) transaction = await pool.settleTimeout.populateTransaction(sessionId);
  else throw new Error('the session is already closed');
  await sendWithRetry(new Signer(relayKey, provider), transaction);
  await refresh(opened, provider);
  log(`session ${sessionId} closed; run notes to see the refund`);
}

/// Reads the whole of stdin (the prompt is never an argument: arguments are visible to other processes).
async function readStdin(limit = MAX_PROMPT_BYTES): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += (chunk as Buffer).length;
    if (size > limit) throw new Error(`the prompt is longer than ${limit} bytes`);
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

/// `ask --json` input: one structured call (the Iceberg planner's), every field checked.
function jsonCall(raw: string): { system: string; prompt: string; schema: object } {
  let call: { system?: unknown; user?: unknown; schema?: unknown };
  try {
    call = JSON.parse(raw);
  } catch {
    throw new Error('ask --json: stdin is not JSON');
  }
  if (typeof call?.system !== 'string' || typeof call.user !== 'string' || !call.user
      || typeof call.schema !== 'object' || call.schema === null || Array.isArray(call.schema)) {
    throw new Error('ask --json: stdin must be {"system": string, "user": string, "schema": object}');
  }
  return { system: call.system, prompt: call.user, schema: call.schema };
}

async function askCommand(): Promise<void> {
  const raw = await readStdin(values.json ? MAX_JSON_PROMPT_BYTES : MAX_PROMPT_BYTES);
  if (!raw) throw new Error('no prompt on stdin');
  const call = values.json ? jsonCall(raw) : { system: undefined, prompt: raw, schema: undefined };
  const opened = await openWallet();
  const session = opened.wallet.sessions.filter((entry) => entry.apiKey && !entry.closed).at(-1);
  if (!session?.apiKey) throw new Error('no open session with a delivered key; run request and fetch first');
  log(`asking ${values.model} with the key of session ${session.sessionId.slice(0, 10)}…; the provider sees this prompt`);
  const reply = await ask({
    host: values['openrouter-host'],
    apiKey: session.apiKey,
    model: values.model,
    prompt: call.prompt,
    system: call.system,
    schema: call.schema,
    agent: await torAgent('api', session.sessionId),
    extraRootCa: values['extra-root-ca'] ?? null,
  });
  if (reply.costUsd !== null) log(`cost $${reply.costUsd}`);
  console.log(reply.text);
}

const COMMANDS: Record<string, () => Promise<void>> = {
  init,
  deposit,
  request,
  fetch: fetchKeys,
  notes,
  withdraw,
  reclaim,
  ask: askCommand,
};

const command = COMMANDS[positionals[0] ?? ''];
if (values.help || !command || positionals.length !== 1) {
  console.error(USAGE);
  process.exit(values.help ? 0 : 2);
}
try {
  await command();
  await shutdownProver();
  process.exit(0);
} catch (error) {
  const name = revertName(error);
  console.error(`error: ${name ? `the pool rejected the transaction (${name})` : (error as Error).message}`);
  process.exit(1);
}
