// TUNABLE PARAMETERS
const DEFAULT_RPC = {                       // used by the phone ONLY for its own freeze; editable on the page
  11155111: "https://ethereum-sepolia-rpc.publicnode.com",   // third party: sees the phone's IP and the wallet address
  31337: `http://${typeof location === "undefined" ? "127.0.0.1" : location.hostname}:8545`,   // local anvil on the PC (must listen on the LAN address)
};
const STORE_KEY = "iceberg.phone.v1";
const RECEIPT_TIMEOUT_MS = 120_000;
const FREEZE_GAS = 100_000n;                // same cap as the PC signer's MAX_GAS_PAUSE
const ADMIN_KEY = "iceberg.phone.admin";    // localStorage: the admin ticket's key, so the admin panel is on every tab of this browser (also the one a pairing QR code opens)
const ADMIN_POLL_MS = 2000;                 // how often the open page asks the PC what waits for MetaMask
const PROVIDER_WAIT_MS = 3000;              // MetaMask's browser injects window.ethereum shortly after the page loads
const SENT_REPORT_TRIES = 3;                // a sent transaction's hash is reported this many times before giving up
const SCRYPT_LOG_N = 15;                    // passphrase -> storage key: scrypt N = 2^15, r 8 (32 MiB; about a second on a phone)
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAX_LOG_N = 20;                // a restored backup asking for more work than this is refused
const PASSPHRASE_MIN = 8;                   // characters

// The phone side of an Iceberg phone wallet. Built into src/iceberg_engine/phone_page.html
// (node wallet/scripts/build-phone.mjs); the app serves that file, never this one.
//
// This page holds, per paired wallet, in this browser's localStorage:
//   secret       32 bytes. The phone's share of the PC keystore key. Sent to the PC at login, encrypted with the
//                one-time pairing key from the QR code. Without it the PC cannot decrypt the session key.
//   guardianKey  a key that can ONLY freeze the wallet (and cancel queued owner actions). It never leaves the
//                phone: the freeze is signed here and sent from here to an RPC, not through the PC.
// Both are stored encrypted with a key derived from the phone passphrase (scrypt, then XChaCha20-Poly1305), set
// at the first pairing and asked once per page load when the page first needs them (pairing, unlock, log out,
// freeze). The label, chain, wallet and guardian addresses and RPC URLs stay readable so the page draws locked.
// WebCrypto is not used: browsers disable it on plain-HTTP pages.
// The page is served by the PC over plain HTTP on the local network: the pairing key in the QR code hides the
// secret from someone listening on the network, but not from someone who can change the page in transit (such a
// page can also read the passphrase as it is typed). The passphrase protects the stored data, not the page.
//
// Admin by phone: opened in MetaMask's own browser from the admin login QR code, the page asks MetaMask (on this
// phone) to sign the login message, then stays open and shows every owner transaction the PC builds; MetaMask
// signs and sends each one. The owner key stays in MetaMask: this page and the PC never see it. The PC builds
// the transaction AND serves this page, so MetaMask's own confirmation screen is the only independent view of
// what is signed.
import { createPublicClient, createWalletClient, defineChain, encodeFunctionData, formatEther, getAddress, http, isAddress, parseAbi } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { hmac } from "@noble/hashes/hmac";
import { scryptAsync } from "@noble/hashes/scrypt";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils";

const WALLET_ABI = parseAbi(["function pause()", "function paused() view returns (bool)", "function guardian() view returns (address)"]);

// ---------------------------------------------------------------- storage (this browser only)
// Stored: {kdf: {salt, logN, r, p}, wallets: {eid: {label, chainId, guardian, wallet, sealed}}, rpc}.
// sealed = hex(nonce24 || XChaCha20-Poly1305(JSON {secret, guardianKey})), key = scrypt(passphrase, salt),
// AAD = "iceberg-phone-store" + eid (a sealed blob cannot be moved to another wallet's entry).
// In memory an opened entry also carries `secret` and `guardianKey`; they are never written in clear. Entries from
// before the passphrase existed (plain `secret`) are sealed at the first page load that asks for one.
let pageKey = null;                         // the passphrase's key while this page is open; never stored

function load() {
  try {
    const v = JSON.parse(localStorage.getItem(STORE_KEY) || "null");
    if (v && typeof v === "object" && v.wallets && typeof v.wallets === "object") return { rpc: {}, kdf: null, ...v };
  } catch {}
  return { wallets: {}, rpc: {}, kdf: null };
}
function save(store) {
  const text = JSON.stringify(sealedStore(store, pageKey));
  localStorage.setItem(STORE_KEY, text);
  if (localStorage.getItem(STORE_KEY) !== text) throw new Error("this browser did not keep the data (private mode?)");
}

export const newKdf = () => ({ salt: bytesToHex(randomBytes(16)), logN: SCRYPT_LOG_N, r: SCRYPT_R, p: SCRYPT_P });
export function passphraseKey(passphrase, kdf) {
  return scryptAsync(utf8ToBytes(passphrase.normalize("NFKC")), hexToBytes(kdf.salt), { N: 2 ** kdf.logN, r: kdf.r, p: kdf.p, dkLen: 32 });
}
const storeAad = (eid) => utf8ToBytes("iceberg-phone-store" + eid);
const isOpen = (w) => typeof w.secret === "string";

// The form written to localStorage and shown as the backup. Throws rather than write a secret without a key.
export function sealedStore(store, key) {
  const wallets = {};
  for (const [eid, w] of Object.entries(store.wallets)) {
    const { secret, guardianKey, sealed, ...pub } = w;
    if (!isOpen(w)) { wallets[eid] = w; continue; }                // still locked: its sealed form as it was read
    if (!key) throw new Error("enter this phone's passphrase first");
    const nonce = randomBytes(24);
    const ct = xchacha20poly1305(key, nonce, storeAad(eid)).encrypt(utf8ToBytes(JSON.stringify({ secret, guardianKey })));
    wallets[eid] = { ...pub, sealed: bytesToHex(concatBytes(nonce, ct)) };
  }
  return { kdf: store.kdf, wallets, rpc: store.rpc };
}

// Opens every locked entry with `key`, all or none: a wrong key throws and changes nothing. Entries are changed in
// place, so a card holding an entry sees its secrets after this.
export function openWith(store, key) {
  const opened = [];
  for (const [eid, w] of Object.entries(store.wallets)) {
    if (isOpen(w)) continue;
    const raw = hexToBytes(w.sealed);
    let s;
    try { s = JSON.parse(new TextDecoder().decode(xchacha20poly1305(key, raw.slice(0, 24), storeAad(eid)).decrypt(raw.slice(24)))); }
    catch { throw new Error("wrong passphrase"); }
    opened.push([w, s]);
  }
  for (const [w, s] of opened) Object.assign(w, { secret: s.secret, guardianKey: s.guardianKey });
}

// Derives the key from the passphrase (creating the salt on first use) and opens the store with it.
export async function openStore(store, passphrase) {
  if (!store.kdf) store.kdf = newKdf();
  const key = await passphraseKey(passphrase, store.kdf);
  openWith(store, key);
  return key;
}

const hasSealed = (store) => Object.values(store.wallets).some((w) => w.sealed);
const validKdf = (k) => k && /^[0-9a-f]{32}$/.test(k.salt) && Number.isInteger(k.logN) && k.logN >= 10 && k.logN <= SCRYPT_MAX_LOG_N
                     && Number.isInteger(k.r) && k.r >= 1 && k.r <= 32 && Number.isInteger(k.p) && k.p >= 1 && k.p <= 16;

// ---------------------------------------------------------------- the encrypted channel to the PC
// key = SHA-256("iceberg-phone-v1" || token). Each message: hex(nonce24 || XChaCha20-Poly1305(JSON)),
// AAD = kid + "q" (phone -> PC) or kid + "r" (PC -> phone). kid = first 8 bytes of SHA-256(token), public.
export function channel(tokenBytes) {
  const key = sha256(concatBytes(utf8ToBytes("iceberg-phone-v1"), tokenBytes));
  const kid = bytesToHex(sha256(tokenBytes).slice(0, 8));
  const seal = (obj, dir) => {
    const nonce = randomBytes(24);
    return bytesToHex(concatBytes(nonce, xchacha20poly1305(key, nonce, utf8ToBytes(kid + dir)).encrypt(utf8ToBytes(JSON.stringify(obj)))));
  };
  const open = (hex, dir) => {
    const raw = hexToBytes(hex.trim());
    return JSON.parse(new TextDecoder().decode(xchacha20poly1305(key, raw.slice(0, 24), utf8ToBytes(kid + dir)).decrypt(raw.slice(24))));
  };
  return { kid, seal, open };
}

async function ask(ch, obj) {
  const base = globalThis.ICEBERG_PHONE_BASE || "";          // set only by the node test client; a page uses its own origin
  const r = await fetch(`${base}/api/${ch.kid}`, { method: "POST", headers: { "Content-Type": "text/plain" }, body: ch.seal(obj, "q") });
  const text = await r.text();
  if (r.status === 404 || r.status === 410) throw Object.assign(new Error("this QR code is used up or expired: show a new one on the PC"), { gone: true });
  if (!r.ok) throw new Error(`the PC refused (${r.status})`);
  const out = ch.open(text, "r");
  if (out.error) throw new Error(out.error);
  return out;
}

function tokenFromFragment() {
  const h = location.hash.slice(1);
  if (!h) return null;
  history.replaceState(null, "", location.pathname);          // keep the pairing key out of history and reloads
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error("this link is damaged: scan the QR code again");
  return hexToBytes(h);
}

// ---------------------------------------------------------------- pairing and unlocking
// `open(info)` runs before a pairing or an unlock touches the secrets: the page asks for the passphrase there.
export async function runTicket(tokenBytes, store, persist = save, open = async () => {}) {
  const ch = channel(tokenBytes);
  const info = await ask(ch, { op: "info" });
  if (info.purpose === "admin") return { admin: true };        // main() starts the admin panel on this ticket
  if (info.purpose === "account_create") return { accountCreate: true, message: info.message };
  if (info.purpose === "enroll" || info.purpose === "unlock") await open(info);
  if (info.purpose === "enroll") {
    if (store.wallets[info.eid]) throw new Error("this phone is already paired for that wallet");
    const guardianKey = generatePrivateKey();
    const entry = { label: info.label, chainId: info.chainId, secret: bytesToHex(randomBytes(32)), guardianKey,
                    guardian: privateKeyToAccount(guardianKey).address, wallet: null };
    store.wallets[info.eid] = entry;
    persist(store);                                             // kept on the phone BEFORE the PC builds on it
    try {
      await ask(ch, { op: "enroll", secret: entry.secret, guardian: entry.guardian });
    } catch (e) {
      delete store.wallets[info.eid];
      persist(store);
      throw e;
    }
    return { done: `Paired with “${info.label}”. Finish creating the wallet on the PC.`, eid: info.eid };
  }
  if (info.purpose === "unlock") {
    const entry = store.wallets[info.eid];
    if (!entry) throw new Error(`this phone is not paired with “${info.label}”. Use the phone it was created with, or restore its backup below.`);
    let note = "";
    if (info.wallet && isAddress(info.wallet)) {
      if (!entry.wallet) { entry.wallet = getAddress(info.wallet); entry.chainId = info.chainId; entry.label = info.label; persist(store); }
      else if (getAddress(entry.wallet) !== getAddress(info.wallet))
        note = ` Warning: the PC now names a different contract (${info.wallet}); Freeze here still targets ${entry.wallet}.`;
    }
    await ask(ch, { op: "unlock", secret: entry.secret });
    return { done: `“${entry.label}” is unlocked on the PC for ${info.hours} h. Each payment still needs its password there.` + note, eid: info.eid };
  }
  throw new Error("unknown request from the PC");
}

// ---------------------------------------------------------------- log out on the PC
// Ends this wallet's session on the PC: the PC drops the secret it holds in memory and logs the wallet out.
// No QR code: the phone proves itself with a MAC over a fresh number from the PC. The MAC key is derived from
// the secret's public verifier, which the PC stores and which is never sent over the network.
export async function lockPc(eid, entry) {
  const base = globalThis.ICEBERG_PHONE_BASE || "";
  const post = async (body) => {
    const r = await fetch(`${base}/lock/${eid}`, { method: "POST", headers: { "Content-Type": "text/plain" }, body });
    if (!r.ok) throw Object.assign(new Error(r.status === 404 ? "the PC does not know this wallet" : `the PC refused (${r.status})`),
                                   { unknown: r.status === 404 });
    return (await r.text()).trim();
  };
  const check = sha256(concatBytes(utf8ToBytes("iceberg-phone-check"), hexToBytes(entry.secret)));
  const key = sha256(concatBytes(utf8ToBytes("iceberg-phone-lock"), check));
  const nonce = await post("new");
  return await post(bytesToHex(hmac(sha256, key, hexToBytes(nonce)))) === "locked";
}

// ---------------------------------------------------------------- freeze (signed and sent from the phone)
// The wallet client (and so the guardian key) only for a freeze: Check reads public data and works while locked.
function clients(entry, rpcUrl, signer = false) {
  const chain = defineChain({ id: entry.chainId, name: `chain ${entry.chainId}`, nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
                              rpcUrls: { default: { http: [rpcUrl] } } });
  const transport = http(rpcUrl);
  return { chain, pub: createPublicClient({ chain, transport }),
           wal: signer ? createWalletClient({ account: privateKeyToAccount(entry.guardianKey), chain, transport }) : null };
}

export async function walletState(entry, rpcUrl) {
  const { pub } = clients(entry, rpcUrl);
  if (await pub.getChainId() !== entry.chainId) throw new Error(`that RPC is not chain ${entry.chainId}`);
  const [paused, guardian, gas] = await Promise.all([
    pub.readContract({ address: entry.wallet, abi: WALLET_ABI, functionName: "paused" }),
    pub.readContract({ address: entry.wallet, abi: WALLET_ABI, functionName: "guardian" }),
    pub.getBalance({ address: entry.guardian }),
  ]);
  return { paused, isGuardian: getAddress(guardian) === getAddress(entry.guardian), gas };
}

export async function freeze(entry, rpcUrl) {
  const { pub, wal } = clients(entry, rpcUrl, true);
  if (await pub.getChainId() !== entry.chainId) throw new Error(`that RPC is not chain ${entry.chainId}`);
  const hash = await wal.sendTransaction({ to: entry.wallet, data: encodeFunctionData({ abi: WALLET_ABI, functionName: "pause" }),
                                           value: 0n, gas: FREEZE_GAS });
  const receipt = await pub.waitForTransactionReceipt({ hash, timeout: RECEIPT_TIMEOUT_MS });
  if (receipt.status !== "success") throw new Error("the freeze transaction reverted (is this phone still the guardian?)");
  return hash;
}

// ---------------------------------------------------------------- admin: MetaMask on this phone
const utf8Hex = (s) => "0x" + bytesToHex(utf8ToBytes(s));
const pad32 = (addr) => addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The wallet provider of the browser this page runs in (MetaMask's browser injects it; Chrome and Safari do not).
export async function provider(waitMs = PROVIDER_WAIT_MS) {
  if (globalThis.ethereum) return globalThis.ethereum;
  await new Promise((done) => {
    globalThis.addEventListener?.("ethereum#initialized", done, { once: true });
    setTimeout(done, waitMs);
  });
  return globalThis.ethereum || null;
}

export const waiting = (ch) => ask(ch, { op: "poll" });                               // {admin, poll, actions: [{token, state, hash}]}
export const fetchAction = (ch, token) => ask(ch, { op: "action", action: token });   // {token, title, lines, tx, state, hash}

async function report(ch, token, body) {
  const out = await ask(ch, { op: "report", action: token, body });
  if (out.code !== 200) throw new Error(`the PC refused (${out.text})`);
}

// The accounts MetaMask has connected to this page, selected one first.
// MetaMask mobile (8.18 and later) checks a signature or a transaction against the accounts permitted for this
// page ON THE CHAIN OF THE REQUEST, not for the page as a whole. A chain the page reached with
// wallet_switchEthereumChain is added to its permission with no accounts, and every request on that chain is then
// refused with -32602 "Invalid parameters: must provide an Ethereum address", while eth_accounts still lists the
// account. MetaMask's connect screen attaches the chosen account to every chain it approves, so the picker
// (wallet_requestPermissions) is asked for the account together with `chainId` (hex), the chain the next request
// runs on. `pick` opens the picker even when the page is connected, so the account is chosen now.
async function connect(eth, pick = false, chainId = null) {
  const read = async () => (await eth.request({ method: "eth_accounts" })) || [];
  const ask = (permissions) => eth.request({ method: "wallet_requestPermissions", params: [permissions] });
  let list = pick ? [] : await read();
  if (!list.length) {
    try {
      if (!chainId) await ask({ eth_accounts: {} });
      else {
        try { await ask({ eth_accounts: {}, "endowment:permitted-chains": { caveats: [{ type: "restrictNetworkSwitching", value: [chainId] }] } }); }
        catch (e) { if (e?.code === 4001) throw e; await ask({ eth_accounts: {} }); }   // a MetaMask without chain permissions
      }
    } catch (e) { if (e?.code === 4001) throw e; await eth.request({ method: "eth_requestAccounts" }); }   // 4001: closed the picker
    list = await read();
  }
  return list;
}

// What MetaMask answered to each request, in order. A refusal alone ("Invalid parameters") does not say which step
// went wrong, so the page shows this list under the error. It stays on the phone: the PC gets the error line only.
function traced(eth) {
  const log = [];
  const brief = (v) => { try { return JSON.stringify(v).slice(0, 300); } catch { return String(v); } };
  const name = ({ method, params }) => method === "personal_sign"
    ? `personal_sign(${String(params[0]).startsWith("0x") ? "hex" : "text"}, ${params[1]})`
    : method === "eth_sendTransaction" ? `eth_sendTransaction(from ${params[0]?.from})` : method;
  return { log, request: async (req) => {
    try { const out = await eth.request(req); log.push(`${name(req)} -> ${req.method === "personal_sign" ? "signed" : brief(out)}`); return out; }
    catch (e) { log.push(`${name(req)} -> ERROR ${e?.code ?? ""} ${short(e)}`); throw e; }
  } };
}

// After a refusal: what MetaMask says about this page now. Attached to the error as `.trace`.
async function withTrace(eth, e) {
  if (!(e?.refused || e?.code === -32602)) return e;
  for (const method of ["eth_accounts", "wallet_getPermissions", "eth_chainId", "web3_clientVersion"])
    await eth.request({ method }).catch(() => null);
  eth.log.push(`page ${globalThis.location?.origin || "?"}`);
  try { e.trace = eth.log.slice(); } catch {}
  return e;
}

// The admin login: MetaMask signs the PC's one-time text. No transaction, no RPC.
// A signature from an account outside `action.tx.accounts` would be refused by the PC and use the login attempt
// up, so the chosen account is checked before anything is signed.
export async function loginAccount(eth, accounts = [], say = () => {}) {
  const ok = (a) => !accounts.length || accounts.some((x) => x.toLowerCase() === a.toLowerCase());
  say("Choose the account in MetaMask…");
  // A login signature has no chain of its own: MetaMask checks it on the chain this page is on right now.
  const chain = await eth.request({ method: "eth_chainId" }).catch(() => null);
  const list = await connect(eth, true, chain);
  const account = ok(list[0] || "") ? list[0] : list.find(ok);
  if (!account) throw new Error(`MetaMask is connected with ${list[0] || "no account"}, which cannot log in. Tap Sign again and choose ${accounts.join(" or ")}.`);
  return account;
}

// personal_sign as MetaMask mobile accepts it. Some versions answer -32602 "Invalid parameters" for one encoding
// of the same request, so the address spelling and the message encoding are varied; the signed bytes are the
// same in every form (EIP-191 over the UTF-8 text), so the PC's check does not change.
export async function personalSign(eth, message, account) {
  const forms = [[utf8Hex(message), account], [utf8Hex(message), getAddress(account)],
                 [utf8Hex(message), account.toLowerCase()], [message, account]];
  let last = null;
  for (const params of forms) {
    try { return await eth.request({ method: "personal_sign", params }); }
    catch (e) { if (e?.code !== -32602) throw e; last = e; }
  }
  throw Object.assign(new Error(`MetaMask refused the sign request for ${account} (${last.code}: ${short(last)}). ` +
    "In MetaMask, open this site's permissions and allow the account on the network shown there, or disconnect the site; then tap Sign again."), { refused: true });
}

export async function signLogin(ch, action, metamask, say = () => {}) {
  const eth = traced(metamask);
  try {
    let account = await loginAccount(eth, action.tx.accounts || [], say);
    say("Sign in MetaMask…");
    let signature;
    try { signature = await personalSign(eth, action.tx.message, account); }
    catch (e) {
      if (!e?.refused) throw e;
      // Refused in every form: MetaMask does not count the account as connected to this page. One more try from
      // a clean connection: drop it, choose the account again, sign.
      say("MetaMask refused. Connecting this page again: choose the account once more…");
      await eth.request({ method: "wallet_revokePermissions", params: [{ eth_accounts: {} }] }).catch(() => null);
      account = await loginAccount(eth, action.tx.accounts || [], say);
      say("Sign in MetaMask…");
      signature = await personalSign(eth, action.tx.message, account);
    }
    await report(ch, action.token, { state: "signed", signature, account });
    return account;
  } catch (e) { throw await withTrace(eth, e); }
}

// One owner transaction: same steps and checks as the PC's own MetaMask page (owner_bridge.py). Returns
// {hash, confirmed}. An error without `.hash` means nothing was sent.
// The account MetaMask has connected to this page. MetaMask mobile refuses a transaction whose `from` is not
// connected ("Invalid parameters: must provide an Ethereum address"), so with none connected the picker opens.
async function connectedAccount(eth, reconnect = false, chainId = null) {
  const list = await connect(eth, reconnect, chainId);
  if (!list[0]) throw new Error("MetaMask has no account connected to this page: tap Send again and choose one.");
  return list[0];
}

export async function sendOwnerTx(ch, action, metamask, say = () => {}, pollMs = ADMIN_POLL_MS) {
  const A = action.tx, eth = traced(metamask);
  let chain = parseInt(await eth.request({ method: "eth_chainId" }), 16);
  if (chain !== A.chainId) {
    say(`Switching MetaMask to chain ${A.chainId}…`);
    await eth.request({ method: "wallet_switchEthereumChain", params: [{ chainId: "0x" + A.chainId.toString(16) }] });
    chain = parseInt(await eth.request({ method: "eth_chainId" }), 16);
    if (chain !== A.chainId) throw new Error(`MetaMask is on chain ${chain}; this wallet is on chain ${A.chainId}`);
  }
  // Read after the chain switch: the account must be connected on the chain the transaction goes to.
  let account = await connectedAccount(eth, false, "0x" + A.chainId.toString(16));
  const send = async () => {
    if (A.owner && account.toLowerCase() !== A.owner.toLowerCase())
      throw new Error(`the connected account ${account} is not ${A.owner}, ${A.deploy ? "the account logged in on the PC" : "the wallet owner"}: switch accounts in MetaMask`);
    // A deploy's first constructor word is the owner: the connected account, which the PC does not know before now.
    const tx = { from: account, data: A.deploy ? A.data + pad32(account) + (A.tail || "0x").slice(2) : A.data, value: A.value };
    if (A.to) tx.to = A.to;
    say("Confirm in MetaMask…");
    return eth.request({ method: "eth_sendTransaction", params: [tx] });
  };
  let hash;
  try { hash = await send(); }
  catch (e) {
    if (e?.code !== -32602) throw e;           // refused before anything was signed: the account is not permitted
    say(`MetaMask has not allowed the account on chain ${A.chainId} for this page. Choose the account again…`);   // on this chain, see connect()
    account = await connectedAccount(eth, true, "0x" + A.chainId.toString(16));
    try { hash = await send(); } catch (e2) { throw await withTrace(eth, e2); }
  }
  for (let i = 1; ; i++) {                                       // the PC must learn the hash: it then follows the receipt itself
    try { await report(ch, action.token, { state: "sent", hash, account }); break; }
    catch (e) {
      if (i >= SENT_REPORT_TRIES) throw Object.assign(new Error(`sent as ${hash}, but the PC was not told: ${short(e)}`), { hash });
      await sleep(pollMs);
    }
  }
  say(`Sent ${hash}. Waiting for it to be mined…`);
  for (;;) {
    await sleep(pollMs);
    let r = null;
    try { r = await eth.request({ method: "eth_getTransactionReceipt", params: [hash] }); } catch { continue; }
    if (!r) continue;
    const ok = r.status === "0x1";
    // The PC may have read the receipt first through its own RPC; it then refuses this report, which is fine.
    await report(ch, action.token, ok ? { state: "confirmed", hash, account, contract: r.contractAddress || undefined }
                                      : { state: "failed", hash, error: "The transaction reverted." }).catch(() => null);
    return { hash, confirmed: ok };
  }
}

// The panel: asks the PC every ADMIN_POLL_MS what waits, draws it, and runs MetaMask when a button is tapped.
function adminPanel(tokenBytes, box) {
  const ch = channel(tokenBytes);
  const full = new Map();          // action token -> the action as fetched once (title, lines, tx)
  const notes = new Map();         // action token -> [text, class] shown under its buttons
  const busy = new Set();          // action tokens MetaMask is working on
  const sent = new Set();          // action tokens this page got a hash for
  const auto = new Set();          // owner transactions MetaMask was already opened for once, without a tap
  let live = { admin: null, actions: [] }, flash = ["Talking to the PC…", "muted"], ended = false, drawn = "", eth = null, looked = false;

  const draw = () => {
    const key = JSON.stringify([live, [...notes], [...busy], flash, ended, !!eth, looked]);
    if (key === drawn) return;                                   // unchanged: keep the DOM (and a text selection) as is
    drawn = key;
    const kids = [el("h2", {}, "Admin · MetaMask on this phone")];
    if (ended) {
      kids.push(chip("Logged out on the PC"),
                noteBox("This admin login has ended on the PC. To log in again, show a new QR code there.", "warn"));
    } else {
      kids.push(live.admin ? chip("Logged in on the PC", "ok") : chip("Not logged in on the PC yet"));
      if (looked && !eth)
        kids.push(noteBox("This browser has no MetaMask. Open this page in the MetaMask app: copy the link below, then in MetaMask open Browser and paste it. (Or scan the PC's QR code with the scanner inside the MetaMask app.)", "bad"),
                  linkBox(tokenBytes));
      if (live.admin)
        kids.push(field("Admin account", live.admin),
                  noteBox("Keep this page open: owner transactions started on the PC appear here."));
      for (const a of live.actions) if (full.has(a.token)) kids.push(actionCard(full.get(a.token), a));
    }
    if (flash) kids.push(flash[1] === "muted" ? el("p", { class: "muted" }, flash[0]) : noteBox(flash[0], flash[1]));
    box.replaceChildren(el("section", { class: "card" }, ...kids));
  };

  const note = (token, text, cls = "muted") => { notes.set(token, [text, cls]); draw(); };

  const run = async (a) => {
    if (busy.has(a.token)) return;
    busy.add(a.token); note(a.token, "Opening MetaMask…");
    try {
      if (!eth) throw new Error("this browser has no MetaMask: open the page in the MetaMask app");
      if (a.tx.message !== undefined) {
        await signLogin(ch, a, eth, (t) => note(a.token, t));
        flash = ["Signed. The PC checks the signature now.", "good"];
      } else {
        const out = await sendOwnerTx(ch, a, eth, (t) => { if (t.startsWith("Sent ")) sent.add(a.token); note(a.token, t); });
        flash = out.confirmed ? [`${a.title}: confirmed on-chain.`, "good"] : [`${a.title}: the transaction reverted. Nothing changed.`, "bad"];
      }
      notes.delete(a.token);
    } catch (e) {
      const text = e?.code === 4001 ? "Rejected in MetaMask. Nothing was sent."
                 : short(e) + (Number.isInteger(e?.code) && !short(e).includes(String(e.code)) ? ` (code ${e.code})` : "");
      // Before a hash exists nothing was sent: tell the PC why, and leave the request open for another try.
      if (!e?.hash && !sent.has(a.token)) await report(ch, a.token, { state: "opened", error: text.slice(0, 200) }).catch(() => null);
      note(a.token, e?.trace ? `${text}\n\nWhat MetaMask answered:\n${e.trace.join("\n")}` : text, "bad");
    }
    busy.delete(a.token);
    await tick(true);
  };

  const reject = async (a) => {
    if (busy.has(a.token)) return;
    try { await report(ch, a.token, { state: "rejected", error: "Rejected on the phone." }); flash = [`${a.title}: rejected. Nothing was sent.`, "warn"]; }
    catch (e) { note(a.token, short(e), "bad"); }
    await tick(true);
  };

  function actionCard(a, now) {
    const [text, cls] = notes.get(a.token) || ["", "muted"];
    const sign = a.tx.message !== undefined;
    const failed = cls === "bad";
    const tag = failed ? chip(text.startsWith("Rejected in MetaMask") ? "Rejected" : "Failed", "bad")
              : sign ? chip("Free", "ok") : chip("Transaction", "info");
    const kids = [el("div", { class: "head" }, el("h3", {}, a.title), tag)];
    let wei = 0n;
    try { wei = BigInt(a.tx.value || 0); } catch {}
    if (!sign && wei > 0n)
      kids.push(el("div", { class: failed ? "amount dim" : "amount" }, el("b", {}, formatEther(wei)), el("span", {}, "ETH")));
    // After a failure the design shows only the amount, the reason and the retry: MetaMask shows the details again.
    if (!failed && sign) {
      kids.push(el("p", { class: "muted" }, "MetaMask signs this text. It sends no transaction and costs nothing. The network MetaMask shows does not matter."),
                a.tx.accounts?.length ? field("Sign with", a.tx.accounts.join(" or ")) : el("p", { class: "faint" }, "The account you sign with logs in as admin."),
                el("div", { class: "well msg mono" }, ...a.tx.message.split("\n").filter((l) => l.trim()).map((l) => el("div", {}, l))));
    } else if (!failed) {
      const data = a.tx.data.length <= 200 ? a.tx.data : `${a.tx.data.slice(0, 200)}… (${a.tx.data.length / 2 - 1} bytes)`;
      const chain = CHAIN_NAMES[a.tx.chainId] ? `${a.tx.chainId} · ${CHAIN_NAMES[a.tx.chainId]}` : String(a.tx.chainId);
      kids.push(...a.lines.map((l) => el("p", { class: "muted" }, l)),
                el("div", { class: "well" }, field("To", a.tx.to || "(new contract)"),
                  el("div", { class: "pair" }, field("Chain", chain), field("Data", data))),
                el("p", { class: "faint" }, "Compare with what MetaMask shows before you confirm there."));
    }
    if (text) kids.push(failed ? noteBox(text, "bad", true) : el("p", { class: "faint pre" }, text));
    if (now.state === "sent") {
      if (!busy.has(a.token)) kids.push(field("Sent", `${now.hash}`), el("p", { class: "faint" }, "The PC is waiting for it to be mined."));
    } else if (!busy.has(a.token)) {
      kids.push(el("div", { class: "actions" },
        button(failed ? "Try again" : sign ? "Sign in MetaMask" : "Send with MetaMask", () => run(a), "primary"),
        button(failed ? "Dismiss" : "Reject", () => reject(a))));
    }
    return el("section", { class: "card raised" }, ...kids);
  }

  let ticking = false;
  async function tick(force = false) {
    if (ended || ticking || (!force && document.hidden)) return;
    ticking = true;
    try {
      if (!eth) { eth = await provider(looked ? 0 : PROVIDER_WAIT_MS); looked = true; }
      const w = await waiting(ch);
      for (const a of w.actions) if (!full.has(a.token)) full.set(a.token, await fetchAction(ch, a.token));
      for (const t of [...full.keys()]) if (!busy.has(t) && !w.actions.some((a) => a.token === t)) { full.delete(t); notes.delete(t); sent.delete(t); }
      if (flash && (flash[1] === "muted" || flash[0].startsWith("The PC did not answer"))) flash = null;
      live = { admin: w.admin, actions: w.actions };
      pcLink(true);
    } catch (e) {
      if (!e?.gone) pcLink(false);
      if (e?.gone) {   // logged out on the PC, or the PC restarted: forget the ticket (MetaMask stays connected;
        ended = true; flash = null;   // the next login opens the account picker anyway, see connect())
        try { if (localStorage.getItem(ADMIN_KEY) === bytesToHex(tokenBytes)) localStorage.removeItem(ADMIN_KEY); } catch {}
      }
      else flash = [`The PC did not answer: ${short(e)}`, "bad"];
    }
    ticking = false;
    draw();
    // A new owner transaction opens MetaMask by itself, once, while this page is on screen: the admin started it
    // on the PC and MetaMask's own screen is where it is confirmed. After a rejection or an error the buttons stay.
    if (eth && !ended && !document.hidden)
      for (const a of live.actions) {
        const f = full.get(a.token);
        if (!f || f.tx.message !== undefined || auto.has(a.token) || busy.has(a.token) || !["waiting", "opened"].includes(a.state)) continue;
        auto.add(a.token);
        void run(f);
      }
  }
  draw();
  void tick(true);
  setInterval(tick, ADMIN_POLL_MS);
  document.addEventListener("visibilitychange", () => void tick());
}

function accountCreatePanel(tokenBytes, message, box) {
  const ch = channel(tokenBytes);
  const nameIn = el("input", { type: "text", placeholder: "e.g. Alice (optional)", autocomplete: "off", maxlength: "40" });
  const pw1 = el("input", { type: "password", placeholder: "at least 8 characters", autocomplete: "new-password" });
  const pw2 = el("input", { type: "password", placeholder: "repeat password", autocomplete: "new-password" });
  const status = el("p", { class: "muted" }, "Choose your MetaMask account and set a password for this PC account.");
  let busy = false;
  const submit = async () => {
    if (busy) return;
    const p1 = pw1.value, p2 = pw2.value;
    if (p1.length < 8) { status.className = "bad"; status.textContent = "Password must be at least 8 characters."; return; }
    if (p1 !== p2) { status.className = "bad"; status.textContent = "Passwords do not match."; return; }
    busy = true;
    try {
      const m = await provider();
      if (!m) throw new Error("Open this page in MetaMask's browser.");
      const eth = traced(m);
      const account = await loginAccount(eth, [], (t) => { status.className = "muted"; status.textContent = t; });
      status.className = "muted"; status.textContent = "Sign in MetaMask…";
      const signature = await personalSign(eth, message, account);
      status.textContent = "Saving account on PC…";
      const out = await ask(ch, { op: "create", account, signature, password: p1, label: nameIn.value.trim() });
      pw1.value = ""; pw2.value = "";
      box.replaceChildren(el("section", { class: "card" },
        el("div", { class: "head" }, el("h2", {}, "Account created"), chip("Ready", "ok")),
        field(out.label || "Account", out.address),
        noteBox("Return to the PC.", "good")));
    } catch (e) {
      status.className = "bad";
      status.textContent = e?.code === 4001 ? "Rejected in MetaMask." : short(e);
    } finally { busy = false; }
  };
  box.replaceChildren(el("section", { class: "card" },
    el("div", { class: "head" }, el("h2", {}, "Create Iceberg account"), chip("Free", "ok")),
    el("p", { class: "muted" }, "Sign with your MetaMask account and set a password on this phone."),
    el("label", {}, "Account name (optional)", nameIn),
    el("label", {}, "Account password", pw1),
    el("label", {}, "Confirm password", pw2),
    el("div", { class: "actions" }, button("Sign & create account", submit, "primary")),
    status));
}

// The link that reopens this admin ticket in another browser (MetaMask's). It carries the ticket's key.
function linkBox(tokenBytes) {
  const box = el("textarea", { rows: "3", readonly: "", spellcheck: "false" });
  box.value = `${location.origin}/p#${bytesToHex(tokenBytes)}`;
  // navigator.clipboard needs https and this page is plain http: select the text and use the old copy command.
  return el("div", { class: "actions" }, box, button("Copy link", () => { box.focus(); box.select(); try { document.execCommand("copy"); } catch {} }));
}

// ---------------------------------------------------------------- screen
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k === "class" ? (e.className = v) : e.setAttribute(k, v);
  e.append(...kids);
  return e;
}
const button = (label, onClick, cls = "") => { const b = el("button", { class: cls }, label); b.onclick = onClick; return b; };
const short = (e) => String(e?.shortMessage || e?.message || e).split("\n")[0].slice(0, 300);
// The design's parts (index.html styles them): a status chip, a tinted note, a label over a mono value.
const chip = (text, tone = "") => el("span", { class: `chip ${tone}` }, text);
const noteBox = (text, tone = "info", pre = false) => el("div", { class: `note ${tone}` }, el("div", pre ? { class: "wrap" } : {}, text));
const field = (label, value) => el("div", { class: "field" }, el("span", {}, label), el("div", { class: "mono" }, value));
const CHAIN_NAMES = { 1: "Ethereum", 11155111: "Sepolia", 31337: "Anvil" };
// The header's "PC connected" chip: shown once this page has talked to the PC, red when the PC stops answering.
function pcLink(ok) {
  const c = typeof document !== "undefined" && document.getElementById("pc");
  if (!c) return;
  c.hidden = false; c.className = `chip ${ok ? "ok" : "bad"}`; c.textContent = ok ? "PC connected" : "PC not answering";
}

// ---------------------------------------------------------------- the passphrase
let passBox = null;                         // main()'s card for the passphrase form; empty (hidden) otherwise

// Shows the form in passBox until `use(passphrase)` succeeds. `create`: a new passphrase, typed twice. Without
// `cancel` the form cannot be closed (the first passphrase for secrets already stored in clear).
function passphraseForm({ create, why, use, cancel = true }) {
  return new Promise((done, fail) => {
    const p1 = el("input", { type: "password", autocomplete: create ? "new-password" : "current-password",
                             placeholder: create ? `at least ${PASSPHRASE_MIN} characters` : "" });
    const p2 = el("input", { type: "password", autocomplete: "new-password", placeholder: "repeat passphrase" });
    const msg = el("p", { class: "muted" }, why);
    let busy = false;
    const close = () => passBox.replaceChildren();
    const ok = async () => {
      if (busy) return;
      if (create && p1.value.length < PASSPHRASE_MIN) { msg.className = "bad"; msg.textContent = `At least ${PASSPHRASE_MIN} characters.`; return; }
      if (create && p1.value !== p2.value) { msg.className = "bad"; msg.textContent = "The two passphrases differ."; return; }
      busy = true; msg.className = "muted"; msg.textContent = "Checking…";
      try { await use(p1.value); p1.value = p2.value = ""; close(); done(); }
      catch (e) { msg.className = "bad"; msg.textContent = short(e); p1.value = ""; p1.focus(); }
      busy = false;
    };
    p1.addEventListener("keydown", (e) => { if (e.key === "Enter" && !create) void ok(); });
    passBox.replaceChildren(
      el("h2", {}, create ? "Set this phone's passphrase" : "Phone passphrase"),
      msg,
      el("label", {}, "Passphrase", p1),
      ...(create ? [el("label", {}, "Repeat", p2),
                    el("p", { class: "faint" }, "It encrypts this phone's wallet secrets and its backup. It is not stored anywhere: forgotten, the secrets are lost.")] : []),
      el("div", { class: "row" }, button(create ? "Set passphrase" : "Open", ok, "primary"),
                                 ...(cancel ? [button("Cancel", () => { close(); fail(new Error("cancelled")); })] : [])));
    p1.focus();
  });
}

// Makes every stored wallet's secrets readable on this page, asking for the passphrase if needed.
async function ensureOpen(store, why, cancel = true) {
  if (pageKey) return openWith(store, pageKey);                 // also opens entries restored since
  const create = !hasSealed(store);
  await passphraseForm({ create, why, cancel, use: async (p) => { pageKey = await openStore(store, p); } });
}

function walletCard(store, eid, rerender) {
  const entry = store.wallets[eid];
  const status = el("p", { class: "muted" }, entry.wallet ? "Not checked yet." : "Not deployed yet, or never unlocked from this phone: nothing to freeze.");
  const rpc = el("input", { type: "url", autocomplete: "off", spellcheck: "false" });
  rpc.value = store.rpc[entry.chainId] || DEFAULT_RPC[entry.chainId] || "";
  const rpcUrl = () => { const u = rpc.value.trim(); if (!/^https?:\/\//.test(u)) throw new Error("type an RPC URL (http or https)"); store.rpc[entry.chainId] = u; save(store); return u; };
  const say = (text, cls) => { status.className = cls; status.textContent = text; };
  const check = async () => {
    try {
      say("Reading the wallet…", "muted");
      const s = await walletState(entry, rpcUrl());
      say((s.paused ? "FROZEN on-chain. Only the owner can unfreeze." : "Not frozen.") +
          (s.isGuardian ? "" : " This phone is NOT this wallet's guardian: it cannot freeze it.") +
          ` Gas held by this phone's key: ${formatEther(s.gas)} ETH.`, s.paused || !s.isGuardian ? "warn" : "good");
    } catch (e) { say(short(e), "bad"); }
  };
  const doLock = async () => {
    try {
      await ensureOpen(store, `Logging “${entry.label || eid}” out on the PC needs this phone's secret.`);
      say("Asking the PC…", "muted"); await lockPc(eid, entry); say("Logged out on the PC. It needs this phone again to unlock.", "good");
    } catch (e) {
      if (short(e) === "cancelled") return;
      say(e?.unknown ? "The PC no longer has this wallet (it was archived or never finished). Remove it from this phone below."
                     : `Not logged out: ${short(e)}`, "bad");
    }
  };
  // Deletes this phone's secret and guardian key for the wallet. Kept behind a confirmation: if the PC still has
  // the wallet, it can then never be unlocked again, and the guardian key can no longer freeze it.
  const doRemove = () => {
    if (!confirm(`Remove “${entry.label || eid}” from this phone? Its secret and guardian key are deleted from this phone. ` +
                 "Only do this for a wallet the PC no longer has.")) return;
    delete store.wallets[eid]; save(store); rerender();
  };
  const doFreeze = async () => {
    if (!confirm(`Freeze “${entry.label}”? No payment can leave it until the owner unfreezes it.`)) return;
    try {
      await ensureOpen(store, `The freeze is signed with this phone's guardian key for “${entry.label}”.`);
      say("Sending the freeze…", "muted"); const h = await freeze(entry, rpcUrl()); say(`Frozen. ${h}`, "warn");
    } catch (e) { if (short(e) !== "cancelled") say(`Not frozen: ${short(e)}`, "bad"); }
  };
  const chain = CHAIN_NAMES[entry.chainId] ? `${entry.chainId} · ${CHAIN_NAMES[entry.chainId]}` : String(entry.chainId);
  return el("section", { class: "card" },
    el("h2", {}, entry.label || eid),
    ...(entry.wallet ? [field("Wallet", entry.wallet)] : []),
    field("Chain", chain),
    ...(entry.wallet ? [el("label", {}, "RPC used for the freeze", rpc),
                        el("p", { class: "faint" }, "This RPC sees this phone's IP, the wallet and guardian addresses, and the freeze transaction (Freeze and Check go to it directly, not through the PC)."),
                        el("div", { class: "row" }, button("Freeze", doFreeze, "danger"), button("Check", check))] : []),
    el("div", { class: "row" }, button("Log out on PC", doLock), button("Remove from this phone", doRemove)),
    status);
}

function backupCard(store, rerender) {
  const box = el("textarea", { rows: "4", spellcheck: "false", placeholder: "Paste a backup here to restore it" });
  const msg = el("p", { class: "muted" }, "The backup holds this phone's secrets encrypted with its passphrase: keep both. Without them, a lost phone or cleared browser data means the owner must set a new session key.");
  return el("section", { class: "card" }, el("h2", {}, "Backup"), msg, box,
    el("div", { class: "row" },
      button("Show backup", () => {
        try { box.value = JSON.stringify(sealedStore(store, pageKey)); }
        catch (e) { msg.className = "bad"; msg.textContent = short(e); }
      }),
      button("Restore", async () => {
        try {
          const incoming = await restorable(box.value, store);           // null: adopted whole, nothing to merge
          for (const [eid, w] of Object.entries(incoming || {})) if (!store.wallets[eid]) store.wallets[eid] = w;
          if (Object.values(store.wallets).some(isOpen)) await ensureOpen(store, "Restored secrets are sealed with this phone's passphrase.");
          save(store); box.value = ""; rerender();
        } catch (e) { if (short(e) !== "cancelled") { msg.className = "bad"; msg.textContent = `Not restored: ${short(e)}`; } }
      })));
}

// A backup's wallets, checked, ready to merge into `store`; null when `store` had no wallet and took the backup as
// it is (its salt, so its passphrase). A backup sealed under another salt is opened with its own passphrase first.
// Older backups, from before the passphrase, hold the secrets in clear: they are checked against the guardian.
async function restorable(text, store) {
  const v = JSON.parse(text);
  if (!v || typeof v.wallets !== "object") throw new Error("not a backup");
  const sealed = Object.values(v.wallets).some((w) => w.sealed);
  for (const [eid, w] of Object.entries(v.wallets)) {
    if (!/^[0-9a-f]{16}$/.test(eid) || !w || !isAddress(w.guardian || "")) throw new Error("damaged backup");
    if (w.sealed ? !/^([0-9a-f]{2}){41,}$/.test(w.sealed)
                 : !/^[0-9a-f]{64}$/.test(w.secret || "") || privateKeyToAccount(w.guardianKey).address !== w.guardian) throw new Error("damaged backup");
  }
  if (!sealed) return v.wallets;
  if (!validKdf(v.kdf)) throw new Error("damaged backup");
  if (!Object.keys(store.wallets).length) {
    Object.assign(store, { kdf: v.kdf, wallets: v.wallets, rpc: { ...v.rpc, ...store.rpc } });
    pageKey = null;
    return null;
  }
  if (store.kdf && v.kdf.salt === store.kdf.salt) return v.wallets;  // sealed with this phone's key
  const other = { wallets: v.wallets };
  await passphraseForm({ create: false, why: "This backup was sealed with another passphrase. Type that one.",
                         use: async (p) => openWith(other, await passphraseKey(p, v.kdf)) });
  for (const w of Object.values(other.wallets)) delete w.sealed;  // open now: sealed again with this phone's key
  return other.wallets;
}

async function main() {
  const app = document.getElementById("app");
  const banner = el("div", { class: "card" });          // empty (hidden) unless a QR code's ticket says something
  const say = (text, tone) => banner.replaceChildren(tone ? noteBox(text, tone) : el("p", { class: "muted" }, text));
  // Until an admin login or account creation takes it over: how to start one (design frame P1).
  const adminBox = el("div", { class: "actions" }, el("section", { class: "card" }, el("h2", {}, "Admin · MetaMask on this phone"),
    chip("Not logged in on the PC"),
    el("p", { class: "muted" }, 'Start "Sign in as admin" on the PC. The login request will appear here for MetaMask to sign.')));
  const store = load();
  passBox = el("div", { class: "card" });
  // There is no camera access on this plain-http page, so the button explains where to scan instead.
  const scanHelp = el("p", { class: "faint" });
  const render = () => {
    const ids = Object.keys(store.wallets);
    app.replaceChildren(passBox, banner, adminBox,
      ...(ids.length ? ids.map((eid) => walletCard(store, eid, render))
        : [el("section", { class: "card" }, el("h2", {}, "Wallet"),
            el("p", { class: "muted" }, "No wallet is paired with this phone. Scan a pairing QR code shown by Iceberg on the PC."),
            button("Scan pairing code", () => { scanHelp.textContent = "Point this phone's camera app (or MetaMask's scanner) at the pairing QR code on the PC: it opens this page with the pairing."; }),
            scanHelp)]),
      backupCard(store, render));
  };
  render();
  // Secrets stored in clear by an older page: sealed now, before anything else (the form cannot be closed).
  if (Object.values(store.wallets).some((w) => !w.sealed)) {
    try {
      await ensureOpen(store, "This phone keeps its wallet secrets unencrypted. Set a passphrase to encrypt them.", false);
      save(store);
    } catch (e) { say(`Not encrypted: ${short(e)}`, "bad"); }
  }
  try {
    // The admin panel of a login made earlier in this browser. It must survive a pairing or unlock QR code opened
    // afterwards (this tab reloaded with another ticket, or a new tab): the PC keeps sending owner transactions here.
    const resume = () => {
      let kept = null;
      try { kept = localStorage.getItem(ADMIN_KEY); } catch {}
      if (kept && /^[0-9a-f]{64}$/.test(kept)) adminPanel(hexToBytes(kept), adminBox);
    };
    const token = tokenFromFragment();
    // Another QR code opened in this tab changes only the fragment, which does not load the page again by itself.
    window.addEventListener("hashchange", () => { if (location.hash.length > 1) location.reload(); });
    if (!token) return resume();
    say("Talking to the PC…");
    let out;
    const open = async (info) => {
      if ((info.purpose === "enroll") === !!store.wallets[info.eid]) return;   // runTicket refuses it: no passphrase needed
      await ensureOpen(store, info.purpose === "enroll"
        ? `Pairing with “${info.label}”: its secret and guardian key are stored encrypted on this phone.`
        : `Unlocking “${info.label}” on the PC sends it this phone's secret.`);
    };
    try { out = await runTicket(token, store, save, open); } catch (e) { pcLink(false); resume(); throw e; }
    pcLink(true);
    if (out.admin) {
      try { localStorage.setItem(ADMIN_KEY, bytesToHex(token)); } catch {}
      banner.replaceChildren();
      adminPanel(token, adminBox);
      return;
    }
    if (out.accountCreate) {
      banner.replaceChildren();
      accountCreatePanel(token, out.message, adminBox);
      return;
    }
    say(out.done, "good");
    resume();
  } catch (e) { say(short(e), "bad"); }
  render();
}
if (typeof document !== "undefined") void main();
