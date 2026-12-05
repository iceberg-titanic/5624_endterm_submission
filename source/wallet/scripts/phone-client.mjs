// Test client: runs the phone page's own logic (wallet/phone/app.js) in node, with a JSON file as its storage.
// Used by tests/test_policy_wallet/test_phone_wallet.py. Not part of the app.
//
//   node scripts/phone-client.mjs ticket <pairing url> <store.json>      pair or unlock, as the page does on load
//   node scripts/phone-client.mjs freeze <eid> <rpc url> <store.json>    the phone's own freeze
//   node scripts/phone-client.mjs lock <eid> <origin> <store.json>       "Log out on PC"
//
// Prints one JSON line: {"ok": true, ...} or {"ok": false, "error": "..."}.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { hexToBytes } from "@noble/hashes/utils";

const [, , action, a, b, c] = process.argv;
const storePath = action === "ticket" ? b : c;
const store = existsSync(storePath) ? JSON.parse(readFileSync(storePath, "utf8")) : { wallets: {}, rpc: {} };
const persist = (s) => writeFileSync(storePath, JSON.stringify(s));

try {
  let out;
  if (action === "ticket") {
    const url = new URL(a);
    globalThis.ICEBERG_PHONE_BASE = url.origin;
    const plain = globalThis.fetch;                      // a browser sets Origin itself; node does not
    globalThis.fetch = (u, init = {}) => plain(u, { ...init, headers: { ...init.headers, Origin: url.origin } });
    const { runTicket } = await import("../phone/app.js");
    out = await runTicket(hexToBytes(url.hash.slice(1)), store, persist);
    out.guardian = store.wallets[out.eid]?.guardian;
  } else if (action === "lock") {
    globalThis.ICEBERG_PHONE_BASE = b;
    const plain = globalThis.fetch;
    globalThis.fetch = (u, init = {}) => plain(u, { ...init, headers: { ...init.headers, Origin: b } });
    const { lockPc } = await import("../phone/app.js");
    out = { locked: await lockPc(a, store.wallets[a]) };
  } else if (action === "admin-login" || action === "admin-tx") {
    // admin-login <admin url> <owner key>            sign the waiting login as MetaMask on the phone would
    // admin-tx    <admin url> <owner key> <rpc url>  send the first waiting owner transaction through <rpc url>
    const url = new URL(a);
    globalThis.ICEBERG_PHONE_BASE = url.origin;
    const plain = globalThis.fetch;                      // Origin only toward the PC, as a browser would
    globalThis.fetch = (u, init = {}) => String(u).startsWith(url.origin) ? plain(u, { ...init, headers: { ...init.headers, Origin: url.origin } }) : plain(u, init);
    const { channel, waiting, fetchAction, signLogin, sendOwnerTx } = await import("../phone/app.js");
    const { privateKeyToAccount } = await import("viem/accounts");
    const { createWalletClient, http } = await import("viem");
    const account = privateKeyToAccount(b);
    const rpc = async (method, params) => {
      const r = await (await plain(c, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json();
      if (r.error) throw new Error(r.error.message);
      return r.result;
    };
    // Like MetaMask mobile 8.18+: the picker connects, revoke disconnects, and a signature or transaction is
    // allowed only on a chain the picker was asked for (the account is permitted per chain, not per page).
    let connected = false;
    const chains = new Set();
    const chainId = async () => (c ? rpc("eth_chainId", []) : "0x1");   // a login is given no RPC: MetaMask is then on mainnet
    const allowed = async (from) => connected && from?.toLowerCase() === account.address.toLowerCase() && chains.has(await chainId());
    const eth = { request: async ({ method, params }) => {          // the part of MetaMask's provider the page uses
      if (method === "eth_chainId") return chainId();
      if (method === "eth_requestAccounts") { connected = true; return [account.address]; }
      if (method === "wallet_requestPermissions") {
        connected = true;
        for (const c of params[0]["endowment:permitted-chains"]?.caveats?.[0]?.value || []) chains.add(c);
        return [{ parentCapability: "eth_accounts" }];
      }
      if (method === "wallet_revokePermissions") { connected = false; chains.clear(); return null; }
      if (method === "eth_accounts") return connected ? [account.address] : [];
      if (method === "personal_sign") {
        if (!(await allowed(params[1])))
          throw Object.assign(new Error("Invalid parameters: must provide a permitted Ethereum address."), { code: -32602 });
        return account.signMessage({ message: { raw: params[0] } });
      }
      if (method === "eth_sendTransaction") {
        const [t] = params;
        if (!(await allowed(t.from)))
          throw Object.assign(new Error("Invalid parameters: must provide an Ethereum address."), { code: -32602 });
        return createWalletClient({ account, transport: http(c) }).sendTransaction({ chain: null, to: t.to, data: t.data, value: BigInt(t.value) });
      }
      return rpc(method, params);
    } };
    const ch = channel(hexToBytes(url.hash.slice(1)));
    const w = await waiting(ch);
    const want = action === "admin-login";
    let picked = null;
    for (const x of w.actions) {
      const full = await fetchAction(ch, x.token);
      if ((full.tx.message !== undefined) === want) { picked = full; break; }
    }
    if (!picked) throw new Error(`nothing of that kind is waiting (${w.actions.length} waiting, admin ${w.admin})`);
    out = want ? { account: await signLogin(ch, picked, eth) }
               : { title: picked.title, lines: picked.lines, ...(await sendOwnerTx(ch, picked, eth, () => {}, 200)) };
  } else if (action === "freeze") {
    const { freeze } = await import("../phone/app.js");
    out = { hash: await freeze(store.wallets[a], b) };
  } else throw new Error("unknown action");
  console.log(JSON.stringify({ ok: true, ...out }));
} catch (e) {
  console.log(JSON.stringify({ ok: false, error: String(e?.shortMessage || e?.message || e).split("\n")[0] }));
}
