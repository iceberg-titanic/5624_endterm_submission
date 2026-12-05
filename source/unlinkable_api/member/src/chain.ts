// Chain access of the member: provider (through Tor when a proxy is given),
// IcebergPool ABI, extDataHash values, log scans and the shared relay sender.

// --- TUNABLE PARAMETERS ---
/// Mode tags bound into extDataHash; must match IcebergPool.sol.
const MODE_SESSION = 1n;
const MODE_WITHDRAW = 2n;
/// Largest block span of one eth_getLogs call (fits public testnet RPC limits).
const MAX_BLOCK_RANGE = 1_000;
/// Attempts of one relay transaction when the shared nonce clashes.
const SEND_ATTEMPTS = 5;
/// First backoff delay; doubles on each attempt, with random jitter.
const BACKOFF_BASE_MS = 500;
const PROXY_PROBE_TIMEOUT_MS = 3_000;
/// SOCKS username prefix of the Tor circuits (one circuit per purpose and scope, see torAgent).
const TOR_ISOLATION_PREFIX = 'iceberg';
/// Retries for `eth_getLogs` when a load-balanced RPC replica lags behind `head`.
const LOG_QUERY_ATTEMPTS = 5;
const LOG_QUERY_DELAY_MS = 1_500;
/// Value of a refund leaf index when the contract inserted no leaf.
export const NO_LEAF = 2n ** 256n - 1n;

export const POOL_ABI = [
  'function token() view returns (address)',
  'function mintDeadlineSeconds() view returns (uint64)',
  'function sessionFee() view returns (uint256)',
  'function sessions(bytes32) view returns (uint256 cap, uint256 refundKeyHash, bytes32 deliveryPubKey, bytes32 keyHash, uint64 requestedAt, uint64 expiresAt, uint8 state)',
  'function deposit(uint256 amount, uint256 keyHash)',
  'function requestSession(uint256[8] proof, uint256 root, uint256 nullifier, uint256 cap, uint256 changeCommitment, uint256 refundKeyHash, bytes32 deliveryPubKey)',
  'function withdraw(uint256[8] proof, uint256 root, uint256 nullifier, uint256 amount, uint256 changeCommitment, address recipient)',
  'function cancel(bytes32 sessionId)',
  'function settleTimeout(bytes32 sessionId)',
  'event SessionRequested(bytes32 indexed sessionId, uint256 cap, bytes32 deliveryPubKey)',
  'event Delivery(bytes32 indexed sessionId, uint8 shareIndex, bytes ciphertext)',
  'event Settled(bytes32 indexed sessionId, uint256 usage, uint256 refundLeafIndex)',
  'event Cancelled(bytes32 indexed sessionId, uint256 refundLeafIndex)',
  'event SettleTimedOut(bytes32 indexed sessionId, uint8 policy, uint256 refundLeafIndex)',
  'event Withdrawn(uint256 indexed nullifier, address recipient, uint256 amount)',
  'event LeafInserted(uint256 indexed leafIndex, uint256 commitment)',
  'error InvalidConfig()',
  'error Reentrancy()',
  'error NotDepositor()',
  'error ZeroAmount()',
  'error KeyHashOutOfField()',
  'error UnknownRoot()',
  'error NullifierAlreadySpent()',
  'error CapOutOfRange()',
  'error InvalidProof()',
  'error WrongSessionState()',
  'error MintDeadlinePassed()',
  'error MintDeadlineNotPassed()',
  'error ExpiryOutOfRange()',
  'error SettleTooEarly()',
  'error SettleDeadlineNotPassed()',
  'error TokenTransferFailed()',
];

export const TOKEN_ABI = [
  'function allowance(address owner, address spender) view returns (uint256)',
  'function approve(address spender, uint256 amount) returns (bool)',
];

import net from 'node:net';
import {
  AbiCoder,
  FetchRequest,
  Interface,
  JsonRpcProvider,
  isError,
  keccak256,
} from 'ethers';
import type { Result, TransactionReceipt, TransactionRequest, Wallet } from 'ethers';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { FIELD_MODULUS } from '@iceberg/circuits';

export const POOL_INTERFACE = new Interface(POOL_ABI);

export interface PoolLog {
  name: string;
  args: Result;
  blockNumber: number;
}

/// True when a TCP connection to the proxy can be opened.
export function proxyReachable(proxyUrl: string): Promise<boolean> {
  const { hostname, port } = new URL(proxyUrl);
  return new Promise((resolve) => {
    const socket = net.connect({ host: hostname, port: Number(port) });
    const finish = (reachable: boolean) => {
      socket.destroy();
      resolve(reachable);
    };
    socket.setTimeout(PROXY_PROBE_TIMEOUT_MS, () => finish(false));
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

/// What a Tor stream is for. Streams of different purposes never share a circuit.
export type TorPurpose = 'rpc' | 'api';

/// SOCKS agent on a Tor circuit of its own. Tor puts streams with different SOCKS username/password on
/// different circuits (IsolateSOCKSAuth, on by default), so the chain RPC and the API provider never share
/// an exit that could join their traffic. `scope` separates further (one API session per circuit) and
/// `runId`, random per process, keeps separate runs apart. Building the agent opens no connection.
export function torAgent(
  proxyUrl: string,
  purpose: TorPurpose,
  scope: string,
  runId: string,
  timeoutMs: number,
): SocksProxyAgent {
  const url = new URL(proxyUrl);
  url.username = encodeURIComponent(`${TOR_ISOLATION_PREFIX}-${purpose}`);
  url.password = encodeURIComponent(`${runId}-${scope || '-'}`);
  return new SocksProxyAgent(url, { timeout: timeoutMs });
}

/// JSON-RPC provider. With an agent, every request goes through that proxy.
export function makeProvider(rpcUrl: string, agent: SocksProxyAgent | null): JsonRpcProvider {
  const request = new FetchRequest(rpcUrl);
  request.timeout = 90_000;
  if (agent) request.getUrlFunc = FetchRequest.createGetUrlFunc({ agent });
  return new JsonRpcProvider(request, undefined, { staticNetwork: true });
}

function reduce(encoded: string): bigint {
  return BigInt(keccak256(encoded)) % FIELD_MODULUS;
}

export function sessionExtDataHash(
  refundKeyHash: bigint,
  deliveryPubKey: string,
  chainId: bigint,
  pool: string,
): bigint {
  return reduce(
    AbiCoder.defaultAbiCoder().encode(
      ['uint256', 'uint256', 'bytes32', 'uint256', 'address'],
      [MODE_SESSION, refundKeyHash, deliveryPubKey, chainId, pool],
    ),
  );
}

export function withdrawExtDataHash(recipient: string, chainId: bigint, pool: string): bigint {
  return reduce(
    AbiCoder.defaultAbiCoder().encode(
      ['uint256', 'address', 'uint256', 'address'],
      [MODE_WITHDRAW, recipient, chainId, pool],
    ),
  );
}

/// Every pool event in [fromBlock, toBlock], in chain order. No topic filter is
/// sent, so the RPC node does not learn which sessions the member cares about.
export async function scanLogs(
  provider: JsonRpcProvider,
  pool: string,
  fromBlock: number,
  toBlock: number,
): Promise<PoolLog[]> {
  const result: PoolLog[] = [];
  for (let start = fromBlock; start <= toBlock; start += MAX_BLOCK_RANGE) {
    const end = Math.min(start + MAX_BLOCK_RANGE - 1, toBlock);
    let logs;
    for (let attempt = 0; attempt < LOG_QUERY_ATTEMPTS; attempt++) {
      try {
        logs = await provider.getLogs({ address: pool, fromBlock: start, toBlock: end });
        break;
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        const lag = /beyond current head|after last accepted block/i.test(msg);
        if (!lag || attempt + 1 === LOG_QUERY_ATTEMPTS) throw error;
        await new Promise((resolve) => setTimeout(resolve, LOG_QUERY_DELAY_MS));
      }
    }
    for (const log of logs!) {
      const parsed = POOL_INTERFACE.parseLog(log);
      if (parsed) result.push({ name: parsed.name, args: parsed.args, blockNumber: log.blockNumber });
    }
  }
  return result;
}

function isNonceClash(error: unknown): boolean {
  return (
    isError(error, 'NONCE_EXPIRED') ||
    isError(error, 'REPLACEMENT_UNDERPRICED') ||
    isError(error, 'TRANSACTION_REPLACED') ||
    (error instanceof Error && /nonce/i.test(error.message) && !isError(error, 'CALL_EXCEPTION'))
  );
}

/// Sends one transaction with the pending nonce and waits for its receipt. The
/// relay wallet is shared, so a nonce clash is retried with backoff. A revert
/// fails at once.
export async function sendWithRetry(
  signer: Wallet,
  transaction: TransactionRequest,
): Promise<TransactionReceipt> {
  let lastError: unknown;
  for (let attempt = 0; attempt < SEND_ATTEMPTS; attempt++) {
    if (attempt > 0) {
      const delay = BACKOFF_BASE_MS * 2 ** (attempt - 1) * (1 + Math.random());
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
    try {
      const nonce = await signer.getNonce('pending');
      const response = await signer.sendTransaction({ ...transaction, nonce });
      const receipt = await response.wait();
      if (receipt === null) throw new Error('transaction has no receipt');
      return receipt;
    } catch (error) {
      if (!isNonceClash(error)) throw error;
      lastError = error;
    }
  }
  throw lastError;
}

/// Name of the pool's custom error when the error is a contract revert that
/// carries one; `revert` for any other revert; null when it is not a revert.
export function revertName(error: unknown): string | null {
  if (!isError(error, 'CALL_EXCEPTION')) return null;
  try {
    return (error.data && POOL_INTERFACE.parseError(error.data)?.name) || 'revert';
  } catch {
    return 'revert';
  }
}
