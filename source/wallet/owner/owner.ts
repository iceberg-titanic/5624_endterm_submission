// TUNABLE PARAMETERS
const ALLOWED_CHAINS = [11155111, 31337] as const     // Sepolia and Local Anvil; anything else is refused
const MAX_SESSION_DAYS = 365
const MIN_SESSION_MINUTES = 2          // shortest session (testing); the signer also needs a few minutes for approval

// PolicyWallet owner page. Every action is a MetaMask transaction from the OWNER account. Reads go through
// MetaMask's own node (no extra RPC, no analytics). The session key is never entered or shown here.

import {
  createPublicClient, createWalletClient, custom, formatEther, getAddress, isAddress, parseAbi, parseEther,
  zeroAddress, type Address, type Chain, type Hex,
} from 'viem'
import { foundry, sepolia } from 'viem/chains'

type Provider = { request(args: { method: string; params?: readonly unknown[] }): Promise<unknown> }
declare global { interface Window { ethereum?: Provider } }

const abi = parseAbi([
  'constructor(address _owner, address _sessionKey, uint64 _expiry, uint128 _perTxLimit, uint128 _dailyLimit, address[] _recipients, uint256 _sessionGas)',
  'function owner() view returns (address)',
  'function session() view returns (address key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit)',
  'function remainingToday() view returns (uint256)',
  'function paused() view returns (bool)',
  'function guardian() view returns (address)',
  'function privateVault() view returns (address)',
  'function vaultDailyLimit() view returns (uint128)',
  'function isAllowedRecipient(address) view returns (bool)',
  'function setSession(address key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit)',
  'function revokeSession()',
  'function setRecipient(address recipient, bool allowed)',
  'function setPrivateVault(address vault, uint128 dailyLimit)',
  'function setGuardian(address g)',
  'function pause()',
  'function unpause()',
])

const $ = <T extends HTMLElement = HTMLInputElement>(id: string) => document.getElementById(id) as T
const message = $<HTMLParagraphElement>('message')
const say = (text: string, bad = false) => { message.textContent = text; message.className = bad ? 'bad' : 'ok' }

function provider(): Provider {
  if (!window.ethereum) throw new Error('MetaMask was not found in this browser.')
  return window.ethereum
}

async function context(): Promise<{ account: Address; chain: Chain }> {
  const accounts = await provider().request({ method: 'eth_accounts' }) as string[]
  if (!accounts?.length || !isAddress(accounts[0])) throw new Error('Connect MetaMask first.')
  const id = Number(BigInt(await provider().request({ method: 'eth_chainId' }) as string))
  if (!(ALLOWED_CHAINS as readonly number[]).includes(id)) throw new Error('Switch MetaMask to Sepolia or Local Anvil.')
  return { account: getAddress(accounts[0]), chain: id === sepolia.id ? sepolia : foundry }
}

const clients = (chain: Chain) => ({
  pub: createPublicClient({ chain, transport: custom(provider()) }),
  wallet: createWalletClient({ chain, transport: custom(provider()) }),
})

function address(id: string, allowZero = false): Address {
  const v = $(id).value.trim()
  if (!isAddress(v)) throw new Error(`Enter a valid address in “${id}”.`)
  const a = getAddress(v)
  if (a === zeroAddress && !allowZero) throw new Error(`“${id}” cannot be the zero address.`)
  return a
}

function eth(id: string): bigint {
  const v = $(id).value.trim()
  if (!/^\d+(\.\d{1,18})?$/.test(v)) throw new Error(`Enter an ETH amount in “${id}”.`)
  return parseEther(v)
}

function walletAddress(): Address { return address('wallet') }

async function mined(hash: Hex, what: string) {
  const { chain } = await context()
  say(`${what}: waiting for ${hash}…`)
  const receipt = await clients(chain).pub.waitForTransactionReceipt({ hash })
  if (receipt.status !== 'success') throw new Error(`${what} reverted (tx ${hash}).`)
  say(`${what}: confirmed (tx ${hash}).`)
  return receipt
}

async function refresh() {
  const { account, chain } = await context()
  const { pub } = clients(chain)
  const address = walletAddress()
  const read = <T>(functionName: string, args: readonly unknown[] = []) =>
    pub.readContract({ address, abi, functionName: functionName as never, args: args as never }) as Promise<T>
  const [owner, session, remaining, paused, guardian, vault, vaultDaily, balance] = await Promise.all([
    read<Address>('owner'), read<readonly [Address, bigint, bigint, bigint]>('session'), read<bigint>('remainingToday'),
    read<boolean>('paused'), read<Address>('guardian'), read<Address>('privateVault'), read<bigint>('vaultDailyLimit'),
    pub.getBalance({ address }),
  ])
  const [key, expiry, perTx, daily] = session
  $<HTMLPreElement>('status').textContent = [
    `chain ${chain.name} · owner ${owner}${owner === account ? ' (you)' : ' (NOT you: owner actions will revert)'}`,
    `balance ${formatEther(balance)} ETH · ${paused ? 'FROZEN' : 'not frozen'} · guardian ${guardian}`,
    `session ${key === zeroAddress ? 'none' : key}` + (key === zeroAddress ? '' :
      ` · expires ${new Date(Number(expiry) * 1000).toISOString()} · ${formatEther(perTx)} ETH/payment · ` +
      `${formatEther(daily)} ETH/day · ${formatEther(remaining)} ETH left today`),
    `private vault ${vault === zeroAddress ? 'off' : `${vault} · ${formatEther(vaultDaily)} ETH/day`}`,
    'Then record it in Iceberg: Admin → use address ' + address,
  ].join('\n')
}

async function write(what: string, functionName: string, args: readonly unknown[]) {
  const { account, chain } = await context()
  const hash = await clients(chain).wallet.writeContract({
    address: walletAddress(), abi, functionName: functionName as never, args: args as never, account, chain,
  })
  await mined(hash, what)
  await refresh()
}

async function deploy() {
  const { account, chain } = await context()
  let artifact: { bytecode: Hex }
  try {
    artifact = (await import('./policy-wallet.bytecode.json')).default as { bytecode: Hex }
  } catch {
    throw new Error('Bytecode missing: run `forge build` in contracts/ and `npm run owner:export` in wallet/.')
  }
  const hash = await clients(chain).wallet.deployContract({ abi, bytecode: artifact.bytecode, args: [account, zeroAddress, 0n, 0n, 0n, [], 0n], account, chain })  // bare: set the session and recipients below (Iceberg's Admin does it all in one transaction)
  const receipt = await mined(hash, 'Deploy')
  if (!receipt.contractAddress) throw new Error('No contract address in the receipt.')
  $('wallet').value = receipt.contractAddress
  await refresh()
}

function on(id: string, action: () => Promise<unknown>) {
  $<HTMLButtonElement>(id).addEventListener('click', async () => {
    try { await action() } catch (e) {
      const code = typeof e === 'object' && e !== null && 'code' in e ? Number((e as { code: unknown }).code) : 0
      say(code === 4001 ? 'Canceled in MetaMask. Nothing was sent.' : (e as Error).message?.split('\n')[0] ?? String(e), true)
    }
  })
}

on('connect', async () => {
  const accounts = await provider().request({ method: 'eth_requestAccounts' }) as string[]
  const { chain } = await context()
  $<HTMLParagraphElement>('account').textContent = `Owner account ${getAddress(accounts[0])} on ${chain.name}`
})
on('deploy', deploy)
on('load', refresh)
on('setSession', () => {
  const amount = Number($('validFor').value)
  const unit = $<HTMLSelectElement>('validUnit').value === 'minutes' ? 60 : 86400
  const seconds = amount * unit
  if (!Number.isInteger(amount) || seconds < MIN_SESSION_MINUTES * 60 || seconds > MAX_SESSION_DAYS * 86400)
    throw new Error(`Valid for: ${MIN_SESSION_MINUTES} minutes to ${MAX_SESSION_DAYS} days (whole numbers).`)
  const expiry = BigInt(Math.floor(Date.now() / 1000) + seconds)
  return write('Set session', 'setSession', [address('session'), expiry, eth('perTx'), eth('daily')])
})
on('revokeSession', () => write('Revoke session', 'revokeSession', []))
on('allow', () => write('Allow recipient', 'setRecipient', [address('recipient'), true]))
on('disallow', () => write('Remove recipient', 'setRecipient', [address('recipient'), false]))
on('setVault', () => write('Set private vault', 'setPrivateVault', [address('vault', true), eth('vaultDaily')]))
on('setGuardian', () => write('Set guardian', 'setGuardian', [address('guardian', true)]))
on('pause', () => write('Freeze', 'pause', []))
on('unpause', () => write('Unfreeze', 'unpause', []))
on('sendFund', async () => {
  const { account, chain } = await context()
  const hash = await clients(chain).wallet.sendTransaction({ to: walletAddress(), value: eth('fund'), account, chain })
  await mined(hash, 'Fund')
  await refresh()
})
