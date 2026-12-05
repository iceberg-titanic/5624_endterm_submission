import { decodeFunctionResult, encodeFunctionData, erc20Abi, getAddress, isAddress, isHex, type Address, type Hex } from 'viem'
import type { Transaction } from './drafts.ts'
import type { Asset } from './networks.ts'

export interface EthereumProvider {
  request(args: { method: string; params?: readonly unknown[] }): Promise<unknown>
  on(event: string, listener: () => void): void
  removeListener(event: string, listener: () => void): void
}

export type WalletState = Readonly<{ account: Address | null; chainId: number; revision: number }>
export type TransferStatus = 'pending' | 'confirmed' | 'reverted'

export function isTxHash(value: unknown): value is Hex {
  return typeof value === 'string' && /^0x[\da-f]{64}$/i.test(value)
}

function quantity(value: unknown): bigint {
  if (typeof value !== 'string' || !/^0x(?:0|[1-9a-f][\da-f]*)$/i.test(value)) throw new Error('The wallet returned an invalid numeric result.')
  return BigInt(value)
}

function selectedAccount(accounts: unknown): Address | null {
  if (!Array.isArray(accounts)) throw new Error('The wallet returned an invalid account list.')
  if (!accounts.length) return null
  if (typeof accounts[0] !== 'string' || !isAddress(accounts[0])) throw new Error('The wallet returned an invalid account.')
  return getAddress(accounts[0])
}

function receiptStatus(receipt: unknown): TransferStatus {
  if (receipt === null) return 'pending'
  if (receipt && typeof receipt === 'object' && 'status' in receipt) {
    if (receipt.status === '0x1') return 'confirmed'
    if (receipt.status === '0x0') return 'reverted'
  }
  throw new Error('The wallet returned an unreadable receipt.')
}

export function getWalletMessage(error: unknown, fallback: string): string {
  const code = typeof error === 'object' && error !== null && 'code' in error ? Number(error.code) : undefined
  if (code === 4001) return 'Canceled in MetaMask. Nothing was sent.'
  if (code === -32002) return 'There is already a request waiting in MetaMask. Open MetaMask to finish it.'
  return error instanceof Error && code === undefined ? error.message : fallback
}

export function createWallet(provider: EthereumProvider) {
  let revision = 0
  let disconnected = false
  const subscribers = new Set<() => void>()
  const request = (method: string, params?: readonly unknown[]) => provider.request({ method, ...(params ? { params } : {}) })

  function notify() {
    revision += 1
    for (const subscriber of subscribers) subscriber()
  }

  function onDisconnect() { disconnected = true; notify() }
  function onConnect() { disconnected = false; notify() }

  provider.on('accountsChanged', notify)
  provider.on('chainChanged', notify)
  provider.on('connect', onConnect)
  provider.on('disconnect', onDisconnect)

  async function getState(): Promise<WalletState> {
    if (disconnected) throw new Error('MetaMask disconnected. Check the wallet connection and reload this page.')
    const before = revision
    const [accounts, chain] = await Promise.all([request('eth_accounts'), request('eth_chainId')])
    if (before !== revision) throw new Error('The wallet changed. Try again with the current account and network.')
    const chainId = Number(quantity(chain))
    if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('The wallet returned an invalid network.')
    return { account: selectedAccount(accounts), chainId, revision }
  }

  function assertCurrent(state: WalletState) {
    if (disconnected || revision !== state.revision) throw new Error('The wallet changed. Review the payment again.')
  }

  return {
    getState,
    assertCurrent,
    watch(listener: () => void) {
      subscribers.add(listener)
      return () => subscribers.delete(listener)
    },
    async connect() {
      await request('eth_requestAccounts')
      return getState()
    },
    async getBalance(account: Address, asset: Asset): Promise<bigint> {
      if (!asset.address) return quantity(await request('eth_getBalance', [account, 'latest']))
      const data = encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [account] })
      const result = await request('eth_call', [{ to: asset.address, data }, 'latest'])
      if (typeof result !== 'string' || !/^0x[\da-f]{64}$/i.test(result)) throw new Error('The token balance could not be read.')
      return BigInt(result)
    },
    async estimateFee(transaction: Transaction): Promise<bigint> {
      const [gas, price] = await Promise.all([request('eth_estimateGas', [transaction]), request('eth_gasPrice')])
      return quantity(gas) * quantity(price)
    },
    async simulateContract(transaction: Transaction, returnsBool: boolean) {
      const result = await request('eth_call', [transaction, 'latest'])
      if (!isHex(result) || (returnsBool && result !== '0x' + '1'.padStart(64, '0'))) {
        throw new Error('The approved contract action failed simulation.')
      }
    },
    async checkTokenTransfer(transaction: Transaction) {
      const result = await request('eth_call', [transaction, 'latest'])
      if (typeof result !== 'string' || !/^0x[\da-f]{64}$/i.test(result) ||
          !decodeFunctionResult({ abi: erc20Abi, functionName: 'transfer', data: result as Hex })) {
        throw new Error('The token transfer did not pass its pre-send check.')
      }
    },
    async send(transaction: Transaction, state: WalletState): Promise<Hex> {
      assertCurrent(state)
      const hash = await request('eth_sendTransaction', [transaction])
      if (!isTxHash(hash)) throw new Error('MetaMask did not return a valid transaction hash. Check Activity before retrying.')
      return hash
    },
    async getTransactionStatus(hash: Hex): Promise<TransferStatus> {
      return receiptStatus(await request('eth_getTransactionReceipt', [hash]))
    },
    async getTransactionDetails(hash: Hex) {
      const [transaction, receipt] = await Promise.all([
        request('eth_getTransactionByHash', [hash]), request('eth_getTransactionReceipt', [hash]),
      ])
      const status = receiptStatus(receipt)
      const fee = receipt && typeof receipt === 'object' && 'gasUsed' in receipt && 'effectiveGasPrice' in receipt
        ? quantity(receipt.gasUsed) * quantity(receipt.effectiveGasPrice) : null
      if (!transaction) return { status: status === 'pending' ? 'not-found' as const : status, fee, transaction: null }
      const fields = transaction as Record<string, unknown>
      if (typeof fields.hash !== 'string' || fields.hash.toLowerCase() !== hash.toLowerCase() ||
          typeof fields.from !== 'string' || !isAddress(fields.from) ||
          (fields.to !== null && (typeof fields.to !== 'string' || !isAddress(fields.to))) || !isHex(fields.input)) {
        throw new Error('The wallet returned unreadable transaction details.')
      }
      const blockHash = receipt && typeof receipt === 'object' && 'blockHash' in receipt &&
        isTxHash(receipt.blockHash) && receipt.blockHash === fields.blockHash ? receipt.blockHash : null
      return { status, fee, transaction: { from: fields.from, to: fields.to, value: quantity(fields.value), input: fields.input, blockHash } }
    },
    async getBlockTimestamp(hash: Hex): Promise<number> {
      const block = await request('eth_getBlockByHash', [hash, false])
      if (!block || typeof block !== 'object' || !('hash' in block) || block.hash !== hash || !('timestamp' in block)) {
        throw new Error('The transaction block is unavailable. Try again later.')
      }
      const timestamp = quantity(block.timestamp) * 1000n
      if (timestamp > 8640000000000000n) throw new Error('The block returned an invalid date.')
      return Number(timestamp)
    },
    dispose() {
      provider.removeListener('accountsChanged', notify)
      provider.removeListener('chainChanged', notify)
      provider.removeListener('connect', onConnect)
      provider.removeListener('disconnect', onDisconnect)
      subscribers.clear()
    },
  }
}
