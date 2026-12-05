import { decodeApprovedAction, type ApprovedWalletAction } from './approved-actions.ts'
export type { ApprovedWalletAction } from './approved-actions.ts'
import { decodeFunctionData, erc20Abi, formatUnits, type Address, type Hex } from 'viem'
import { buildPayment, parsePaymentDraft, type Transaction } from './drafts.ts'
import type { HistoryEntry } from './history.ts'
import { getAsset, type Network } from './networks.ts'
import { isTxHash, type createWallet, type WalletState } from './wallet.ts'

type Wallet = ReturnType<typeof createWallet>
type ConnectedWallet = WalletState & { account: Address }
type WalletTransaction = NonNullable<Awaited<ReturnType<Wallet['getTransactionDetails']>>['transaction']>

function describeTransfer(network: Network, { from, to, value, input }: WalletTransaction) {
  const token = network.assets.find((asset) => asset.address && asset.address.toLowerCase() === to?.toLowerCase())
  if (token && value === 0n && input.length === 138 && input.startsWith('0xa9059cbb')) {
    const call = decodeFunctionData({ abi: erc20Abi, data: input })
    if (call.functionName === 'transfer') {
      const [recipient, amount] = call.args
      return { from, recipient, amount: formatUnits(amount, token.decimals), symbol: token.symbol }
    }
  }
  return input === '0x' && to && value > 0n ? { from, recipient: to, amount: formatUnits(value, 18), symbol: 'ETH' } : null
}

export type PaymentReview = Readonly<{
  id: number; chainId: number; network: string; from: Address; recipient: Address;
  amount: string; symbol: string; estimatedFee: string; tokenContract?: Address;
}>

export function createPayments(wallet: Wallet, networks: ReadonlyMap<number, Network>) {
  let generation = 0
  let prepared: { review: PaymentReview; wallet: WalletState; transaction: Transaction; expiresAt: number } | undefined
  let submitting = false

  function invalidate() {
    generation += 1
    prepared = undefined
  }

  const unsubscribe = wallet.watch(invalidate)

  function getNetwork(chainId: number): Network {
    const network = networks.get(chainId)
    if (!network) throw new Error('Switch MetaMask to Local Anvil or Sepolia. Mainnet is not supported.')
    return network
  }

  async function connected(): Promise<ConnectedWallet> {
    const state = await wallet.getState()
    if (!state.account) throw new Error('Connect MetaMask first.')
    return { ...state, account: state.account }
  }

  return {
    invalidate,
    dispose: unsubscribe,
    async getReceiveAddress() {
      const { account, chainId } = await connected()
      return { account, network: getNetwork(chainId) }
    },
    async getBalance(assetId: string) {
      const state = await connected()
      const asset = getAsset(getNetwork(state.chainId), assetId)
      const balance = await wallet.getBalance(state.account, asset)
      wallet.assertCurrent(state)
      return { amount: formatUnits(balance, asset.decimals), symbol: asset.symbol }
    },
    async getTransactionStatus(chainId: number, hash: string) {
      if (!isTxHash(hash)) throw new Error('Enter a valid transaction hash.')
      const network = getNetwork(chainId)
      const state = await wallet.getState()
      if (state.chainId !== network.id) throw new Error(`Switch MetaMask to ${network.name} to check this transaction.`)
      const status = await wallet.getTransactionStatus(hash)
      wallet.assertCurrent(state)
      return status
    },
    async getTransactionDetails(chainId: number, hash: string) {
      if (!isTxHash(hash)) throw new Error('Enter a valid transaction hash.')
      const network = getNetwork(chainId)
      const state = await wallet.getState()
      if (state.chainId !== network.id) throw new Error(`Switch MetaMask to ${network.name} to check this transaction.`)
      const { status, fee, transaction } = await wallet.getTransactionDetails(hash)
      wallet.assertCurrent(state)
      const feeEth = fee === null ? null : formatUnits(fee, 18)
      return { status, feeEth, transfer: transaction ? describeTransfer(network, transaction) : null }
    },
    async lookupHistoryEntry(hash: string): Promise<HistoryEntry> {
      if (!isTxHash(hash)) throw new Error('Enter a valid transaction hash.')
      const state = await connected()
      const network = getNetwork(state.chainId)
      const { transaction } = await wallet.getTransactionDetails(hash)
      wallet.assertCurrent(state)
      if (!transaction) throw new Error('Transaction not found on the active network. Check the hash and network in MetaMask.')
      if (transaction.from.toLowerCase() !== state.account.toLowerCase()) throw new Error('This transaction was not sent by the connected account.')
      const transfer = describeTransfer(network, transaction)
      if (!transfer) throw new Error('Only direct ETH and supported token sends can be added.')
      if (!transaction.blockHash) throw new Error('No mined block is available yet. Try again after the transaction is mined.')
      const submittedAt = await wallet.getBlockTimestamp(transaction.blockHash)
      wallet.assertCurrent(state)
      return { ...transfer, chainId: state.chainId, hash, submittedAt, imported: true }
    },
    async prepareAction(input: unknown, approval?: ApprovedWalletAction): Promise<PaymentReview> {
      if (submitting) throw new Error('Finish the existing request in MetaMask first.')
      invalidate()
      const id = generation
      const draft = parsePaymentDraft(input)
      const state = await connected()
      const network = getNetwork(state.chainId)
      const { transaction, recipient, asset, amount } = buildPayment(draft, network, state.account)
      if (approval) {
        const { payload } = approval
        if (!Number.isSafeInteger(approval.expiresAtMs) || Date.now() >= approval.expiresAtMs) {
          throw new Error('The approval expired. Run the request again.')
        }
        if (draft.action !== 'sendEth' || payload.chainId !== 11155111 || payload.chainId !== state.chainId ||
            payload.from.toLowerCase() !== transaction.from.toLowerCase() ||
            payload.to.toLowerCase() !== transaction.to.toLowerCase() ||
            payload.value !== transaction.value || payload.data !== '0x') {
          throw new Error('The account, network, or transaction differs from the approved transfer.')
        }
      }
      const available = await wallet.getBalance(state.account, asset)
      wallet.assertCurrent(state)
      if (available < amount) throw new Error(`Not enough ${asset.symbol} for this payment.`)
      if (asset.address) await wallet.checkTokenTransfer(transaction)
      wallet.assertCurrent(state)
      const nativeBalance = asset.address ? await wallet.getBalance(state.account, getAsset(network, 'eth')) : available
      const fee = await wallet.estimateFee(transaction)
      wallet.assertCurrent(state)
      if (nativeBalance < fee + (asset.address ? 0n : amount)) throw new Error('Not enough ETH to cover the estimated network fee.')
      if (id !== generation) throw new Error('The payment changed. Review it again.')
      const review = Object.freeze({ id, chainId: network.id, network: network.name, from: state.account, recipient,
        amount: formatUnits(amount, asset.decimals), symbol: asset.symbol, estimatedFee: formatUnits(fee, 18), tokenContract: asset.address })
      prepared = { review, wallet: state, transaction, expiresAt: Math.min(Date.now() + 120_000, approval?.expiresAtMs ?? Infinity) }
      return review
    },
    async prepareApprovedContract(approval: ApprovedWalletAction): Promise<PaymentReview> {
      if (submitting) throw new Error('Finish the existing request in MetaMask first.')
      invalidate()
      const id = generation
      const state = await connected()
      const network = getNetwork(state.chainId)
      const { transaction, asset, amount, recipient, deadline } = decodeApprovedAction(approval, state.account, state.chainId)
      const tokenAction = approval.payload.action === 'prepare_send_token' || approval.payload.action === 'prepare_swap_allowance'
      const [nativeBalance, fee] = await Promise.all([
        wallet.getBalance(state.account, getAsset(network, 'eth')),
        wallet.estimateFee(transaction),
        wallet.simulateContract(transaction, tokenAction),
      ])
      wallet.assertCurrent(state)
      if (nativeBalance < fee + BigInt(transaction.value)) throw new Error('Not enough ETH for this action and network fee.')
      if (id !== generation || Date.now() >= deadline) throw new Error('The action changed or expired. Review it again.')
      const review = Object.freeze({ id, chainId: network.id, network: network.name, from: state.account, recipient,
        amount: formatUnits(amount, asset.decimals), symbol: asset.symbol, estimatedFee: formatUnits(fee, 18), tokenContract: asset.address })
      prepared = { review, wallet: state, transaction, expiresAt: deadline }
      return review
    },
    async submitPreparedAction(id: number, canSubmit?: () => boolean): Promise<{ hash: Hex; chainId: number }> {
      if (submitting) throw new Error('Finish the existing request in MetaMask first.')
      const payment = prepared
      if (!payment || payment.review.id !== id) throw new Error('Review this payment before opening MetaMask.')
      invalidate()
      if (Date.now() >= payment.expiresAt) throw new Error('The preview expired. Review the payment again.')
      const approval = generation
      submitting = true
      try {
        const current = await connected()
        if (approval !== generation || current.revision !== payment.wallet.revision ||
            current.account !== payment.wallet.account || current.chainId !== payment.wallet.chainId) {
          throw new Error('The wallet or payment changed. Review the payment again.')
        }
        if (Date.now() >= payment.expiresAt) throw new Error('The preview expired. Review the payment again.')
        // The Streamlit approval can be withdrawn while the account check is in flight.
        if (canSubmit && !canSubmit()) throw new Error('The wallet view or approval changed. Run the request again.')
        const hash = await wallet.send(payment.transaction, current)
        return { hash, chainId: payment.review.chainId }
      } finally {
        submitting = false
      }
    },
  }
}
