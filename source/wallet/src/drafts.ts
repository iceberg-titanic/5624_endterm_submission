import { encodeFunctionData, erc20Abi, getAddress, isAddress, maxUint256, toHex, zeroAddress, type Address, type Hex } from 'viem'
import { getAsset, type Network } from './networks.ts'

export type PaymentDraft = Readonly<
  | { action: 'sendEth'; recipient: string; amount: string }
  | { action: 'sendToken'; assetId: string; recipient: string; amount: string }
>

export type Transaction = Readonly<{ from: Address; to: Address; value: Hex; data?: Hex }>

export function parsePaymentDraft(input: unknown): PaymentDraft {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Invalid payment draft.')
  const fields = input as Record<string, unknown>
  const { action, recipient, amount, assetId } = fields
  if (action !== 'sendEth' && action !== 'sendToken') throw new Error('Unsupported payment action.')
  const allowed = action === 'sendEth' ? ['action', 'recipient', 'amount'] : ['action', 'recipient', 'amount', 'assetId']
  const keys = Reflect.ownKeys(fields)
  if (keys.length !== allowed.length || allowed.some((key) => !Object.hasOwn(fields, key))) {
    throw new Error('The draft has missing or unexpected fields.')
  }
  if (typeof recipient !== 'string' || recipient.length !== 42 || !isAddress(recipient) || recipient.toLowerCase() === zeroAddress) {
    throw new Error('Enter a valid, non-zero Ethereum address.')
  }
  if (typeof amount !== 'string' || amount.length > 100 || amount.trim() !== amount || !/^\d+(?:\.\d+)?$/.test(amount)) {
    throw new Error('Enter the amount as a decimal, such as 0.05.')
  }
  if (action === 'sendToken') {
    if (typeof assetId !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(assetId)) throw new Error('Choose a supported token.')
    return { action, recipient: getAddress(recipient), amount, assetId }
  }
  return { action, recipient: getAddress(recipient), amount }
}

export function buildPayment(input: unknown, network: Network, account: Address) {
  const draft = parsePaymentDraft(input)
  const asset = getAsset(network, draft.action === 'sendEth' ? 'eth' : draft.assetId)
  const [whole, fraction = ''] = draft.amount.split('.')
  if (fraction.length > asset.decimals) throw new Error(`${asset.symbol} supports at most ${asset.decimals} decimal places.`)
  const amount = BigInt(whole + fraction.padEnd(asset.decimals, '0'))
  if (amount === 0n || amount > maxUint256) throw new Error('Enter a positive amount within the supported range.')
  const recipient = getAddress(draft.recipient)
  let transaction: Transaction
  if (draft.action === 'sendEth') {
    transaction = { from: account, to: recipient, value: toHex(amount) }
  } else {
    if (!asset.address) throw new Error('Choose an ERC-20 token, not native ETH.')
    transaction = { from: account, to: asset.address, value: '0x0', data: encodeFunctionData({
      abi: erc20Abi, functionName: 'transfer', args: [recipient, amount],
    }) }
  }
  return { draft, asset, amount, recipient, transaction: Object.freeze(transaction) }
}
