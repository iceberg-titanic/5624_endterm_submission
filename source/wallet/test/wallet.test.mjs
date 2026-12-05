import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import test from 'node:test'
import { decodeFunctionData, erc20Abi, toHex } from 'viem'
import { buildPayment } from '../src/drafts.ts'
import { createHistory } from '../src/history.ts'
import { createNetworks } from '../src/networks.ts'
import { createPayments } from '../src/payments.ts'
import { createWallet } from '../src/wallet.ts'

const sender = '0x1111111111111111111111111111111111111111'
const recipient = '0x2222222222222222222222222222222222222222'
const hash = `0x${'a'.repeat(64)}`
const ethDraft = { action: 'sendEth', recipient, amount: '0.05' }
const tokenDraft = { action: 'sendToken', assetId: 'usdc', recipient, amount: '2.05' }
const networks = createNetworks()
const anvil = 31337
const sepolia = 11155111

class FakeProvider extends EventEmitter {
  chainId = anvil
  account = sender
  calls = []
  receipt = null
  transaction = null
  block = null
  sendResponse = hash
  sendError = undefined
  tokenTransfer = toHex(1n, { size: 32 })

  async request(input) {
    this.calls.push(input)
    switch (input.method) {
      case 'eth_accounts': return this.account ? [this.account] : []
      case 'eth_chainId': return toHex(this.chainId)
      case 'eth_getBalance': return toHex(10n ** 18n)
      case 'eth_estimateGas': return '0x5208'
      case 'eth_gasPrice': return '0x3b9aca00'
      case 'eth_call': return input.params[0].data.startsWith('0x70a08231') ? toHex(10n ** 7n, { size: 32 }) : this.tokenTransfer
      case 'eth_sendTransaction':
        if (this.sendError) throw this.sendError
        return this.sendResponse
      case 'eth_getTransactionReceipt': return this.receipt
      case 'eth_getTransactionByHash': return this.transaction
      case 'eth_getBlockByHash': return this.block
      default: throw new Error(`Unexpected call: ${input.method}`)
    }
  }

  writes() { return this.calls.filter((call) => call.method === 'eth_sendTransaction') }
}

function setup() {
  const provider = new FakeProvider()
  const payments = createPayments(createWallet(provider), networks)
  return { provider, payments }
}

test('builds an ETH transfer with the exact amount and no extra data', () => {
  assert.deepEqual(buildPayment(ethDraft, networks.get(anvil), sender).transaction, {
    from: sender, to: recipient, value: toHex(50_000_000_000_000_000n),
  })
})

test('encodes ERC-20 units and the actual recipient inside the transfer', () => {
  const payment = buildPayment(tokenDraft, networks.get(sepolia), sender)
  assert.equal(payment.transaction.to, '0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238')
  assert.equal(payment.transaction.value, '0x0')
  assert.deepEqual(decodeFunctionData({ abi: erc20Abi, data: payment.transaction.data }), {
    functionName: 'transfer', args: [recipient, 2_050_000n],
  })
})

test('rejects unsupported actions, caller-selected chain, bad address, and imprecise amounts', () => {
  assert.throws(() => buildPayment({ ...ethDraft, action: 'approve' }, networks.get(anvil), sender), /Unsupported/)
  assert.throws(() => buildPayment({ ...ethDraft, chainId: sepolia }, networks.get(anvil), sender), /unexpected fields/)
  assert.throws(() => buildPayment({ ...ethDraft, recipient: 'alice.eth' }, networks.get(anvil), sender), /Ethereum address/)
  assert.throws(() => buildPayment({ ...ethDraft, amount: '0' }, networks.get(anvil), sender), /positive/)
  assert.throws(() => buildPayment({ ...ethDraft, amount: '1e-3' }, networks.get(anvil), sender), /decimal/)
  assert.throws(() => buildPayment({ ...tokenDraft, amount: '0.0000001' }, networks.get(sepolia), sender), /6 decimal/)
  assert.throws(() => buildPayment(tokenDraft, networks.get(anvil), sender), /supported asset/)
})

test('preparing never sends; approved preview is consumed and cannot send twice', async () => {
  const { provider, payments } = setup()
  const review = await payments.prepareAction(ethDraft)
  assert.equal(review.recipient, recipient)
  assert.equal(review.amount, '0.05')
  assert.equal(review.estimatedFee, '0.000021')
  assert.equal(provider.writes().length, 0)
  const first = payments.submitPreparedAction(review.id)
  await assert.rejects(payments.submitPreparedAction(review.id), /existing request/)
  assert.deepEqual(await first, { chainId: anvil, hash })
  assert.deepEqual(provider.writes()[0].params[0], buildPayment(ethDraft, networks.get(anvil), sender).transaction)
  await assert.rejects(payments.submitPreparedAction(review.id), /Review/)
  assert.equal(provider.writes().length, 1)
})

test('blocks mainnet and rejects old previews after account, chain, or form changes', async () => {
  const { provider, payments } = setup()
  const first = await payments.prepareAction(ethDraft)
  provider.account = recipient
  provider.emit('accountsChanged', [recipient])
  await assert.rejects(payments.submitPreparedAction(first.id), /Review/)
  const second = await payments.prepareAction(ethDraft)
  provider.chainId = 1
  await assert.rejects(payments.submitPreparedAction(second.id), /changed/)
  await assert.rejects(payments.prepareAction(ethDraft), /Mainnet/)
  provider.chainId = anvil
  const third = await payments.prepareAction(ethDraft)
  payments.invalidate()
  await assert.rejects(payments.submitPreparedAction(third.id), /Review/)
  assert.equal(provider.writes().length, 0)
})

test('reports receive address and token balance and blocks a failed token preview', async () => {
  const { provider, payments } = setup()
  provider.chainId = sepolia
  const receive = await payments.getReceiveAddress()
  assert.equal(receive.account, sender)
  assert.equal(receive.network.name, 'Sepolia')
  assert.deepEqual(await payments.getBalance('usdc'), { amount: '10', symbol: 'USDC' })
  provider.tokenTransfer = toHex(0n, { size: 32 })
  await assert.rejects(payments.prepareAction(tokenDraft), /pre-send check/)
  assert.equal(provider.writes().length, 0)
})

test('submits only the reviewed token transfer and requires a fresh review after rejection', async () => {
  const { provider, payments } = setup()
  provider.chainId = sepolia
  const review = await payments.prepareAction(tokenDraft)
  assert.equal(review.recipient, recipient)
  assert.equal(review.symbol, 'USDC')
  assert.equal(provider.writes().length, 0)
  provider.sendError = Object.assign(new Error('User rejected'), { code: 4001 })
  await assert.rejects(payments.submitPreparedAction(review.id), { code: 4001 })
  await assert.rejects(payments.submitPreparedAction(review.id), /Review/)
  provider.sendError = undefined
  const next = await payments.prepareAction(tokenDraft)
  assert.deepEqual(await payments.submitPreparedAction(next.id), { chainId: sepolia, hash })
  assert.equal(provider.writes().length, 2)
  assert.deepEqual(provider.writes()[1].params[0], buildPayment(tokenDraft, networks.get(sepolia), sender).transaction)
})

test('distinguishes receipt outcomes and never looks up a hash on the wrong chain', async () => {
  const { provider, payments } = setup()
  await assert.rejects(payments.getTransactionStatus(sepolia, hash), /Switch MetaMask to Sepolia/)
  assert.ok(!provider.calls.some((call) => call.method === 'eth_getTransactionReceipt'))
  assert.equal(await payments.getTransactionStatus(anvil, hash), 'pending')
  provider.receipt = { status: '0x1' }
  assert.equal(await payments.getTransactionStatus(anvil, hash), 'confirmed')
  provider.receipt = { status: '0x0' }
  assert.equal(await payments.getTransactionStatus(anvil, hash), 'reverted')
})

test('history persists, filters by account, chain and submission date, and pages newest first', () => {
  let saved
  const storage = { getItem: () => saved, setItem: (_key, value) => { saved = value } }
  const journal = createHistory(storage)
  const item = { chainId: anvil, from: sender, recipient, hash, amount: '0.05', symbol: 'ETH', submittedAt: 1000 }
  const secondHash = `0x${'b'.repeat(64)}`
  journal.record(item)
  journal.record({ ...item, hash: secondHash, submittedAt: 2000 })
  journal.record({ ...item, chainId: sepolia })
  const reloaded = createHistory(storage)
  const first = reloaded.getTransactionHistory(sender, anvil, { limit: 1 })
  assert.equal(first.nextCursor, secondHash)
  assert.deepEqual(reloaded.getTransactionHistory(sender, anvil, { cursor: first.nextCursor }).items, [item])
  assert.deepEqual(reloaded.getTransactionHistory(sender, anvil, { startTimestamp: 1000, endTimestamp: 2000 }).items, [item])
  assert.deepEqual(reloaded.getTransactionHistory(recipient, anvil).items, [])
  assert.throws(() => reloaded.getTransactionHistory(sender, anvil, { startTimestamp: 2000, endTimestamp: 1000 }), /date range/)
  reloaded.clear(sender, anvil)
  assert.equal(createHistory(storage).getTransactionHistory(sender, sepolia).items.length, 1)
  assert.deepEqual(createHistory(storage).getTransactionHistory(sender, anvil).items, [])
})

test('transaction details decode the token payee and calculate the actual receipt fee', async () => {
  const { provider, payments } = setup()
  provider.chainId = sepolia
  await assert.rejects(payments.getTransactionDetails(anvil, hash), /Switch MetaMask/)
  assert.deepEqual(await payments.getTransactionDetails(sepolia, hash), { status: 'not-found', feeEth: null, transfer: null })
  const token = buildPayment(tokenDraft, networks.get(sepolia), sender).transaction
  provider.transaction = { hash, from: token.from, to: token.to, input: token.data, value: token.value }
  assert.equal((await payments.getTransactionDetails(sepolia, hash)).status, 'pending')
  provider.receipt = { status: '0x0', gasUsed: '0x5208', effectiveGasPrice: '0x3b9aca00' }
  assert.deepEqual(await payments.getTransactionDetails(sepolia, hash), {
    status: 'reverted', feeEth: '0.000021', transfer: { from: sender, recipient, amount: '2.05', symbol: 'USDC' },
  })
  assert.equal(provider.writes().length, 0)
})

test('recovers past outgoing transfers by hash using their mined date without signing', async () => {
  const { provider, payments } = setup()
  const blockHash = `0x${'c'.repeat(64)}`
  provider.transaction = { hash, from: sender, to: recipient, value: toHex(50_000_000_000_000_000n), input: '0x', blockHash }
  await assert.rejects(payments.lookupHistoryEntry(hash), /No mined block/)
  provider.receipt = { status: '0x1', blockHash }
  provider.block = { hash: blockHash, timestamp: toHex(1700000000) }
  assert.deepEqual(await payments.lookupHistoryEntry(hash), {
    hash, chainId: anvil, from: sender, recipient, amount: '0.05', symbol: 'ETH',
    submittedAt: 1700000000000, imported: true,
  })
  provider.account = recipient
  await assert.rejects(payments.lookupHistoryEntry(hash), /not sent by the connected account/)
  provider.chainId = 1
  await assert.rejects(payments.lookupHistoryEntry(hash), /Mainnet/)
  assert.equal(provider.writes().length, 0)
})

test('an agent-approved transfer is bound to the Sepolia sender, recipient, and wei value', async () => {
  const { provider, payments } = setup()
  const approval = { id: 'approval', digest: 'digest', expiresAtMs: Date.now() + 10_000,
    payload: { chainId: sepolia, from: sender, to: recipient, value: toHex(50_000_000_000_000_000n), data: '0x' } }
  await assert.rejects(payments.prepareAction(ethDraft, approval), /differs/)
  provider.chainId = sepolia
  await assert.rejects(payments.prepareAction({ ...ethDraft, amount: '0.06' }, approval), /differs/)
  await assert.rejects(payments.prepareAction(ethDraft, { ...approval, expiresAtMs: 0 }), /expired/)
  const review = await payments.prepareAction(ethDraft, approval)
  assert.equal(provider.writes().length, 0)
  assert.deepEqual(await payments.submitPreparedAction(review.id), { chainId: sepolia, hash })
  assert.equal(provider.writes().length, 1)
  assert.deepEqual(provider.writes()[0].params[0], buildPayment(ethDraft, networks.get(sepolia), sender).transaction)
  await assert.rejects(payments.submitPreparedAction(review.id), /Review/)
})

test('withdrawing an approval during the final account read blocks the provider submission', async () => {
  const { provider, payments } = setup()
  provider.chainId = sepolia
  const approval = { id: 'revoked', digest: 'digest', expiresAtMs: Date.now() + 10_000,
    payload: { chainId: sepolia, from: sender, to: recipient, value: toHex(50_000_000_000_000_000n), data: '0x' } }
  const review = await payments.prepareAction(ethDraft, approval)
  let permitted = true
  const request = provider.request.bind(provider)
  provider.request = async input => {
    if (input.method === 'eth_accounts') permitted = false
    return request(input)
  }
  await assert.rejects(payments.submitPreparedAction(review.id, () => permitted), /approval changed/)
  assert.equal(provider.writes().length, 0)
})
