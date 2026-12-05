import test from 'node:test'
import assert from 'node:assert/strict'
import { verifyHistoryTransfer } from '../api/repeat.mjs'
const address = '0x' + '1'.repeat(40)
const to = '0x' + '2'.repeat(40)
const hash = '0x' + 'a'.repeat(64)
const blockHash = '0x' + 'b'.repeat(64)
const params = new URLSearchParams({ address, chainId: '11155111', hash })
const tx = { hash, to, from: address, blockHash, blockNumber: '0x1', input: '0x', value: '0x1' }
const answers = { eth_chainId: '0xaa36a7', eth_getTransactionByHash: tx, eth_getCode: '0x', eth_getBlockByNumber: { hash: blockHash },
  eth_getTransactionReceipt: { transactionHash: hash, status: '0x1', blockHash, logs: [] } }
test('repeat decodes the original direct outgoing payment', async () => {
  const result = await verifyHistoryTransfer(async method => answers[method], params)
  assert.equal(result.amountRaw, '1')
  assert.equal(result.to, to)
})
test('contract calls cannot be repeated as simple ETH payments', async () => {
  await assert.rejects(verifyHistoryTransfer(async m => m === 'eth_getCode' ? '0xff' : answers[m], params))
})

test('direct ERC-20 transfer must agree with its single receipt event', async () => {
  const token = '0x1c7d4b196cb0c7b01d743fbc6116a902379c7238'
  const word = hex => hex.replace(/^0x/, '').padStart(64, '0')
  const topics = ['0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
    '0x' + word(address), '0x' + word(to)]
  const log = { address: token, topics, data: '0x' + word('64'), logIndex: '0x2' }
  const responses = { ...answers, eth_getTransactionByHash: { ...tx, to: token,
    input: '0xa9059cbb' + word(to) + word('64'), value: '0x0' },
    eth_getTransactionReceipt: { ...answers.eth_getTransactionReceipt, logs: [log] } }
  const read = method => responses[method]
  const result = await verifyHistoryTransfer(read, params)
  assert.equal(result.asset, 'USDC')
  assert.equal(result.amountRaw, '100')
  assert.equal(result.logIndex, 2)
  responses.eth_getTransactionReceipt.logs.push(log)
  await assert.rejects(verifyHistoryTransfer(read, params))
})


test('an orphaned transfer cannot be used as a draft source', async () => {
  await assert.rejects(verifyHistoryTransfer(async method => method === 'eth_getBlockByNumber'
    ? { hash: '0x' + 'c'.repeat(64) } : answers[method], params))
})
