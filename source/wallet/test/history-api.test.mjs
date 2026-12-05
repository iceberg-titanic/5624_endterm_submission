import assert from 'node:assert/strict'
import test from 'node:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { keccak256, padHex, stringToHex, toHex } from 'viem'
import { createRpc, getChainBalance, getChainHistory, parseQuery } from '../api/history.mjs'
import { createHistoryServer } from '../api/server.mjs'
import { createHistoryIndex } from '../api/indexer.mjs'

const address = '0x1111111111111111111111111111111111111111'
const other = '0x2222222222222222222222222222222222222222'
const chainId = 31337
const hash = `0x${'a'.repeat(64)}`
const token = '0x3333333333333333333333333333333333333333'
const topic = keccak256(stringToHex('Transfer(address,address,uint256)'))
const blockHash = (height) => toHex(height, { size: 32 })
const log = { transactionHash: hash, blockHash: blockHash(2), blockNumber: '0x2', transactionIndex: '0x1',
  logIndex: '0x0', address: token, topics: [topic, padHex(address, { size: 32 }), padHex(address, { size: 32 })],
  data: toHex(123n, { size: 32 }) }

function rpc(method, params) {
  switch (method) {
    case 'eth_chainId': return toHex(chainId)
    case 'eth_blockNumber': return '0x3'
    case 'eth_getBlockByNumber': {
      const height = Number(params[0])
      return { number: params[0], hash: blockHash(height), timestamp: toHex(100 + height),
        parentHash: blockHash(Math.max(0, height - 1)),
        transactions: height === 2 ? [{ hash, from: other, to: address, value: '0x2', transactionIndex: '0x1' }] : [] }
    }
    case 'eth_getTransactionReceipt': return { transactionHash: hash, blockHash: blockHash(2), status: '0x1', gasUsed: '0x2', effectiveGasPrice: '0x3' }
    case 'eth_getLogs': return Number(params[0].fromBlock) <= 2 && Number(params[0].toBlock) >= 2
      ? [log, { ...log, topics: [...log.topics, toHex(5, { size: 32 })] }] : []
    default: throw new Error(`Unexpected RPC: ${method}`)
  }
}

const query = (extra = '') => parseQuery(new URLSearchParams(`address=${address}&chainId=${chainId}${extra}`))

test('describes upstream authentication failures without leaking the URL or response body', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => new Response('secret details', { status: 401 }))
  const remote = createRpc('https://example.test/v2/private-key')
  await assert.rejects(remote('eth_chainId'), {
    status: 502,
    message: 'The configured RPC returned HTTP 401 for eth_chainId. Check the API key and copy the HTTPS endpoint from your provider dashboard.',
  })
})

test('rejects malformed RPC URLs without including the URL in the error', () => {
  assert.throws(() => createRpc('https\\://example.test/private-value'), {
    message: 'HISTORY_RPC_URL must start with http:// or https://, with no backslashes or embedded username/password.',
  })
  assert.doesNotThrow(() => createRpc('https://example.test/private-value'))
})

test('live balance verifies the chain and preserves exact wei as text', async () => {
  const remote = (method, params) => {
    if (method === 'eth_chainId') return toHex(chainId)
    assert.equal(method, 'eth_getBalance')
    assert.deepEqual(params, [address, 'latest'])
    return toHex(10n ** 18n + 1n)
  }
  assert.deepEqual(await getChainBalance(remote, query()), { address, chainId, balanceWei: '1000000000000000001' })
  await assert.rejects(getChainBalance(remote, { address, chainId: 11155111 }), { status: 409 })
})

test('an unexpected RPC chain is reported before any block or index writes', async () => {
  let rpcChain = 1
  const calls = []
  const remote = (method, params) => {
    calls.push(method)
    return method === 'eth_chainId' ? toHex(rpcChain) : rpc(method, params)
  }
  const index = createHistoryIndex({ rpc: remote, path: ':memory:', expectedChainId: chainId })
  try {
    assert.equal(await index.sync(), false)
    assert.deepEqual(calls, ['eth_chainId'])
    assert.equal(index.status().chainId, null)
    assert.equal(index.status().rpcChainId, 1)
    await assert.rejects(index.getHistory(query()), /RPC returned chain 1, but HISTORY_CHAIN_ID expects 31337/)
    rpcChain = chainId
    await index.sync()
    assert.equal(index.status().state, 'caught-up')
    assert.equal(index.status().chainId, chainId)
  } finally { index.close() }
})

test('includes incoming native activity, deduplicates self ERC-20 logs, and excludes ERC-721-shaped logs', async () => {
  const result = await getChainHistory(rpc, query())
  assert.deepEqual(result.scanned, { fromBlock: 0, toBlock: 3 })
  assert.equal(result.nextCursor, null)
  assert.equal(result.items.length, 2)
  assert.equal(result.items[0].direction, 'incoming')
  assert.equal(result.items[0].feeWei, '6')
  assert.equal(result.items[1].direction, 'self')
  assert.equal(result.items[1].amountRaw, '123')
})

test('can continue from an empty page, and applies inclusive-start/exclusive-end timestamps', async () => {
  const page = await getChainHistory(rpc, query('&blocksPerPage=1'))
  assert.deepEqual(page.items, [])
  assert.equal(page.nextCursor, 3)
  const next = await getChainHistory(rpc, query('&blocksPerPage=1&cursor=3'))
  assert.equal(next.items.length, 2)
  const filtered = await getChainHistory(rpc, query('&startTimestamp=102&endTimestamp=103'))
  assert.deepEqual(filtered.scanned, { fromBlock: 2, toBlock: 2 })
  assert.equal(filtered.nextCursor, null)
})

test('rejects invalid query parameters and refuses mismatched chains or missing historical data', async () => {
  assert.throws(() => query('&rpcUrl=http://example.test'), /Unknown/)
  assert.throws(() => query('&blocksPerPage=101'), /between/)
  await assert.rejects(getChainHistory(rpc, { ...query(), chainId: 1 }), { status: 409 })
  await assert.rejects(getChainHistory((method, params) => method === 'eth_getBlockByNumber' ? null : rpc(method, params), query()), { status: 502 })
})

test('exposes read-only HTTP independently of the web app', async () => {
  const index = createHistoryIndex({ rpc, path: ':memory:' })
  await index.sync()
  const server = createHistoryServer(index)
  async function call({ url, method = 'GET', headers = { host: '127.0.0.1:8787' } }) {
    return new Promise((resolve) => {
      let status
      server.emit('request', { url, method, headers }, {
        writeHead: (code) => { status = code }, end: (body) => resolve({ status, body: JSON.parse(body) }),
      })
    })
  }
  const url = `/api/transaction-history?address=${address}&chainId=${chainId}`
  const response = await call({ url })
  assert.equal(response.status, 200)
  assert.equal(response.body.source, 'local-index')
  assert.equal(response.body.items.length, 2)
  assert.equal((await call({ url: '/api/history-index-status' })).body.indexedThrough, 3)
  assert.equal((await call({ url, method: 'POST' })).status, 405)
  assert.equal((await call({ url, headers: { host: '127.0.0.1:8787', origin: 'https://example.test' } })).status, 403)
  index.close()
})

test('index serves previously scanned transactions offline and resumes after restart', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'wallet-index-'))
  const path = join(folder, 'history.sqlite')
  const fullBlocks = []
  let head = 3
  let offline = false
  const remote = (method, params) => {
    if (offline) throw new Error('offline')
    if (method === 'eth_blockNumber') return toHex(head)
    if (method === 'eth_getBlockByNumber' && params[1]) fullBlocks.push(Number(params[0]))
    return rpc(method, params)
  }
  let index = createHistoryIndex({ rpc: remote, path, batchSize: 2 })
  try {
    assert.equal(await index.sync(), true)
    assert.equal(index.status().indexedThrough, 3)
    await index.sync()
    assert.deepEqual(fullBlocks, [3, 2, 1, 0])
    assert.equal((await index.getHistory(query('&startTimestamp=102&endTimestamp=103'))).items.length, 2)
    assert.equal((await index.getHistory({ ...query(), address: other })).items[0].direction, 'outgoing')
    index.close()
    index = createHistoryIndex({ rpc: remote, path })
    offline = true
    await index.sync()
    assert.equal(index.status().state, 'rpc-error')
    assert.equal((await index.getHistory(query())).items.length, 2)
    offline = false
    head = 4
    await index.sync()
    assert.deepEqual(fullBlocks, [3, 2, 1, 0, 4])
    assert.equal(index.status().indexedThrough, 4)
  } finally {
    index.close()
    rmSync(folder, { recursive: true, force: true })
  }
})

test('account history finds older activity, completes the page boundary and serves saved pages offline', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'wallet-archive-'))
  const path = join(folder, 'history.sqlite')
  const newerHash = `0x${'b'.repeat(64)}`
  const requests = []
  let offline = false
  const item = (height, txHash, from, to) => ({
    blockNum: toHex(height), category: 'external', uniqueId: txHash + ':external', hash: txHash, from, to,
    rawContract: { value: '0x2' }, metadata: { blockTimestamp: new Date((100 + height) * 1000).toISOString() },
  })
  const remote = (method, params) => {
    if (offline) throw new Error('offline')
    if (method === 'eth_chainId') return toHex(11155111)
    if (method === 'eth_blockNumber') return toHex(10)
    if (method === 'alchemy_getAssetTransfers') {
      const [filter] = params
      requests.push(filter)
      if (Number(filter.toBlock) >= 8) {
        return { transfers: [item(8, newerHash, address, address)], pageKey: 'incomplete-block' }
      }
      return { transfers: filter.toAddress ? [item(2, hash, other, address)] : [] }
    }
    if (method === 'eth_getBlockByNumber' && Number(params[0]) === 8) {
      return { ...rpc(method, params), transactions: [{ hash: newerHash, from: address, to: address,
        value: '0x2', transactionIndex: '0x1' }] }
    }
    if (method === 'eth_getTransactionReceipt' && params[0] === newerHash) {
      return { ...rpc(method, params), transactionHash: newerHash, blockHash: blockHash(8) }
    }
    return rpc(method, params)
  }
  const open = () => createHistoryIndex({ rpc: remote, path, archiveMode: 'provider', windowBlocks: 2 })
  let index = open()
  try {
    await index.sync()
    const search = { ...query(), chainId: 11155111 }
    const latest = await index.getHistory(search)
    assert.equal(latest.index.scannedFrom, 9)
    assert.deepEqual(latest.items.map(item => item.hash), [newerHash])
    assert.equal(latest.nextCursor, 8)
    const older = await index.getHistory({ ...search, cursor: latest.nextCursor })
    assert.equal(older.items[0].blockNumber, 2)
    assert.equal(older.nextCursor, null)
    assert.equal(requests.length, 4)
    assert.ok(requests.every(request => !request.pageKey))
    assert.equal((await index.getHistory(search)).cached, true)
    assert.equal(requests.length, 4)
    index.close()
    index = open()
    offline = true
    await index.sync()
    const saved = await index.getHistory(search)
    assert.equal(saved.stale, true)
    assert.equal(saved.items[0].hash, newerHash)
    assert.equal((await index.getHistory({ ...search, cursor: saved.nextCursor })).items[0].blockNumber, 2)
  } finally {
    index.close()
    rmSync(folder, { recursive: true, force: true })
  }
})

test('plain RPC returns a next cursor across empty historical pages', async () => {
  const remote = (method, params) => method === 'eth_chainId' ? toHex(11155111)
    : method === 'eth_blockNumber' ? toHex(5) : rpc(method, params)
  const index = createHistoryIndex({ rpc: remote, path: ':memory:', archiveMode: 'scan', windowBlocks: 1 })
  try {
    await index.sync()
    const search = { ...query('&blocksPerPage=1'), chainId: 11155111 }
    const first = await index.getHistory(search)
    assert.equal(first.items.length, 0)
    assert.equal(first.nextCursor, 4)
    const next = await index.getHistory({ ...search, cursor: first.nextCursor })
    assert.equal(next.items.length, 0)
    assert.equal(next.nextCursor, 3)
    assert.equal((await index.getHistory({ ...search, cursor: next.nextCursor })).items[0].blockNumber, 2)
  } finally { index.close() }
})

test('reorg removes orphaned activity and indexes the replacement branch', async () => {
  let reorganized = false
  const remote = (method, params) => {
    if (reorganized && method === 'eth_getLogs') return []
    if (reorganized && method === 'eth_getBlockByNumber' && Number(params[0]) >= 2) {
      const height = Number(params[0])
      return { ...rpc(method, params), hash: blockHash(height + 100),
        parentHash: blockHash(height === 2 ? 1 : height + 99), transactions: [] }
    }
    return rpc(method, params)
  }
  const index = createHistoryIndex({ rpc: remote, path: ':memory:' })
  try {
    await index.sync()
    assert.equal((await index.getHistory(query())).items.length, 2)
    reorganized = true
    assert.equal(await index.sync(), false)
    assert.equal(index.status().indexedThrough, 3)
    assert.deepEqual((await index.getHistory(query())).items, [])
    await index.sync()
    assert.equal(index.status().indexedThrough, 3)
    assert.deepEqual((await index.getHistory(query())).items, [])
  } finally { index.close() }
})

test('bounds reads, pins a partial window, reuses overlap and only fetches matching receipts once', async () => {
  let head = 5
  const blocks = [], receipts = []
  const remote = (method, params) => {
    if (method === 'eth_blockNumber') return toHex(head)
    if (method === 'eth_getBlockByNumber' && params[1]) blocks.push(Number(params[0]))
    if (method === 'eth_getTransactionReceipt') receipts.push(params[0])
    return rpc(method, params)
  }
  const index = createHistoryIndex({ rpc: remote, path: ':memory:', windowBlocks: 4, batchSize: 2 })
  try {
    await index.sync()
    assert.equal((await index.getHistory(query())).index.coverage, 'partial')
    head = 6
    await index.sync()
    assert.equal(index.status().head, 5)
    assert.equal(index.status().coverage, 'complete')
    assert.deepEqual(receipts, [])
    await index.getHistory({ ...query(), address: token })
    assert.deepEqual(receipts, [])
    await index.getHistory(query())
    await index.getHistory(query())
    assert.deepEqual(receipts, [hash])
    await index.sync()
    assert.deepEqual(blocks, [5, 4, 3, 2, 6])
    const page = await index.getHistory(query('&fromBlock=0&toBlock=2'))
    assert.deepEqual(page.items, [])
    assert.deepEqual(page.scanned, { fromBlock: 3, toBlock: 6 })
  } finally { index.close() }
})
