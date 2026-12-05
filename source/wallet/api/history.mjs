import { readFileSync } from 'node:fs'
import { getAddress, isAddress, keccak256, padHex, stringToHex, toHex } from 'viem'

const wethAddress = JSON.parse(readFileSync(new URL('../assets.sepolia.json', import.meta.url), 'utf8')).tokens.WETH.address
const transferTopic = keccak256(stringToHex('Transfer(address,address,uint256)'))
const hashPattern = /^0x[0-9a-f]{64}$/i
const supportedFields = new Set(['address', 'chainId', 'fromBlock', 'toBlock', 'cursor', 'blocksPerPage', 'startTimestamp', 'endTimestamp'])

export class HistoryError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function number(value, name) {
  if (!/^(0|[1-9]\d*)$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new HistoryError(400, `${name} must be a nonnegative integer.`)
  }
  return Number(value)
}

export function parseQuery(params) {
  const fields = {}
  for (const [name, value] of params) {
    if (!supportedFields.has(name) || Object.hasOwn(fields, name)) throw new HistoryError(400, 'Unknown or repeated query parameter.')
    fields[name] = name === 'address' ? value : number(value, name)
  }
  if (!fields.address || !isAddress(fields.address)) throw new HistoryError(400, 'Provide a valid Ethereum address.')
  if (fields.chainId === undefined || fields.chainId === 0) throw new HistoryError(400, 'Provide the expected chainId.')
  const blocksPerPage = fields.blocksPerPage ?? 30
  if (blocksPerPage < 1 || blocksPerPage > 100) throw new HistoryError(400, 'blocksPerPage must be between 1 and 100.')
  if (fields.fromBlock > fields.toBlock || fields.startTimestamp >= fields.endTimestamp) throw new HistoryError(400, 'Invalid history range.')
  return { ...fields, address: getAddress(fields.address).toLowerCase(), blocksPerPage }
}

export function quantity(value) {
  if (typeof value !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value)) throw new HistoryError(502, 'RPC returned an invalid quantity.')
  return BigInt(value)
}

export function safeNumber(value) {
  const result = Number(quantity(value))
  if (!Number.isSafeInteger(result)) throw new HistoryError(502, 'RPC returned an out-of-range quantity.')
  return result
}

export async function getChainBalance(rpc, { address, chainId }) {
  const activeChain = safeNumber(await rpc('eth_chainId'))
  if (activeChain !== chainId) throw new HistoryError(409, `Configured RPC is on chain ${activeChain}, not chain ${chainId}.`)
  const balanceWei = quantity(await rpc('eth_getBalance', [address, 'latest'])).toString()
  return { address, chainId, balanceWei }
}

export function acceptHash(value) {
  if (typeof value !== 'string' || !hashPattern.test(value)) throw new HistoryError(502, 'RPC returned an invalid hash.')
  return value.toLowerCase()
}

export function activityDirection(address, from, to) {
  if (from === address) return to === address ? 'self' : 'outgoing'
  return to === address ? 'incoming' : null
}

export async function mapLimited(items, convert) {
  const result = []
  for (let offset = 0; offset < items.length; offset += 5) {
    result.push(...await Promise.all(items.slice(offset, offset + 5).map(convert)))
  }
  return result
}

export function createRpc(url) {
  let endpoint
  try {
    if (!/^https?:\/\//i.test(url) || url.includes('\\')) throw new Error()
    endpoint = new URL(url)
    if (endpoint.username || endpoint.password) throw new Error()
  } catch {
    throw new Error('HISTORY_RPC_URL must start with http:// or https://, with no backslashes or embedded username/password.')
  }
  let id = 0
  return async (method, params = []) => {
    const requestId = ++id
    try {
      const response = await fetch(endpoint, {
        method: 'POST', headers: { 'content-type': 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(10_000),
        body: JSON.stringify({ jsonrpc: '2.0', id: requestId, method, params }),
      })
      if (!response.ok) {
        const hint = response.status === 401 ? 'Check the API key and copy the HTTPS endpoint from your provider dashboard.'
          : response.status === 403 ? 'Check the provider app status and access restrictions.'
          : response.status === 429 ? 'The provider is rate-limiting requests. Wait or reduce HISTORY_BATCH_SIZE.' : ''
        throw new HistoryError(502, `The configured RPC returned HTTP ${response.status} for ${method}.${hint ? ` ${hint}` : ''}`)
      }
      const body = await response.json()
      if (body.id !== requestId || body.error || !Object.hasOwn(body, 'result')) throw new Error('RPC error')
      return body.result
    } catch (error) {
      if (error instanceof HistoryError) throw error
      const hint = error.name === 'TimeoutError' ? ' The request timed out.'
        : ['ENOTFOUND', 'EAI_AGAIN'].includes(error.cause?.code) ? ' The RPC hostname could not be resolved.'
        : error.cause?.code === 'ECONNREFUSED' ? ' Nothing accepted the connection at the configured address.' : ''
      throw new HistoryError(502, `The configured RPC could not answer ${method}.${hint}`)
    }
  }
}

export async function getChainHistory(rpc, query) {
  const chainId = safeNumber(await rpc('eth_chainId'))
  if (chainId !== query.chainId) throw new HistoryError(409, `Configured RPC is on chain ${chainId}, not chain ${query.chainId}.`)
  const { rangeStart, rangeEnd } = await historyBounds(rpc, query)
  const page = { address: query.address, chainId, items: [], scanned: null, nextCursor: null }
  if (rangeEnd < rangeStart) return page
  const first = Math.max(rangeStart, rangeEnd - query.blocksPerPage + 1)
  const { items } = await scanBlockRange(rpc, first, rangeEnd, query.address)
  return { ...page, items, scanned: { fromBlock: first, toBlock: rangeEnd }, nextCursor: first > rangeStart ? first : null }
}

export async function historyBounds(rpc, query, head = null) {
  head ??= safeNumber(await rpc('eth_blockNumber'))
  const upper = Math.min(query.toBlock ?? head, head)
  const lower = query.fromBlock ?? 0

  async function readBlock(height, full) {
    const block = await rpc('eth_getBlockByNumber', [toHex(height), full])
    if (!block || safeNumber(block.number) !== height || (full && !Array.isArray(block.transactions))) {
      throw new HistoryError(502, `Block ${height} is unavailable from the configured RPC.`)
    }
    return { ...block, hash: acceptHash(block.hash), timestamp: safeNumber(block.timestamp) }
  }

  async function lowerBound(start, end, timestamp) {
    while (start < end) {
      const middle = start + Math.floor((end - start) / 2)
      if ((await readBlock(middle, false)).timestamp < timestamp) start = middle + 1
      else end = middle
    }
    return start
  }

  const finish = Math.min(upper, (query.cursor ?? upper + 1) - 1)
  const rangeStart = query.startTimestamp === undefined ? lower : await lowerBound(lower, finish + 1, query.startTimestamp)
  const rangeEnd = query.endTimestamp === undefined ? finish : (await lowerBound(rangeStart, finish + 1, query.endTimestamp)) - 1
  return { rangeStart, rangeEnd }
}

export async function scanBlockRange(rpc, first, rangeEnd, address) {
  async function readBlock(height, full) {
    const block = await rpc('eth_getBlockByNumber', [toHex(height), full])
    if (!block || safeNumber(block.number) !== height || (full && !Array.isArray(block.transactions))) {
      throw new HistoryError(502, `Block ${height} is unavailable from the configured RPC.`)
    }
    return { ...block, hash: acceptHash(block.hash), timestamp: safeNumber(block.timestamp) }
  }
  const heights = Array.from({ length: rangeEnd - first + 1 }, (_, offset) => rangeEnd - offset)
  const filter = { fromBlock: toHex(first), toBlock: toHex(rangeEnd) }
  const addressTopic = address ? padHex(address, { size: 32 }) : null
  const [blocks, ...logGroups] = await Promise.all([
    mapLimited(heights, (height) => readBlock(height, true)),
    ...(addressTopic ? [rpc('eth_getLogs', [{ ...filter, topics: [transferTopic, addressTopic] }]),
      rpc('eth_getLogs', [{ ...filter, topics: [transferTopic, null, addressTopic] }])] :
      [rpc('eth_getLogs', [{ ...filter, topics: [transferTopic] }])]),
  ])
  if (!logGroups.every(Array.isArray)) throw new HistoryError(502, 'RPC returned invalid transfer logs.')
  const byHeight = new Map(blocks.map((block) => [safeNumber(block.number), block]))
  const walletTransactions = blocks.flatMap((block) => block.transactions.flatMap((transaction) => {
    const from = transaction.from?.toLowerCase()
    const to = transaction.to?.toLowerCase() ?? null
    if (typeof from !== 'string' || !isAddress(from) || (to !== null && !isAddress(to))) {
      throw new HistoryError(502, 'RPC returned invalid transaction addresses.')
    }
    const direction = address ? activityDirection(address, from, to) : undefined
    return !address || direction ? [{ block, transaction, from, to, direction }] : []
  }))
  const items = await mapLimited(walletTransactions, async ({ block, transaction, from, to, direction }) => {
    const hash = acceptHash(transaction.hash)
    const item = { kind: 'transaction', hash, from, to, direction, blockNumber: safeNumber(block.number),
      timestamp: block.timestamp, transactionIndex: safeNumber(transaction.transactionIndex),
      valueWei: quantity(transaction.value).toString(), status: 'unknown', feeWei: null }
    if (to === wethAddress && transaction.input === '0xd0e30db0' && item.valueWei !== '0') {
      Object.assign(item, { action: 'wrap', asset: 'ETH', amountRaw: item.valueWei })
    } else if (to === wethAddress && item.valueWei === '0' && /^0x2e1a7d4d[0-9a-f]{64}$/i.test(transaction.input)) {
      Object.assign(item, { action: 'unwrap', asset: 'WETH', amountRaw: BigInt('0x' + transaction.input.slice(10)).toString() })
    }
    return address ? { ...item, ...await receiptDetails(rpc, hash, block.hash) } : item
  })
  const seen = new Set()
  for (const log of logGroups.flat()) {
    if (log.removed || log.topics?.length !== 3 || log.topics[0] !== transferTopic || !hashPattern.test(log.data) ||
        !log.topics.slice(1).every((topic) => /^0x0{24}[0-9a-f]{40}$/i.test(topic))) continue
    const [from, to] = log.topics.slice(1).map((topic) => `0x${topic.slice(-40).toLowerCase()}`)
    const direction = address ? activityDirection(address, from, to) : undefined
    if (address && !direction) continue
    const blockNumber = safeNumber(log.blockNumber)
    const block = byHeight.get(blockNumber)
    if (!block || block.hash !== acceptHash(log.blockHash)) throw new HistoryError(502, 'A transfer log block changed. Retry this page.')
    const hash = acceptHash(log.transactionHash)
    const logIndex = safeNumber(log.logIndex)
    const key = `${hash}:${logIndex}`
    if (seen.has(key)) continue
    seen.add(key)
    items.push({ kind: 'token-transfer', hash, from, to, direction, blockNumber, timestamp: block.timestamp,
      transactionIndex: safeNumber(log.transactionIndex), logIndex, tokenAddress: getAddress(log.address),
      amountRaw: BigInt(log.data).toString(), status: 'success' })
  }
  const current = await readBlock(rangeEnd, false)
  if (current.hash !== blocks[0].hash) throw new HistoryError(502, 'The chain changed while this page was scanned. Retry this page.')
  items.sort((left, right) => right.blockNumber - left.blockNumber || right.transactionIndex - left.transactionIndex ||
    (left.logIndex ?? -1) - (right.logIndex ?? -1))
  return { items, blocks: blocks.map((block) => ({ height: safeNumber(block.number), hash: block.hash,
    parentHash: block.parentHash, timestamp: block.timestamp })) }
}

export async function receiptDetails(rpc, hash, blockHash) {
  const receipt = await rpc('eth_getTransactionReceipt', [hash])
  if (!receipt || acceptHash(receipt.transactionHash) !== hash || acceptHash(receipt.blockHash) !== blockHash ||
      !['0x0', '0x1'].includes(receipt.status)) throw new HistoryError(502, 'Receipt unavailable for this block.')
  return { status: receipt.status === '0x1' ? 'success' : 'reverted',
    feeWei: receipt.effectiveGasPrice === undefined ? null : (quantity(receipt.gasUsed) * quantity(receipt.effectiveGasPrice)).toString() }
}
