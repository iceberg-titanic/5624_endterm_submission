const PROVIDER_PAGE_SIZE = 25
const SEPOLIA_CHAIN_ID = 11155111

import { isAddress, toHex } from 'viem'
import { acceptHash, activityDirection, HistoryError, historyBounds, quantity, safeNumber, scanBlockRange } from './history.mjs'

function transferItem(transfer, address, fromBlock, toBlock) {
  const { blockNum, category, uniqueId, rawContract } = transfer
  const blockNumber = safeNumber(blockNum)
  const from = transfer.from?.toLowerCase()
  const to = transfer.to?.toLowerCase() ?? null
  const direction = activityDirection(address, from, to)
  const hash = acceptHash(transfer.hash)
  const timestamp = Date.parse(transfer.metadata?.blockTimestamp) / 1000
  if (!isAddress(from ?? '') || (to !== null && !isAddress(to)) || !direction || !Number.isFinite(timestamp) ||
      blockNumber < fromBlock || blockNumber > toBlock || typeof uniqueId !== 'string') {
    throw new HistoryError(502, 'The provider returned an invalid historical transfer.')
  }
  const common = { hash, from, to, timestamp, blockNumber, direction }
  if (category === 'external') {
    return { ...common, kind: 'transaction', valueWei: quantity(rawContract?.value ?? '0x0').toString(),
      status: 'unknown', feeWei: null }
  }
  if (category === 'erc20' && isAddress(rawContract?.address ?? '')) {
    return { ...common, kind: 'token-transfer', tokenAddress: rawContract.address.toLowerCase(),
      amountRaw: quantity(rawContract.value).toString(), status: 'success' }
  }
  throw new HistoryError(502, 'The provider returned an unsupported historical transfer.')
}

async function indexedPage(rpc, address, fromBlock, toBlock) {
  const filters = { fromBlock: toHex(fromBlock), toBlock: toHex(toBlock), order: 'desc',
    category: ['external', 'erc20'], withMetadata: true, excludeZeroValue: false, maxCount: toHex(PROVIDER_PAGE_SIZE) }
  const directions = await Promise.all(['fromAddress', 'toAddress'].map(async field => {
    const result = await rpc('alchemy_getAssetTransfers', [{ ...filters, [field]: address }])
    if (!Array.isArray(result?.transfers) || (result.pageKey && !result.transfers.length)) {
      throw new HistoryError(502, 'The provider returned an invalid history page.')
    }
    return result
  }))
  const truncated = directions.filter(page => page.pageKey)
  const first = Math.max(fromBlock, ...truncated.map(page => Math.min(...page.transfers.map(t => safeNumber(t.blockNum)))))
  const transfers = new Map()
  for (const { transfers: entries } of directions) {
    for (const transfer of entries) {
      const item = transferItem(transfer, address, fromBlock, toBlock)
      if (item.blockNumber >= first) transfers.set(transfer.uniqueId, item)
    }
  }
  // Complete a split block before moving the cursor past it. Resolve the newest
  // block on chain so its transactions are ordered by the actual transaction index.
  const blocks = new Set(truncated.length ? [first] : [])
  if (transfers.size) blocks.add(Math.max(...Array.from(transfers.values(), item => item.blockNumber)))
  const complete = await Promise.all(Array.from(blocks, block => scanBlockRange(rpc, block, block, address)))
  const items = [...Array.from(transfers.values()).filter(item => !blocks.has(item.blockNumber)),
    ...complete.flatMap(page => page.items)]
  items.sort((a, b) => b.blockNumber - a.blockNumber || (b.transactionIndex ?? 0) - (a.transactionIndex ?? 0))
  return { items, scanned: { fromBlock: first, toBlock }, nextCursor: first > fromBlock ? first : null }
}

export function createHistoryArchive(db, rpc, accountLookup) {
  db.exec(`CREATE TABLE IF NOT EXISTS wallet_history_pages (
    address TEXT, scope TEXT, upper INTEGER, anchor TEXT, payload TEXT, PRIMARY KEY(address,scope,upper))`)
  const find = db.prepare(`SELECT * FROM wallet_history_pages WHERE address=? AND scope=?
    AND (upper<=? OR json_extract(payload,'$.scanned.fromBlock')<=?)
    ORDER BY CASE WHEN upper>=? THEN 0 ELSE 1 END, abs(upper-?) LIMIT 1`)
  const save = db.prepare('INSERT OR REPLACE INTO wallet_history_pages VALUES(?,?,?,?,?)')
  const replace = db.prepare('UPDATE OR REPLACE wallet_history_pages SET upper=?, anchor=?, payload=? WHERE address=? AND scope=? AND upper=?')
  const pending = new Map()

  async function hashAt(height) {
    const block = await rpc('eth_getBlockByNumber', [toHex(height), false])
    if (!block || safeNumber(block.number) !== height) throw new HistoryError(502, 'Archive anchor block unavailable.')
    return acceptHash(block.hash)
  }

  async function lookup(query, index) {
    const upper = Math.min(index.head, query.toBlock ?? Infinity, (query.cursor ?? Infinity) - 1)
    const scope = JSON.stringify([accountLookup, query.fromBlock ?? 0, query.startTimestamp, query.endTimestamp, query.blocksPerPage])
    const saved = find.get(query.address, scope, upper, upper, upper, upper)
    const empty = { address: query.address, chainId: query.chainId, index, items: [], scanned: null, nextCursor: null }
    const source = accountLookup ? 'provider-index' : 'archive-scan'
    let cached = saved ? JSON.parse(saved.payload) : null
    let checkedCache = false
    const fromCache = (stale = false) => {
      const scanned = cached.scanned && { ...cached.scanned, toBlock: Math.min(cached.scanned.toBlock, upper) }
      const items = cached.items.filter(item => item.blockNumber <= upper)
      return { ...empty, ...cached, scanned, items, source, cached: true, stale }
    }
    try {
      if (saved && saved.upper >= upper) {
        if (await hashAt(saved.upper) === saved.anchor) return fromCache()
        cached = null
      } else if (saved) {
        checkedCache = await hashAt(saved.upper) === saved.anchor
        if (!checkedCache) cached = null
      }
      const { rangeStart, rangeEnd } = await historyBounds(rpc, query, index.head)
      if (rangeEnd < rangeStart) return empty
      const anchor = await hashAt(upper)
      const first = Math.max(rangeStart, rangeEnd - query.blocksPerPage + 1)
      // If newer blocks have no matches, reuse the previously persisted older page.
      const reuse = accountLookup && checkedCache && cached?.scanned && saved.upper < rangeEnd && saved.upper >= rangeStart
      const page = accountLookup
        ? await indexedPage(rpc, query.address, reuse ? saved.upper + 1 : rangeStart, rangeEnd)
        : { items: (await scanBlockRange(rpc, first, rangeEnd, query.address)).items,
            scanned: { fromBlock: first, toBlock: rangeEnd }, nextCursor: first > rangeStart ? first : null }
      const extended = reuse && page.items.length === 0
      if (extended) {
        page.items = cached.items
        page.nextCursor = cached.nextCursor
        page.scanned.fromBlock = cached.scanned.fromBlock
      } else if (reuse && page.nextCursor === null && cached.scanned.fromBlock < page.scanned.fromBlock && cached.items.length) {
        page.nextCursor = page.scanned.fromBlock
      }
      if (await hashAt(upper) !== anchor) throw new HistoryError(502, 'The archive changed during the lookup. Retry the page.')
      if (extended) replace.run(upper, anchor, JSON.stringify(page), query.address, scope, saved.upper)
      else save.run(query.address, scope, upper, anchor, JSON.stringify(page))
      return { ...empty, ...page, source }
    } catch (error) {
      if (!cached) throw error
      return fromCache(true)
    }
  }

  return (query, index) => {
    if (query.chainId !== SEPOLIA_CHAIN_ID) throw new HistoryError(409, 'Older history is available on Sepolia.')
    const key = JSON.stringify([query, index.head])
    if (!pending.has(key)) pending.set(key, lookup(query, index).finally(() => pending.delete(key)))
    return pending.get(key)
  }
}
