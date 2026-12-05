import { DatabaseSync } from 'node:sqlite'
import { toHex } from 'viem'
import { acceptHash, activityDirection, HistoryError, mapLimited, receiptDetails, safeNumber, scanBlockRange } from './history.mjs'
import { createHistoryArchive } from './archive.mjs'

export function createHistoryIndex({ rpc, path, expectedChainId, windowBlocks = 500, batchSize = 10, archiveMode }) {
  if (!Number.isSafeInteger(windowBlocks) || windowBlocks < 1 || !Number.isInteger(batchSize) || batchSize < 1 || batchSize > 100) {
    throw new Error('Invalid HISTORY_WINDOW_BLOCKS or HISTORY_BATCH_SIZE.')
  }
  const db = new DatabaseSync(path)
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS recent_chain (id INTEGER PRIMARY KEY, chain INTEGER, genesis TEXT, head INTEGER, revision INTEGER);
    CREATE TABLE IF NOT EXISTS recent_blocks (height INTEGER PRIMARY KEY, hash TEXT NOT NULL, parent TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS recent_items (height INTEGER REFERENCES recent_blocks ON DELETE CASCADE,
      tx INTEGER, log INTEGER, sender TEXT, recipient TEXT, time INTEGER, payload TEXT,
      PRIMARY KEY(height, tx, log));
    CREATE INDEX IF NOT EXISTS recent_sender ON recent_items(sender,height);
    CREATE INDEX IF NOT EXISTS recent_recipient ON recent_items(recipient,height);
  `)
  const meta = db.prepare('SELECT * FROM recent_chain WHERE id=1')
  const heights = db.prepare('SELECT height,hash,parent FROM recent_blocks WHERE height BETWEEN ? AND ? ORDER BY height DESC')
  const putBlock = db.prepare('INSERT INTO recent_blocks VALUES(?,?,?)')
  const putItem = db.prepare('INSERT INTO recent_items VALUES(?,?,?,?,?,?,?)')
  const match = `FROM recent_items JOIN recent_blocks USING(height) WHERE
    (sender=? OR recipient=?) AND height BETWEEN ? AND ? AND time>=? AND time<?`
  const newest = db.prepare('SELECT max(height) AS h ' + match)
  const rows = db.prepare('SELECT height,tx,log,payload,hash ' + match + ' ORDER BY height DESC,tx DESC,log ASC')
  const saveDetails = db.prepare(`UPDATE recent_items SET payload=? WHERE height=? AND tx=? AND log=?
    AND EXISTS(SELECT 1 FROM recent_blocks WHERE height=? AND hash=?)`)
  const archive = archiveMode ? createHistoryArchive(db, rpc, archiveMode === 'provider') : null
  let rpcChainId = null, error = null, running, closed = false

  function status() {
    const saved = meta.get()
    const head = saved?.head ?? null
    const fromBlock = head === null ? null : Math.max(0, head - windowBlocks + 1)
    let count = 0
    if (head !== null) for (const block of heights.all(fromBlock, head)) {
      if (block.height !== head - count) break
      count++
    }
    const complete = head !== null && count === head - fromBlock + 1
    return { chainId: saved?.chain ?? null, expectedChainId: expectedChainId ?? null, rpcChainId,
      head, fromBlock, windowBlocks, indexedThrough: count ? head : null, scannedFrom: count ? head - count + 1 : null,
      coverage: complete ? 'complete' : 'partial', state: error ? 'rpc-error' : complete ? 'caught-up' : head === null ? 'starting' : 'syncing', error }
  }

  async function remoteHash(height) {
    const block = await rpc('eth_getBlockByNumber', [toHex(height), false])
    if (!block || safeNumber(block.number) !== height) throw new HistoryError(502, 'RPC block unavailable.')
    return acceptHash(block.hash)
  }

  async function advance() {
    const chain = safeNumber(await rpc('eth_chainId'))
    rpcChainId = chain
    if (expectedChainId !== undefined && expectedChainId !== chain) {
      throw new HistoryError(409, `RPC returned chain ${chain}, but HISTORY_CHAIN_ID expects ${expectedChainId}.`)
    }
    const genesis = await remoteHash(0)
    const saved = meta.get()
    if (saved && (saved.chain !== chain || saved.genesis !== genesis)) throw new HistoryError(409, 'RPC network differs from the saved index.')
    const tip = safeNumber(await rpc('eth_blockNumber'))
    // Finish the current window before following a moving chain tip.
    const head = saved && status().coverage === 'partial' ? Math.min(saved.head, tip) : tip
    const floor = Math.max(0, head - windowBlocks + 1)
    const cached = heights.all(floor, head)
    let reset = false
    for (const [position, block] of cached.entries()) {
      if (position && cached[position - 1].height === block.height + 1) continue
      if (block.hash !== await remoteHash(block.height)) { reset = true; break }
    }
    const known = new Map((reset ? [] : cached).map(b => [b.height, b]))
    let last = head
    while (last >= floor && known.has(last)) last--
    let first = last
    while (first > floor && last - first + 1 < batchSize && !known.has(first - 1)) first--
    const batch = last < floor ? { blocks: [], items: [] } : await scanBlockRange(rpc, first, last)
    let parent = known.get(last + 1)?.parent
    for (const block of batch.blocks) {
      if (parent && block.hash !== parent) throw new HistoryError(502, 'Chain changed during scan. Retrying.')
      parent = acceptHash(block.parentHash)
    }
    if (batch.blocks.length && known.has(first - 1) && parent !== known.get(first - 1).hash) {
      throw new HistoryError(502, 'Chain changed at the cache boundary. Retrying.')
    }
    db.exec('BEGIN IMMEDIATE')
    try {
      if (meta.get()?.revision !== saved?.revision) throw new HistoryError(409, 'Another process advanced the index. Retrying.')
      if (reset) db.exec('DELETE FROM recent_blocks')
      db.prepare('DELETE FROM recent_blocks WHERE height < ? OR height > ?').run(floor, head)
      for (const b of batch.blocks) putBlock.run(b.height, b.hash, b.parentHash)
      for (const i of batch.items) putItem.run(i.blockNumber, i.transactionIndex, i.logIndex ?? -1, i.from, i.to, i.timestamp, JSON.stringify(i))
      db.prepare('INSERT OR REPLACE INTO recent_chain VALUES(1,?,?,?,?)').run(chain, genesis, head, (saved?.revision ?? 0) + 1)
      db.exec('COMMIT')
    } catch (failure) { db.exec('ROLLBACK'); throw failure }
    return status().coverage === 'partial' || tip > head
  }

  async function recentHistory(query, index) {
    const page = { address: query.address, chainId: query.chainId, source: 'local-index', index,
      items: [], scanned: index.scannedFrom === null ? null : { fromBlock: index.scannedFrom, toBlock: index.head }, nextCursor: null }
    if (!page.scanned) return page
    const floor = Math.max(index.scannedFrom, query.fromBlock ?? 0)
    const top = Math.min(index.head, query.toBlock ?? Infinity, (query.cursor ?? Infinity) - 1)
    const args = (low, high) => [query.address, query.address, low, high, query.startTimestamp ?? 0, query.endTimestamp ?? Number.MAX_SAFE_INTEGER]
    const last = newest.get(...args(floor, top)).h
    if (last === null) return page
    const first = Math.max(floor, last - query.blocksPerPage + 1)
    const older = newest.get(...args(floor, first - 1)).h
    const items = await mapLimited(rows.all(...args(first, last)), async row => {
      const item = JSON.parse(row.payload)
      if (item.status === 'unknown' && !error) {
        try {
          Object.assign(item, await receiptDetails(rpc, item.hash, row.hash))
          if (!closed) saveDetails.run(JSON.stringify(item), row.height, row.tx, row.log, row.height, row.hash)
        } catch { /* Keep mined activity visible when receipt details are unavailable. */ }
      }
      return { ...item, direction: activityDirection(query.address, item.from, item.to) }
    })
    return { ...page, items, nextCursor: older === null ? null : older + 1 }
  }

  return {
    status,
    sync() {
      running ??= advance().then(more => { error = null; return more }, failure => {
        error = failure instanceof HistoryError ? failure.message : 'Could not update the local history index.'
        return false
      }).finally(() => { running = undefined })
      return running
    },
    async getHistory(query) {
      const index = status()
      if (expectedChainId !== undefined && rpcChainId !== null && rpcChainId !== expectedChainId) throw new HistoryError(409, error)
      if (index.chainId === null) throw new HistoryError(503, error ?? 'The history index is starting.')
      if (query.chainId !== index.chainId) throw new HistoryError(409, `History index is on chain ${index.chainId}.`)
      if (!archive || query.chainId !== 11155111) return recentHistory(query, index)
      const lower = query.fromBlock ?? 0
      if (archiveMode === 'provider') {
        try {
          return await archive(query, index)
        } catch (failure) {
          const local = await recentHistory(query, index)
          if (!local.items.length) throw failure
          return { ...local, nextCursor: local.nextCursor ?? (index.scannedFrom > lower ? index.scannedFrom : null),
            notice: 'The historical lookup is unavailable. Showing activity from the recent local index.' }
        }
      }
      const local = await recentHistory(query, index)
      const upper = Math.min(query.toBlock ?? Infinity, (query.cursor ?? Infinity) - 1, index.head)
      if (local.items.length || index.scannedFrom === null) {
        return { ...local, nextCursor: local.nextCursor ?? (index.scannedFrom > lower ? index.scannedFrom : null) }
      }
      const beforeRecent = Math.min(upper, index.scannedFrom - 1)
      if (beforeRecent < lower) return local
      const historical = await archive({ ...query, toBlock: beforeRecent }, index)
      return index.coverage === 'partial'
        ? { ...historical, notice: 'The recent index is syncing. Refresh to include blocks it has not scanned yet.' }
        : historical
    },
    close() { closed = true; db.close() },
  }
}
