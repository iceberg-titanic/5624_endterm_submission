import { createServer } from 'node:http'
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createRpc, getChainBalance, HistoryError, parseQuery } from './history.mjs'
import { createHistoryIndex } from './indexer.mjs'
import { createAssetReads } from './assets.mjs'

import { verifyHistoryTransfer } from './repeat.mjs'

const assetRoutes = new Set(['/api/token-balance', '/api/swap-quote', '/api/action-preview'])

export function createHistoryServer(index, getBalance, getAssetData, verifyTransfer) {
  return createServer(async (request, response) => {
    const send = (status, body) => {
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      response.end(JSON.stringify(body))
    }
    const host = request.headers.host ?? ''
    if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host)) return send(403, { error: 'This API is local only.' })
    let url
    try { url = new URL(request.url, 'http://localhost') } catch { return send(400, { error: 'Invalid request URL.' }) }
    if (!['/api/transaction-history', '/api/history-index-status', '/api/balance', '/api/history-transfer'].includes(url.pathname) &&
        !assetRoutes.has(url.pathname)) {
      return send(404, { error: 'Endpoint not found.' })
    }
    if (request.method !== 'GET') return send(405, { error: 'Use GET.' })
    if (request.headers.origin && request.headers.origin !== `http://${host}` || request.headers['sec-fetch-site'] === 'cross-site') {
      return send(403, { error: 'Cross-site requests are not allowed.' })
    }
    try {
      if (url.pathname === '/api/history-transfer') return send(200, await verifyTransfer(url.searchParams))
      if (assetRoutes.has(url.pathname)) {
        if (!getAssetData) return send(503, { error: 'The Sepolia asset tools are unavailable.' })
        return send(200, await getAssetData(url.pathname, url.searchParams))
      }
      if (url.pathname === '/api/history-index-status') return send(200, index.status())
      if (url.pathname === '/api/balance') {
        if (!getBalance) return send(503, { error: 'Sepolia balance is unavailable.' })
        return send(200, await getBalance(parseQuery(url.searchParams)))
      }
      send(200, await index.getHistory(parseQuery(url.searchParams)))
    } catch (error) {
      send(error instanceof HistoryError ? error.status : 502, {
        error: error instanceof HistoryError ? error.message : 'Could not read the local history index.',
      })
    }
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.HISTORY_API_PORT ?? 8787)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('HISTORY_API_PORT must be a valid port.')
  // Default: the local RPC Handler the Iceberg app starts (rpc-handler/, Sepolia), so history reads leave the machine only
  // as far as that handler lets them. HISTORY_RPC_URL=http://127.0.0.1:8545 with HISTORY_CHAIN_ID=31337 points at anvil.
  const rpcUrl = process.env.HISTORY_RPC_URL ?? 'http://127.0.0.1:8000/rpc'
  const rpc = createRpc(rpcUrl)
  const archiveMode = process.env.HISTORY_REMOTE_LOOKUP !== '0' && new URL(rpcUrl).hostname.endsWith('.alchemy.com')
    ? 'provider' : 'scan'
  const expectedChainId = process.env.HISTORY_CHAIN_ID === undefined
    ? (process.env.HISTORY_RPC_URL === undefined ? 11155111 : undefined)
    : Number(process.env.HISTORY_CHAIN_ID)
  if (expectedChainId !== undefined && (!Number.isSafeInteger(expectedChainId) || expectedChainId < 1)) {
    throw new Error('HISTORY_CHAIN_ID must be a positive integer (11155111 for Sepolia).')
  }
  const defaultPath = expectedChainId === 11155111 ? '.wallet-data/sepolia.sqlite' : '.wallet-data/history.sqlite'
  const path = process.env.HISTORY_DB_PATH ?? defaultPath
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const index = createHistoryIndex({ rpc, path, expectedChainId, archiveMode, windowBlocks: Number(process.env.HISTORY_WINDOW_BLOCKS ?? 500),
    batchSize: Number(process.env.HISTORY_BATCH_SIZE ?? 10) })
  const server = createHistoryServer(index, query => getChainBalance(rpc, query), createAssetReads(rpc), params => verifyHistoryTransfer(rpc, params))
  let stopping = false
  let timer
  let sync
  let lastError
  function poll() {
    sync = index.sync().then((more) => {
      const { error } = index.status()
      if (error && error !== lastError) console.error(`Iceberg Wallet history: ${error}`)
      if (!error && lastError) console.log('Iceberg Wallet history: RPC connection restored.')
      lastError = error
      if (!stopping) timer = setTimeout(poll, more ? 0 : 5000)
    })
  }
  server.listen(port, '127.0.0.1', () => {
    console.log(`Iceberg Wallet history API: http://127.0.0.1:${port}/api/transaction-history`)
    if (expectedChainId !== undefined) console.log(`Iceberg Wallet history expects chain ${expectedChainId}.`)
    poll()
  })
  async function stop() {
    if (stopping) return
    stopping = true
    clearTimeout(timer)
    await Promise.all([new Promise(resolve => server.close(resolve)), sync])
    index.close()
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
}
