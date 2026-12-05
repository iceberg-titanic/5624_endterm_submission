import { isAddress, type Address, type Hex } from 'viem'
import { isTxHash } from './wallet.ts'

export type HistoryEntry = Readonly<{
  chainId: number; from: Address; recipient: Address; hash: Hex;
  amount: string; symbol: string; submittedAt: number; imported?: true;
  action?: 'wrap' | 'unwrap' | 'swap';
}>

export type HistoryQuery = Readonly<{
  startTimestamp?: number; endTimestamp?: number; limit?: number; cursor?: string;
}>

const storageKey = 'iceberg.wallet.sent.v1'

function isEntry(value: unknown): value is HistoryEntry {
  if (!value || typeof value !== 'object') return false
  const entry = value as HistoryEntry
  return Number.isSafeInteger(entry.chainId) && entry.chainId > 0 && isTxHash(entry.hash) &&
    typeof entry.from === 'string' && isAddress(entry.from) && typeof entry.recipient === 'string' && isAddress(entry.recipient) &&
    typeof entry.amount === 'string' && entry.amount.length <= 100 && /^\d+(?:\.\d+)?$/.test(entry.amount) &&
    typeof entry.symbol === 'string' && /^[A-Z0-9]{1,16}$/.test(entry.symbol) &&
    (entry.action === undefined || ['wrap', 'unwrap', 'swap'].includes(entry.action)) &&
    Number.isSafeInteger(entry.submittedAt) && entry.submittedAt >= 0 && entry.submittedAt <= 8.64e15
}

export function createHistory(storage?: Pick<Storage, 'getItem' | 'setItem'>) {
  let entries: HistoryEntry[] = []
  try {
    const data: unknown = JSON.parse(storage?.getItem(storageKey) ?? '[]')
    if (Array.isArray(data)) entries = data.filter(isEntry)
  } catch { entries = [] }

  function save() {
    try {
      if (!storage) return false
      storage.setItem(storageKey, JSON.stringify(entries))
      return true
    } catch { return false }
  }

  function matches(entry: HistoryEntry, account: Address, chainId: number) {
    return entry.chainId === chainId && entry.from.toLowerCase() === account.toLowerCase()
  }

  return {
    record(entry: HistoryEntry) {
      const sameTransfer = (previous: HistoryEntry) => matches(previous, entry.from, entry.chainId) &&
        previous.hash.toLowerCase() === entry.hash.toLowerCase()
      if (entry.imported && entries.some((previous) => sameTransfer(previous) && !previous.imported)) return save()
      entries = [entry, ...entries.filter((previous) => !sameTransfer(previous))]
      return save()
    },
    getTransactionHistory(account: Address, chainId: number, query: HistoryQuery = {}) {
      const { startTimestamp = 0, endTimestamp = Infinity, limit = 20, cursor } = query
      if (!Number.isSafeInteger(startTimestamp) || startTimestamp < 0 ||
          (endTimestamp !== Infinity && !Number.isSafeInteger(endTimestamp)) || startTimestamp >= endTimestamp) {
        throw new Error('Choose a valid date range.')
      }
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('History limit must be between 1 and 100.')
      const filtered = entries.filter((entry) => matches(entry, account, chainId) &&
        entry.submittedAt >= startTimestamp && entry.submittedAt < endTimestamp)
        .sort((first, second) => second.submittedAt - first.submittedAt || first.hash.localeCompare(second.hash))
      const offset = cursor === undefined ? 0 : filtered.findIndex((entry) => entry.hash === cursor) + 1
      if (cursor !== undefined && offset === 0) throw new Error('This history page expired. Reload the list.')
      const items = filtered.slice(offset, offset + limit)
      return { items, nextCursor: offset + items.length < filtered.length ? items.at(-1)?.hash : undefined }
    },
    clear(account: Address, chainId: number) {
      entries = entries.filter((entry) => !matches(entry, account, chainId))
      return save()
    },
  }
}
