// Only plain outgoing ETH and direct ERC-20 transfer calls have a repeatable meaning.
import { readFileSync } from 'node:fs'
import { decodeFunctionData, erc20Abi, keccak256, stringToHex } from 'viem'
import { HistoryError, acceptHash, parseQuery, quantity } from './history.mjs'

const { tokens } = JSON.parse(readFileSync(new URL('../assets.sepolia.json', import.meta.url)))
const topic = keccak256(stringToHex('Transfer(address,address,uint256)'))
export async function verifyHistoryTransfer(rpc, params) {
  const query = new URLSearchParams(params)
  const hash = acceptHash(query.get('hash'))
  query.delete('hash')
  const { address, chainId } = parseQuery(query)
  const reject = () => { throw new HistoryError(409, 'Choose a successful, direct outgoing ETH, USDC or WETH transfer.') }
  if (chainId !== 11155111 || quantity(await rpc('eth_chainId')) !== BigInt(chainId)) reject()
  const [tx, receipt] = await Promise.all([rpc('eth_getTransactionByHash', [hash]), rpc('eth_getTransactionReceipt', [hash])])
  if (!tx?.to || tx.hash !== hash || tx.from?.toLowerCase() !== address || receipt?.transactionHash !== hash ||
      receipt.status !== '0x1' || !tx.blockHash || tx.blockHash !== receipt.blockHash) reject()
  const block = await rpc('eth_getBlockByNumber', [tx.blockNumber, false])
  if (block?.hash !== tx.blockHash) reject()
  const base = { hash, address, chainId }
  if (tx.input === '0x' && quantity(tx.value) > 0n && receipt.logs.length === 0 &&
      await rpc('eth_getCode', [tx.to, tx.blockNumber]) === '0x')
    return { ...base, kind: 'transaction', asset: 'ETH', decimals: 18, amountRaw: quantity(tx.value).toString(), to: tx.to }
  const token = Object.entries(tokens).find(([, t]) => t.address === tx.to.toLowerCase())
  if (!token || quantity(tx.value) !== 0n || !/^0xa9059cbb[0-9a-f]{128}$/i.test(tx.input)) reject()
  const { args: [to, amount] } = decodeFunctionData({ abi: erc20Abi, data: tx.input })
  const [log] = receipt.logs
  if (!amount || receipt.logs.length !== 1 || log.removed || log.address.toLowerCase() !== token[1].address ||
      log.topics.length !== 3 || log.topics[0] !== topic || log.topics[1].slice(-40) !== address.slice(2) ||
      log.topics[2].slice(-40) !== to.slice(2).toLowerCase() || BigInt(log.data) !== amount) reject()
  return { ...base, kind: 'token-transfer', asset: token[0], decimals: token[1].decimals, amountRaw: amount.toString(),
    tokenAddress: token[1].address, logIndex: Number(quantity(log.logIndex)), to }
}
