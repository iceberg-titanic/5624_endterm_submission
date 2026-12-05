import { decodeFunctionData, encodeFunctionData, erc20Abi, getAddress, isAddress, isHex, parseAbi, zeroAddress, type Address, type Hex } from 'viem'
import configuration from '../assets.sepolia.json' with { type: 'json' }
import type { Transaction } from './drafts.ts'
import type { Asset } from './networks.ts'

export type ApprovedWalletAction = Readonly<{
  id: string;
  digest: string;
  expiresAtMs: number;
  payload: Readonly<{ chainId: number; from: string; to: string; value: Hex; data: string; action?: string }>;
}>

const abi = parseAbi([
  'function deposit() payable',
  'function withdraw(uint256 amount)',
  'function multicall(uint256 deadline, bytes[] data) payable returns (bytes[])',
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256)',
])
const tokens = Object.entries(configuration.tokens).map(([symbol, token]) => ({
  ...token, address: getAddress(token.address), id: symbol.toLowerCase(), symbol,
}))
const ether = { id: 'eth', symbol: 'ETH', decimals: 18 }
const tokenAt = (address: string) => tokens.find(token => token.address.toLowerCase() === address.toLowerCase())
const weth = tokens.find(token => token.id === 'weth')!

export function decodeApprovedAction(approval: ApprovedWalletAction, account: Address, chainId: number) {
  const { payload, expiresAtMs } = approval
  if (!Number.isSafeInteger(expiresAtMs) || Date.now() >= expiresAtMs || chainId !== configuration.chainId ||
      payload.chainId !== chainId || payload.from.toLowerCase() !== account.toLowerCase() ||
      !isAddress(payload.to) || !/^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/.test(payload.value) || !isHex(payload.data)) {
    throw new Error('The wallet, network, or expiry differs from the approved action.')
  }

  const to = getAddress(payload.to)
  const token = tokenAt(to)
  const value = BigInt(payload.value)
  let asset: Asset
  let amount: bigint
  let canonical: Hex
  let recipient = account
  let deadline = expiresAtMs

  switch (payload.action) {
    case 'prepare_send_token':
    case 'prepare_swap_allowance': {
      if (!token || value !== 0n) throw new Error('Invalid token transaction.')
      const call = decodeFunctionData({ abi: erc20Abi, data: payload.data })
      const wanted = payload.action === 'prepare_send_token' ? 'transfer' : 'approve'
      if (call.functionName !== wanted || (call.functionName !== 'transfer' && call.functionName !== 'approve')) {
        throw new Error('The token method does not match the approval.')
      }
      ;[recipient, amount] = call.args
      if (wanted === 'approve' && recipient.toLowerCase() !== configuration.swap.router) throw new Error('Unexpected allowance spender.')
      asset = token
      canonical = encodeFunctionData({ abi: erc20Abi, functionName: wanted, args: [recipient, amount] })
      break
    }
    case 'prepare_wrap_eth':
      if (to !== weth.address) throw new Error('Invalid WETH contract.')
      asset = ether
      amount = value
      canonical = encodeFunctionData({ abi, functionName: 'deposit' })
      break
    case 'prepare_unwrap_weth': {
      const call = decodeFunctionData({ abi, data: payload.data })
      if (to !== weth.address || value !== 0n || call.functionName !== 'withdraw') throw new Error('Invalid WETH withdrawal.')
      asset = weth
      ;[amount] = call.args
      canonical = encodeFunctionData({ abi, functionName: 'withdraw', args: [amount] })
      break
    }
    case 'prepare_swap': {
      if (to.toLowerCase() !== configuration.swap.router || value !== 0n) throw new Error('Invalid swap router or value.')
      const batch = decodeFunctionData({ abi, data: payload.data })
      if (batch.functionName !== 'multicall' || batch.args[1].length !== 1) throw new Error('Unexpected swap calls.')
      const swap = decodeFunctionData({ abi, data: batch.args[1][0] })
      if (swap.functionName !== 'exactInputSingle') throw new Error('Unexpected swap method.')
      const [input] = swap.args
      const inToken = tokenAt(input.tokenIn)
      const outToken = tokenAt(input.tokenOut)
      if (!inToken || !outToken || inToken.id === outToken.id || input.recipient.toLowerCase() !== account.toLowerCase() ||
          input.fee !== configuration.swap.fee || input.amountOutMinimum <= 0n || input.sqrtPriceLimitX96 !== 0n) {
        throw new Error('Unexpected swap pair, recipient, or limits.')
      }
      deadline = Math.min(deadline, Number(batch.args[0]) * 1_000)
      asset = inToken
      amount = input.amountIn
      const inner = encodeFunctionData({ abi, functionName: 'exactInputSingle', args: [input] })
      canonical = encodeFunctionData({ abi, functionName: 'multicall', args: [batch.args[0], [inner]] })
      break
    }
    default:
      throw new Error('Unsupported approved contract action.')
  }
  if (amount <= 0n || recipient === zeroAddress || Date.now() >= deadline || canonical !== payload.data) {
    throw new Error('The contract action does not match its approval.')
  }
  const transaction: Transaction = Object.freeze({ from: account, to, value: payload.value, data: canonical })
  return { transaction, asset, amount, recipient, deadline }
}
