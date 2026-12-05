import { readFileSync } from 'node:fs'
import { decodeFunctionResult, encodeFunctionData, erc20Abi, isAddress, parseAbi } from 'viem'
import { HistoryError, quantity, safeNumber } from './history.mjs'

const config = JSON.parse(readFileSync(new URL('../assets.sepolia.json', import.meta.url), 'utf8'))
const { chainId, tokens, swap } = config
const abi = parseAbi([
  'function getPool(address tokenA, address tokenB, uint24 fee) view returns (address)',
  'function liquidity() view returns (uint128)',
  'function quoteExactInputSingle((address tokenIn, address tokenOut, uint256 amountIn, uint24 fee, uint160 sqrtPriceLimitX96)) returns (uint256 amountOut, uint160 sqrtPriceX96After, uint32 initializedTicksCrossed, uint256 gasEstimate)',
])

function asset(name) {
  if (!Object.hasOwn(tokens, name)) throw new HistoryError(400, 'Choose supported Sepolia USDC or WETH.')
  return tokens[name]
}

export function createAssetReads(rpc) {
  async function call(to, contractAbi, functionName, args = []) {
    const data = encodeFunctionData({ abi: contractAbi, functionName, args })
    const raw = await rpc('eth_call', [{ to, data }, 'latest'])
    return decodeFunctionResult({ abi: contractAbi, functionName, data: raw })
  }

  return async (route, params) => {
    const address = params.get('address')?.toLowerCase()
    if (!address || !isAddress(address) || params.get('chainId') !== String(chainId)) {
      throw new HistoryError(400, 'Provide an address on Sepolia.')
    }
    if (safeNumber(await rpc('eth_chainId')) !== chainId) throw new HistoryError(409, 'The configured RPC is not on Sepolia.')
    const result = { address, chainId }
    if (route === '/api/token-balance') {
      const symbol = params.get('asset')
      const { address: contract, decimals } = asset(symbol)
      const balance = await call(contract, erc20Abi, 'balanceOf', [address])
      return { ...result, asset: symbol, decimals, balanceRaw: balance.toString() }
    }
    if (route === '/api/swap-quote') {
      const tokenIn = asset(params.get('assetIn'))
      const tokenOut = asset(params.get('assetOut'))
      const raw = params.get('amountRaw')
      if (tokenIn === tokenOut || !raw || !/^[1-9][0-9]{0,77}$/.test(raw) || BigInt(raw) >= 2n ** 256n) {
        throw new HistoryError(400, 'Provide a positive amount and distinct swap assets.')
      }
      const amountIn = BigInt(raw)
      const pool = await call(swap.factory, abi, 'getPool', [tokenIn.address, tokenOut.address, swap.fee])
      if (pool.toLowerCase() !== swap.pool || !await call(swap.pool, abi, 'liquidity')) {
        throw new HistoryError(409, 'The configured Uniswap pool has no verified liquidity.')
      }
      const [[amountOut], allowance] = await Promise.all([
        call(swap.quoter, abi, 'quoteExactInputSingle', [{
          tokenIn: tokenIn.address, tokenOut: tokenOut.address, amountIn, fee: swap.fee, sqrtPriceLimitX96: 0n,
        }]),
        call(tokenIn.address, erc20Abi, 'allowance', [address, swap.router]),
      ])
      if (!amountOut) throw new HistoryError(409, 'The pool returned no output for this amount.')
      return { ...result, amountOut: amountOut.toString(), allowance: allowance.toString(), fee: swap.fee, pool: swap.pool }
    }

    const to = params.get('to')?.toLowerCase()
    const value = params.get('value')
    const data = params.get('data')
    const tokenContract = Object.values(tokens).some(token => token.address === to)
    const selector = data?.slice(0, 10)
    const tokenCall = tokenContract && ['0xa9059cbb', '0x095ea7b3'].includes(selector) && data.length === 138
    const wethCall = to === tokens.WETH.address && (
      (selector === '0xd0e30db0' && data.length === 10) || (selector === '0x2e1a7d4d' && data.length === 74))
    // This endpoint only simulates. The signer independently decodes and authenticates every write.
    const swapCall = to === swap.router && selector === '0x5ae401dc' && data.length === 842
    if ((!tokenCall && !wethCall && !swapCall) || !/^0x[0-9a-f]+$/.test(data) ||
        !value || !/^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/.test(value) ||
        (selector === '0xd0e30db0' ? value === '0x0' : value !== '0x0')) {
      throw new HistoryError(400, 'The transaction is outside the supported Sepolia actions.')
    }
    const tx = { from: address, to, data, value }
    const simulated = await rpc('eth_call', [tx, 'latest'])
    if (tokenCall && simulated !== '0x' + '1'.padStart(64, '0')) {
      throw new HistoryError(409, 'The token contract refused the operation.')
    }
    const [gas, price, native] = await Promise.all([
      rpc('eth_estimateGas', [tx]), rpc('eth_gasPrice'), rpc('eth_getBalance', [address, 'latest']),
    ])
    const fee = quantity(gas) * quantity(price)
    if (quantity(native) < quantity(value) + fee) throw new HistoryError(409, 'Not enough ETH to cover the value and estimated gas.')
    return { ...result, feeWei: fee.toString() }
  }
}
