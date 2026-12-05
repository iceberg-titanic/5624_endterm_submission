import test from 'node:test'
import assert from 'node:assert/strict'
import { encodeFunctionData, erc20Abi, getAddress, parseAbi } from 'viem'
import { decodeApprovedAction } from '../src/approved-actions.ts'
import { createAssetReads } from '../api/assets.mjs'
import config from '../assets.sepolia.json' with { type: 'json' }

const account = '0x1111111111111111111111111111111111111111'
const recipient = '0x2222222222222222222222222222222222222222'
const { chainId, tokens, swap } = config
const expiry = () => Date.now() + 60_000
const approval = (action, to, data, value = '0x0') => ({
  id: 'test', digest: 'bound', expiresAtMs: expiry(), payload: { action, from: account, chainId, to, data, value },
})

test('browser decodes exact token transfers, WETH, and bounded allowances', () => {
  const data = encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [recipient, 1_000_000n] })
  const send = approval('prepare_send_token', tokens.USDC.address, data)
  const reviewed = decodeApprovedAction(send, account, chainId)
  assert.equal(reviewed.transaction.data, data)
  assert.equal(reviewed.recipient, recipient)
  assert.equal(reviewed.amount, 1_000_000n)
  assert.throws(() => decodeApprovedAction(send, recipient, chainId))
  assert.throws(() => decodeApprovedAction(send, account, chainId + 1))
  assert.throws(() => decodeApprovedAction({ ...send, expiresAtMs: 0 }, account, chainId))
  const deposit = approval('prepare_wrap_eth', tokens.WETH.address, '0xd0e30db0', '0x1')
  assert.equal(decodeApprovedAction(deposit, account, chainId).amount, 1n)
  const allowance = encodeFunctionData({ abi: erc20Abi, functionName: 'approve', args: [recipient, 1_000_000n] })
  assert.throws(() => decodeApprovedAction(approval('prepare_swap_allowance', tokens.USDC.address, allowance), account, chainId),
    /spender/)
})

test('browser checks the single swap, configured pool fee, exact recipient and deadline', () => {
  const abi = parseAbi([
    'function multicall(uint256 deadline, bytes[] data) payable returns (bytes[])',
    'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256)',
  ])
  function encode(output, deadline) {
    const inner = encodeFunctionData({ abi, functionName: 'exactInputSingle', args: [{
      tokenIn: getAddress(tokens.USDC.address), tokenOut: getAddress(tokens.WETH.address), fee: swap.fee,
      recipient: output, amountIn: 1_000_000n, amountOutMinimum: 1_000n, sqrtPriceLimitX96: 0n,
    }] })
    return encodeFunctionData({ abi, functionName: 'multicall', args: [deadline, [inner]] })
  }
  const deadline = BigInt(Math.floor(Date.now() / 1_000) + 60)
  const data = encode(account, deadline)
  assert.equal(decodeApprovedAction(approval('prepare_swap', swap.router, data), account, chainId).transaction.data, data)
  assert.throws(() => decodeApprovedAction(approval('prepare_swap', swap.router, encode(recipient, deadline)), account, chainId))
  assert.throws(() => decodeApprovedAction(approval('prepare_swap', swap.router, encode(account, 1n)), account, chainId))
})

test('local API returns raw token balances and fails closed on insufficient gas', async () => {
  const params = new URLSearchParams({ address: account, chainId, asset: 'USDC', to: tokens.WETH.address,
    data: '0xd0e30db0', value: '0x2' })
  const remote = async (method, args) => {
    if (method === 'eth_chainId') return '0xaa36a7'
    if (method === 'eth_estimateGas' || method === 'eth_gasPrice' || method === 'eth_getBalance') return '0x1'
    if (method === 'eth_call' && args[0].to === tokens.WETH.address) return '0x'
    return '0x' + 'f'.repeat(64)
  }
  const read = createAssetReads(remote)
  const balance = await read('/api/token-balance', params)
  assert.equal(balance.balanceRaw, (2n ** 256n - 1n).toString())
  await assert.rejects(read('/api/action-preview', params), /Not enough ETH/)
})
