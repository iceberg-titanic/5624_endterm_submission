import { getAddress, isAddress, zeroAddress, type Address } from 'viem'

import configuration from '../assets.sepolia.json' with { type: 'json' }

export type Asset = Readonly<{
  id: string
  symbol: string
  decimals: number
  address?: Address
}>

export type Network = Readonly<{ id: number; name: string; assets: readonly Asset[] }>

const ether: Asset = { id: 'eth', symbol: 'ETH', decimals: 18 }

export function createNetworks(localTokenAddress?: string): ReadonlyMap<number, Network> {
  const localAssets = [ether]
  if (localTokenAddress) {
    if (!isAddress(localTokenAddress) || localTokenAddress.toLowerCase() === zeroAddress) {
      throw new Error('The configured local test token address is invalid.')
    }
    localAssets.push({ id: 'test-token', symbol: 'DEMO', decimals: 6, address: getAddress(localTokenAddress) })
  }

  return new Map([
    [31337, { id: 31337, name: 'Local Anvil', assets: localAssets }],
    [configuration.chainId, { id: configuration.chainId, name: 'Sepolia', assets: [ether,
      ...Object.entries(configuration.tokens).map(([symbol, token]) => ({
        ...token, id: symbol.toLowerCase(), symbol, address: getAddress(token.address),
      })),
    ] }],
  ])
}

export function getAsset(network: Network, id: string): Asset {
  const asset = network.assets.find((candidate) => candidate.id === id)
  if (!asset) throw new Error('Choose a supported asset for this network.')
  return asset
}
