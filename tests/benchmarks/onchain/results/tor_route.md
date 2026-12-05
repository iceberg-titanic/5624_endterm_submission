# Tor routing of the RPC Handler (the proxy's view)

Commit 3495fafb (dirty), win32. Regenerate: `python benchmarks/onchain/tor_route.py`. The shipped Sepolia profile with a recording fake Tor on this computer; peers off and no direct fallback, so nothing leaves the machine. What it does not show is listed in the script's docstring.

| check | result |
|---|---|
| the handler reports egress mode tor and no request outside it | passed |
| every outside HTTP request reaches the proxy as a host name | passed |
| each wallet has its own circuit identity for the provider | passed |
| the Beacon API and peer discovery go through the proxy | passed |
| broadcast sessions each use their own identity (none was opened: no peer known) | not checked |
| every TCP connection of the handler process is to this computer | passed |
| with the proxy closed and no fallback, requests fail and nothing goes direct | passed |

The proxy received 19 connections.

| circuit identity (SOCKS user) | target | port |
|---|---|---|
| `beacon` | lodestar-sepolia.chainsafe.io | 443 |
| `dns` | raw.githubusercontent.com | 443 |
| `node/api.zan.top` | api.zan.top | 443 |
| `node/ethereum-sepolia-rpc.publicnode.com` | ethereum-sepolia-rpc.publicnode.com | 443 |
| `node/rpc.sepolia.ethpandaops.io` | rpc.sepolia.ethpandaops.io | 443 |
| `wallet:route-a/ethereum-sepolia-rpc.publicnode.com` | ethereum-sepolia-rpc.publicnode.com | 443 |
| `wallet:route-b/ethereum-sepolia-rpc.publicnode.com` | ethereum-sepolia-rpc.publicnode.com | 443 |
