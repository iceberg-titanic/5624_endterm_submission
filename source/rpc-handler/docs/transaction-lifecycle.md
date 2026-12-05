# Sending transactions through peers

Ethereum transactions can reach the network through execution-layer peers without
being submitted to a public JSON-RPC provider. This project implements that
broadcast path. Broadcasting, obtaining chain state, and verifying inclusion are
separate tasks.

## What “without RPC” means

There are three distinct interfaces to consider:

| Interface | This project's role |
| --- | --- |
| Wallet → local broadcaster | MetaMask uses the app's local JSON-RPC endpoint |
| Broadcaster → Ethereum network | Rust sends signed transactions over Ethereum P2P |
| App → chain-state provider | Optional read-only RPC supplies balances, nonces, gas estimates and receipts |

The current MetaMask workflow avoids public RPC **submission**, but still uses
local RPC. When `state_rpc_url` points to a public provider, state reads also depend
on that provider. Signed submissions are not forwarded to it.

Removing the local RPC interface would require another way to pass signed bytes
to the relay. It would not change Ethereum's transaction processing rules.

## 1. Construct the transaction

A typical EIP-1559 transaction contains:

| Field | Meaning |
| --- | --- |
| Chain ID | Target network; Sepolia is `11155111` |
| Nonce | Transaction ordering for the sender |
| Recipient | Destination account or contract; omitted for contract creation |
| Value | ETH amount in wei |
| Data | Contract instructions, or usually empty for an ordinary ETH transfer |
| Gas limit | Maximum execution gas allowed |
| Maximum fee per gas | Maximum total price per gas |
| Maximum priority fee | Maximum tip per gas |
| Access list | Optional addresses and storage keys |

Constructing this object can happen offline. Choosing correct values often needs
current chain state. A local nonce counter only knows its own reservations; it
cannot independently discover transactions sent from the same account elsewhere.

The fields and encoding are defined by [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559).

## 2. Sign locally

The wallet hashes the signing payload and signs it with the account's private key.
For an ordinary type-2 transaction, the resulting signed encoding is:

```text
0x02 || RLP([
    chain_id, nonce,
    max_priority_fee_per_gas, max_fee_per_gas,
    gas_limit, destination, amount, data, access_list,
    signature_y_parity, signature_r, signature_s
])
```

The transaction hash is the Keccak-256 hash of its signed encoding. Signing can
happen offline. Changing any signed field requires signing again and changes the
transaction hash. The broadcaster needs signed bytes, not the private key.
See the [EIP-1559 signing specification](https://eips.ethereum.org/EIPS/eip-1559).

## 3. Establish peer connections

The broadcaster discovers execution-layer peers, establishes encrypted RLPx
connections, negotiates supported capabilities, and performs the `eth` status
handshake to check network compatibility. The networking identity is separate from
the transaction-signing account.

Discovery services help locate peers. They do not authorize transfers, validate
account balances for the broadcaster, or guarantee inclusion. Protocol details are
in the [Ethereum P2P specification](https://github.com/ethereum/devp2p/blob/master/caps/eth.md).

## 4. Gossip signed bytes

Execution-layer transaction gossip supports two paths:

- `Transactions` sends complete signed transaction bodies.
- `NewPooledTransactionHashes` announces available transactions. Peers request
  unknown bodies using `GetPooledTransactions`, answered with `PooledTransactions`.

Metadata and encoding depend on the negotiated protocol version. Nodes track what
peers already know to avoid unnecessary echoes. The specification describes sending
bodies to some peers and announcements to others; it does not require blindly
forwarding every incoming message to every connection.
See [transaction exchange](https://github.com/ethereum/devp2p/blob/master/caps/eth.md#transaction-exchange).

This project introduces locally signed transactions into that gossip network. Its
relay caches local submissions separately from background transactions and mixes
them into outgoing traffic. Mixing traffic does not guarantee anonymity: peers can
observe network timing and the public transaction still exposes its sender.

## 5. Peers validate and retain transactions

Receiving nodes apply protocol checks and their own transaction-pool policies.
Relevant checks include encoding, signature, chain compatibility, nonce, account
funds and fee requirements. A future nonce can be queued behind missing earlier
transactions. Nodes can reject or drop transactions.

There is no single global mempool. Different nodes can hold different pending
sets. Writing bytes successfully to a connection does not establish remote
acceptance or network-wide propagation.
See [Ethereum transactions](https://ethereum.org/developers/docs/transactions).

## 6. Propagate toward block producers

```text
Local signer
    │ signed transaction
    ▼
Rust broadcaster
    │ Ethereum P2P gossip
    ▼
Connected execution peers
    │ further propagation
    ▼
Block-building infrastructure
    │ candidate execution payload
    ▼
Block proposer
```

The broadcaster does not need a direct connection to every node or validator.
Retaining peers can propagate the transaction onward. In this app, a peer returning
the body is propagation evidence only; it does not prove the transaction executed.

## 7. Inclusion and execution

Block-building infrastructure selects transactions and constructs an execution
payload. A proposer publishes a block, and the network validates it through the
execution and consensus layers. Submitting transactions does not require running
a validator.

Fees, nonce ordering, validity and available block capacity affect inclusion.
Direct gossip bypasses a public submission service, not Ethereum's execution rules.
See [Ethereum consensus mechanisms](https://ethereum.org/developers/docs/consensus-mechanisms).

## 8. Verify the outcome

| Evidence | What it proves |
| --- | --- |
| Local RPC returns a hash | The broadcaster accepted the submission |
| Another peer returns its body | That peer possesses the transaction |
| Transaction is in a canonical block | Inclusion on the current canonical chain |
| Receipt has status `0x1` | Successful execution in that block |
| Receipt has status `0x0` | Included execution reverted or failed |
| Containing block is finalized | Stronger consensus assurance |

An included failed transaction still consumes gas and its nonce. Inclusion can be
affected by a reorganization before finality. Asking peers for a transaction body
does not reveal its receipt: signed instructions are not execution results.
See the [transaction lifecycle](https://ethereum.org/developers/docs/transactions).

## How the app handles this

```text
MetaMask ── local RPC / signed bytes ──► Rust relay ── P2P ──► peers

Wallet/app state queries ──► local RPC ── read-only RPC ──► state provider
```

The Python composer signs locally instead of using MetaMask. Its queue journal
retains signed transactions for retries. External Transactions records submissions
made through the local RPC by other clients; it stores metadata and status, not raw
signed bytes for automatic replay after restart.

Accepted submissions reserve at least `nonce + 1` in the shared per-chain,
per-sender allocator. For example, accepting nonce 160 reserves 161 next. Retrying
the same hash does not advance this floor again. Relay rejection does not advance
it. This local reservation is distinct from the account nonce in confirmed chain
state; a dropped pending transaction may still need replacement using its original
nonce. Already signed transactions cannot have their nonce edited.

The pending nonce exposed to wallets combines the configured provider's pending
nonce with the local floor. Concurrent signers can still choose the same nonce
before either submits. External entries progress from `submitted` to `observed`
when peer-body evidence arrives, and to `confirmed` or `reverted` when a receipt
is found. These statuses do not separately track consensus finality.

To remove public state-provider dependence, run a synced execution client with a
consensus client and point `state_rpc_url` at your own node. A transaction gossip
crawler does not maintain and verify the full account state needed to replace it.
See [nodes and clients](https://ethereum.org/developers/docs/nodes-and-clients).
