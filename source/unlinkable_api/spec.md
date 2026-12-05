================================================================================
PRIVATE API-KEY MINTING FOR A TRUSTED GROUP
Design and implementation specification (proof of concept)
================================================================================

HOW TO USE THIS DOCUMENT
------------------------
You are being asked to implement this system end to end. Read the whole document
before writing code. Sections 1-4 say what the system is and what it must
guarantee. Sections 5-10 specify each component. Section 11 is the build order
with acceptance tests. Section 12 lists facts you must verify yourself before
relying on them. Section 13 lists rules you must not break. Appendix A states the
mathematics behind the joint TLS steps and carries one numeric toy example
through all of them; read it before section 7.

Where this document says VERIFY, the statement is the author's best
understanding and has not been confirmed against the live service or the current
version of a library. Check it before building on it, and if it turns out to be
false, stop and report it instead of working around it silently.

Where this document says DECISION, a design choice was made to keep the proof of
concept buildable. You may propose a better choice, but explain the change.

This is a research prototype. It is not production software and must not be
described as such in any README or output.


================================================================================
1. WHAT WE ARE BUILDING
================================================================================

1.1 One-paragraph summary

A small group of people who trust each other (target: 5 members) share one
OpenRouter account. Any member can obtain a temporary, spending-capped OpenRouter
API key such that:

  (G1) No single device ever holds the account's management key. It is stored as
       shares held by "minters" and is used through two-party computation
       without ever being reassembled.
  (G2) Nobody can tell which member a given API key belongs to: not the other
       members, not the minters, not the blockchain, not OpenRouter.
  (G3) Only the requesting member can read the API key that was minted for them.
       The minters never see it.
  (G4) Members' money sits in a smart contract. The person who funds the
       OpenRouter account (the treasurer) is reimbursed only for usage that the
       minters attest to, and can never withdraw members' deposits.

1.2 What it explicitly does NOT do (non-goals)

  (N1) It does not hide prompts or responses from OpenRouter or the model
       provider. They see all content. Privacy here means "they cannot tell who
       is asking".
  (N2) It does not protect against two minters colluding. Two colluding minters
       can reconstruct the management key and can read a member's API key.
  (N3) It does not remove the treasurer. Someone owns the OpenRouter login and
       can always create a new management key from the dashboard.
  (N4) The proof of concept uses two-party computation that is secure only
       against parties who follow the protocol (semi-honest). See section 7.9.
  (N5) No federation of multiple groups, no threshold above 2, no many-party
       computation. These are future work (section 14).
  (N6) Network anonymity is the member's job (Tor). The system must make it easy
       but cannot enforce it.

1.3 Background this design is derived from

  - zkAPI (Ethereum Foundation / Open Anonymity): zero-knowledge payment notes
    in an on-chain vault, exchanged for a temporary OpenRouter key by a server
    that holds the management key.
      https://blog.ethereum.org/2026/10/01/introducing-zkapi
      https://github.com/OpenAnonymity/zkapi
    Our change: replace that single server with two minters who hold the
    management key in shares and call OpenRouter through joint TLS.
  - TLSNotary (MPC-TLS): two parties jointly act as one TLS 1.2 client with the
    session keys split between them.
      https://github.com/tlsnotary/tlsn
      https://docs.tlsnotary.org/print.html
      https://arxiv.org/abs/2409.17670   (protocol review / whitepaper)
    Our change: in TLSNotary one party knows the request and learns the
    response. Here NEITHER party may learn the secret part of the request (the
    management key) or the secret part of the response (the new API key).
  - Paranoid (client-side privacy: Tor isolation, prompt sanitizing):
      https://github.com/paranoidfamily/paranoid
    Optional reference for the member client's network layer.


================================================================================
2. ROLES
================================================================================

  MEMBER     One of the k people in the group (k = 5). Deposits money, requests
             keys, uses them. Runs the member client on their own device.

  MINTER     One of n members (n = 3) who holds shares of the management key and
             runs the minter program when keys need minting. Any 2 of the 3 can
             act (threshold t = 2).

  TREASURER  One member who owns the OpenRouter account login, keeps it funded,
             performs the key-splitting ceremony, and receives reimbursement
             from the contract. Does NOT need to hold a share. DECISION: the
             treasurer is not a minter in the default configuration.

  CONTRACT   A smart contract on an EVM chain. Holds deposits, checks
             zero-knowledge proofs, records sessions, pays out.

  OPENROUTER The external service. Unmodified and unaware of this system.

There is no hosted server operated by the project. Minters run a program on
their own machines at agreed times. Members run a client on their own machines.


================================================================================
3. ASSUMPTIONS (state these in the README; do not weaken them silently)
================================================================================

  A1  Members are honest toward each other. Share-splitting protects against a
      lost or compromised device, not against a dishonest member.
  A2  At most one minter device is compromised at any time (fewer than t = 2).
  A3  The treasurer correctly splits the management key at creation and destroys
      the whole copy. This cannot be proven.
  A4  Standard cryptographic assumptions hold (hash functions, elliptic-curve
      discrete log, AES, oblivious transfer, garbled circuits).
  A5  The zero-knowledge proving system is sound. The PoC uses a locally
      generated, single-party trusted setup, which is NOT secure for real use.
  A6  The smart contract is implemented correctly.
  A7  Each member keeps their note secrets private. A leaked secret lets others
      link that member's past sessions.
  A8  Members hide network metadata themselves (Tor) and avoid identifying
      content in prompts. The anonymity set is the group: "one of five".
  A9  The two minters running a mint follow the protocol (semi-honest).
  A10 Two minters are online together whenever a mint or usage check runs.
  A11 OpenRouter sees prompt content. It behaves as its API documentation says.
  A12 Usage figures reported by the minters are honest (follows from A1).
  A13 The treasurer keeps the account funded and in good standing.
  A14 Using a shared account this way is permitted by OpenRouter's terms.
      VERIFY. The account owner is responsible for checking the current terms
      of service before any use beyond private testing.


================================================================================
4. END-TO-END FLOW (the reference narrative)
================================================================================

SETUP (once)
  S1  Treasurer creates the OpenRouter account and buys a small amount of
      credit. Keep the balance small: it bounds the loss if the key leaks.
  S2  Each minter generates (a) an Ethereum key for signing attestations and
      (b) an X25519 key for receiving shares, and gives the public halves to
      the treasurer.
  S3  Treasurer creates a management key in the OpenRouter dashboard. It is
      displayed once. Treasurer immediately runs the dealer tool (section 9),
      which splits it and outputs one encrypted share bundle per minter, then
      wipes the key.
  S4  Contract is deployed with: the token address, the three minter signing
      addresses, threshold 2, the treasurer payout address, the allow-list of
      member deposit addresses, and the parameters in section 5.2.
  S5  The group creates one "relay wallet" (a plain Ethereum account), funds it
      with a little gas money, and gives its private key to all members. All
      member transactions other than deposits are sent from this wallet so that
      the sender address does not identify a member.
  S6  Two minters run one joint test request (list keys) to confirm the shares
      work. Nobody reconstructs the key to test it.

PER MEMBER (once, then as needed)
  D1  Member generates a note secret s, computes k = H(s), and calls
      deposit(amount, k) from their own allow-listed wallet. The contract
      computes the note commitment cm = H(k, amount) and adds it to the tree.
      The deposit is public and linked to the member's wallet. That is
      acceptable: membership is not secret, only which member made which
      request.

PER SESSION
  R1  Member picks a cap C (for example 5 USD), generates a fresh one-time
      X25519 keypair (dpk, dsk), a fresh change-note secret, and a fresh
      refund-note secret s_r with k_r = H(s_r).
  R2  Member builds a zero-knowledge proof (section 6) that they own an unspent
      note worth at least C, and submits requestSession(...) from the relay
      wallet through Tor. Public data: Merkle root, nullifier, C, change-note
      commitment, k_r, dpk.
  R3  Contract verifies the proof, records the nullifier, inserts the change
      note, stores the session in state REQUESTED, and emits SessionRequested.
  M1  Two minters (leader L, follower F) see the event. They open ONE joint TLS
      connection to openrouter.ai (section 7) and send
      POST /api/v1/keys with name = session id, limit = C, expires_at = now +
      session lifetime. The management key enters the request as two shares.
  M2  OpenRouter creates the key and replies. The reply decrypts into two
      shares, one per minter. The minters open only the first bytes (the HTTP
      status line) to confirm success.
  M3  On the same connection the minters send GET /api/v1/keys, whose response
      contains no secret and is opened fully, to learn the new key's public
      identifier ("hash") by matching name == session id.
  M4  Each minter encrypts its share of the full create-response to dpk and
      posts it on-chain together with a signed attestation
      (sessionId, keyHash, limit, expiresAt). With two valid minter signatures
      the session moves to MINTED.
  U1  Member downloads all recent delivery events for the contract (not just
      their own), decrypts the two shares with dsk, XORs them, parses the HTTP
      response, and extracts the API key.
  U2  Member uses the key directly against OpenRouter over Tor until it
      expires or hits its limit.
  C1  After expiry plus a settling delay, two minters open a joint TLS
      connection, send GET /api/v1/keys/{hash}, open the response fully, read
      the usage figure U, and both sign (sessionId, U).
  C2  Anyone submits settle(sessionId, U, signatures). The contract pays U to
      the treasurer and inserts a refund note worth C - U with commitment
      H(k_r, C - U). The member, who knows s_r, can spend it later.

FAILURE PATHS
  F1  Not minted before the mint deadline: anyone calls cancel(sessionId); the
      contract inserts a refund note worth the full C.
  F2  Minted but never settled before the settle deadline: DECISION: the full
      cap C goes to the treasurer, because the credits may have been consumed.
      Make this a constructor parameter (treasurer-takes-all or
      member-refunded) and document the trade-off.
  F3  Minter crash between creating the key and attesting: on restart the
      minters find a key named after the session with no on-chain attestation.
      The plaintext key is gone (OpenRouter returns it only at creation), so
      they DELETE that key and mint again if the deadline allows.


================================================================================
5. SMART CONTRACT
================================================================================

5.1 Technology

  Solidity (0.8.x), Foundry for build and tests. Target an EVM layer-2 testnet
  for the demo (for example Base Sepolia) and Anvil for local development.
  Token: a 6-decimal USD stablecoin (a mock ERC-20 on testnet). DECISION: all
  amounts are integers in micro-USD, which equals one base unit of a 6-decimal
  token, so OpenRouter's USD figures map directly.

5.2 Parameters (constructor)

  token, treasurer, minters[3], threshold (2), depositorAllowList[],
  maxCap, mintDeadlineSeconds, sessionLifetimeSeconds, settleDelaySeconds,
  settleDeadlineSeconds, settleTimeoutPolicy, treeDepth (20).

5.3 State

  - Incremental Merkle tree of note commitments, Poseidon hash, with a ring
    buffer of the last 30 roots so proofs made against a slightly old root
    still verify.
  - mapping nullifier => bool (spent).
  - mapping sessionId => Session { cap, refundKeyHash k_r, deliveryPubKey,
    requestedAt, keyHash, expiresAt, state }.
    States: NONE, REQUESTED, MINTED, SETTLED, CANCELLED.
  - sessionId = the nullifier of the spent note (unique by construction).

5.4 Functions

  deposit(uint256 amount, uint256 k)
    Caller must be allow-listed. Pulls tokens. Requires k < field modulus.
    Inserts cm = Poseidon(k, amount). Emits Deposit(cm, leafIndex, amount).

  requestSession(proof, root, nullifier, cap, changeCommitment, k_r, dpk)
    Checks: root is known; nullifier unused; cap <= maxCap; proof verifies with
    public inputs (root, nullifier, cap, changeCommitment, extDataHash) where
    extDataHash = uint256(keccak256(abi.encode(MODE_SESSION, k_r, dpk,
    block.chainid, address(this)))) mod field.
    Marks nullifier spent, inserts changeCommitment, stores session REQUESTED.
    Emits SessionRequested(sessionId, cap, dpk).

  attestMint(sessionId, keyHash, expiresAt, bytes[] sigs,
             bytes deliveryA, bytes deliveryB)
    Requires REQUESTED and within mint deadline. Verifies 2 distinct minter
    signatures over the EIP-712 struct Mint(sessionId, keyHash, cap,
    expiresAt). Stores keyHash and expiresAt, state MINTED.
    Emits Minted(sessionId, keyHash) and Delivery(sessionId, 0, deliveryA),
    Delivery(sessionId, 1, deliveryB). (Deliveries may instead be posted in
    separate transactions if size requires it.)

  settle(sessionId, usage, bytes[] sigs)
    Requires MINTED and block.timestamp >= expiresAt + settleDelaySeconds.
    Verifies 2 distinct minter signatures over Usage(sessionId, usage).
    usage is clamped to cap. Pays usage to treasurer. If cap - usage > 0,
    inserts Poseidon(k_r, cap - usage). State SETTLED.
    Emits Settled(sessionId, usage, refundLeafIndex).

  cancel(sessionId)
    Requires REQUESTED and mint deadline passed. Inserts Poseidon(k_r, cap).
    State CANCELLED.

  settleTimeout(sessionId)
    Requires MINTED and settle deadline passed. Applies settleTimeoutPolicy.

  withdraw(proof, root, nullifier, amount, changeCommitment, recipient)
    Same circuit as requestSession with extDataHash =
    keccak256(abi.encode(MODE_WITHDRAW, recipient, chainid, this)) mod field.
    Pays amount to recipient. Lets a member leave with unspent balance.

5.5 Notes for the implementer

  - Use the Poseidon contract generated by circomlibjs so on-chain and
    in-circuit hashes match exactly. Add a test that compares them.
  - Follow checks-effects-interactions; use a reentrancy guard on functions
    that transfer tokens.
  - Reject duplicate signers in signature arrays.
  - Refund and change notes with value 0 need not be inserted.
  - The contract never learns note values except deposit amounts, caps and
    usage, all of which are public by design.


================================================================================
6. ZERO-KNOWLEDGE CIRCUIT
================================================================================

6.1 Technology

  Circom 2 with circomlib (Poseidon, comparators, Merkle path), Groth16 over
  BN254 via snarkjs. Proving runs in the member client (Node or browser WASM).
  Verifier contract generated by snarkjs.
  Trusted setup for the PoC: a public powers-of-tau file plus one local
  contribution. Print a warning at build time that this setup is for testing
  only (assumption A5).

6.2 Note model (DECISION: a small UTXO-style shielded pool)

  note secret          s     random field element, private to the owner
  note key hash        k  =  Poseidon(s)
  note commitment      cm =  Poseidon(k, v)        v = value in micro-USD
  nullifier            nf =  Poseidon(s, 1)

  Holding a spendable note in this contract's tree is what makes someone a
  "member" for the purposes of a request. No separate identity tree is needed
  because deposits are restricted to allow-listed wallets.

6.3 The single circuit: Spend

  Private inputs: s, v, pathElements[depth], pathIndices[depth], s_change
  Public inputs:  root, nf, amountOut, cmChange, extDataHash

  Constraints:
    1. k = Poseidon(s); cm = Poseidon(k, v)
    2. MerkleRoot(cm, pathElements, pathIndices) == root
    3. nf == Poseidon(s, 1)
    4. v, amountOut and v - amountOut each fit in 64 bits (range checks), so
       v >= amountOut and nothing wraps around the field
    5. cmChange == Poseidon(Poseidon(s_change), v - amountOut)
    6. extDataHash is bound into the proof (for example one dummy constraint
       squaring it) so the proof cannot be replayed with a different delivery
       key, refund key or recipient

  The same circuit serves requestSession (amountOut = cap) and withdraw
  (amountOut = withdrawal amount).

6.4 Known limitation and optional extension

  A spend consumes exactly one note. Over time a member accumulates several
  small notes (change and refunds). If no single note covers the desired cap,
  the member must use a smaller cap or withdraw and redeposit. Optional
  extension: a Join circuit (two notes in, one note out). Do not build it
  until the core flow works.

6.5 Tests

  - Valid proof verifies in snarkjs and in the Solidity verifier.
  - Each of these must fail: wrong root, v < amountOut, reused nullifier,
    tampered cmChange, tampered extDataHash, value overflow attempts.


================================================================================
7. JOINT TLS ("MPC-TLS") BETWEEN TWO MINTERS -- THE CORE NEW PART
================================================================================

7.1 Goal

  Two minters, leader L and follower F, behave as ONE TLS client toward
  openrouter.ai. L owns the TCP socket. F never talks to OpenRouter directly.
  L and F talk to each other over an authenticated encrypted channel
  (section 8.3). At no time may either party hold: the pre-master secret, the
  master secret, a full TLS traffic key or IV, the management key, or the
  secret part of the response.

7.2 Fixed TLS profile (DECISION, matches what TLSNotary supports)

  TLS 1.2 only. Key exchange ECDHE on secp256r1 (P-256). Cipher suite
  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 or
  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256. HTTP/1.1 (ALPN "http/1.1").
  Every request carries "Accept-Encoding: identity".
  VERIFY that openrouter.ai negotiates exactly this profile (section 12, V1).
  If it does not, stop and report: the fallback is a TLS 1.3 implementation,
  which is a much larger task.

7.3 Recommended implementation route

  Route A (preferred): build on the TLSNotary Rust code base ("tlsn") and its
  MPC library ("mpz"). It already contains: two-party P-256 key exchange with
  share conversion, the TLS 1.2 PRF in two-party computation, AES-GCM
  encryption/decryption and GHASH on shared keys, and oblivious transfer.
  Pin an exact release. VERIFY the internal APIs at that release; this
  document describes the protocol, not their current function names.

  What must change relative to TLSNotary (this is the real work):

    (a) SECRET-SHARED REQUEST INPUT. TLSNotary's prover knows the whole
        request. Here the Authorization header value is the XOR of a private
        input from L and a private input from F. Everything else in the
        request is public to both.
    (b) SECRET-SHARED RESPONSE OUTPUT. TLSNotary lets the prover learn the
        response (in some versions by revealing a key share at the end). That
        must never happen here. The response plaintext must come out as two
        XOR shares, with only chosen byte ranges opened.
    (c) SYMMETRIC PRIVACY. TLSNotary's security techniques are asymmetric:
        they protect the prover's data, and some of them reveal the other
        party's inputs at the end as part of an equality check. Any step that
        reveals a party's key share or inputs must be removed. For the PoC,
        run plain semi-honest two-party computation in both directions of
        trust (section 7.9).
    (d) No notarization, transcript commitments or selective-disclosure
        proofs are needed. Remove or bypass them.

  Route B (fallback): implement the secret-dependent steps with a general
  two-party computation framework (for example EMP-toolkit semi-honest
  garbled circuits, or MP-SPDZ), using standard Bristol-format circuits for
  SHA-256 and AES, and write the TLS 1.2 record and handshake logic around
  them. More code, fewer surprises from adapting someone else's protocol.

  Whichever route is chosen, sections 7.4-7.8 define the required behaviour.

7.4 Handshake

  H1  ClientHello: built by L, sent to F for inspection before sending.
      client_random is public.
  H2  ServerHello, Certificate, ServerKeyExchange, ServerHelloDone: L forwards
      the raw bytes to F. BOTH parties independently verify the certificate
      chain for the host name openrouter.ai and the server's signature over
      the key-exchange parameters. If either check fails, abort.
  H3  Client key share: L picks random scalar a, F picks random scalar b.
      They commit to a*G and b*G (hash commitments), then reveal, then set
      the client public key to a*G + b*G. The commit-then-reveal order
      prevents one party from choosing its point to cancel the other's.
  H4  Shared secret: server public point S. L computes Z_L = a*S, F computes
      Z_F = b*S. They run the EC-to-field share conversion (TLSNotary calls
      it ECtF; it is built from additive-to-multiplicative and
      multiplicative-to-additive share conversions over the P-256 field) to
      obtain s_L + s_F = x-coordinate of (Z_L + Z_F) mod p.
      Reject the degenerate case Z_L == +/- Z_F and restart.
      Appendix A.2-A.6 gives the formulas and a worked numeric example.
  H5  Key derivation in two-party computation: inputs s_L, s_F; the circuit
      adds them mod p to get the pre-master secret, then computes
        master_secret = PRF(pms, "master secret",
                            client_random || server_random)
        (or the extended-master-secret variant if negotiated)
        key_block     = PRF(master_secret, "key expansion",
                            server_random || client_random)
      and outputs XOR shares of: client_write_key (16 bytes),
      server_write_key (16), client_write_IV (4), server_write_IV (4).
      The master secret stays shared for step H6. (Appendix A.7.)
  H6  Client Finished: verify_data = PRF(master_secret, "client finished",
      hash of handshake messages) is computed jointly, then encrypted as a
      record (section 7.5) and sent after ChangeCipherSpec.
  H7  Server Finished: decrypt jointly, compute the expected verify_data
      jointly, compare inside the computation, output only pass/fail to both.
      Abort on fail.

7.5 Record encryption (client to server)

  Plaintext P is a byte string in which some positions are PUBLIC (known to
  both) and some are SHARED (each party holds an XOR share).

  E1  Nonce = client_write_IV (4 bytes, SHARED) || explicit nonce (8 bytes,
      public, equal to the record sequence number).
  E2  Keystream: a two-party computation takes the key shares, the IV shares
      and the public explicit nonce, evaluates AES-128 in counter mode for the
      needed number of blocks, and outputs XOR shares of the keystream.
  E3  Each party XORs its keystream share with its plaintext share. For
      public positions, L XORs the public byte in and F contributes only its
      keystream share. Both send their result; the XOR of the two is the
      ciphertext, which is public.
  E4  Authentication tag: computed jointly from the public ciphertext, the
      public additional data (sequence number, record type, version, length)
      and the shared key material. DECISION for the PoC: compute GHASH inside
      a boolean circuit (GF(2^128) multiplications on a shared hash key),
      which is simpler than share-conversion protocols and affordable for
      requests of a few hundred bytes. The tag is opened to both.
      (Appendix A.8 shows the share arithmetic for E2-E3.)
  E5  L sends the record. Each sequence number is used exactly once.
      Never re-encrypt different plaintext under the same nonce.

7.6 Record decryption (server to client)

  D1  L forwards the received record to F.
  D2  Verify the tag jointly FIRST (recompute it as in E4 and compare inside
      the computation; output pass/fail). Abort on fail. No plaintext share
      may be produced before this check passes.
  D3  Compute keystream shares for the server direction as in E2 (using
      server_write_key and server_write_IV shares and the record's explicit
      nonce).
  D4  Plaintext shares: L's share is its keystream share; F's share is
      ciphertext XOR its keystream share. XOR of the two is the plaintext.
      (Appendix A.9.)
  D5  OPEN (reveal) a byte range only when this specification says so, by
      having both parties exchange their shares for exactly those positions.

7.7 The three HTTP exchanges

  X1  CREATE (secret in request, secret in response)
      Request, with <M> being the SHARED bytes and everything else PUBLIC:

        POST /api/v1/keys HTTP/1.1\r\n
        Host: openrouter.ai\r\n
        Authorization: Bearer <M>\r\n
        Content-Type: application/json\r\n
        Accept-Encoding: identity\r\n
        Content-Length: <n>\r\n
        \r\n
        {"name":"<sessionIdHex>","limit":<capUSD>,"expires_at":"<ISO8601>"}

      Response handling: after D2-D4, OPEN only the first 12 bytes
      ("HTTP/1.1 2xx"). Require status 200 or 201. Do NOT open anything else.
      Each minter keeps its share of the entire response (all records,
      concatenated in order) for delivery to the member.

  X2  LIST (secret in request only), same connection
        GET /api/v1/keys HTTP/1.1  + the same headers with shared <M>
      The response contains key metadata but not plaintext keys (VERIFY, V3).
      OPEN the entire response. Find the entry whose "name" equals the session
      id; read its "hash", "limit" and "expires_at"; check limit and expiry
      match what was requested. This also provides the monitoring data in
      section 10.2.

  X3  USAGE (secret in request only), new connection after expiry
        GET /api/v1/keys/<hash> HTTP/1.1  + headers with shared <M>
      OPEN the entire response. Read the "usage" field (USD). Convert to
      micro-USD, rounding up. Both minters sign Usage(sessionId, usage).

  Notes:
  - Wait settleDelaySeconds after expiry before X3 so that usage has finished
    updating on OpenRouter's side (VERIFY the needed delay, V4).
  - Prefer expires_at over deleting keys: OpenRouter counts key writes against
    a daily limit and recommends expiry for short-lived keys (VERIFY, V4).
  - Several sessions may be minted over one connection (HTTP keep-alive) to
    amortize the handshake. Each exchange uses fresh sequence numbers.
  - Send close_notify (jointly encrypted) before closing.

7.8 Converting stored shares for use

  The management key M is stored as pair-wise XOR splits (section 9), so the
  two online minters already hold m_L and m_F with m_L XOR m_F = M. These are
  the SHARED bytes in X1-X3. No interaction is needed to prepare them.

7.9 Security level of the PoC (say this plainly in the README)

  The two-party computations may be semi-honest. This is consistent with
  assumptions A1, A2 and A9: the threat addressed is a stolen or compromised
  device holding one share at rest, not a minter who runs a modified program
  during a mint. A minter who deviates from the protocol could learn secrets.
  Upgrading to malicious security requires a symmetric maliciously-secure
  two-party protocol (for example authenticated garbling). TLSNotary's
  asymmetric techniques are not sufficient here because both parties hold
  secrets that must remain private forever. List this as future work.

7.10 Hygiene

  - Zeroize all shares, scalars, garbled-circuit material and OT randomness
    as soon as each is no longer needed (Rust: the zeroize crate).
  - Never write any share or opened secret to logs, panics or crash dumps.
  - The long-term shares m_L / m_F stay encrypted at rest and are decrypted
    only for the duration of a run.

7.11 Tests for this component

  - Each building block against known-answer vectors, by running the
    two-party protocol and, IN TEST CODE ONLY, XOR-ing the two outputs and
    comparing with a plain reference implementation: ECtF, PRF/key block,
    AES-CTR keystream, GCM tag.
  - Full handshake plus one echo request against a local TLS 1.2 server
    restricted to the profile in 7.2.
  - X1-X3 against the mock OpenRouter server (section 10.3), checking that the
    reconstructed (in test code) request equals the expected bytes and that
    only the allowed ranges were opened.
  - A test that scans both minters' logs and process output for the
    management key and the minted API key and fails if either appears.


================================================================================
8. MINTER PROGRAM
================================================================================

8.1 Form

  A command-line program (Rust), run by each minter on their own machine
  during agreed minting windows. Commands:

    minter init           generate signing key and X25519 key; print publics
    minter import-shares  load the encrypted share bundle from the dealer
    minter run            connect to peer, watch chain, mint and settle
    minter status         show pending sessions, last run, share fingerprint

8.2 Behaviour of "run"

  1. Decrypt local shares (passphrase or OS keychain).
  2. Connect to a peer minter. Leader = the online minter with the lowest
     index; follower = the next. Only the leader initiates work.
  3. Read contract events from the last processed block.
  4. For each session in REQUESTED within its mint deadline: run X1 and X2,
     build deliveries, co-sign the Mint attestation, submit attestMint.
     Before X1, run X2 once and skip creation if a key with this session's
     name already exists (then apply failure path F3).
  5. For each session in MINTED whose expiry plus settle delay has passed:
     run X3, co-sign Usage, submit settle.
  6. Run the monitoring check (section 10.2).
  7. Persist progress so a restart does not repeat completed steps.

8.3 Minter-to-minter channel

  Mutually authenticated and encrypted (for example Noise or TLS with pinned
  keys from "minter init"). Minters are usually behind home routers.
  DECISION: each minter exposes a Tor onion service and peers connect to it,
  which needs no hosted relay and no port forwarding. A direct TCP option is
  enough for local testing. Expect high latency over Tor: batch OT and
  garbled-circuit messages, and make timeouts generous.

8.4 Delivery format

  Each minter seals its response share with a libsodium sealed box
  (crypto_box_seal) to the session's dpk. Payload:
    version(1) || minterIndex(1) || sessionId(32) || shareBytes
  The two ciphertexts go into attestMint (or separate transactions).

8.5 Signatures

  EIP-712 typed data, domain bound to chain id and contract address:
    Mint(bytes32 sessionId, bytes32 keyHash, uint256 cap, uint64 expiresAt)
    Usage(bytes32 sessionId, uint256 usage)
  A minter signs only values it has itself observed in opened protocol output.


================================================================================
9. DEALER (KEY-SPLITTING) TOOL AND ROTATION
================================================================================

9.1 Split

  Command-line tool run by the treasurer, ideally on a machine that is
  offline at that moment.
  Input: the management key read from the terminal without echo (never from a
  command-line argument, never from a file); the three minters' X25519 public
  keys.
  Method (DECISION: pair-wise splits, the simplest 2-of-3 that plugs directly
  into XOR-based protocols): for each pair (i, j) of minters draw a fresh
  uniformly random pad r of the same length as M; give r to i and M XOR r to
  j, both labelled with the pair. Each minter therefore stores two pieces,
  one per possible partner.
  Output: one sealed-box bundle per minter. The tool then zeroizes M and all
  pads and exits. It prints nothing derived from M.
  Use the operating system's cryptographic random generator.

9.2 Rotation

  Treasurer creates a new management key in the dashboard, runs the split,
  minters import and run the joint test request, then the treasurer revokes
  the old key in the dashboard. Rotate on a schedule (for example monthly)
  and immediately if any minter device is lost or the monitor raises an alert.

9.3 Alternative (not required)

  Shamir 2-of-3 over GF(256), byte-wise. The two online minters each multiply
  their share by a public Lagrange coefficient locally to obtain XOR shares.
  Functionally equivalent for this purpose; pair-wise splits are simpler.


================================================================================
10. MEMBER CLIENT, MONITORING, MOCK SERVER
================================================================================

10.1 Member client

  Command-line program (TypeScript/Node is fine because snarkjs is native
  there). Commands:

    member init        create local encrypted wallet of note secrets
    member deposit     send a deposit from the member's own wallet
    member request     pick a note, build the proof, submit from the relay
                       wallet, wait for delivery, print or store the API key
    member notes       list spendable notes (deposit, change, refund)
    member withdraw    withdraw a note to an address

  Requirements:
  - All RPC traffic except "deposit" goes through a Tor SOCKS proxy. Refuse
    to run "request" if the proxy is unreachable unless an explicit
    --no-tor-i-understand flag is given.
  - Generate a new delivery keypair for every request, from fresh randomness,
    never derived from any wallet key.
  - To find a delivery, fetch ALL Delivery events for the contract in the
    relevant block range and filter locally. Do not query by session id.
  - After combining the two shares, parse the HTTP response (handle chunked
    transfer encoding), extract data.key, and check it by calling
    GET https://openrouter.ai/api/v1/key with that key over Tor. Report the
    limit and expiry to the user.
  - Track refund notes: after Settled or cancel events for the member's own
    sessions, record (s_r, value, leafIndex) as spendable.
  - Relay-wallet nonce collisions: fetch the pending nonce, retry on
    failure with backoff.
  - Store note secrets encrypted at rest. Losing them loses the money.
  - Optional convenience: a local OpenAI-compatible proxy that forwards to
    OpenRouter over Tor using the current key.

10.2 Monitoring

  During every minter run, compare the opened LIST response with on-chain
  sessions. Raise a loud alert if any key exists whose name is not a known
  session id, or whose limit exceeds the session's cap. Such a key means the
  management key was used outside the protocol. The response is to rotate
  (section 9.2).

10.3 Mock OpenRouter server (build this early)

  A local HTTPS server restricted to the TLS profile in 7.2 that implements
  POST /api/v1/keys, GET /api/v1/keys, GET /api/v1/keys/{hash} and
  GET /api/v1/key with the same JSON shapes as the real service, checks a
  configured management key, and lets tests set a key's usage. All
  development and automated tests run against the mock. The real service is
  used only in the final milestone with a throwaway account holding minimal
  credit.


================================================================================
11. BUILD ORDER AND ACCEPTANCE TESTS
================================================================================

  M0  VERIFICATION SPIKES (section 12). Produce a short written report.
      Stop here if V1 fails.

  M1  FUNCTIONAL SKELETON WITH NO MPC.
      Contract, circuit, member client, mock OpenRouter, and a "plain minter"
      that holds the management key in the clear (test-only binary, clearly
      named, never shipped as the real minter).
      Accept: on Anvil, a member deposits, requests, receives a working mock
      key, the session settles, the treasurer is paid, the refund note is
      spendable in a second request. All failure paths F1-F3 are exercised.

  M2  TWO-PARTY BUILDING BLOCKS.
      ECtF, PRF and key block, AES-CTR keystream on shared key and IV, GCM tag
      on shared key, with shared/public inputs and shared outputs.
      Accept: known-answer tests in 7.11 pass.

  M3  JOINT TLS HANDSHAKE AND RECORDS.
      Accept: two processes complete a TLS 1.2 handshake with a local server
      and exchange one request and response; the server sees a normal
      connection; neither process ever holds a full key (assert by design
      review plus the log-scan test).

  M4  SECRET-SHARED REQUEST, SHARED RESPONSE, SELECTIVE OPENING.
      Accept: X1-X3 work against the mock with the management key supplied
      only as two shares; only the specified byte ranges are opened; the
      member client reconstructs the key from two deliveries.

  M5  INTEGRATION.
      Replace the plain minter with the real two-minter program, add the
      dealer tool, EIP-712 attestations, monitoring, restart recovery.
      Accept: the M1 scenario passes with two minter processes on separate
      machines or containers, connected over the minter channel.

  M6  LIVE DEMONSTRATION.
      Testnet deployment, real OpenRouter account created for the test, Tor
      for the member client and the minter channel.
      Accept: one real key is minted, used for one small request, settled.
      Record timings for handshake, mint and settle.

  M7  WRITE-UP.
      README with: what it is, the assumptions in section 3 verbatim, the
      limitations in 1.2 and 7.9, how to run each role, measured costs.

  At every milestone: unit tests, integration tests, and no secrets in logs.


================================================================================
12. THINGS YOU MUST VERIFY YOURSELF BEFORE RELYING ON THEM
================================================================================

  V1  TLS profile. Confirm openrouter.ai accepts TLS 1.2 with a P-256 ECDHE
      key exchange and an AES-128-GCM-SHA256 suite, over HTTP/1.1, for
      example:

      
        openssl s_client -connect openrouter.ai:443 -tls1_2 \
          -curves prime256v1 -cipher 'ECDHE+AESGCM' -alpn http/1.1
      Record the negotiated suite and whether extended master secret is used.
      If TLS 1.2 is refused, STOP and report.

  V2  TLSNotary code base. Current release, licence, which crates provide key
      exchange, PRF, AES-GCM and share conversion, and how inputs are marked
      private/public in its MPC layer. Identify every place where a party's
      key share or input is revealed and confirm it can be removed.

  V3  OpenRouter key-management API, from the official documentation and from
      real calls on a test account:
        https://openrouter.ai/docs/guides/overview/auth/management-api-keys
        https://openrouter.ai/docs/api/api-reference/api-keys/create-keys
      Confirm: request fields (name, limit in USD, expires_at in ISO 8601);
      that the create response returns the plaintext "key" and a "hash"
      identifier; that the plaintext key is returned only at creation and is
      absent from list and get responses; list pagination; the exact JSON
      layout; the status code on success; whether responses are chunked.

  V4  OpenRouter limits and timing:
        https://openrouter.ai/docs/use-cases/limits
      Confirm the daily limit on key writes, the guidance to prefer
      expires_at over deletion, how quickly "usage" settles after the last
      request, and the smallest usable limit and expiry.

  V5  Management key format and length (fixed length is required for the
      shared region of the request), and that a management key cannot make
      completion requests or buy credits.

  V6  Whether OpenRouter's API accepts requests arriving from Tor exit nodes
      for (a) ordinary completion requests by members and (b) nothing else:
      minters connect to OpenRouter directly, not through Tor, unless tested.

  V7  OpenRouter's current terms of service regarding shared accounts and
      providing access to other people (assumption A14). Report what they say.
      Do not offer a legal opinion.

  V8  Poseidon parameter compatibility between circomlib and the Solidity
      contract; gas cost of tree insertion at the chosen depth.

  V9  Size of the create response, to decide whether deliveries fit in
      transaction calldata on the chosen chain at acceptable cost.


================================================================================
13. RULES YOU MUST NOT BREAK
================================================================================

  R1  The real minter program must never hold the whole management key, a
      whole TLS traffic key, or the minted API key in memory, on disk or in
      logs. Reconstruction is allowed ONLY inside test code that compares
      against reference values, and that code must not be reachable from the
      shipped binaries.
  R2  Never open response bytes beyond what section 7.7 allows.
  R3  Verify the server certificate and the record authentication tags as
      specified. Do not add a flag that disables them in the real minter.
  R4  Do not reuse a TLS nonce. Do not resend a modified record under the same
      sequence number.
  R5  Do not describe the result as secure against malicious minters, as
      production-ready, or as hiding prompts from OpenRouter.
  R6  The trusted setup used here is for testing. Say so wherever keys are
      generated or loaded.
  R7  If a VERIFY item fails or a required change to a library turns out to be
      infeasible, stop and report with specifics. Do not substitute a design
      that silently drops a guarantee from section 1.1.
  R8  Use only test accounts, test tokens and minimal real credit. Never
      commit keys, shares or secrets to the repository.
  R9  Keep a DEVIATIONS.md file listing every place the implementation
      differs from this document and why.


================================================================================
14. FUTURE WORK (do not build now; mention in the write-up)
================================================================================

  - Malicious-secure two-party computation for the joint TLS steps.
  - Thresholds above 2 and many-party joint TLS.
  - TLS 1.3 support.
  - Holding shares inside trusted execution environments.
  - Encrypting the response to the member inside the computation, so minters
    never hold even shares of it.
  - A federation of groups sharing one contract, with a combined membership
    tree, cross-group serving, a notary from a third group for usage figures,
    stakes, and abuse controls.
  - A Join circuit for merging notes; hiding caps and usage amounts.
  - A properly run multi-party trusted setup, or a proof system without one.
  - Proactive refresh of management-key shares between rotations.


================================================================================
15. GLOSSARY OF SYMBOLS
================================================================================

  M            the OpenRouter management key (an admin credential)
  m_L, m_F     the two online minters' XOR shares of M
  P            the newly minted API key (inside the create response)
  G            the public base point of the P-256 curve
  a, b         the minters' private scalars for one handshake
  S            the server's ephemeral public point
  Z_L, Z_F     a*S and b*S; their curve sum is the shared secret point
  s_L, s_F     additive shares (mod p) of that point's x-coordinate
  s, k, cm, nf note secret, its hash, note commitment, nullifier
  C, U         session cap and reported usage, in micro-USD
  k_r          hash of the refund-note secret supplied with a request
  dpk, dsk     the member's one-time delivery public and private key
  OPEN         both minters exchange their shares for specified bytes
  SHARED       held only as two XOR shares, one per minter
  PUBLIC       known to both minters

================================================================================
APPENDIX A. THE MATHEMATICS, WITH A WORKED TOY EXAMPLE
================================================================================

Purpose. This appendix states the mathematics behind sections 7 and 9 and
carries one small numeric example through every step, so you can see what each
sub-protocol is supposed to compute before reading production code.

Authority. TLSNotary's documentation and code are the authority for the real
protocol wherever they cover the same ground (key exchange, share conversion,
PRF, AES-GCM). Read them alongside this appendix:
    https://docs.tlsnotary.org/print.html
    https://arxiv.org/abs/2409.17670
    https://github.com/tlsnotary/tlsn
This appendix is a simplified reconstruction. Where it and TLSNotary differ in
detail (ordering of conversions, how the PRF is partitioned, how the tag is
computed, protections against cheating), follow TLSNotary. Where this
specification deliberately departs from TLSNotary (section 7.3, items a-d),
follow this specification.

The toy numbers are tiny and insecure. They were checked by computer. Use them
to understand the steps and, if you build toy-field versions of the
sub-protocols first, as unit-test vectors.

Naming: A and B below are the two minters (L and F in section 7).

--------------------------------------------------------------------------------
A.1 Three different ways of "combining two pieces"
--------------------------------------------------------------------------------

Each stage of the protocol combines shares with a different operation. Most
confusion comes from mixing them up.

  Stage                      Objects            Combining operation
  -------------------------  -----------------  ----------------------------
  Handshake secret           curve points       elliptic-curve point addition
  Pre-master secret          numbers mod p      ordinary addition mod p
  Keys, keystream, M, reply  bit strings        XOR

The share-conversion steps exist to move from one row to the next without
anyone holding the combined value.

--------------------------------------------------------------------------------
A.2 The curve and point addition
--------------------------------------------------------------------------------

Curve family:  y^2 = x^3 + a*x + b  (mod p).  P-256 is one such curve.
For two DIFFERENT points P1 = (x1, y1), P2 = (x2, y2) with x1 != x2:

    lambda = (y2 - y1) / (x2 - x1)        (division = multiply by inverse mod p)
    x3     = lambda^2 - x1 - x2
    y3     = lambda * (x1 - x3) - y1

The curve constants a and b do not appear in this formula (they appear only in
point doubling). TLS uses only x3, so y3 is never needed.

Toy curve used throughout:  y^2 = x^3 + x + 1 (mod 23),  base point G = (3, 10),
which has order 28. Multiples of G that appear below:

    1G=(3,10)   3G=(19,5)   8G=(13,16)   17G=(18,3)   19G=(0,22)
    23G=(9,7)   24G=(17,20)

Check of the formula: (3,10) + (9,7):
    lambda = (7-10)/(9-3) = -3 * 6^-1 = -3 * 4 = -12 = 11 (mod 23)
    x3 = 121 - 3 - 9 = 109 = 17 ;  y3 = 11*(3-17) - 10 = -164 = 20
    result (17, 20) = 24G.

--------------------------------------------------------------------------------
A.3 Joint Diffie-Hellman handshake
--------------------------------------------------------------------------------

Normal TLS: client picks c, sends c*G; server picks s, sends S = s*G; both
compute c*s*G.

Joint version: A picks a, B picks b. They publish a*G and b*G (commit first,
then reveal), and send the POINT SUM a*G + b*G = (a+b)*G as the client key.
The number a+b is never computed by anyone.
After receiving S:   Z_A = a*S   (A, locally)      Z_B = b*S   (B, locally)
and  Z_A + Z_B = (a+b)*S = Z, the same point the server computes as
s*((a+b)*G).

Toy:  s = 3, so S = 3G = (19,5).   a = 19, b = 17.
    a*G = 19G = (0,22)      b*G = 17G = (18,3)
    client key = (0,22) + (18,3) = (13,16) = 8G        (36 = 8 mod 28)
    Z_A = 19*S = 57G = 1G  = (3,10)
    Z_B = 17*S = 51G = 23G = (9,7)
    Z   = (3,10) + (9,7) = (17,20) = 24G
    server: 3 * 8G = 24G = (17,20)                      agrees.
Shared secret (pre-master secret) = x-coordinate of Z = 17.

--------------------------------------------------------------------------------
A.4 Tool: M2A, multiplicative-to-additive share conversion
--------------------------------------------------------------------------------

A holds u, B holds v. Output: c_A to A and c_B to B with c_A + c_B = u*v
(mod p). Neither learns the other's input.

Construction from oblivious transfer (OT). In one OT, the sender offers two
messages, the receiver obtains exactly one of its choice, the sender does not
learn which, and the receiver learns nothing about the other.
For each bit i of v:
    A picks random r_i and offers   m0 = r_i   and   m1 = r_i + u * 2^i.
    B takes m0 if bit i of v is 0, m1 if it is 1.
B sums what it received:  c_B = sum(r_i) + u*v.     A sets c_A = -sum(r_i).

Toy (mod 23):  u = 5 (A),  v = 9 = binary 01001 (B),  randoms 4,10,7,15,2.

    bit i   r_i   m0   m1 = r_i + 5*2^i   B's bit   B receives
      0      4     4         9               1          9
      1     10    10        20               0         10
      2      7     7         4               0          7
      3     15    15         9               1          9
      4      2     2        13               0          2

    c_B = 9+10+7+9+2 = 37 = 14        c_A = -(4+10+7+15+2) = -38 = 8
    check: 8 + 14 = 22 = 5*9 = 45 (mod 23).

In a 256-bit field this is 256 OTs per conversion; OT extension makes that
cheap. Real implementations use a batched, hardened variant.

--------------------------------------------------------------------------------
A.5 Tool: A2M, additive-to-multiplicative share conversion
--------------------------------------------------------------------------------

A holds u_A, B holds u_B, with u = u_A + u_B. Output: d_A to A and d_B to B
with d_A * d_B = u.

    A picks a random nonzero r and keeps d_A = r^-1.
    B must end up with d_B = u*r = u_A*r + u_B*r.
    A computes u_A*r alone.
    The cross term u_B*r is shared with M2A (A inputs r, B inputs u_B):
        c_A + c_B = u_B*r.
    A sends (u_A*r + c_A) to B.  B adds c_B and obtains d_B.
d_B looks uniformly random to B because r is random.

Toy: u = 6 with u_A = 20, u_B = 9 (20+9 = 29 = 6).  A picks r = 5.
    d_A = 5^-1 = 14.
    u_A*r = 100 = 8.   Cross term 9*5 by M2A (the table in A.4): c_A=8, c_B=14.
    A sends 8 + 8 = 16.   B: 16 + 14 = 30 = 7 = d_B.
    check: 14 * 7 = 98 = 6.

--------------------------------------------------------------------------------
A.6 From two points to two number-shares (TLSNotary: "ECtF")
--------------------------------------------------------------------------------

Input:  A holds Z_A = (x_A, y_A), B holds Z_B = (x_B, y_B).
Output: s_A + s_B = x-coordinate of Z_A + Z_B (mod p).

Idea: subtraction is easy on additive shares; division and squaring are easy
on multiplicative shares. Convert back and forth.

    1. Differences, already additively shared with no interaction:
         dx = x_B - x_A :  A holds -x_A,  B holds x_B
         dy = y_B - y_A :  A holds -y_A,  B holds y_B
    2. A2M twice:  dx = d_A * d_B   and   dy = n_A * n_B.
    3. Locally:    l_A = n_A / d_A,   l_B = n_B / d_B.    (l_A * l_B = lambda)
    4. Locally:    square each.                    (l_A^2 * l_B^2 = lambda^2)
    5. M2A:        t_A + t_B = l_A^2 * l_B^2 = lambda^2.
    6. Locally:    s_A = t_A - x_A,   s_B = t_B - x_B.

Toy, continuing from A.3 with Z_A = (3,10), Z_B = (9,7):

    Quantity                 A's piece      B's piece    Combined
    -----------------------  -------------  -----------  -------------------
    dx (additive)            -3 = 20        9            29 = 6
    dy (additive)            -10 = 13       7            20
    dx (multiplicative)      14             7            98 = 6      (r = 5)
    dy (multiplicative)      8              14           112 = 20    (r = 3)
    l  = n/d                 8/14 = 17      14/7 = 2     34 = 11 = lambda
    l^2                      13             4            52 = 6 = lambda^2
    lambda^2 (additive)      21             8            29 = 6
    s  (final)               21-3 = 18      8-9 = 22     40 = 17

    17 is the x-coordinate of Z from A.3. Neither side ever held 17.
    (In step 5 any pair summing to 6 is a valid M2A output; 21 and 8 are one.)

Edge case: if x_A = x_B the formula does not apply. Abort and restart the
handshake with fresh scalars.

--------------------------------------------------------------------------------
A.7 From number-shares to key shares (garbled circuit)
--------------------------------------------------------------------------------

TLS does not use the pre-master secret as a key. It derives keys with a
SHA-256-based function (the TLS 1.2 PRF):

    master_secret = PRF(pms, "master secret", client_random || server_random)
    key_block     = PRF(master_secret, "key expansion",
                        server_random || client_random)
    key_block is cut into: client_write_key, server_write_key,
                           client_write_IV, server_write_IV.

Hashing is bit manipulation, which share arithmetic handles badly, so this
stage uses a garbled circuit over bits:

    - Public function: add the two inputs mod p; run the PRF; XOR each output
      piece with a mask.
    - Garbler (say A) replaces every wire value 0/1 with two random labels and
      encrypts each gate's truth table so that one label per input wire
      unlocks exactly one output label.
    - A sends the garbled circuit and the labels for its own inputs
      (s_A and a random mask R).
    - Evaluator (B) obtains the labels for its input s_B by OT, evaluates gate
      by gate seeing only labels, and decodes only the final output.
    - The output B decodes is K XOR R.

    Result:  K_A = R (A chose it),  K_B = K XOR R,  K_A XOR K_B = K.

Toy: use the stand-in "hash" K = (7*x + 3) mod 32 written in 5 bits.
    x = 18 + 22 = 17 (mod 23);  K = 122 mod 32 = 26 = 11010.
    A's mask R = 01101.   B decodes 11010 XOR 01101 = 10111.
    K_A = 01101,  K_B = 10111,  K_A XOR K_B = 11010.

The Finished messages are computed the same way from the shared master
secret. Production systems split the PRF so that only the parts that need the
secret run inside the circuit; see TLSNotary.

--------------------------------------------------------------------------------
A.8 Encrypting a request that contains a secret-shared value
--------------------------------------------------------------------------------

AES-GCM encrypts as  ciphertext = plaintext XOR keystream, where
keystream = AES(key, nonce || counter).  AES is not linear, so key shares
cannot be used separately:  AES(K_A) XOR AES(K_B) != AES(K_A XOR K_B).
But the final XOR is linear, so:

    1. A garbled circuit takes K_A, K_B (and the IV shares) and outputs
       keystream shares S_A, S_B with S_A XOR S_B = S.   (Masking as in A.7.)
    2. Each party XORs its keystream share with its share of the plaintext:
           C_A = M_A XOR S_A        C_B = M_B XOR S_B
    3. C = C_A XOR C_B = (M_A XOR M_B) XOR (S_A XOR S_B) = M XOR S.
       C is the correct ciphertext and is safe to reveal.

Toy:  M = 1100 split as M_A = 1010, M_B = 0110.
      S = 0101 split as S_A = 0011, S_B = 0110.
      C_A = 1010 XOR 0011 = 1001     C_B = 0110 XOR 0110 = 0000
      C   = 1001                     check: 1100 XOR 0101 = 1001.

For public plaintext bytes, one party XORs the public byte into its keystream
share and the other contributes its keystream share alone.

--------------------------------------------------------------------------------
A.9 Decrypting a reply into shares
--------------------------------------------------------------------------------

Reply ciphertext  C' = P XOR S'   (S' = keystream for the server direction).
After the authentication tag has been verified jointly:

    1. Obtain keystream shares S'_A, S'_B as in A.8 step 1.
    2. P_A = S'_A                 P_B = C' XOR S'_B
    3. P_A XOR P_B = C' XOR S' = P.

Toy:  P = 1011,  S' = 0110,  so C' = 1101.   S'_A = 0101,  S'_B = 0011.
      P_A = 0101     P_B = 1101 XOR 0011 = 1110     check: 0101 XOR 1110 = 1011.

To OPEN a byte range, the parties exchange P_A and P_B for those positions
only. All other positions stay shared and go to the member as two sealed
deliveries.

--------------------------------------------------------------------------------
A.10 Splitting the management key
--------------------------------------------------------------------------------

Two-way XOR split:  pick M_1 uniformly at random, set M_2 = M XOR M_1.

Pair-wise 2-of-3 (the scheme in section 9): one independent XOR split per
pair of minters. Toy with M = 1100:

    pair (1,2):  minter 1 holds 1010,  minter 2 holds 0110
    pair (1,3):  minter 1 holds 0111,  minter 3 holds 1011
    pair (2,3):  minter 2 holds 0001,  minter 3 holds 1101

Whichever two minters are online use the split made for their pair.

Shamir 2-of-3 alternative, and why nobody needs to "reconstruct":
the secret is f(0) for a random line f; minter i holds f(i). Reconstruction
is a weighted sum with PUBLIC weights (Lagrange coefficients) that depend
only on which minters are present, so each minter multiplies its own share by
its weight locally and the results are additive shares of the secret.

    Toy mod 11:  secret 7,  f(x) = 7 + 3x,  shares f(1)=10, f(2)=2, f(3)=5.

    online   weights          local products      sum
    1 and 2  2  and 10        9  and 9            18 = 7
    1 and 3  7  and 5         4  and 3            7
    2 and 3  3  and 9         6  and 1            7

    For minters i and j:  weight_i = j / (j - i),  weight_j = i / (i - j).

For use in A.8 the shares must combine by XOR, so a real Shamir variant would
work byte-wise in GF(2^8), where addition is XOR.

--------------------------------------------------------------------------------
A.11 What this appendix leaves out (read TLSNotary for these)
--------------------------------------------------------------------------------

  - Protection against a party that deviates from the protocol.
  - OT extension and the hardened share-conversion protocols.
  - The exact TLS 1.2 PRF expansion, extended master secret, and how much of
    it is evaluated inside the circuit.
  - AES-GCM details: the 4-byte IV is itself shared; the authentication tag
    (GHASH over GF(2^128) with a shared hash key).
  - Record framing, sequence numbers, alerts.

--------------------------------------------------------------------------------
A.12 Suggested way to use the toy example
--------------------------------------------------------------------------------

Before touching production-size parameters, implement A.2-A.6 over the toy
field (two in-process parties, simulated OT) and assert the numbers in the
tables above. Then replace the field with P-256 and compare the reconstructed
result, in test code only, against an ordinary P-256 ECDH computation.

================================================================================
END OF SPECIFICATION
================================================================================