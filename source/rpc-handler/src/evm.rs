//! Local execution with revm: `eth_call`, `eth_estimateGas`, `eth_createAccessList`.
//!
//! State comes from three tiers:
//! 1. a per-request `CacheDB` (all binary-search iterations reuse it),
//! 2. the layered verified state, read through one snapshot at the served
//!    head: diff layers in memory, then the SQLite disk layer (no network),
//! 3. on a miss only, Merkle-proof lookups through the proof pool, verified
//!    against the head's state root and recorded at that block.
//!
//! Misses are found before they are fetched: speculative passes execute the
//! request with unknown accounts treated as empty and unknown slots as zero,
//! recording what was missing. Each pass's misses are fetched together (in
//! parallel), and passes repeat until one finds nothing missing. The answer
//! always comes from a final pass over proven values only, so speculation
//! never changes a result; it only decides what to fetch.
//!
//! Anything this cannot answer exactly (no synced head, a historical block,
//! state overrides, blob or EIP-7702 fields, or a failed lookup) returns
//! `None` so the caller forwards the request as before.
use crate::{
    bal::{Ancestors, LagClass, StateView, proven_facts},
    layers::{Account, account_key, slot_key},
    proof_rpc::{Session, StateBlock},
};
use alloy_consensus::Header;
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use reth_chainspec::{ChainSpec, EthChainSpec, EthereumHardfork, Hardforks};
use revm::{
    Context, InspectEvm, Inspector, MainBuilder, MainContext,
    bytecode::Bytecode,
    context::{BlockEnv, CfgEnv, TxEnv},
    context_interface::{
        block::BlobExcessGasAndPrice,
        result::{EVMError, ExecutionResult, InvalidTransaction, Output},
    },
    database::CacheDB,
    database_interface::{DBErrorMarker, DatabaseRef},
    interpreter::{
        Interpreter,
        interpreter_types::{InputsTr, Jumps},
    },
    primitives::hardfork::SpecId,
    state::AccountInfo,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// EIP-7825 per-transaction gas cap (Osaka and later).
const TX_GAS_LIMIT_CAP: u64 = 1 << 24;
const ACCESS_LIST_ROUNDS: usize = 10;
/// Gas a call with value hands its recipient (Geth's params.CallStipend).
const CALL_STIPEND: u64 = 2_300;
/// The estimate search stops within this ratio (Geth's estimateGasErrorRatio).
const ESTIMATE_ERROR_RATIO: f64 = 0.015;
/// Speculative passes before the remaining misses are fetched one by one
/// (each nested call level or storage-dependent branch can need one).
const MAX_PASSES: usize = 16;
/// Keys fetched speculatively for one request; past this, misses are fetched
/// only when the exact pass needs them.
const MAX_SPECULATIVE_KEYS: usize = 256;

/// Result of a locally executed request.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok(Value),
    /// Execution reverted: JSON-RPC error 3 with the revert data.
    Revert { message: String, data: Bytes },
    /// The request is invalid for this state (e.g. insufficient funds).
    Error { code: i64, message: String },
}

#[derive(Debug)]
pub struct DbError(String);

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DbError {}
impl DBErrorMarker for DbError {}

#[derive(Default)]
pub struct Counters {
    calls: AtomicU64,
    estimates: AtomicU64,
    access_lists: AtomicU64,
    reverts: AtomicU64,
    fallbacks: AtomicU64,
    /// Requests forwarded because the disk layer moved past their block
    /// mid-request (instead of mixing two blocks).
    expired_snapshots: AtomicU64,
    local_hits: AtomicU64,
    /// Keys looked up (accounts and slots), however they were found missing.
    proof_misses: AtomicU64,
    /// Speculative passes that found misses, and the keys they fetched.
    speculative_passes: AtomicU64,
    speculative_keys: AtomicU64,
    /// Keys the exact pass still had to fetch one at a time.
    late_misses: AtomicU64,
    /// Requests that needed at least one lookup, and their total time.
    cold_requests: AtomicU64,
    cold_ms: AtomicU64,
    over_budget: AtomicU64,
    /// Wall time of local executions, and the parts spent waiting on state.
    wall_ms: AtomicU64,
    proof_wait_ms: AtomicU64,
    local_ms: AtomicU64,
    call_ms: AtomicU64,
    estimate_ms: AtomicU64,
    access_list_ms: AtomicU64,
    /// Recent wall times of locally answered requests, by method.
    latency: Mutex<BTreeMap<&'static str, std::collections::VecDeque<u64>>>,
    /// Dependency waves (rounds of state acquisition) per cold request.
    waves: Mutex<std::collections::VecDeque<u64>>,
}

const LATENCY_SAMPLES: usize = 1024;

fn push_sample(samples: &mut std::collections::VecDeque<u64>, value: u64) {
    samples.push_back(value);
    if samples.len() > LATENCY_SAMPLES {
        samples.pop_front();
    }
}

fn add_ms(counter: &AtomicU64, since: std::time::Instant) {
    counter.fetch_add(since.elapsed().as_millis() as u64, Ordering::Relaxed);
}

/// Adds the time since its start to a counter when dropped (also on errors).
struct Waited<'a>(&'a AtomicU64, std::time::Instant);

impl Drop for Waited<'_> {
    fn drop(&mut self) {
        add_ms(self.0, self.1);
    }
}

/// A key a speculative pass needed but the local state did not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Missing {
    Account(Address),
    Slot(Address, U256),
}

/// Values proven during this request. They are recorded in the layered
/// state too, but kept here so they cannot go missing again mid-request
/// (for example when the block leaves the layered state).
#[derive(Default)]
struct Fetched {
    accounts: HashMap<Address, (Account, Bytes)>,
    slots: HashMap<(Address, U256), U256>,
}

/// The verified state behind revm: tiers 2 and 3.
struct TieredDb {
    view: Arc<StateView>,
    /// The published head and its snapshot, fixed for the whole request.
    published: Arc<crate::bal::Published>,
    /// False for an older retained block named by the request: healing
    /// replays access lists up to the served block only, so it is skipped.
    served: bool,
    ancestors: Arc<dyn Ancestors>,
    block: StateBlock,
    session: Session,
    counters: Arc<Counters>,
    handle: tokio::runtime::Handle,
    /// Cold lookups, including their retries, end here.
    deadline: std::time::Instant,
    /// Set when this request ran out of time (rather than failing a lookup).
    over_budget: Arc<AtomicBool>,
    fetched: Mutex<Fetched>,
    /// Speculative pass: misses are recorded and answered as empty.
    speculative: AtomicBool,
    missing: Mutex<BTreeSet<Missing>>,
    /// Accounts whose code is not requested together with their proof
    /// (the sender and the fee recipient are rarely contracts).
    plain: BTreeSet<Address>,
    /// Keys fetched by this request.
    looked_up: Arc<AtomicU64>,
    /// Rounds of acquisition this request waited on.
    waves: Arc<AtomicU64>,
}

impl TieredDb {
    fn wait<T>(&self, future: impl std::future::Future<Output = anyhow::Result<T>>) -> Result<T, DbError> {
        self.handle.block_on(future).map_err(|error| {
            if error.downcast_ref::<crate::layers::SnapshotExpired>().is_some() {
                self.counters.expired_snapshots.fetch_add(1, Ordering::Relaxed);
            }
            let message = format!("{error:#}");
            if message.contains(crate::proof_rpc::BUDGET_EXHAUSTED) {
                self.over_budget.store(true, Ordering::Relaxed);
            }
            DbError(message)
        })
    }

    fn check_budget(&self) -> anyhow::Result<()> {
        if std::time::Instant::now() >= self.deadline {
            anyhow::bail!("{}", crate::proof_rpc::BUDGET_EXHAUSTED);
        }
        Ok(())
    }

    fn speculating(&self) -> bool {
        self.speculative.load(Ordering::Relaxed)
    }

    /// The account and its code from this request's proofs or the layered
    /// state; `None` when not known locally. An expired snapshot (the disk
    /// layer moved past the block) is an error, so the request is forwarded
    /// rather than mixing blocks.
    async fn local_account(&self, address: Address) -> anyhow::Result<Option<(Account, Bytes)>> {
        if let Some(found) = self.fetched.lock().unwrap().accounts.get(&address).cloned() {
            return Ok(Some(found));
        }
        let started = std::time::Instant::now();
        let known = match self.published.snapshot.account(account_key(address)).await? {
            Some(account) => self
                .published
                .snapshot
                .code(account.code_hash)
                .await?
                .map(|code| (account, code)),
            None => None,
        };
        add_ms(&self.counters.local_ms, started);
        Ok(known)
    }

    async fn local_slot(&self, address: Address, slot: U256) -> anyhow::Result<Option<U256>> {
        if let Some(value) = self.fetched.lock().unwrap().slots.get(&(address, slot)) {
            return Ok(Some(*value));
        }
        let started = std::time::Instant::now();
        let known = self.published.snapshot.storage(account_key(address), slot_key(slot)).await?;
        add_ms(&self.counters.local_ms, started);
        Ok(known)
    }

    async fn basic(&self, address: Address) -> anyhow::Result<Option<AccountInfo>> {
        if let Some((account, code)) = self.local_account(address).await? {
            self.counters.local_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(info(&account, code));
        }
        if self.speculating() {
            self.missing.lock().unwrap().insert(Missing::Account(address));
            return Ok(None);
        }
        self.counters.late_misses.fetch_add(1, Ordering::Relaxed);
        self.waves.fetch_add(1, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let fetched = self.fetch_account(address, false).await;
        add_ms(&self.counters.proof_wait_ms, started);
        let (account, code) = fetched?;
        Ok(info(&account, code))
    }

    async fn storage(&self, address: Address, slot: U256) -> anyhow::Result<U256> {
        if let Some(value) = self.local_slot(address, slot).await? {
            self.counters.local_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(value);
        }
        if self.speculating() {
            self.missing.lock().unwrap().insert(Missing::Slot(address, slot));
            return Ok(U256::ZERO);
        }
        self.counters.late_misses.fetch_add(1, Ordering::Relaxed);
        self.waves.fetch_add(1, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let fetched = self.fetch_slot(address, slot).await;
        add_ms(&self.counters.proof_wait_ms, started);
        fetched
    }

    /// One proven account with its code, recorded at the block. `together`
    /// requests the code at the same time as the proof (one round trip).
    async fn fetch_account(&self, address: Address, together: bool) -> anyhow::Result<(Account, Bytes)> {
        self.check_budget()?;
        let result = async {
            if together && !self.plain.contains(&address) {
                return self.session.account_with_code(address, &self.block).await;
            }
            let proven = self.session.account(address, &self.block).await?;
            let code = match self.published.snapshot.code(proven.code_hash).await? {
                Some(code) => code,
                None => self.session.code(address, proven.code_hash, &self.block).await?,
            };
            anyhow::Ok((proven, code))
        }
        .await;
        let (proven, code) = match result {
            Ok(value) => value,
            Err(error) => {
                if self.view.proofs.snap().is_none() || !self.served { return Err(error); }
                self.view.heal(&self.published, address, None, self.deadline).await?;
                if let Some(value) = self.local_account(address).await? { return Ok(value); }
                return Err(error);
            }
        };
        self.note_lookup();
        self.view
            .learn(self.block.hash, proven_facts(address, &proven, Some(&code), &self.block))
            .await;
        let account = Account {
            balance: proven.balance,
            nonce: proven.nonce,
            code_hash: proven.code_hash,
        };
        self.fetched.lock().unwrap().accounts.insert(address, (account, code.clone()));
        Ok((account, code))
    }

    async fn fetch_slot(&self, address: Address, slot: U256) -> anyhow::Result<U256> {
        self.check_budget()?;
        // Contracts missed repeatedly are acquired whole in the background.
        self.view.note_storage_miss(address);
        let (proven, value) = match self.session.storage(address, slot, &self.block).await {
            Ok(value) => value,
            Err(error) => {
                if self.view.proofs.snap().is_none() || !self.served { return Err(error); }
                self.view.heal(&self.published, address, Some(slot), self.deadline).await?;
                if let Some(value) = self.local_slot(address, slot).await? { return Ok(value); }
                return Err(error);
            }
        };
        self.note_lookup();
        let mut facts = proven_facts(address, &proven, None, &self.block);
        facts
            .storage
            .entry(account_key(address))
            .or_default()
            .insert(slot_key(slot), value);
        self.view.learn(self.block.hash, facts).await;
        self.fetched.lock().unwrap().slots.insert((address, slot), value);
        Ok(value)
    }

    fn note_lookup(&self) {
        self.counters.proof_misses.fetch_add(1, Ordering::Relaxed);
        self.looked_up.fetch_add(1, Ordering::Relaxed);
    }

    /// The keys of `keys` the local state does not know.
    async fn unknown(&self, keys: impl IntoIterator<Item = Missing>) -> anyhow::Result<Vec<Missing>> {
        let mut unknown = Vec::new();
        for key in keys {
            let known = match key {
                Missing::Account(address) => self.local_account(address).await?.is_some(),
                Missing::Slot(address, slot) => self.local_slot(address, slot).await?.is_some(),
            };
            if !known {
                unknown.push(key);
            }
        }
        Ok(unknown)
    }

    /// Fetches keys all at once: every account (with its code) and every slot
    /// is its own lookup, and they run in parallel.
    async fn fetch_all(&self, keys: Vec<Missing>) -> anyhow::Result<()> {
        self.check_budget()?;
        self.waves.fetch_add(1, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let _waited = Waited(&self.counters.proof_wait_ms, started);
        let lookups = keys.into_iter().map(|key| async move {
            match key {
                Missing::Account(address) => self.fetch_account(address, true).await.map(|_| ()),
                Missing::Slot(address, slot) => self.fetch_slot(address, slot).await.map(|_| ()),
            }
        });
        futures_util::future::try_join_all(lookups).await?;
        Ok(())
    }

    fn take_missing(&self) -> Vec<Missing> {
        std::mem::take(&mut *self.missing.lock().unwrap()).into_iter().collect()
    }

    /// Code by hash, from this request's proofs or the layered state.
    async fn code(&self, code_hash: B256) -> anyhow::Result<Bytes> {
        let fetched = self
            .fetched
            .lock()
            .unwrap()
            .accounts
            .values()
            .find(|(account, _)| account.code_hash == code_hash)
            .map(|(_, code)| code.clone());
        if let Some(code) = fetched {
            return Ok(code);
        }
        self.published
            .snapshot
            .code(code_hash)
            .await?
            .ok_or_else(|| anyhow::anyhow!("code {code_hash} not loaded"))
    }

    /// BLOCKHASH from the request's own chain: the pinned snapshot's blocks
    /// first, then the verified header archive below them.
    async fn block_hash(&self, number: u64) -> anyhow::Result<B256> {
        if let Some(hash) = self.published.snapshot.block_hash(number) {
            return Ok(hash);
        }
        let hash = self.ancestors.block_hash(number).await?;
        // The archive below the snapshot's blocks is shared only while the
        // state was not restarted meanwhile.
        self.published.snapshot.still_valid()?;
        Ok(hash)
    }
}

fn info(account: &Account, code: Bytes) -> Option<AccountInfo> {
    account.exists().then(|| {
        AccountInfo::new(
            account.balance,
            account.nonce,
            account.code_hash,
            Bytecode::new_raw(code),
        )
    })
}

/// The database one pass executes against; passes share one `TieredDb`.
#[derive(Clone)]
struct Db(Arc<TieredDb>);

impl DatabaseRef for Db {
    type Error = DbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        self.0.wait(self.0.basic(address))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, DbError> {
        // Accounts are returned with their code, so this is rarely reached.
        self.0.wait(async { Ok(Bytecode::new_raw(self.0.code(code_hash).await?)) })
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, DbError> {
        self.0.wait(self.0.storage(address, index))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, DbError> {
        self.0.wait(self.0.block_hash(number))
    }
}

/// Records the accounts and slots a transaction touches, as Geth's
/// access-list tracer does.
#[derive(Default)]
struct AccessListTracer {
    touched: BTreeMap<Address, BTreeSet<B256>>,
}

impl AccessListTracer {
    fn touch(&mut self, address: Address) {
        self.touched.entry(address).or_default();
    }

    fn seed(&mut self, list: &AccessList, excluded: &BTreeSet<Address>) {
        for entry in list.iter().filter(|entry| !excluded.contains(&entry.address)) {
            self.touched
                .entry(entry.address)
                .or_default()
                .extend(entry.storage_keys.iter().copied());
        }
    }

    /// As in Geth, the exclusions (sender, recipient, precompiles) apply to
    /// address-only entries; storage slots are listed for every contract.
    fn list(&self, excluded: &BTreeSet<Address>) -> AccessList {
        AccessList(
            self.touched
                .iter()
                .filter(|(address, slots)| !slots.is_empty() || !excluded.contains(*address))
                .map(|(address, slots)| AccessListItem {
                    address: *address,
                    storage_keys: slots.iter().copied().collect(),
                })
                .collect(),
        )
    }
}

impl<CTX> Inspector<CTX> for AccessListTracer {
    fn step(&mut self, interp: &mut Interpreter, _context: &mut CTX) {
        let peek = |n: usize| interp.stack.peek(n).ok();
        let as_address = |word: U256| Address::from_word(B256::from(word));
        match interp.bytecode.opcode() {
            // SLOAD, SSTORE
            0x54 | 0x55 => {
                if let Some(slot) = peek(0) {
                    let address = interp.input.target_address();
                    self.touched.entry(address).or_default().insert(B256::from(slot));
                }
            }
            // BALANCE, EXTCODESIZE, EXTCODECOPY, EXTCODEHASH, SELFDESTRUCT
            0x31 | 0x3b | 0x3c | 0x3f | 0xff => {
                if let Some(word) = peek(0) {
                    self.touch(as_address(word));
                }
            }
            // CALL, CALLCODE, DELEGATECALL, STATICCALL
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                if let Some(word) = peek(1) {
                    self.touch(as_address(word));
                }
            }
            _ => {}
        }
    }
}

/// A call object as sent to `eth_call` / `eth_estimateGas`.
#[derive(Debug, Clone, Default)]
struct CallRequest {
    from: Option<Address>,
    to: Option<Address>,
    gas: Option<u64>,
    gas_price: Option<u128>,
    max_fee: Option<u128>,
    max_priority_fee: Option<u128>,
    value: U256,
    data: Bytes,
    nonce: Option<u64>,
    access_list: AccessList,
}

impl CallRequest {
    /// `None` for fields this engine does not execute locally.
    fn parse(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        for unsupported in ["authorizationList", "blobVersionedHashes", "maxFeePerBlobGas", "blobs"] {
            if object.get(unsupported).is_some_and(|field| !field.is_null()) {
                return None;
            }
        }
        let address = |key: &str| -> Option<Option<Address>> {
            match object.get(key) {
                None | Some(Value::Null) => Some(None),
                Some(raw) => raw.as_str()?.parse().ok().map(Some),
            }
        };
        let quantity = |key: &str| -> Option<Option<U256>> {
            match object.get(key) {
                None | Some(Value::Null) => Some(None),
                Some(raw) => raw.as_str()?.parse().ok().map(Some),
            }
        };
        let small = |key: &str| -> Option<Option<u128>> {
            quantity(key)?.map(|value| u128::try_from(value).ok()).map_or(Some(None), |v| v.map(Some))
        };
        let data = match object.get("input").or_else(|| object.get("data")) {
            None | Some(Value::Null) => Bytes::new(),
            Some(raw) => raw.as_str()?.parse().ok()?,
        };
        let access_list = match object.get("accessList") {
            None | Some(Value::Null) => AccessList::default(),
            Some(raw) => serde_json::from_value(raw.clone()).ok()?,
        };
        Some(Self {
            from: address("from")?,
            to: address("to")?,
            gas: quantity("gas")?.map(|gas| u64::try_from(gas).ok()).map_or(Some(None), |v| v.map(Some))?,
            gas_price: small("gasPrice")?,
            max_fee: small("maxFeePerGas")?,
            max_priority_fee: small("maxPriorityFeePerGas")?,
            value: quantity("value")?.unwrap_or_default(),
            data,
            nonce: quantity("nonce")?.map(|nonce| u64::try_from(nonce).ok()).map_or(Some(None), |v| v.map(Some))?,
            access_list,
        })
    }

    fn fee_cap(&self) -> u128 {
        self.max_fee.or(self.gas_price).unwrap_or(0)
    }
}

/// Sepolia's execution rules at `timestamp`.
pub fn spec_at(chain_spec: &ChainSpec, timestamp: u64) -> SpecId {
    let active = |fork: EthereumHardfork| chain_spec.fork(fork).active_at_timestamp(timestamp);
    if active(EthereumHardfork::Amsterdam) {
        SpecId::AMSTERDAM
    } else if active(EthereumHardfork::Osaka) {
        SpecId::OSAKA
    } else if active(EthereumHardfork::Prague) {
        SpecId::PRAGUE
    } else if active(EthereumHardfork::Cancun) {
        SpecId::CANCUN
    } else {
        SpecId::SHANGHAI
    }
}

/// Block and configuration environment for executing on top of `header`.
pub fn environment(chain_spec: &ChainSpec, chain_id: u64, header: &Header) -> (CfgEnv, BlockEnv) {
    let spec = spec_at(chain_spec, header.timestamp);
    let blob = chain_spec.blob_params_at_timestamp(header.timestamp);
    let mut cfg = CfgEnv::default();
    // Also enables Amsterdam's EIP-8037 and EIP-2780 gas rules.
    cfg.set_spec_and_mainnet_gas_params(spec);
    cfg.chain_id = chain_id;
    // Like node RPCs: calls need neither the sender's nonce nor an EOA sender.
    cfg.disable_nonce_check = true;
    cfg.disable_eip3607 = true;
    if let Some(blob) = blob {
        cfg.blob_base_fee_update_fraction = Some(blob.update_fraction as u64);
        cfg.max_blobs_per_tx = Some(blob.max_blobs_per_tx);
    }
    let block = BlockEnv {
        number: U256::from(header.number),
        beneficiary: header.beneficiary,
        timestamp: U256::from(header.timestamp),
        gas_limit: header.gas_limit,
        basefee: header.base_fee_per_gas.unwrap_or_default(),
        difficulty: header.difficulty,
        prevrandao: Some(header.mix_hash),
        blob_excess_gas_and_price: header.excess_blob_gas.zip(blob).map(|(excess, blob)| {
            BlobExcessGasAndPrice::new(excess, blob.update_fraction as u64)
        }),
        slot_num: header.slot_number.unwrap_or_default(),
    };
    (cfg, block)
}

pub struct LocalEvm {
    view: Arc<StateView>,
    ancestors: Arc<dyn Ancestors>,
    chain_spec: Arc<ChainSpec>,
    chain_id: u64,
    buffer_bps: u64,
    budget: std::time::Duration,
    /// Over budget: forward to the provider (true) or answer with an error.
    forward_over_budget: bool,
    counters: Arc<Counters>,
    /// Why requests were forwarded, by reason (D3).
    forwarded: Mutex<BTreeMap<&'static str, u64>>,
}

impl LocalEvm {
    pub fn new(
        view: Arc<StateView>,
        ancestors: Arc<dyn Ancestors>,
        chain_spec: Arc<ChainSpec>,
        chain_id: u64,
        buffer_bps: u64,
        budget: std::time::Duration,
        forward_over_budget: bool,
    ) -> Self {
        Self {
            view,
            ancestors,
            chain_spec,
            chain_id,
            buffer_bps,
            budget,
            forward_over_budget,
            counters: Default::default(),
            forwarded: Default::default(),
        }
    }

    pub fn status(&self) -> Value {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let c = &self.counters;
        let waves = {
            let waves = c.waves.lock().unwrap();
            json!({"per_cold_request": crate::snap::percentiles(&waves), "max": waves.iter().max()})
        };
        json!({
            "calls": count(&c.calls),
            "estimates": count(&c.estimates),
            "access_lists": count(&c.access_lists),
            "reverts": count(&c.reverts),
            "fallbacks": count(&c.fallbacks),
            "fallback_reasons": json!(*self.forwarded.lock().unwrap()),
            "expired_snapshots": count(&c.expired_snapshots),
            "local_state_hits": count(&c.local_hits),
            "proof_misses": count(&c.proof_misses),
            "speculative_passes": count(&c.speculative_passes),
            "speculative_keys": count(&c.speculative_keys),
            "late_misses": count(&c.late_misses),
            "cold_requests": count(&c.cold_requests),
            "cold_ms_avg": count(&c.cold_ms).checked_div(count(&c.cold_requests)),
            "over_budget": count(&c.over_budget),
            "timing_ms": {
                "wall": count(&c.wall_ms),
                "waiting_on_proofs": count(&c.proof_wait_ms),
                "local_state": count(&c.local_ms),
                // Execution in revm and per-request caching: what remains.
                "evm": count(&c.wall_ms)
                    .saturating_sub(count(&c.proof_wait_ms))
                    .saturating_sub(count(&c.local_ms)),
                "by_method": {"eth_call": count(&c.call_ms), "eth_estimateGas": count(&c.estimate_ms),
                    "eth_createAccessList": count(&c.access_list_ms)},
            },
            "budget_ms": self.budget.as_millis() as u64,
            "forward_over_budget": self.forward_over_budget,
            "estimate_gas_buffer_bps": self.buffer_bps,
            "latency_ms": c.latency.lock().unwrap().iter()
                .map(|(method, samples)| (method.to_string(), crate::snap::percentiles(samples)))
                .collect::<serde_json::Map<_, _>>(),
            "dependency_waves": waves,
        })
    }

    /// Executes `method` locally, or returns `None` to forward it.
    pub async fn execute(&self, method: &str, params: &Value) -> Option<Outcome> {
        let (counter, name) = match method {
            "eth_call" => (&self.counters.calls, "eth_call"),
            "eth_estimateGas" => (&self.counters.estimates, "eth_estimateGas"),
            "eth_createAccessList" => (&self.counters.access_lists, "eth_createAccessList"),
            _ => return None,
        };
        let started = std::time::Instant::now();
        let result = match self.try_execute(method, params).await {
            Ok(outcome) => Some(outcome),
            Err(reason) => {
                *self.forwarded.lock().unwrap().entry(reason).or_default() += 1;
                None
            }
        };
        add_ms(&self.counters.wall_ms, started);
        add_ms(
            match method {
                "eth_call" => &self.counters.call_ms,
                "eth_estimateGas" => &self.counters.estimate_ms,
                _ => &self.counters.access_list_ms,
            },
            started,
        );
        if result.is_some() {
            let mut latency = self.counters.latency.lock().unwrap();
            push_sample(latency.entry(name).or_default(), started.elapsed().as_millis() as u64);
        }
        match &result {
            Some(Outcome::Revert { .. }) => {
                self.counters.reverts.fetch_add(1, Ordering::Relaxed);
                counter.fetch_add(1, Ordering::Relaxed);
                self.view.answered_locally();
                self.view.served_at_current_lag();
            }
            Some(_) => {
                counter.fetch_add(1, Ordering::Relaxed);
                self.view.answered_locally();
                self.view.served_at_current_lag();
            }
            None => {
                self.counters.fallbacks.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(method, "Local execution unavailable; forwarding");
            }
        }
        result
    }

    fn tiered_db(&self, published: Arc<crate::bal::Published>, deadline: std::time::Instant, plain: BTreeSet<Address>) -> TieredDb {
        TieredDb {
            view: self.view.clone(),
            block: published.exec.state_block(),
            served: self.view.is_served(&published),
            published,
            ancestors: self.ancestors.clone(),
            session: self.view.proofs.session_until(deadline),
            counters: self.counters.clone(),
            handle: tokio::runtime::Handle::current(),
            deadline,
            over_budget: Default::default(),
            fetched: Default::default(),
            speculative: AtomicBool::new(false),
            missing: Default::default(),
            plain,
            looked_up: Default::default(),
            waves: Default::default(),
        }
    }

    /// The local outcome, or why the request is forwarded.
    async fn try_execute(&self, method: &str, params: &Value) -> Result<Outcome, &'static str> {
        let args = params.as_array().ok_or("unsupported_request")?;
        // State and block overrides are not supported locally.
        if args.len() > 2 {
            return Err("unsupported_request");
        }
        let request = args.first().and_then(CallRequest::parse).ok_or("unsupported_request")?;
        let class = if method == "eth_estimateGas" { LagClass::Estimate } else { LagClass::Call };
        // One budget from the start: a wait for the next block uses it up,
        // so the provider keeps the time it had before (Faults.md 3.2).
        let started = std::time::Instant::now();
        let published = self.view.resolve(args.get(1), class, started + self.budget).await?;
        let exec = published.exec.clone();
        let (cfg, block) = environment(&self.chain_spec, self.chain_id, &exec.header);
        let plain = request.from.into_iter().chain([block.beneficiary]).collect();
        let db = self.tiered_db(published, started + self.budget, plain);
        let over_budget = db.over_budget.clone();
        let looked_up = db.looked_up.clone();
        let waves = db.waves.clone();
        let method = method.to_owned();
        let chain_id = self.chain_id;
        let buffer_bps = self.buffer_bps;
        // The lookups run on that thread, still as this wallet's work.
        let work = crate::net::carry_wallet(move || run(&method, request, db, cfg, block, chain_id, buffer_bps));
        let outcome = tokio::task::spawn_blocking(work)
            .await
            .map_err(|_| "state_lookup_failed")?;
        if looked_up.load(Ordering::Relaxed) > 0 {
            self.counters.cold_requests.fetch_add(1, Ordering::Relaxed);
            add_ms(&self.counters.cold_ms, started);
            push_sample(&mut self.counters.waves.lock().unwrap(), waves.load(Ordering::Relaxed));
        }
        match outcome {
            Some(outcome) => Ok(outcome),
            None if over_budget.load(Ordering::Relaxed) => {
                self.counters.over_budget.fetch_add(1, Ordering::Relaxed);
                if self.forward_over_budget {
                    return Err("over_budget");
                }
                // Forwarding now would also expose the calldata after the
                // touched state was already looked up.
                Ok(Outcome::Error {
                    code: -32000,
                    message: "local execution exceeded its time budget; not forwarded".into(),
                })
            }
            None => Err("state_lookup_failed"),
        }
    }
}

type Evm<D> = revm::MainnetEvm<revm::handler::MainnetContext<CacheDB<D>>, AccessListTracer>;

/// A fresh EVM over `db`, with its own per-pass cache.
fn build_evm<D: DatabaseRef>(db: D, cfg: CfgEnv, block: BlockEnv) -> Evm<D> {
    Context::mainnet()
        .with_db(CacheDB::new(db))
        .with_cfg(cfg)
        .with_block(block)
        .build_mainnet_with_inspector(AccessListTracer::default())
}

/// The transaction a request describes, with the sender's nonce unless the
/// request sets one.
fn transaction(request: &CallRequest, caller_nonce: u64, chain_id: u64, gas_limit: u64) -> TxEnv {
    let mut tx = TxEnv::default();
    tx.caller = request.from.unwrap_or_default();
    tx.kind = request.to.map_or(TxKind::Create, TxKind::Call);
    tx.data = request.data.clone();
    tx.value = request.value;
    tx.nonce = request.nonce.unwrap_or(caller_nonce);
    tx.chain_id = Some(chain_id);
    tx.access_list = request.access_list.clone();
    tx.gas_limit = gas_limit;
    match (request.max_fee, request.max_priority_fee, request.gas_price) {
        (None, None, Some(price)) => {
            tx.tx_type = if request.access_list.is_empty() { 0 } else { 1 };
            tx.gas_price = price;
        }
        (max_fee, priority, _) => {
            tx.tx_type = 2;
            tx.gas_price = max_fee.unwrap_or(0);
            tx.gas_priority_fee = Some(priority.unwrap_or(0).min(max_fee.unwrap_or(0)));
        }
    }
    tx
}

/// The request's gas limit, lowered to what the sender can pay for at its
/// fee cap (as the estimator does).
fn affordable_gas(request: &CallRequest, caller: &AccountInfo, cap: u64) -> u64 {
    let hi = request.gas.unwrap_or(cap).min(cap);
    let fee_cap = request.fee_cap();
    if fee_cap == 0 || request.value > caller.balance {
        return hi;
    }
    let allowance = (caller.balance - request.value) / U256::from(fee_cap);
    if allowance < U256::from(hi) { allowance.to::<u64>() } else { hi }
}

/// Finds and fetches what the request needs before the exact pass: first
/// the accounts and slots the request names (sender, recipient, fee
/// recipient, access list), then speculative passes, each fetching all of
/// its misses at once. Failures here are not errors: the exact pass looks up
/// whatever is still missing, or fails and forwards.
fn prepare(db: &Arc<TieredDb>, request: &CallRequest, cfg: &CfgEnv, block: &BlockEnv, chain_id: u64, cap: u64) {
    let caller = request.from.unwrap_or_default();
    let mut named = vec![Missing::Account(caller), Missing::Account(block.beneficiary)];
    named.extend(request.to.map(Missing::Account));
    for item in request.access_list.iter() {
        named.push(Missing::Account(item.address));
        named.extend(
            item.storage_keys
                .iter()
                .map(|key| Missing::Slot(item.address, U256::from_be_bytes(key.0))),
        );
    }
    named.sort();
    named.dedup();
    named.truncate(MAX_SPECULATIVE_KEYS);
    let Ok(unknown) = db.wait(db.unknown(named)) else {
        return;
    };
    let mut fetched = unknown.len();
    if !unknown.is_empty() {
        db.counters.speculative_keys.fetch_add(unknown.len() as u64, Ordering::Relaxed);
        if db.wait(db.fetch_all(unknown)).is_err() {
            return;
        }
    }
    for _ in 0..MAX_PASSES {
        db.speculative.store(true, Ordering::Relaxed);
        let outcome = (|| {
            let caller_info = Db(db.clone()).basic_ref(caller).ok()?.unwrap_or_default();
            let tx = transaction(request, caller_info.nonce, chain_id, affordable_gas(request, &caller_info, cap));
            let mut evm = build_evm(Db(db.clone()), cfg.clone(), block.clone());
            attempt(&mut evm, &tx)
        })();
        db.speculative.store(false, Ordering::Relaxed);
        let missing = db.take_missing();
        // A lookup error (expired snapshot, budget) ends the passes; so does
        // a pass that found everything, or one that wants too much.
        if outcome.is_none() || missing.is_empty() || fetched + missing.len() > MAX_SPECULATIVE_KEYS {
            break;
        }
        fetched += missing.len();
        db.counters.speculative_passes.fetch_add(1, Ordering::Relaxed);
        db.counters.speculative_keys.fetch_add(missing.len() as u64, Ordering::Relaxed);
        if db.wait(db.fetch_all(missing)).is_err() {
            break;
        }
    }
}

/// How one execution attempt ended.
enum Attempt {
    Success { gas_used: u64, refund: u64, output: Bytes },
    Revert { gas_used: u64, output: Bytes },
    /// Out of gas or another halt.
    Halt { gas_used: u64, reason: String },
    /// Rejected before execution (e.g. insufficient funds, gas below intrinsic).
    Invalid { gas_too_low: bool, message: String },
}

#[allow(clippy::too_many_arguments)]
fn run(
    method: &str,
    request: CallRequest,
    db: TieredDb,
    mut cfg: CfgEnv,
    mut block: BlockEnv,
    chain_id: u64,
    buffer_bps: u64,
) -> Option<Outcome> {
    let db = Arc::new(db);
    let caller = request.from.unwrap_or_default();
    // Without fees the base fee is waived, as node RPCs do for calls.
    if request.fee_cap() == 0 {
        cfg.disable_base_fee = true;
        // Fee-free calls and access lists also read BASEFEE as zero, as Geth
        // answers them. Estimates keep the real base fee: taken at zero, an
        // estimate can come out too low for a contract that stores it.
        if method != "eth_estimateGas" {
            block.basefee = 0;
        }
    }
    let spec = cfg.spec;
    let precompiles: BTreeSet<Address> = revm::precompile::Precompiles::new(
        revm::precompile::PrecompileSpecId::from_spec_id(spec),
    )
    .addresses()
    .copied()
    .collect();
    let cap = if spec.is_enabled_in(SpecId::OSAKA) {
        block.gas_limit.min(TX_GAS_LIMIT_CAP)
    } else {
        block.gas_limit
    };
    prepare(&db, &request, &cfg, &block, chain_id, cap);

    // The exact pass: every value read is proven (or looked up now).
    let caller_info = Db(db.clone()).basic_ref(caller).ok()?.unwrap_or_default();
    let mut tx = transaction(&request, caller_info.nonce, chain_id, 0);
    let mut evm = build_evm(Db(db.clone()), cfg, block);

    match method {
        "eth_call" => {
            tx.gas_limit = request.gas.unwrap_or(cap).min(cap);
            Some(match attempt(&mut evm, &tx)? {
                Attempt::Success { output, .. } => Outcome::Ok(json!(output.to_string())),
                Attempt::Revert { output, .. } => revert(output),
                Attempt::Halt { reason, .. } => Outcome::Error { code: -32000, message: halt_message(&reason) },
                Attempt::Invalid { message, .. } => Outcome::Error { code: -32000, message },
            })
        }
        "eth_estimateGas" => {
            let exact = exact_transfer(&request, &db)?;
            estimate(&request, &caller_info, cap, buffer_bps, exact, &mut tx, |tx| attempt(&mut evm, tx))
        }
        _ => {
            // eth_createAccessList: repeat until the touched set is stable.
            tx.gas_limit = request.gas.unwrap_or(cap).min(cap);
            let mut excluded: BTreeSet<Address> = precompiles;
            excluded.insert(caller);
            if let Some(to) = request.to {
                excluded.insert(to);
            } else {
                excluded.insert(caller.create(tx.nonce));
            }
            let mut tracer = AccessListTracer::default();
            tracer.seed(&request.access_list, &excluded);
            let mut list = tracer.list(&excluded);
            let priced_legacy = request.gas_price.is_some()
                && request.max_fee.is_none()
                && request.max_priority_fee.is_none();
            for _ in 0..ACCESS_LIST_ROUNDS {
                tx.access_list = list.clone();
                if priced_legacy {
                    // revm only warms the access list for typed transactions.
                    tx.tx_type = if list.is_empty() { 0 } else { 1 };
                }
                let outcome = attempt(&mut evm, &tx)?;
                evm.inspector.seed(&list, &excluded);
                let found = evm.inspector.list(&excluded);
                let (gas_used, error) = match outcome {
                    Attempt::Success { gas_used, .. } => (gas_used, None),
                    Attempt::Revert { gas_used, output } => (gas_used, Some(revert_message(&output))),
                    Attempt::Halt { gas_used, reason } => (gas_used, Some(halt_message(&reason))),
                    Attempt::Invalid { message, .. } => {
                        return Some(Outcome::Error { code: -32000, message });
                    }
                };
                if same_list(&found, &list) {
                    let mut result = json!({"accessList": found, "gasUsed": format!("{gas_used:#x}")});
                    if let Some(error) = error {
                        result["error"] = json!(error);
                    }
                    return Some(Outcome::Ok(result));
                }
                list = found;
            }
            Some(Outcome::Error {
                code: -32000,
                message: "access list did not converge".into(),
            })
        }
    }
}

/// Runs one transaction against the request's sandbox without committing.
/// `None` means verified state could not be loaded.
fn attempt<D: DatabaseRef<Error = DbError>>(evm: &mut Evm<D>, tx: &TxEnv) -> Option<Attempt> {
    evm.inspector = AccessListTracer::default();
    match evm.inspect_tx(tx.clone()) {
        Ok(outcome) => {
            let gas_used = outcome.result.tx_gas_used();
            let refund = outcome.result.gas().final_refunded();
            Some(match outcome.result {
                ExecutionResult::Success { output, .. } => Attempt::Success {
                    gas_used,
                    refund,
                    output: match output {
                        Output::Call(data) => data,
                        Output::Create(data, _) => data,
                    },
                },
                ExecutionResult::Revert { output, .. } => Attempt::Revert { gas_used, output },
                ExecutionResult::Halt { reason, .. } => Attempt::Halt {
                    gas_used,
                    reason: format!("{reason:?}"),
                },
            })
        }
        Err(EVMError::Transaction(error)) => Some(Attempt::Invalid {
            gas_too_low: matches!(
                error,
                InvalidTransaction::CallGasCostMoreThanGasLimit { .. }
                    | InvalidTransaction::GasFloorMoreThanGasLimit { .. }
            ),
            message: transaction_error(&error),
        }),
        Err(EVMError::Database(error)) => {
            tracing::debug!(%error, "Verified state lookup failed during execution");
            None
        }
        Err(error) => Some(Attempt::Invalid {
            gas_too_low: false,
            message: error.to_string(),
        }),
    }
}

/// Whether the request is a transfer that runs no code and creates no
/// account: no calldata or access list, to an account without code that
/// exists or receives nothing. `None` when the recipient could not be loaded.
fn exact_transfer(request: &CallRequest, db: &Arc<TieredDb>) -> Option<bool> {
    let Some(to) = request.to else {
        return Some(false);
    };
    if !request.data.is_empty() || !request.access_list.is_empty() {
        return Some(false);
    }
    Some(match Db(db.clone()).basic_ref(to).ok()? {
        Some(recipient) => recipient.code_hash == alloy_primitives::KECCAK256_EMPTY,
        None => request.value.is_zero(),
    })
}

/// Whether the transaction succeeds with `limit` gas. `Err` is an outcome no
/// gas limit changes.
fn succeeds(probe: &mut impl FnMut(&TxEnv) -> Option<Attempt>, tx: &mut TxEnv, limit: u64) -> Option<Result<bool, Outcome>> {
    tx.gas_limit = limit;
    Some(match probe(tx)? {
        Attempt::Success { .. } => Ok(true),
        Attempt::Invalid { gas_too_low: false, message } => Err(Outcome::Error { code: -32000, message }),
        _ => Ok(false),
    })
}

/// Geth's estimator, step for step, so the same block gives the same number:
/// run at the cap, try the optimistic limit (gas used plus refund and the call
/// stipend, times 64/63), then binary-search the lowest limit that succeeds to
/// within 1.5%. An `exact` transfer (see `exact_transfer`) costs the same at
/// any limit, so it returns what it used; Geth returns that number for it too.
fn estimate(
    request: &CallRequest,
    caller: &AccountInfo,
    cap: u64,
    buffer_bps: u64,
    exact: bool,
    tx: &mut TxEnv,
    mut probe: impl FnMut(&TxEnv) -> Option<Attempt>,
) -> Option<Outcome> {
    let mut hi = request.gas.unwrap_or(cap).min(cap);
    let fee_cap = request.fee_cap();
    if fee_cap > 0 {
        if request.value > caller.balance {
            return Some(Outcome::Error {
                code: -32000,
                message: "insufficient funds for transfer".into(),
            });
        }
        let allowance = (caller.balance - request.value) / U256::from(fee_cap);
        if allowance < U256::from(hi) {
            hi = allowance.to::<u64>();
        }
    }
    let ceiling = hi;
    tx.gas_limit = hi;
    let (used, refund) = match probe(tx)? {
        Attempt::Success { gas_used, refund, .. } => (gas_used, refund),
        Attempt::Revert { output, .. } => return Some(revert(output)),
        Attempt::Halt { reason, .. } => {
            return Some(Outcome::Error {
                code: -32000,
                message: if reason.contains("OutOfGas") {
                    format!("gas required exceeds allowance ({hi})")
                } else {
                    halt_message(&reason)
                },
            });
        }
        Attempt::Invalid { message, .. } => return Some(Outcome::Error { code: -32000, message }),
    };
    let mut lo = used.saturating_sub(1);
    if exact {
        match succeeds(&mut probe, tx, used)? {
            Ok(true) => hi = used,
            Ok(false) => {}
            Err(outcome) => return Some(outcome),
        }
    }
    // Refunds are paid after execution and a call keeps 1/64 of the gas
    // back, so the limit needed is above the gas used by about this much.
    let optimistic = ((used as u128 + refund as u128 + CALL_STIPEND as u128) * 64 / 63) as u64;
    if optimistic < hi {
        match succeeds(&mut probe, tx, optimistic)? {
            Ok(true) => hi = optimistic,
            Ok(false) => lo = optimistic,
            Err(outcome) => return Some(outcome),
        }
    }
    while lo + 1 < hi {
        if (hi - lo) as f64 / (hi as f64) < ESTIMATE_ERROR_RATIO {
            break;
        }
        let mut mid = lo + (hi - lo) / 2;
        if mid > lo.saturating_mul(2) {
            mid = lo.saturating_mul(2);
        }
        match succeeds(&mut probe, tx, mid)? {
            Ok(true) => hi = mid,
            Ok(false) => lo = mid,
            Err(outcome) => return Some(outcome),
        }
    }
    let padded = hi.saturating_add(hi.saturating_mul(buffer_bps) / 10_000).min(ceiling);
    Some(Outcome::Ok(json!(format!("{padded:#x}"))))
}

pub(crate) mod operations;
pub(crate) mod strict_transfer;

fn same_list(a: &AccessList, b: &AccessList) -> bool {
    let key = |list: &AccessList| -> BTreeMap<Address, BTreeSet<B256>> {
        list.0
            .iter()
            .map(|item| (item.address, item.storage_keys.iter().copied().collect()))
            .collect()
    };
    key(a) == key(b)
}

fn revert(output: Bytes) -> Outcome {
    Outcome::Revert {
        message: revert_message(&output),
        data: output,
    }
}

/// "execution reverted", with the reason when it is an `Error(string)`.
fn revert_message(output: &[u8]) -> String {
    const ERROR_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
    let reason = (output.len() >= 68 && output[..4] == ERROR_SELECTOR)
        .then(|| {
            let body = &output[4..];
            let offset = U256::from_be_slice(&body[..32]).to::<usize>();
            let length = U256::from_be_slice(body.get(offset..offset + 32)?).to::<usize>();
            let text = body.get(offset + 32..offset + 32 + length)?;
            String::from_utf8(text.to_vec()).ok()
        })
        .flatten();
    match reason {
        Some(reason) => format!("execution reverted: {reason}"),
        None => "execution reverted".into(),
    }
}

fn halt_message(reason: &str) -> String {
    if reason.contains("OutOfGas") {
        "out of gas".into()
    } else {
        format!("execution halted: {reason}")
    }
}

fn transaction_error(error: &InvalidTransaction) -> String {
    match error {
        InvalidTransaction::LackOfFundForMaxFee { .. } => {
            "insufficient funds for gas * price + value".into()
        }
        InvalidTransaction::CallGasCostMoreThanGasLimit { .. }
        | InvalidTransaction::GasFloorMoreThanGasLimit { .. } => "intrinsic gas too low".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bal::{ExecHead, MAX_HEAD_AGE},
        flat_store::FlatStore,
        layers::{LayerTree, StateDiff},
        proof_rpc::tests::{Account, Lie, Mock, World, mock, rpc, serve},
        state_store::{Head, StateStore},
    };
    use alloy_eip7928::{AccountChanges, BalanceChange, BlockAccessIndex, NonceChange, SlotChanges, StorageChange};
    use std::time::Instant;

    const WALLET: Address = Address::repeat_byte(0x11);
    const READER: Address = Address::repeat_byte(0x70);
    const WRITER: Address = Address::repeat_byte(0x71);
    const REVERTER: Address = Address::repeat_byte(0x72);
    const BASE_FEE_READER: Address = Address::repeat_byte(0x73);
    /// An account without code.
    const FRIEND: Address = Address::repeat_byte(0x74);
    const CLEARER: Address = Address::repeat_byte(0x75);
    const BASE_FEE_ECHO: Address = Address::repeat_byte(0x76);
    /// Proven absent.
    const FRESH: Address = Address::repeat_byte(0x77);
    const COINBASE: Address = Address::repeat_byte(0xcb);

    /// sload(1) returned as one word.
    const READER_CODE: &[u8] = &[0x60, 0x01, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    /// sstore(5, 1) into an empty slot.
    const WRITER_CODE: &[u8] = &[0x60, 0x01, 0x60, 0x05, 0x55, 0x00];
    /// Read slot 1 only if BASEFEE is nonzero.
    const BASE_FEE_READER_CODE: &[u8] = &[0x48, 0x15, 0x60, 0x09, 0x57, 0x60, 0x01, 0x54, 0x00, 0x5b, 0x00];
    /// sstore(9, 0) over a set slot, which earns a refund.
    const CLEARER_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x09, 0x55, 0x00];
    /// BASEFEE returned as one word.
    const BASE_FEE_ECHO_CODE: &[u8] = &[0x48, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    /// revert(0xdeadbeef).
    const REVERTER_CODE: &[u8] = &[
        0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0xe0, 0x1b, 0x60, 0x00, 0x52, 0x60, 0x04, 0x60, 0x00, 0xfd,
    ];

    struct NoAncestors;
    impl Ancestors for NoAncestors {
        fn block_hash(&self, number: u64) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>> {
            Box::pin(async move { anyhow::bail!("no ancestor {number} in tests") })
        }
    }

    struct Setup {
        view: Arc<StateView>,
        evm: LocalEvm,
        mock: Arc<Mock>,
        path: std::path::PathBuf,
        exec: ExecHead,
    }

    impl Setup {
        async fn new(watched: &[Address]) -> Self {
            Self::with_sources(watched, None, true).await
        }

        /// `snap`: SNAP peers asked first. `endpoints`: whether the proof
        /// endpoint (the mock) is configured at all.
        async fn with_sources(watched: &[Address], snap: Option<Arc<crate::snap::Snap>>, endpoints: bool) -> Self {
            let accounts = vec![
                (WALLET, Account { balance: 10u64.pow(18), nonce: 4, code: Bytes::new(), storage: vec![] }),
                (READER, Account { balance: 0, nonce: 1, code: Bytes::from_static(READER_CODE),
                    storage: vec![(U256::from(1), U256::from(42))] }),
                (WRITER, Account { balance: 0, nonce: 1, code: Bytes::from_static(WRITER_CODE),
                    storage: vec![(U256::from(9), U256::from(1))] }),
                (REVERTER, Account { balance: 0, nonce: 1, code: Bytes::from_static(REVERTER_CODE), storage: vec![] }),
                (BASE_FEE_READER, Account { balance: 0, nonce: 1, code: Bytes::from_static(BASE_FEE_READER_CODE),
                    storage: vec![(U256::from(1), U256::from(42))] }),
                (FRIEND, Account { balance: 5, nonce: 0, code: Bytes::new(), storage: vec![] }),
                (CLEARER, Account { balance: 0, nonce: 1, code: Bytes::from_static(CLEARER_CODE),
                    storage: vec![(U256::from(9), U256::from(1))] }),
                (BASE_FEE_ECHO, Account { balance: 0, nonce: 1, code: Bytes::from_static(BASE_FEE_ECHO_CODE), storage: vec![] }),
            ];
            let known: std::collections::HashMap<Address, (u64, u64, Bytes)> = accounts
                .iter()
                .map(|(address, account)| (*address, (account.balance, account.nonce, account.code.clone())))
                .collect();
            // The coinbase does not exist; its absence is proven.
            let world = Arc::new(World::new(accounts, &[COINBASE, Address::ZERO, FRESH]));
            let mock = mock(&world, Lie::None);
            let urls = if endpoints { vec![serve(mock.clone()).await] } else { vec![] };
            let proofs = match snap {
                None => rpc(&urls),
                Some(snap) => Arc::new(
                    crate::proof_rpc::ProofRpc::new(
                        urls.into_iter().map(|url| crate::proof_rpc::EndpointConfig { url }).collect(),
                        crate::net::Egress::direct().client(crate::net::Purpose::Provider, std::time::Duration::from_secs(30)),
                        11155111,
                        (0, 0),
                    )
                    .unwrap()
                    .with_snap(snap),
                ),
            };
            let path = std::env::temp_dir().join(format!("evm-{}.sqlite3", rand::random::<u64>()));
            let store = Arc::new(StateStore::open(&path, 11155111).await.unwrap());
            let header = Header {
                number: 12_000_000,
                parent_hash: B256::repeat_byte(3),
                state_root: world.state_root,
                beneficiary: COINBASE,
                gas_limit: 60_000_000,
                base_fee_per_gas: Some(7),
                // After Sepolia's Amsterdam activation.
                timestamp: 1_791_294_816 + 12_000,
                excess_blob_gas: Some(0),
                blob_gas_used: Some(0),
                // Every field before slot_number, as a real header has them:
                // without them the stored header does not decode.
                withdrawals_root: Some(B256::ZERO),
                parent_beacon_block_root: Some(B256::ZERO),
                requests_hash: Some(B256::ZERO),
                block_access_list_hash: Some(B256::ZERO),
                slot_number: Some(1),
                ..Default::default()
            };
            let head = Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash };
            store.reset_heads(head, &alloy_rlp::encode(&header)).await.unwrap();
            let flat = Arc::new(
                FlatStore::open(store.pool(), store.writer(), 11155111, u64::MAX, Default::default()).await.unwrap(),
            );
            let tree = Arc::new(LayerTree::new(flat.clone(), 4));
            tree.reset(head, None).await.unwrap();
            let view = Arc::new(StateView::new(store, tree, flat, proofs, crate::bal::ServingLag::uniform(2)));
            for address in watched {
                // As the sync's baseline would record it.
                let (balance, nonce, code) = &known[address];
                view.watch(*address, "test").await.unwrap();
                let code_hash = if code.is_empty() { alloy_primitives::KECCAK256_EMPTY } else { alloy_primitives::keccak256(code) };
                let mut facts = StateDiff::default();
                facts.accounts.insert(
                    account_key(*address),
                    crate::layers::Account { balance: U256::from(*balance), nonce: *nonce, code_hash }.into(),
                );
                if !code.is_empty() {
                    facts.codes.insert(code_hash, code.clone());
                }
                view.learn(head.hash, facts).await;
            }
            let exec = ExecHead { head, header };
            view.confirm(exec.clone());
            let evm = LocalEvm::new(
                view.clone(),
                Arc::new(NoAncestors),
                crate::chain::sepolia_spec(),
                11155111,
                0,
                std::time::Duration::from_secs(20),
                true,
            );
            Self { view, evm, mock, path, exec }
        }

        fn mock_delay(&mut self, delay: std::time::Duration) {
            *self.mock.delay.lock().unwrap() = delay;
        }

        fn requests(&self) -> usize {
            self.mock.log.lock().unwrap().len()
        }

        async fn run(&self, method: &str, call: Value) -> Option<Outcome> {
            self.evm.execute(method, &json!([call, "latest"])).await
        }

        async fn estimate(&self, call: &Value) -> u64 {
            match self.run("eth_estimateGas", call.clone()).await {
                Some(Outcome::Ok(gas)) => u64::from_str_radix(gas.as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
                other => panic!("estimate failed: {other:?}"),
            }
        }

        /// Whether the call succeeds with `gas` as its limit.
        async fn enough(&self, call: &Value, gas: u64) -> bool {
            let mut call = call.clone();
            call["gas"] = json!(format!("{gas:#x}"));
            matches!(self.run("eth_call", call).await, Some(Outcome::Ok(_)))
        }

        async fn cleanup(self) {
            self.view.store.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    fn word(value: u64) -> Value {
        json!(B256::from(U256::from(value)).to_string())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_misses_are_verified_once_and_warm_requests_stay_local() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call.clone()).await, Some(Outcome::Ok(word(42))));
        let cold = setup.requests();
        assert!(cold > 0, "a cold call needs verified lookups");
        // Warm: the shared verified cache answers everything.
        assert_eq!(setup.run("eth_call", call.clone()).await, Some(Outcome::Ok(word(42))));
        assert!(matches!(setup.run("eth_estimateGas", call.clone()).await, Some(Outcome::Ok(_))));
        assert!(matches!(setup.run("eth_createAccessList", call).await, Some(Outcome::Ok(_))));
        assert_eq!(setup.requests(), cold, "warm requests reached the network");
        assert!(setup.evm.status()["local_state_hits"].as_u64().unwrap() > 0);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn generated_access_lists_charge_the_same_gas_with_legacy_price_fields() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let expected = setup.run("eth_createAccessList", call.clone()).await;
        let mut legacy = call;
        legacy["gasPrice"] = json!("0x0");
        assert!(matches!(&expected, Some(Outcome::Ok(_))));
        assert_eq!(setup.run("eth_createAccessList", legacy).await, expected);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn access_lists_preserve_unused_entries_and_meter_them() {
        let setup = Setup::new(&[]).await;
        let mut call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let Some(Outcome::Ok(plain)) = setup.run("eth_createAccessList", call.clone()).await else {
            panic!("expected a locally generated access list");
        };
        call["accessList"] = json!([{"address": WRITER.to_string(), "storageKeys": []}]);
        let Some(Outcome::Ok(seeded)) = setup.run("eth_createAccessList", call).await else {
            panic!("expected a locally generated access list");
        };
        assert!(seeded["accessList"].as_array().unwrap().iter().any(|item| item["address"] == WRITER.to_string()));
        let gas = |result: &Value| u64::from_str_radix(
            result["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16
        ).unwrap();
        let (cfg, _) = environment(&crate::chain::sepolia_spec(), 11155111, &setup.exec.header);
        assert_eq!(gas(&seeded) - gas(&plain), cfg.gas_params.tx_access_list_address_cost());
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn access_list_execution_zeroes_base_fee_only_for_fee_free_calls() {
        let setup = Setup::new(&[]).await;
        let mut call = json!({"from": WALLET.to_string(), "to": BASE_FEE_READER.to_string()});
        let Some(Outcome::Ok(fee_free)) = setup.run("eth_createAccessList", call.clone()).await else {
            panic!("expected an access list for a fee-free call");
        };
        assert_eq!(fee_free["accessList"], json!([]));
        let base = setup.exec.header.base_fee_per_gas.unwrap();
        assert!(base > 0);
        call["gasPrice"] = json!(format!("{base:#x}"));
        let Some(Outcome::Ok(priced)) = setup.run("eth_createAccessList", call).await else {
            panic!("expected an access list for a priced call");
        };
        assert_eq!(priced["accessList"][0]["storageKeys"][0], word(1));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn misses_are_found_first_and_fetched_together() {
        let mut setup = Setup::new(&[]).await;
        // Every lookup takes 300 ms. One at a time, this call needs five
        // (sender, fee recipient, READER's account, its code, its slot): 1.5 s.
        setup.mock_delay(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call).await, Some(Outcome::Ok(word(42))));
        // Named accounts (with READER's code) at once, then the slot a
        // speculative pass found: two rounds of lookups.
        assert!(started.elapsed() < std::time::Duration::from_millis(1_100), "{:?}", started.elapsed());
        let status = setup.evm.status();
        assert!(status["speculative_passes"].as_u64().unwrap() >= 1);
        assert_eq!(status["late_misses"], 0, "the exact pass needed no lookup");
        assert_eq!(status["cold_requests"], 1);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn estimate_searches_in_memory_and_its_result_is_sufficient() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": WRITER.to_string()});
        let Some(Outcome::Ok(estimate)) = setup.run("eth_estimateGas", call.clone()).await else {
            panic!("estimate failed");
        };
        let estimate = u64::from_str_radix(estimate.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        // Each piece of state was fetched once, however many search iterations ran.
        let log = setup.mock.log.lock().unwrap().clone();
        let distinct: BTreeSet<String> = log.iter().map(|request| request["params"].to_string()).collect();
        assert_eq!(distinct.len(), log.len(), "a lookup was repeated during the search");
        // The estimate is enough, a clearly lower limit is not.
        let with_gas = |gas: u64| {
            let mut call = call.clone();
            call["gas"] = json!(format!("{gas:#x}"));
            call
        };
        assert!(matches!(setup.run("eth_call", with_gas(estimate)).await, Some(Outcome::Ok(_))));
        assert!(!matches!(setup.run("eth_call", with_gas(estimate * 9 / 10)).await, Some(Outcome::Ok(_))));
        assert!(estimate < TX_GAS_LIMIT_CAP);
        assert_eq!(setup.requests(), log.len());
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transfers_that_run_no_code_are_estimated_exactly() {
        let setup = Setup::new(&[]).await;
        let wallet = WALLET.to_string();
        // What Geth 1.17 answers on Sepolia for the same requests (measured
        // 2026-11-30): 21000 with value, 15000 without (EIP-2780).
        for (to, value, expected) in [(FRIEND, "0x1", 21_000), (FRIEND, "0x0", 15_000), (FRESH, "0x0", 15_000)] {
            let call = json!({"from": wallet, "to": to.to_string(), "value": value});
            let estimate = setup.estimate(&call).await;
            assert_eq!(estimate, expected, "{to} {value}");
            assert!(setup.enough(&call, estimate).await);
            assert!(!setup.enough(&call, estimate - 1).await);
        }
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn other_estimates_follow_the_reference_search() {
        let setup = Setup::new(&[]).await;
        let wallet = WALLET.to_string();
        let slot = B256::with_last_byte(1).to_string();
        // Transfers Geth does not shortcut either: an access list, or value
        // that creates the recipient. The numbers are Geth 1.17's on Sepolia
        // for the same requests (measured 2026-11-30); they come out of the
        // search, a little above the exact cost.
        for (call, expected) in [
            (json!({"from": wallet, "to": FRIEND.to_string(), "value": "0x1",
                "accessList": [{"address": WRITER.to_string(), "storageKeys": []}]}), 25_521),
            (json!({"from": wallet, "to": FRIEND.to_string(), "value": "0x1",
                "accessList": [{"address": WRITER.to_string(), "storageKeys": [slot]}]}), 29_577),
            (json!({"from": wallet, "to": FRESH.to_string(), "value": "0x1"}), 207_391),
        ] {
            let estimate = setup.estimate(&call).await;
            assert_eq!(estimate, expected, "{call}");
            assert!(setup.enough(&call, estimate).await);
        }
        // A refund is paid after execution: the limit needed is above the gas
        // used. The estimate covers it and stays within 1.5% of the least.
        for to in [CLEARER, WRITER] {
            let call = json!({"from": wallet, "to": to.to_string()});
            let estimate = setup.estimate(&call).await;
            assert!(setup.enough(&call, estimate).await, "{to}");
            assert!(!setup.enough(&call, estimate - estimate * 16 / 1000).await, "{to}");
        }
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fee_free_calls_read_a_zero_base_fee_and_estimates_the_real_one() {
        let setup = Setup::new(&[]).await;
        let base = setup.exec.header.base_fee_per_gas.unwrap();
        let mut echo = json!({"from": WALLET.to_string(), "to": BASE_FEE_ECHO.to_string()});
        assert_eq!(setup.run("eth_call", echo.clone()).await, Some(Outcome::Ok(word(0))));
        echo["gasPrice"] = json!(format!("{base:#x}"));
        assert_eq!(setup.run("eth_call", echo).await, Some(Outcome::Ok(word(base))));
        // BASE_FEE_READER loads a slot only when BASEFEE is not zero.
        let mut reader = json!({"from": WALLET.to_string(), "to": BASE_FEE_READER.to_string()});
        let fee_free = setup.estimate(&reader).await;
        reader["gasPrice"] = json!(format!("{base:#x}"));
        assert_eq!(fee_free, setup.estimate(&reader).await);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reverts_return_their_data() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": REVERTER.to_string()});
        for method in ["eth_call", "eth_estimateGas"] {
            match setup.run(method, call.clone()).await {
                Some(Outcome::Revert { message, data }) => {
                    assert_eq!(message, "execution reverted");
                    assert_eq!(data, Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]));
                }
                other => panic!("{method}: expected a revert, got {other:?}"),
            }
        }
        // eth_createAccessList reports the failure next to its result.
        let Some(Outcome::Ok(list)) = setup.run("eth_createAccessList", call).await else {
            panic!("access list failed");
        };
        assert_eq!(list["error"], "execution reverted");
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proven_state_is_kept_and_only_watched_rows_are_pinned() {
        let setup = Setup::new(&[WRITER]).await;
        let flat = &setup.view.flat;
        // Both slots are recorded at the synced head (the disk block here).
        setup.run("eth_call", json!({"from": WALLET.to_string(), "to": READER.to_string()})).await;
        setup.run("eth_call", json!({"from": WALLET.to_string(), "to": WRITER.to_string()})).await;
        let reader_slot = (account_key(READER), slot_key(U256::from(1)));
        let writer_slot = (account_key(WRITER), slot_key(U256::from(5)));
        assert_eq!(flat.slot_pinned(reader_slot.0, reader_slot.1).await.unwrap(), Some(false));
        assert_eq!(flat.slot_pinned(writer_slot.0, writer_slot.1).await.unwrap(), Some(true));
        // Unwatching unpins; watching pins existing rows.
        setup.view.unwatch(WRITER).await.unwrap();
        assert_eq!(flat.slot_pinned(writer_slot.0, writer_slot.1).await.unwrap(), Some(false));
        setup.view.watch(READER, "test").await.unwrap();
        assert_eq!(flat.slot_pinned(reader_slot.0, reader_slot.1).await.unwrap(), Some(true));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_blocks_update_reads_and_execution_without_lookups() {
        let setup = Setup::new(&[WALLET]).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call.clone()).await, Some(Outcome::Ok(word(42))));
        let before = setup.requests();
        // The next verified block: the wallet pays and READER's slot changes.
        let header = Header {
            number: setup.exec.header.number + 1,
            parent_hash: setup.exec.head.hash,
            ..setup.exec.header.clone()
        };
        let head = Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash };
        let index = BlockAccessIndex::new(1);
        let mut wallet = AccountChanges::new(WALLET);
        wallet.balance_changes.push(BalanceChange::new(index, U256::from(5)));
        wallet.nonce_changes.push(NonceChange::new(index, 5));
        let mut reader = AccountChanges::new(READER);
        reader
            .storage_changes
            .push(SlotChanges::new(U256::from(1), vec![StorageChange::new(index, U256::from(43))]));
        setup.view.tree.apply(head, StateDiff::from_bal(&[wallet, reader])).await.unwrap();
        setup.view.confirm(ExecHead { head, header });
        let view = &setup.view;
        let wallet = WALLET.to_string();
        assert_eq!(view.read("eth_getBalance", &json!([wallet, "latest"])).await, Some(json!("0x5")));
        assert_eq!(view.read("eth_getTransactionCount", &json!([wallet, "latest"])).await, Some(json!("0x5")));
        assert_eq!(setup.run("eth_call", call).await, Some(Outcome::Ok(word(43))));
        assert_eq!(setup.requests(), before, "a verified block needed a lookup");
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watched_reads_make_no_outbound_calls_when_synced() {
        let setup = Setup::new(&[WALLET, READER]).await;
        // Record one slot of READER, as an earlier cold read would.
        let mut facts = StateDiff::default();
        facts.storage.entry(account_key(READER)).or_default().insert(slot_key(U256::from(1)), U256::from(42));
        setup.view.learn(setup.exec.head.hash, facts).await;
        let wallet = WALLET.to_string();
        let view = &setup.view;
        assert_eq!(view.read("eth_getBalance", &json!([wallet, "latest"])).await, Some(json!("0xde0b6b3a7640000")));
        assert_eq!(view.read("eth_getTransactionCount", &json!([wallet, "latest"])).await, Some(json!("0x4")));
        assert_eq!(view.read("eth_getCode", &json!([wallet, "latest"])).await, Some(json!("0x")));
        assert_eq!(
            view.read("eth_getStorageAt", &json!([READER.to_string(), "0x1", "latest"])).await,
            Some(word(42))
        );
        assert_eq!(setup.requests(), 0, "a watched read left this machine");
        // An unknown slot: one proof lookup, then local.
        let unknown = json!([READER.to_string(), "0x7", "latest"]);
        assert_eq!(view.read("eth_getStorageAt", &unknown).await, Some(word(0)));
        let after = setup.requests();
        assert!(after > 0);
        assert_eq!(view.read("eth_getStorageAt", &unknown).await, Some(word(0)));
        assert_eq!(setup.requests(), after);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_known_nonce_is_reported_only_while_the_state_is_served() {
        let setup = Setup::new(&[WALLET]).await;
        let view = &setup.view;
        assert_eq!(view.known_nonce(WALLET).await, Some(4));
        // Not known locally: nothing is looked up for it.
        assert_eq!(view.known_nonce(READER).await, None);
        assert_eq!(setup.requests(), 0);
        // Too far behind, or nothing published: not decided locally.
        view.set_lag(Some(3));
        assert_eq!(view.known_nonce(WALLET).await, None);
        view.clear();
        assert_eq!(view.known_nonce(WALLET).await, None);
        setup.cleanup().await;
    }

    /// SNAP peers that do not serve the requested root.
    fn peers_without_the_state(count: u8) -> (Arc<crate::snap::Snap>, Arc<crate::snap::tests::MockTransport>) {
        use crate::snap::{Failure, tests::{peer, snap_with}};
        let peers = (1..=count).map(|n| (peer(n), 2)).collect();
        snap_with(peers, Arc::new(|_, _| (std::time::Duration::ZERO, Err(Failure::Unavailable("root not served".into())))))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proof_endpoints_are_asked_only_for_state_peers_could_not_provide() {
        let (snap, peers) = peers_without_the_state(2);
        let setup = Setup::with_sources(&[], Some(snap), true).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call.clone()).await, Some(Outcome::Ok(word(42))));
        // Every value was asked of peers before an endpoint saw it.
        let asked_of_peers = peers.log.lock().unwrap().len();
        assert!(asked_of_peers > 0, "peers were not asked first");
        let at_endpoints = setup.requests();
        assert!(at_endpoints > 0, "the endpoints did not fill in");
        assert!(setup.view.heal_counts()[3] > 0);
        // Once proven, the state is local: neither source is asked again.
        assert_eq!(setup.run("eth_call", call).await, Some(Outcome::Ok(word(42))));
        assert_eq!((peers.log.lock().unwrap().len(), setup.requests()), (asked_of_peers, at_endpoints));
        // The same order for a plain read.
        let balance = setup.view.read("eth_getBalance", &json!([FRIEND.to_string(), "latest"])).await;
        assert_eq!(balance, Some(json!("0x5")));
        assert!(peers.log.lock().unwrap().len() > asked_of_peers);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_endpoints_state_peers_cannot_provide_is_not_answered() {
        let (snap, peers) = peers_without_the_state(2);
        let setup = Setup::with_sources(&[], Some(snap), false).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        // `None`: the caller forwards it, or fails when no provider is configured.
        assert_eq!(setup.run("eth_call", call).await, None);
        assert!(setup.view.read("eth_getBalance", &json!([FRIEND.to_string(), "latest"])).await.is_none());
        assert!(!peers.log.lock().unwrap().is_empty());
        assert_eq!(setup.requests(), 0, "an endpoint was contacted without being configured");
        assert_eq!(setup.view.heal_counts()[3], 0);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn with_no_snap_peer_connected_the_endpoints_answer_at_once() {
        let (snap, peers) = peers_without_the_state(0);
        let setup = Setup::with_sources(&[], Some(snap), true).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call).await, Some(Outcome::Ok(word(42))));
        assert!(peers.log.lock().unwrap().is_empty());
        assert!(setup.requests() > 0);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn requests_that_cannot_be_answered_exactly_are_forwarded() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        // Historical block, state overrides, EIP-7702 fields.
        assert_eq!(setup.evm.execute("eth_call", &json!([call, "0x1"])).await, None);
        assert_eq!(setup.evm.execute("eth_call", &json!([call, "latest", {}])).await, None);
        let mut delegated = call.clone();
        delegated["authorizationList"] = json!([]);
        assert_eq!(setup.evm.execute("eth_call", &json!([delegated, "latest"])).await, None);
        // The head's own number and hash are current.
        let number = format!("{:#x}", setup.exec.head.number);
        assert!(setup.evm.execute("eth_call", &json!([call, number])).await.is_some());
        let by_hash = json!([call, {"blockHash": setup.exec.head.hash.to_string()}]);
        assert!(setup.evm.execute("eth_call", &by_hash).await.is_some());
        // Not synced: forwarded, and nothing was looked up for it.
        setup.view.clear();
        let before = setup.requests();
        assert_eq!(setup.evm.execute("eth_call", &json!([call, "latest"])).await, None);
        assert_eq!(setup.requests(), before);
        assert!(setup.evm.status()["fallbacks"].as_u64().unwrap() >= 4);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_work_past_the_budget_is_forwarded_or_refused() {
        let mut setup = Setup::new(&[]).await;
        setup.evm.budget = std::time::Duration::ZERO;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call.clone()).await, None);
        assert_eq!(setup.requests(), 0);
        assert_eq!(setup.evm.status()["over_budget"], 1);
        setup.evm.forward_over_budget = false;
        assert!(matches!(setup.run("eth_call", call).await, Some(Outcome::Error { .. })));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_budget_bounds_slow_providers() {
        let mut setup = Setup::new(&[]).await;
        setup.mock_delay(std::time::Duration::from_secs(3));
        setup.evm.budget = std::time::Duration::from_millis(700);
        let started = std::time::Instant::now();
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        assert_eq!(setup.run("eth_call", call).await, None);
        // Ends at the budget, not after the provider's 3 s answer.
        assert!(started.elapsed() < std::time::Duration::from_millis(1_500), "{:?}", started.elapsed());
        assert_eq!(setup.evm.status()["over_budget"], 1);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_estimate_stays_on_its_block_while_newer_blocks_are_published() {
        let call = json!({"from": WALLET.to_string(), "to": WRITER.to_string()});
        // Reference: the estimate at N on its own.
        let reference = Setup::new(&[]).await;
        let at_n = reference.run("eth_estimateGas", call.clone()).await;
        assert!(matches!(at_n, Some(Outcome::Ok(_))));
        reference.cleanup().await;

        let mut setup = Setup::new(&[]).await;
        // Slow cold lookups, so the request spans the publishing below.
        setup.mock_delay(std::time::Duration::from_millis(300));
        let params = json!([call.clone(), "latest"]);
        let request = setup.evm.execute("eth_estimateGas", &params);
        let publish = async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            // N+1 writes WRITER's slot 5 (its sstore then costs far less gas);
            // N+2 and N+3 follow. Each is published as the new served head.
            let mut parent = setup.exec.clone();
            for n in 1..=3u8 {
                let header = Header { number: parent.header.number + 1, parent_hash: parent.head.hash, ..parent.header.clone() };
                let head = Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash };
                let mut change = AccountChanges::new(WRITER);
                if n == 1 {
                    change.storage_changes.push(SlotChanges::new(
                        U256::from(5),
                        vec![StorageChange::new(BlockAccessIndex::new(1), U256::from(7))],
                    ));
                }
                setup.view.tree.apply(head, StateDiff::from_bal(&[change])).await.unwrap();
                parent = ExecHead { head, header };
                setup.view.confirm(parent.clone());
            }
            parent
        };
        let (pinned, newest) = tokio::join!(request, publish);
        assert_eq!(pinned, at_n, "the estimate mixed in newer blocks");
        // The newer state does change the answer, so the check above means something.
        setup.mock_delay(std::time::Duration::ZERO);
        assert_eq!(setup.view.fresh_head().unwrap(), newest);
        let after = setup.run("eth_estimateGas", call).await;
        assert_ne!(after, at_n);
        setup.cleanup().await;
    }

    /// Publishes the block after `parent` (READER's slot 1 becomes `value`),
    /// verified or provisional, with its header recorded as the sync records
    /// headers.
    async fn advance(setup: &Setup, parent: &ExecHead, value: u64, verified: bool) -> ExecHead {
        let header = Header { number: parent.header.number + 1, parent_hash: parent.head.hash, ..parent.header.clone() };
        let head = Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash };
        let mut change = AccountChanges::new(READER);
        change.storage_changes.push(SlotChanges::new(
            U256::from(1),
            vec![StorageChange::new(BlockAccessIndex::new(1), U256::from(value))],
        ));
        setup.view.tree.apply(head, StateDiff::from_bal(&[change])).await.unwrap();
        setup.view.store.record_head(head, &alloy_rlp::encode(&header)).await.unwrap();
        let exec = ExecHead { head, header };
        setup.view.confirm_with(exec.clone(), verified);
        exec
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retained_older_block_is_answered_locally_at_that_block() {
        // Faults.md 3.1: a request naming block N after N+1 is served.
        let setup = Setup::new(&[]).await;
        let n = setup.exec.head;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let newest = advance(&setup, &setup.exec, 43, true).await;
        let evm = &setup.evm;
        let at = |tag: Value| { let params = json!([call.clone(), tag]); async move { evm.execute("eth_call", &params).await } };
        assert_eq!(at(json!("latest")).await, Some(Outcome::Ok(word(43))));
        let got = at(json!(format!("{:#x}", n.number))).await;
        assert_eq!(got, Some(Outcome::Ok(word(42))), "N by number");
        assert_eq!(at(json!({"blockHash": n.hash.to_string()})).await, Some(Outcome::Ok(word(42))), "N by hash");
        assert_eq!(at(json!(format!("{:#x}", newest.head.number))).await, Some(Outcome::Ok(word(43))), "N+1 by number");
        // Not answered here (forwarded): a block above the served one, a hash
        // off the served chain, and tags with other meanings.
        assert_eq!(at(json!(format!("{:#x}", newest.head.number + 1))).await, None);
        assert_eq!(at(json!({"blockHash": B256::repeat_byte(9).to_string()})).await, None);
        assert_eq!(at(json!("earliest")).await, None);
        // State reads take the same route.
        let view = &setup.view;
        let slot = |tag: Value| { let params = json!([READER.to_string(), "0x1", tag]); async move { view.read("eth_getStorageAt", &params).await } };
        assert_eq!(slot(json!(format!("{:#x}", n.number))).await, Some(json!(format!("{:#066x}", 42))));
        assert_eq!(slot(json!("latest")).await, Some(json!(format!("{:#066x}", 43))));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_older_block_above_the_newest_verified_one_is_not_answered() {
        // N verified (the setup), then N+1 and N+2 only provisional.
        let setup = Setup::new(&[]).await;
        let n = setup.exec.head;
        let first = advance(&setup, &setup.exec, 43, false).await;
        advance(&setup, &first, 44, false).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let evm = &setup.evm;
        let at = |number: u64| { let params = json!([call.clone(), format!("{number:#x}")]); async move { evm.execute("eth_call", &params).await } };
        assert_eq!(at(first.head.number).await, None, "a provisional older block is not served as verified");
        assert_eq!(at(n.number).await, Some(Outcome::Ok(word(42))));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_just_behind_waits_for_the_next_block_instead_of_forwarding() {
        let setup = Setup::new(&[]).await;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        // One block past the bound of 2: worth waiting for.
        setup.view.set_lag(Some(3));
        let request = setup.run("eth_call", call.clone());
        let catch_up = async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            setup.view.set_lag(Some(0));
        };
        let (outcome, ()) = tokio::join!(request, catch_up);
        assert_eq!(outcome, Some(Outcome::Ok(word(42))));
        assert_eq!(setup.view.lag_wait_status(), json!({"waited": 1, "caught_up": 1}));
        // Far behind: forwarded at once, without waiting.
        setup.view.set_lag(Some(9));
        let started = std::time::Instant::now();
        assert_eq!(setup.run("eth_call", call).await, None);
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
        assert_eq!(setup.view.lag_wait_status()["waited"], 1);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn head_advancement_beyond_retention_does_not_invalidate_execution() {
        let mut setup = Setup::new(&[]).await;
        // Each cold lookup takes 800 ms; meanwhile five blocks arrive and the
        // disk layer (depth 4) is flattened past the request's block.
        setup.mock_delay(std::time::Duration::from_millis(800));
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let params = json!([call, "latest"]);
        let request = setup.evm.execute("eth_call", &params);
        let advance = async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let mut parent = setup.exec.head;
            for n in 1..=5u8 {
                let head = Head { number: parent.number + 1, hash: B256::repeat_byte(0xa0 + n), parent: parent.hash };
                setup.view.tree.apply(head, StateDiff::default()).await.unwrap();
                setup.view.tree.cap().await.unwrap();
                parent = head;
            }
        };
        let (outcome, ()) = tokio::join!(request, advance);
        assert_eq!(outcome, Some(Outcome::Ok(word(42))));
        assert_eq!(setup.evm.status()["expired_snapshots"], 0);
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn staleness_bounds_differ_by_request_class_and_forwards_say_why() {
        let setup = Setup::new(&[WALLET]).await;
        let view = &setup.view;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        let wallet = WALLET.to_string();
        // Two blocks behind: reads, nonces and calls are served, estimates
        // (bound 1) are forwarded.
        view.set_lag(Some(2));
        assert!(view.read("eth_getBalance", &json!([wallet, "latest"])).await.is_some());
        assert!(view.read("eth_getTransactionCount", &json!([wallet, "latest"])).await.is_some());
        assert!(setup.run("eth_call", call.clone()).await.is_some());
        assert!(setup.run("eth_estimateGas", call.clone()).await.is_none());
        assert_eq!(setup.evm.status()["fallback_reasons"]["lag"], 1);
        // One block behind: estimates too.
        view.set_lag(Some(1));
        assert!(setup.run("eth_estimateGas", call.clone()).await.is_some());
        // Head unknown, or never synced: forwarded with that reason.
        view.set_lag(None);
        assert!(view.read("eth_getBalance", &json!([wallet, "latest"])).await.is_none());
        view.clear();
        assert!(view.read("eth_getBalance", &json!([wallet, "latest"])).await.is_none());
        let reasons = view.forward_reasons();
        assert_eq!((reasons["beacon_unknown"].as_u64(), reasons["not_ready"].as_u64()), (Some(1), Some(1)));
        // Local answers are counted by the lag they were served at.
        let by_lag = view.served_by_lag();
        assert_eq!((by_lag["2"].as_u64(), by_lag["1"].as_u64()), (Some(3), Some(1)));
        setup.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lagging_head_is_served_only_within_the_bound() {
        let setup = Setup::new(&[]).await;
        let view = &setup.view;
        let call = json!({"from": WALLET.to_string(), "to": READER.to_string()});
        // Peers dropped: the chain head moved on, the store did not (max 2).
        for (lag, served) in [(Some(1), true), (Some(2), true), (Some(3), false), (None, false)] {
            view.set_lag(lag);
            assert_eq!(view.fresh_head().is_some(), served, "lag {lag:?}");
            assert_eq!(setup.run("eth_call", call.clone()).await.is_some(), served, "lag {lag:?}");
        }
        // Catching up clears the lag.
        view.confirm(setup.exec.clone());
        assert!(view.fresh_head().is_some());
        // However small the lag, a confirmation older than MAX_HEAD_AGE is not served.
        view.confirm_at(setup.exec.clone(), Instant::now() - MAX_HEAD_AGE - std::time::Duration::from_secs(1));
        assert!(view.fresh_head().is_none());
        setup.cleanup().await;
    }

    #[test]
    fn access_lists_keep_slots_of_excluded_contracts() {
        let mut tracer = AccessListTracer::default();
        let (sender, contract, callee, precompile) = (WALLET, READER, WRITER, Address::with_last_byte(1));
        tracer.touched.entry(contract).or_default().insert(B256::with_last_byte(1));
        tracer.touch(sender);
        tracer.touch(callee);
        tracer.touch(precompile);
        let excluded = BTreeSet::from([sender, contract, precompile]);
        let list = tracer.list(&excluded);
        let addresses: Vec<Address> = list.0.iter().map(|item| item.address).collect();
        // The recipient's slots stay; address-only exclusions are dropped.
        assert_eq!(addresses, vec![contract, callee]);
        assert_eq!(list.0[0].storage_keys, vec![B256::with_last_byte(1)]);
    }

    #[test]
    fn revert_reasons_are_decoded() {
        let mut output = vec![0x08, 0xc3, 0x79, 0xa0];
        output.extend(B256::from(U256::from(32)).0);
        output.extend(B256::from(U256::from(5)).0);
        let mut text = [0u8; 32];
        text[..5].copy_from_slice(b"nope!");
        output.extend(text);
        assert_eq!(revert_message(&output), "execution reverted: nope!");
        assert_eq!(revert_message(&[1, 2, 3]), "execution reverted");
    }

    #[test]
    fn sepolia_execution_rules_follow_the_fork_schedule() {
        let spec = crate::chain::sepolia_spec();
        assert_eq!(spec_at(&spec, 1_791_294_816), SpecId::AMSTERDAM);
        assert_eq!(spec_at(&spec, 1_791_294_815), SpecId::OSAKA);
        let header = Header {
            timestamp: 1_791_294_816,
            excess_blob_gas: Some(0),
            slot_number: Some(9),
            ..Default::default()
        };
        let (cfg, block) = environment(&spec, 11155111, &header);
        assert!(cfg.enable_amsterdam_eip8037 && cfg.enable_amsterdam_eip2780);
        assert_eq!(block.slot_num, 9);
        assert!(block.blob_excess_gas_and_price.is_some());
    }
}
