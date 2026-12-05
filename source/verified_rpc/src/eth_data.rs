//! Recent execution data authenticated against consensus-verified headers.
//! No peer-provided transaction, receipt or log is returned before root checks.
use crate::{bal::VerifiedHeader, network::PeerSessionInfo};
use alloy_consensus::{Transaction, TxReceipt};
use alloy_primitives::{B256, Bloom};
use dashmap::DashMap;
use reth_eth_wire::{GetBlockBodies, GetReceipts, GetReceipts70};
use reth_network::{NetworkHandle, PeerRequest};
use reth_network_api::PeerId;
use reth_primitives::{BlockBody, Receipt};
use reth_primitives_traits::SignerRecoverable;
use serde_json::{Value, json};
use futures_util::StreamExt;
use std::{collections::{HashMap, VecDeque}, sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, time::{Duration, Instant}};
use tokio::sync::{Semaphore, oneshot};

const MAX_BYTES: usize = 8 << 20;
/// Verified blocks kept in memory: the fee sampling window, a receipt search
/// and repeated log queries reuse them instead of asking peers again.
const CACHED_BLOCKS: usize = 32;
/// Verified receipt lists kept in memory (log queries look at receipts first).
const CACHED_RECEIPTS: usize = 256;
/// Fetches from peers at once, and their recent durations per block (for
/// estimates).
const PERMITS: usize = 4;
const TIMED_FETCHES: usize = 64;
/// Assumed per block until some fetches were measured (measured on Sepolia
/// with batched receipts: about 30 ms).
const FETCH_ESTIMATE_MS: u64 = 100;
/// Blocks whose receipts are asked for in one request, and the time a peer
/// gets to answer it (one block: SINGLE_TIMEOUT).
const RECEIPT_BATCH: usize = 16;
const BATCH_TIMEOUT: Duration = Duration::from_secs(6);
const SINGLE_TIMEOUT: Duration = Duration::from_secs(3);

pub struct VerifiedBlock {
    pub header: VerifiedHeader,
    pub body: BlockBody,
    pub receipts: Vec<Receipt>,
}

/// A block's receipts, checked against its header without the body.
pub struct VerifiedReceipts {
    pub header: VerifiedHeader,
    pub receipts: Vec<Receipt>,
}

/// Checks receipts against the header alone: the receipt root (which
/// authenticates them), their combined bloom, and before Amsterdam the gas.
pub fn verify_receipts(header: &VerifiedHeader, receipts: &[Receipt]) -> anyhow::Result<()> {
    anyhow::ensure!(alloy_rlp::encode(receipts.to_vec()).len() <= MAX_BYTES, "receipt budget exceeded");
    let h = &header.header;
    anyhow::ensure!(h.hash_slow() == header.head.hash, "header hash mismatch");
    anyhow::ensure!(Receipt::calculate_receipt_root_no_memo(receipts) == h.receipts_root, "receipt root mismatch");
    let mut gas = 0;
    let mut bloom = Bloom::ZERO;
    for receipt in receipts {
        anyhow::ensure!(receipt.cumulative_gas_used >= gas, "decreasing cumulative gas");
        gas = receipt.cumulative_gas_used;
        bloom |= receipt.bloom();
    }
    anyhow::ensure!(bloom == h.logs_bloom, "receipt bloom mismatch");
    // Before Amsterdam the last cumulative gas equals the header's gasUsed.
    // From Amsterdam (headers with a block access list hash) block gas is
    // accounted separately from receipt gas, so they differ by design (seen
    // on Sepolia: header 64.8M vs receipts 86.5M). The receipts are already
    // authenticated by the receipts root above.
    if h.block_access_list_hash.is_none() {
        anyhow::ensure!(gas == h.gas_used, "receipt gas mismatch");
    }
    Ok(())
}

pub fn verify(header: VerifiedHeader, body: BlockBody, receipts: Vec<Receipt>) -> anyhow::Result<VerifiedBlock> {
    anyhow::ensure!(alloy_rlp::encode(&body).len() <= MAX_BYTES, "body budget exceeded");
    verify_receipts(&header, &receipts)?;
    let h = &header.header;
    anyhow::ensure!(alloy_consensus::proofs::calculate_transaction_root(&body.transactions) == h.transactions_root, "transaction root mismatch");
    anyhow::ensure!(body.calculate_ommers_root() == h.ommers_hash, "ommers root mismatch");
    anyhow::ensure!(body.calculate_withdrawals_root() == h.withdrawals_root, "withdrawals root mismatch");
    anyhow::ensure!(receipts.len() == body.transactions.len(), "incomplete receipt list");
    let mut gas = 0;
    for (receipt, transaction) in receipts.iter().zip(&body.transactions) {
        anyhow::ensure!(receipt.cumulative_gas_used - gas <= transaction.gas_limit(), "receipt exceeds transaction gas");
        anyhow::ensure!(receipt.tx_type == transaction.tx_type(), "receipt type mismatch");
        gas = receipt.cumulative_gas_used;
    }
    Ok(VerifiedBlock { header, body, receipts })
}

pub struct EthData {
    network: NetworkHandle,
    peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    permits: Semaphore,
    cache: Mutex<HashMap<B256, Arc<VerifiedBlock>>>,
    receipt_cache: Mutex<HashMap<B256, Arc<VerifiedReceipts>>>,
    /// Blocks waiting for or being fetched.
    queued: AtomicUsize,
    /// Recent fetch times per block delivered: batched receipt requests
    /// (what log queries need, and what estimates use) and the rest.
    receipt_times: Mutex<VecDeque<u64>>,
    times: Mutex<VecDeque<u64>>,
    /// Where the next fetch starts in the peer list, so fetches are spread.
    next_peer: AtomicUsize,
    /// Fetch outcomes by client: answered, did not have it, timed out.
    by_client: Mutex<std::collections::BTreeMap<String, [u64; 3]>>,
}

/// Counts blocks as queued while alive, also when the fetch is cancelled.
struct Queued<'a>(&'a AtomicUsize, usize);

impl<'a> Queued<'a> {
    fn new(counter: &'a AtomicUsize, blocks: usize) -> Self {
        counter.fetch_add(blocks, Ordering::Relaxed);
        Self(counter, blocks)
    }
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

/// Keeps at most `limit` entries, dropping the lowest block first.
fn insert_bounded<T>(cache: &Mutex<HashMap<B256, Arc<T>>>, limit: usize, hash: B256, number: impl Fn(&T) -> u64, value: Arc<T>) {
    let mut cache = cache.lock().unwrap();
    if cache.len() >= limit {
        let oldest = cache.iter().min_by_key(|(_, entry)| number(entry)).map(|(hash, _)| *hash);
        if let Some(oldest) = oldest { cache.remove(&oldest); }
    }
    cache.insert(hash, value);
}

impl EthData {
    pub fn new(network: NetworkHandle, peers: Arc<DashMap<PeerId, PeerSessionInfo>>) -> Self {
        Self { network, peers, permits: Semaphore::new(PERMITS), cache: Default::default(),
            receipt_cache: Default::default(), queued: Default::default(), receipt_times: Default::default(),
            times: Default::default(), next_peer: Default::default(), by_client: Default::default() }
    }
    /// Tests only: a block as if a peer had already served and the crawler verified it.
    #[cfg(test)]
    pub fn seed(&self, block: VerifiedBlock) {
        let hash = block.header.head.hash;
        insert_bounded(&self.cache, CACHED_BLOCKS, hash, |b| b.header.head.number, Arc::new(block));
    }

    /// A verified block that is already in memory.
    pub fn cached(&self, hash: B256) -> Option<Arc<VerifiedBlock>> {
        self.cache.lock().unwrap().get(&hash).cloned()
    }

    pub fn has_receipts(&self, hash: B256) -> bool {
        self.receipt_cache.lock().unwrap().contains_key(&hash) || self.cache.lock().unwrap().contains_key(&hash)
    }

    /// About how long the receipts of `blocks` more would take, behind
    /// those already queued.
    pub fn estimate(&self, blocks: usize) -> Duration {
        let mut times: Vec<u64> = self.receipt_times.lock().unwrap().iter().copied().collect();
        times.sort_unstable();
        let each = times.get(times.len() / 2).copied().unwrap_or(FETCH_ESTIMATE_MS);
        let blocks = (self.queued.load(Ordering::Relaxed) + blocks) as u64;
        Duration::from_millis(blocks * each / PERMITS as u64)
    }

    pub fn status(&self) -> Value {
        let median = |times: &Mutex<VecDeque<u64>>| {
            let mut times: Vec<u64> = times.lock().unwrap().iter().copied().collect();
            times.sort_unstable();
            json!({"ms_per_block_median": times.get(times.len() / 2), "samples": times.len()})
        };
        json!({"queued_blocks": self.queued.load(Ordering::Relaxed), "blocks_cached": self.cache.lock().unwrap().len(),
            "receipts_cached": self.receipt_cache.lock().unwrap().len(),
            "receipt_batches": median(&self.receipt_times), "other_fetches": median(&self.times),
            "by_client": self.by_client.lock().unwrap().iter()
                .map(|(client, [ok, lacked, timeouts])| (client.clone(), json!({"answered": ok, "lacked": lacked, "timeouts": timeouts})))
                .collect::<serde_json::Map<_, _>>()})
    }

    /// The first peer answer that `fetch` turns into a verified value. Peers
    /// are tried in turn, each starting one further along the list so
    /// concurrent fetches spread over them, `per_peer` each, PERMITS fetches
    /// at once. `blocks` is how many blocks are asked for; `delivered` how
    /// many an answer holds (for the time per block).
    async fn from_peers<T, F, Fut>(&self, times: &Mutex<VecDeque<u64>>, per_peer: Duration, blocks: usize, delivered: impl Fn(&T) -> usize, fetch: F) -> anyhow::Result<T>
    where
        F: Fn(PeerId, u8) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let _queued = Queued::new(&self.queued, blocks);
        let result = tokio::time::timeout(per_peer * 3 + Duration::from_secs(4), async {
            let _permit = self.permits.acquire().await?;
            let mut peers: Vec<_> = self.peers.iter().map(|p| (*p.key(), p.session_info.version as u8)).collect();
            if !peers.is_empty() {
                let start = self.next_peer.fetch_add(1, Ordering::Relaxed) % peers.len();
                peers.rotate_left(start);
            }
            let mut last = "no ETH peers".to_owned();
            for (peer, version) in peers.into_iter().take(6) {
                let started = Instant::now();
                let outcome = tokio::time::timeout(per_peer, fetch(peer, version)).await;
                let client = self.peers.get(&peer).map(|info| {
                    // "Geth/v1.17.8-stable-a5790770/linux-amd64/go1.27.1" -> "Geth/v1.17.8"
                    let full = info.session_info.client_version.to_string();
                    full.split('/').take(2).collect::<Vec<_>>().join("/").split('-').next().unwrap_or_default().to_owned()
                }).unwrap_or_default();
                let column = match &outcome { Ok(Ok(_)) => 0, Ok(Err(_)) => 1, Err(_) => 2 };
                self.by_client.lock().unwrap().entry(client).or_default()[column] += 1;
                match outcome {
                    Ok(Ok(value)) => {
                        let count = delivered(&value).max(1) as u64;
                        let mut times = times.lock().unwrap();
                        times.push_back(started.elapsed().as_millis() as u64 / count);
                        if times.len() > TIMED_FETCHES { times.pop_front(); }
                        return Ok(value);
                    }
                    Ok(Err(error)) => last = error.to_string(),
                    Err(_) => last = "ETH data timeout".into(),
                }
            }
            anyhow::bail!("verified ETH data unavailable: {last}")
        }).await;
        result?
    }

    /// Verified receipts of `headers`, in their order: those in memory, the
    /// rest asked of peers RECEIPT_BATCH blocks per request, PERMITS requests
    /// at once. Each block's receipts are checked against its own header.
    pub async fn receipts_many(&self, headers: Vec<VerifiedHeader>) -> anyhow::Result<Vec<Arc<VerifiedReceipts>>> {
        let known = |hash: &B256| -> Option<Arc<VerifiedReceipts>> {
            if let Some(found) = self.receipt_cache.lock().unwrap().get(hash).cloned() { return Some(found); }
            self.cached(*hash).map(|block| Arc::new(VerifiedReceipts { header: block.header.clone(), receipts: block.receipts.clone() }))
        };
        let mut found: HashMap<B256, Arc<VerifiedReceipts>> = HashMap::new();
        let mut missing = Vec::new();
        for header in &headers {
            match known(&header.head.hash) {
                Some(receipts) => { found.insert(header.head.hash, receipts); }
                None => missing.push(header.clone()),
            }
        }
        let batches: Vec<Vec<VerifiedHeader>> = missing.chunks(RECEIPT_BATCH).map(<[VerifiedHeader]>::to_vec).collect();
        let fetched: Vec<anyhow::Result<Vec<VerifiedReceipts>>> = futures_util::stream::iter(batches)
            .map(|batch| self.receipt_batch(batch))
            .buffer_unordered(PERMITS)
            .collect()
            .await;
        for batch in fetched {
            for receipts in batch? {
                let receipts = Arc::new(receipts);
                let hash = receipts.header.head.hash;
                insert_bounded(&self.receipt_cache, CACHED_RECEIPTS, hash, |r| r.header.head.number, receipts.clone());
                found.insert(hash, receipts);
            }
        }
        headers.iter()
            .map(|header| found.get(&header.head.hash).cloned().ok_or_else(|| anyhow::anyhow!("receipts of block {} unavailable", header.head.number)))
            .collect()
    }

    /// Verified blocks for receipts already verified (the bodies are fetched
    /// RECEIPT_BATCH per request), in their order.
    pub async fn blocks_with_receipts(&self, found: Vec<Arc<VerifiedReceipts>>) -> anyhow::Result<Vec<Arc<VerifiedBlock>>> {
        let mut blocks: HashMap<B256, Arc<VerifiedBlock>> = HashMap::new();
        let mut missing = Vec::new();
        for receipts in &found {
            match self.cached(receipts.header.head.hash) {
                Some(block) => { blocks.insert(block.header.head.hash, block); }
                None => missing.push(receipts.clone()),
            }
        }
        let batches: Vec<Vec<Arc<VerifiedReceipts>>> = missing.chunks(RECEIPT_BATCH).map(<[Arc<VerifiedReceipts>]>::to_vec).collect();
        let fetched: Vec<anyhow::Result<Vec<VerifiedBlock>>> = futures_util::stream::iter(batches)
            .map(|batch| self.body_batch(batch))
            .buffer_unordered(PERMITS)
            .collect()
            .await;
        for batch in fetched {
            for block in batch? {
                let block = Arc::new(block);
                let hash = block.header.head.hash;
                insert_bounded(&self.cache, CACHED_BLOCKS, hash, |b| b.header.head.number, block.clone());
                blocks.insert(hash, block);
            }
        }
        found.iter()
            .map(|r| blocks.get(&r.header.head.hash).cloned().ok_or_else(|| anyhow::anyhow!("block {} unavailable", r.header.head.number)))
            .collect()
    }

    async fn body_batch(&self, mut batch: Vec<Arc<VerifiedReceipts>>) -> anyhow::Result<Vec<VerifiedBlock>> {
        let mut done = Vec::with_capacity(batch.len());
        while !batch.is_empty() {
            let part = &batch;
            let per_peer = if part.len() == 1 { SINGLE_TIMEOUT } else { BATCH_TIMEOUT };
            let got = self.from_peers(&self.times, per_peer, part.len(), Vec::len, |peer, _| async move {
                let hashes: Vec<B256> = part.iter().map(|r| r.header.head.hash).collect();
                let (response, receive) = oneshot::channel();
                self.network.send_request(peer, PeerRequest::GetBlockBodies { request: GetBlockBodies(hashes.clone()), response });
                let bodies = receive.await??.0;
                anyhow::ensure!(!bodies.is_empty() && bodies.len() <= hashes.len(), "bodies unavailable");
                let pairs: Vec<(VerifiedHeader, Vec<Receipt>)> = part[..bodies.len()].iter()
                    .map(|r| (r.header.clone(), r.receipts.clone())).collect();
                tokio::task::spawn_blocking(move || {
                    pairs.into_iter().zip(bodies)
                        .map(|((header, receipts), body)| verify(header, body, receipts))
                        .collect::<anyhow::Result<Vec<_>>>()
                }).await?
            }).await?;
            batch.drain(..got.len());
            done.extend(got);
        }
        Ok(done)
    }

    /// One batch: what a peer delivers is verified and kept, and the blocks
    /// it left out are asked for again.
    async fn receipt_batch(&self, mut batch: Vec<VerifiedHeader>) -> anyhow::Result<Vec<VerifiedReceipts>> {
        let mut done = Vec::with_capacity(batch.len());
        while !batch.is_empty() {
            let part = &batch;
            let per_peer = if part.len() == 1 { SINGLE_TIMEOUT } else { BATCH_TIMEOUT };
            let got = self.from_peers(&self.receipt_times, per_peer, part.len(), Vec::len, |peer, version| async move {
                let hashes: Vec<B256> = part.iter().map(|header| header.head.hash).collect();
                let groups = if hashes.len() == 1 {
                    vec![self.fetch_receipts(peer, version, hashes[0]).await?]
                } else {
                    self.fetch_receipt_groups(peer, version, &hashes).await?
                };
                anyhow::ensure!(!groups.is_empty() && groups.len() <= hashes.len(), "receipts unavailable");
                let headers = part[..groups.len()].to_vec();
                tokio::task::spawn_blocking(move || {
                    headers.into_iter().zip(groups)
                        .map(|(header, receipts)| verify_receipts(&header, &receipts).map(|()| VerifiedReceipts { header, receipts }))
                        .collect::<anyhow::Result<Vec<_>>>()
                }).await?
            }).await?;
            batch.drain(..got.len());
            done.extend(got);
        }
        Ok(done)
    }


    pub async fn block(&self, header: VerifiedHeader) -> anyhow::Result<Arc<VerifiedBlock>> {
        let hash = header.head.hash;
        if let Some(block) = self.cached(hash) { return Ok(block); }
        // Receipts already verified: only the body is needed.
        let known = self.receipt_cache.lock().unwrap().get(&hash).cloned();
        let header = &header;
        let known = &known;
        let block = self.from_peers(&self.times, SINGLE_TIMEOUT, 1, |_| 1, |peer, version| async move {
            let (body, receipts) = match known {
                Some(known) => (self.fetch_body(peer, hash).await?, known.receipts.clone()),
                None => tokio::try_join!(self.fetch_body(peer, hash), self.fetch_receipts(peer, version, hash))?,
            };
            let h = header.clone();
            tokio::task::spawn_blocking(move || verify(h, body, receipts)).await?
        }).await?;
        let block = Arc::new(block);
        insert_bounded(&self.cache, CACHED_BLOCKS, hash, |b| b.header.head.number, block.clone());
        Ok(block)
    }

    async fn fetch_body(&self, peer: PeerId, hash: B256) -> anyhow::Result<BlockBody> {
        let (response, receive) = oneshot::channel();
        self.network.send_request(peer, PeerRequest::GetBlockBodies { request:GetBlockBodies(vec![hash]), response });
        let mut bodies = receive.await??.0;
        anyhow::ensure!(bodies.len() == 1, "body unavailable");
        Ok(bodies.remove(0))
    }

    /// Receipts of several blocks in one request: complete lists for a prefix
    /// of `hashes` (a list the peer cut short is left for the next request).
    async fn fetch_receipt_groups(&self, peer: PeerId, version: u8, hashes: &[B256]) -> anyhow::Result<Vec<Vec<Receipt>>> {
        let (mut groups, incomplete) = if version >= 70 {
            let (response, receive) = oneshot::channel();
            self.network.send_request(peer, PeerRequest::GetReceipts70 {
                request: GetReceipts70 { first_block_receipt_index: 0, block_hashes: hashes.to_vec() }, response });
            let reply = receive.await??;
            (reply.receipts, reply.last_block_incomplete)
        } else if version >= 69 {
            let (response, receive) = oneshot::channel();
            self.network.send_request(peer, PeerRequest::GetReceipts69 { request: GetReceipts(hashes.to_vec()), response });
            (receive.await??.0, false)
        } else {
            let (response, receive) = oneshot::channel();
            self.network.send_request(peer, PeerRequest::GetReceipts { request: GetReceipts(hashes.to_vec()), response });
            (receive.await??.0.into_iter().map(|r| r.into_iter().map(|r| r.receipt).collect()).collect(), false)
        };
        if incomplete {
            groups.pop();
        }
        anyhow::ensure!(groups.len() <= hashes.len(), "more receipt lists than requested");
        Ok(groups)
    }

    async fn fetch_receipts(&self, peer: PeerId, version: u8, hash: B256) -> anyhow::Result<Vec<Receipt>> {
        let mut all = Vec::new();
        loop {
            let (mut groups, incomplete) = if version >= 70 {
                let (response, receive) = oneshot::channel();
                self.network.send_request(peer, PeerRequest::GetReceipts70 {
                    request:GetReceipts70 { first_block_receipt_index:all.len() as u64, block_hashes:vec![hash] }, response });
                let reply = receive.await??;
                (reply.receipts, reply.last_block_incomplete)
            } else if version >= 69 {
                let (response, receive) = oneshot::channel();
                self.network.send_request(peer, PeerRequest::GetReceipts69 { request:GetReceipts(vec![hash]), response });
                (receive.await??.0, false)
            } else {
                let (response, receive) = oneshot::channel();
                self.network.send_request(peer, PeerRequest::GetReceipts { request:GetReceipts(vec![hash]), response });
                (receive.await??.0.into_iter().map(|r|r.into_iter().map(|r|r.receipt).collect()).collect(), false)
            };
            anyhow::ensure!(groups.len() == 1, "receipts unavailable");
            let page = groups.remove(0);
            anyhow::ensure!(!incomplete || !page.is_empty(), "nonadvancing receipts");
            all.extend(page);
            anyhow::ensure!(all.len() <= 65536 && alloy_rlp::encode(&all).len() <= MAX_BYTES, "receipt budget exceeded");
            if !incomplete { return Ok(all); }
        }
    }
}

impl VerifiedBlock {
    pub fn block_json(&self, full: bool) -> anyhow::Result<Value> {
        let mut result = serde_json::to_value(&self.header.header)?;
        result["hash"] = json!(self.header.head.hash);
        let transactions = self.body.transactions.iter().enumerate().map(|(index, tx)| {
            if !full { return Ok(json!(tx.hash())); }
            let mut value = serde_json::to_value(tx)?;
            value["from"] = json!(tx.recover_signer()?);
            value["blockHash"] = json!(self.header.head.hash);
            value["blockNumber"] = json!(format!("{:#x}",self.header.head.number));
            value["transactionIndex"] = json!(format!("{index:#x}"));
            anyhow::Ok(value)
        }).collect::<anyhow::Result<Vec<_>>>()?;
        result["transactions"] = json!(transactions);
        result["uncles"] = json!(self.body.ommers_hashes().collect::<Vec<_>>());
        if let Some(withdrawals) = &self.body.withdrawals { result["withdrawals"] = json!(withdrawals); }
        result["size"] = json!(format!("{:#x}",alloy_rlp::encode(self.body.clone().into_block(self.header.header.clone())).len()));
        Ok(result)
    }
    pub fn logs(&self) -> Vec<Value> {
        let mut index = 0usize;
        let mut logs = Vec::new();
        for (tx_index, (tx, receipt)) in self.body.transactions.iter().zip(&self.receipts).enumerate() {
            for log in &receipt.logs {
                logs.push(json!({"address":log.address,"topics":log.data.topics(),"data":log.data.data,
                    "blockHash":self.header.head.hash,"blockNumber":format!("{:#x}",self.header.head.number),
                    "transactionHash":tx.hash(),"transactionIndex":format!("{tx_index:#x}"),
                    "logIndex":format!("{index:#x}"),"removed":false}));
                index += 1;
            }
        }
        logs
    }
    pub fn receipt_json(&self, index: usize) -> anyhow::Result<Value> {
        let tx = &self.body.transactions[index];
        let receipt = &self.receipts[index];
        let sender = tx.recover_signer()?;
        let previous = index.checked_sub(1).map_or(0, |i|self.receipts[i].cumulative_gas_used);
        let logs: Vec<_> = self.logs().into_iter().filter(|l|l["transactionIndex"] == format!("{index:#x}")).collect();
        Ok(json!({"transactionHash":tx.hash(),"transactionIndex":format!("{index:#x}"),
            "blockHash":self.header.head.hash,"blockNumber":format!("{:#x}",self.header.head.number),
            "from":sender,"to":tx.to(),"contractAddress":if tx.is_create() && receipt.success {Some(sender.create(tx.nonce()))} else {None},
            "cumulativeGasUsed":format!("{:#x}",receipt.cumulative_gas_used),
            "gasUsed":format!("{:#x}",receipt.cumulative_gas_used-previous),
            "effectiveGasPrice":format!("{:#x}",tx.effective_gas_price(self.header.header.base_fee_per_gas)),
            "logs":logs,"logsBloom":receipt.bloom(),"status":if receipt.success {"0x1"} else {"0x0"},
            "type":format!("{:#x}",receipt.tx_type as u8)}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    fn header() -> VerifiedHeader {
        let body = BlockBody::default();
        let h = Header {
            transactions_root:alloy_trie::EMPTY_ROOT_HASH,
            receipts_root:alloy_trie::EMPTY_ROOT_HASH,
            ommers_hash:body.calculate_ommers_root(),
            ..Default::default()
        };
        VerifiedHeader { head:crate::state_store::Head { number:h.number, hash:h.hash_slow(), parent:h.parent_hash },
            bal_hash:None, header:h }
    }
    #[test]
    fn empty_blocks_are_verified_and_commitment_tampering_is_rejected() {
        assert!(verify(header(),BlockBody::default(),vec![]).is_ok());
        let mut bad = header(); bad.header.transactions_root = B256::repeat_byte(1);
        bad.head.hash = bad.header.hash_slow();
        assert!(verify(bad,BlockBody::default(),vec![]).is_err());
        let mut bad = header(); bad.header.receipts_root = B256::repeat_byte(1);
        bad.head.hash = bad.header.hash_slow();
        assert!(verify(bad,BlockBody::default(),vec![]).is_err());
        assert!(verify(header(),BlockBody::default(),vec![Receipt::default()]).is_err());
        let mut bad = header(); bad.header.gas_used = 1; bad.head.hash = bad.header.hash_slow();
        assert!(verify(bad,BlockBody::default(),vec![]).is_err());
        // Amsterdam headers (with a BAL hash) account block gas separately:
        // header gasUsed need not equal the receipts' cumulative gas.
        let mut amsterdam = header(); amsterdam.header.gas_used = 1;
        amsterdam.header.block_access_list_hash = Some(B256::repeat_byte(2));
        amsterdam.head.hash = amsterdam.header.hash_slow();
        assert!(verify(amsterdam.clone(),BlockBody::default(),vec![]).is_ok());
        // Its bloom is still checked.
        amsterdam.header.logs_bloom = alloy_primitives::Bloom::repeat_byte(1);
        amsterdam.head.hash = amsterdam.header.hash_slow();
        assert!(verify(amsterdam,BlockBody::default(),vec![]).is_err());
    }

    #[tokio::test]
    async fn blocks_stop_counting_as_queued_when_their_fetch_is_cancelled() {
        let counter = AtomicUsize::new(0);
        let fetch = async {
            let _queued = Queued::new(&counter, 16);
            std::future::pending::<()>().await;
        };
        // A query that runs out of time drops its fetches half way.
        assert!(tokio::time::timeout(Duration::from_millis(10), fetch).await.is_err());
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn receipts_are_verified_without_the_body() {
        use alloy_primitives::{Address, Log, LogData};
        let log = Log { address: Address::repeat_byte(7), data: LogData::new_unchecked(vec![B256::repeat_byte(1)], Default::default()) };
        let receipts = vec![Receipt { tx_type: Default::default(), success: true, cumulative_gas_used: 21_000, logs: vec![log] }];
        let mut h = header().header;
        h.receipts_root = Receipt::calculate_receipt_root_no_memo(&receipts);
        h.logs_bloom = receipts[0].bloom();
        h.gas_used = 21_000;
        let good = VerifiedHeader { head: crate::state_store::Head { number: h.number, hash: h.hash_slow(), parent: h.parent_hash },
            bal_hash: None, header: h };
        assert!(verify_receipts(&good, &receipts).is_ok());
        // A changed log no longer matches the receipt root.
        let mut changed = receipts.clone();
        changed[0].logs[0].address = Address::repeat_byte(8);
        assert!(verify_receipts(&good, &changed).is_err());
        // Nor does a missing receipt, or a header claimed for another block.
        assert!(verify_receipts(&good, &[]).is_err());
        let mut other = good.clone();
        other.head.hash = B256::repeat_byte(9);
        assert!(verify_receipts(&other, &receipts).is_err());
    }
}
