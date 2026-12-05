//! EIP-1459 peer discovery from the Ethereum Foundation's published peer lists
//! (<https://github.com/ethereum/discv4-dns-lists>) instead of DNS.
//!
//! That repository holds one folder per tree (e.g. `all.sepolia.ethdisco.net/`)
//! with the node records (`nodes.json`) and the signed root
//! (`enrtree-info.json`). The tree is rebuilt from them as go-ethereum's
//! `dnsdisc.MakeTree` builds it, and its entries are handed to reth's discovery
//! service in place of DNS TXT answers. Reth then checks what it checks for
//! DNS: the root signature against the key in the chain spec's `enrtree://`
//! link, every branch and record hash, and every node record's own signature.
//! The file host only carries the files: a list it altered fails the root
//! signature and yields no peer.

// TUNABLE PARAMETERS
use std::time::Duration;
/// Time allowed for each attempt of one list download, directly and over Tor.
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
const TOR_LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// A tree's files are downloaded again on a root lookup once this old. Reth
/// looks the root up every 30 min (`DnsDiscoveryConfig::recheck_interval`).
const LIST_REFRESH: Duration = Duration::from_secs(10 * 60);
/// Larger downloads are refused (all.mainnet nodes.json was 0.5 MB on 2026-12-03).
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// Lookups reth may make per second. They are answered from the downloaded
/// copy, so reth's DNS default (3) would only slow the first load (~470
/// entries for the two Sepolia trees).
const LOOKUPS_PER_SEC: usize = 200;
/// Peers kept in the DNS book for the Tor sessions (oldest dropped first).
const DNS_BOOK_SIZE: usize = 2048;
/// While no peer has been found, the trees are submitted again this often:
/// reth drops a tree whose first root lookup fails and never retries it, and
/// over Tor the first downloads at startup can time out.
const ROOT_RETRY: Duration = Duration::from_secs(60);

/// Children per branch in go-ethereum's tree builder (`dnsdisc.maxChildren`:
/// as many 26-character hashes as fit one 370-byte TXT record).
const MAX_CHILDREN: usize = 13;
/// Length of a base32 entry hash (16 bytes of keccak256, no padding).
const HASH_CHARS: usize = 26;
/// The node-record key a SNAP server advertises (go-ethereum `snap.enrEntry`).
const SNAP_ENR_KEY: &[u8] = b"snap";

use crate::net::{Egress, Outbound, Purpose};
use alloy_primitives::keccak256;
use data_encoding::BASE32_NOPAD;
use futures_util::StreamExt;
use reth_chainspec::ChainSpec;
use reth_chainspec::Head;
use reth_dns_discovery::tree::{LinkEntry, TreeRootEntry};
use reth_dns_discovery::{DnsDiscoveryConfig, DnsDiscoveryService, Resolver};
use reth_network::NetworkHandle;
use reth_network_api::Peers;
use reth_tasks::Runtime as TaskExecutor;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

/// SNAP servers from the signed lists, in the order they were found: the
/// candidates of the Tor sessions (`tor_broadcast::peer_books`).
pub type DnsBook = Arc<Mutex<Vec<(reth_network_api::PeerId, SocketAddr)>>>;

fn remember(book: &DnsBook, peer: reth_network_api::PeerId, address: SocketAddr) {
    let mut book = book.lock().unwrap();
    book.retain(|(known, _)| *known != peer);
    if book.len() >= DNS_BOOK_SIZE {
        book.remove(0);
    }
    book.push((peer, address));
}

/// One tree as DNS would serve it: the signed root and every entry by hash.
struct Tree {
    root: String,
    entries: HashMap<String, String>,
    fetched: Instant,
}

/// `enrtree-info.json`: the root's sequence number, signature and links.
#[derive(Deserialize)]
struct TreeInfo {
    seq: u64,
    signature: String,
    #[serde(default)]
    links: Vec<String>,
}

/// One value of `nodes.json` (keyed by node ID); only the record is used.
#[derive(Deserialize)]
struct ListedNode {
    record: String,
}

/// The hash naming an entry: base32 of the first 16 bytes of its keccak256.
fn subdomain(text: &str) -> String {
    BASE32_NOPAD.encode(&keccak256(text.as_bytes())[..16])
}

/// go-ethereum's `Tree.build`: a single entry is its own subtree; up to
/// `MAX_CHILDREN` entries hang from one branch; more are split into runs of
/// `MAX_CHILDREN` in order, each built alone, and the subtrees built again.
fn build(entries: Vec<String>, out: &mut HashMap<String, String>) -> String {
    if entries.len() == 1 {
        return entries.into_iter().next().unwrap();
    }
    if entries.len() <= MAX_CHILDREN {
        let hashes: Vec<String> = entries
            .into_iter()
            .map(|entry| {
                let hash = subdomain(&entry);
                out.insert(hash.clone(), entry);
                hash
            })
            .collect();
        return format!("enrtree-branch:{}", hashes.join(","));
    }
    let subtrees: Vec<String> = entries
        .chunks(MAX_CHILDREN)
        .map(|run| {
            let subtree = build(run.to_vec(), out);
            out.insert(subdomain(&subtree), subtree.clone());
            subtree
        })
        .collect();
    build(subtrees, out)
}

/// The tree `dnsdisc.MakeTree` publishes for these files: records sorted by
/// node ID (the keys of `nodes.json`), then the link entries.
fn make_tree(nodes: &[u8], info: &[u8]) -> anyhow::Result<(TreeRootEntry, Tree)> {
    let nodes: BTreeMap<String, ListedNode> = serde_json::from_slice(nodes)?;
    let info: TreeInfo = serde_json::from_slice(info)?;
    let mut records = Vec::with_capacity(nodes.len());
    for (id, node) in nodes {
        // The order is the node IDs' byte order only if every key is 64 lowercase hex digits.
        anyhow::ensure!(
            id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "nodes.json key {id:?} is not a node ID"
        );
        anyhow::ensure!(node.record.starts_with("enr:"), "nodes.json entry {id} has no enr: record");
        records.push(node.record);
    }
    for link in &info.links {
        anyhow::ensure!(link.starts_with("enrtree://"), "enrtree-info.json link {link:?} is not an enrtree:// link");
    }
    let mut entries = HashMap::new();
    let enr_root = build(records, &mut entries);
    let enr_hash = subdomain(&enr_root);
    entries.insert(enr_hash.clone(), enr_root);
    let link_root = build(info.links, &mut entries);
    let link_hash = subdomain(&link_root);
    entries.insert(link_hash.clone(), link_root);
    let root = format!("enrtree-root:v1 e={enr_hash} l={link_hash} seq={} sig={}", info.seq, info.signature);
    let parsed: TreeRootEntry = root.parse().map_err(|e| anyhow::anyhow!("enrtree-info.json: {e}"))?;
    Ok((parsed, Tree { root, entries, fetched: Instant::now() }))
}

/// `(hash, domain)` when `query` names an entry (`<hash>.<domain>`), else `None`
/// (a root lookup names the domain alone).
fn split_entry(query: &str) -> Option<(&str, &str)> {
    let (label, domain) = query.split_once('.')?;
    let is_hash = label.len() == HASH_CHARS
        && label.bytes().all(|b| matches!(b.to_ascii_uppercase(), b'A'..=b'Z' | b'2'..=b'7'));
    is_hash.then_some((label, domain))
}

/// Answers reth's TXT lookups from the downloaded lists. Only the trees named
/// by the chain spec are served, so a query never chooses a download path.
struct ListResolver {
    /// Copies of the repository, tried in order; the first verified download wins.
    urls: Vec<String>,
    client: Outbound,
    /// Domain (lowercase) -> its link (the key the root must be signed with)
    /// and the cached tree, filled on first use.
    trees: HashMap<String, (LinkEntry, Arc<tokio::sync::Mutex<Option<Tree>>>)>,
}

impl Resolver for ListResolver {
    async fn lookup_txt(&self, query: &str) -> Option<String> {
        let query = query.trim_end_matches('.');
        let (hash, domain) = match split_entry(query) {
            Some((hash, domain)) => (Some(hash), domain),
            None => (None, query),
        };
        let (link, slot) = self.trees.get(&domain.to_ascii_lowercase())?;
        let mut tree = slot.lock().await;
        // A root lookup refreshes an old copy; entry lookups use the copy whose root reth holds.
        let refresh = tree.as_ref().is_none_or(|t| hash.is_none() && t.fetched.elapsed() >= LIST_REFRESH);
        if refresh {
            match self.download(&link.domain, link).await {
                Ok(fresh) => *tree = Some(fresh),
                // A failed refresh keeps the old copy: reth sees the same root and keeps its peers.
                Err(error) => tracing::warn!(target: "disc::dns", domain = %link.domain, %error, "Peer list download failed"),
            }
        }
        let tree = tree.as_ref()?;
        match hash {
            None => Some(tree.root.clone()),
            Some(hash) => tree.entries.get(&hash.to_ascii_uppercase()).cloned(),
        }
    }
}

impl ListResolver {
    async fn download(&self, domain: &str, link: &LinkEntry) -> anyhow::Result<Tree> {
        let mut last = anyhow::anyhow!("no peer list URL configured");
        for base in &self.urls {
            match self.download_from(base, domain, link).await {
                Ok(tree) => return Ok(tree),
                Err(error) => {
                    tracing::debug!(target: "disc::dns", %domain, %error, "Peer list copy unusable; trying the next");
                    last = error;
                }
            }
        }
        Err(last)
    }

    async fn download_from(&self, base: &str, domain: &str, link: &LinkEntry) -> anyhow::Result<Tree> {
        let base = base.trim_end_matches('/');
        let nodes_url = format!("{base}/{domain}/nodes.json");
        let info_url = format!("{base}/{domain}/enrtree-info.json");
        let (nodes, info) = tokio::try_join!(self.get(&nodes_url), self.get(&info_url))?;
        let (root, tree) = make_tree(&nodes, &info)?;
        // Reth checks this too. Checking here as well lets a copy whose two files are out of step
        // (one downloaded before a list update, one after) fall through to the next copy.
        anyhow::ensure!(
            root.verify::<secp256k1::SecretKey>(&link.pubkey),
            "the rebuilt root is not signed by the list's key (files out of step, or altered)"
        );
        tracing::info!(target: "crawler::discovery", %domain, seq = root.sequence_number, entries = tree.entries.len(), "Loaded the signed peer list");
        Ok(tree)
    }

    async fn get(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        let body = self.client.fetch(url, |http| http.get(url)).await?;
        anyhow::ensure!(body.len() <= MAX_LIST_BYTES, "{url} is larger than {MAX_LIST_BYTES} bytes");
        Ok(body)
    }
}

pub fn spawn_list_discovery(
    executor: &TaskExecutor,
    network: NetworkHandle,
    spec: Arc<ChainSpec>,
    head: Head,
    urls: Vec<String>,
    egress: &Arc<Egress>,
    book: DnsBook,
) -> anyhow::Result<()> {
    anyhow::ensure!(!urls.is_empty(), "no peer list URL configured");
    for url in &urls {
        anyhow::ensure!(
            reqwest::Url::parse(url)?.scheme() == "https",
            "discovery_list_url and its fallbacks must use HTTPS"
        );
    }
    let tree = spec
        .chain
        .public_dns_network_protocol()
        .ok_or_else(|| anyhow::anyhow!("No published peer list for selected chain"))?;
    let snap_tree = tree.replace("@all.", "@snap.");
    let timeout = if egress.routes_over_tor(Purpose::Discovery) { TOR_LIST_TIMEOUT } else { LIST_TIMEOUT };
    let mut trees = HashMap::new();
    for raw in [&tree, &snap_tree] {
        let link: LinkEntry = raw.parse()?;
        trees.insert(link.domain.to_ascii_lowercase(), (link, Default::default()));
    }
    let config = DnsDiscoveryConfig {
        // The two files download in parallel; long enough for a retry on a second circuit.
        lookup_timeout: timeout * 2 + Duration::from_secs(1),
        max_requests_per_sec: std::num::NonZeroUsize::new(LOOKUPS_PER_SEC).unwrap(),
        bootstrap_dns_networks: Some([tree.parse()?, snap_tree.parse()?].into_iter().collect()),
        ..Default::default()
    };
    let resolver = ListResolver { urls, client: egress.client(Purpose::Discovery, timeout), trees };
    let (mut service, handle) = DnsDiscoveryService::new_pair(Arc::new(resolver), config);
    let mut updates = service.node_record_stream();
    let filter = spec.fork_filter(head);
    let service_task = service.spawn();
    let found = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (found, tree, snap_tree) = (found.clone(), tree.clone(), snap_tree.clone());
        executor.spawn_task(Box::pin(async move {
            loop {
                tokio::time::sleep(ROOT_RETRY).await;
                if found.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                tracing::info!(target: "crawler::discovery", "No peer from the published lists yet; loading the trees again");
                let _ = handle.sync_tree(&tree);
                let _ = handle.sync_tree(&snap_tree);
            }
        }));
    }
    executor.spawn_task(Box::pin(async move {
        tracing::info!(target: "crawler::discovery", %tree, "Started signed peer discovery from the published lists");
        while let Some(update) = updates.next().await {
            found.store(true, std::sync::atomic::Ordering::Relaxed);
            if update.fork_id.is_some_and(|id| filter.validate(id).is_err()) { continue; }
            let node = update.node_record;
            if node.tcp_port == 0 { continue; }
            tracing::info!(target: "crawler::discovery", peer = %node.id, address = %node.tcp_addr(), "Discovered compatible peer from the published list");
            network.add_peer(node.id, node.tcp_addr());
            // Tor sessions go to SNAP servers only: the record says so (the
            // "snap" key, the test the published snap list itself uses).
            if update.enr.get_raw_rlp(SNAP_ENR_KEY).is_some() {
                remember(&book, node.id, node.tcp_addr());
            }
        }
        service_task.abort();
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// The Sepolia `snap` list as published on 2026-12-03 (163 records, seq 1796292352).
    const DOMAIN: &str = "snap.sepolia.ethdisco.net";
    const NODES: &str = include_str!("testdata/discv4_lists/snap.sepolia.ethdisco.net/nodes.json");
    const INFO: &str = include_str!("testdata/discv4_lists/snap.sepolia.ethdisco.net/enrtree-info.json");
    /// The key reth's chain spec pins for every ethdisco.net tree.
    const LINK: &str = "enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@snap.sepolia.ethdisco.net";

    fn link() -> LinkEntry {
        LINK.parse().unwrap()
    }

    /// Serves `files` (path -> body) to every connection; other paths get 404.
    async fn serve(listener: TcpListener, files: Vec<(String, String)>) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let files = files.clone();
            tokio::spawn(async move {
                let mut request = vec![0; 8192];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let path = String::from_utf8_lossy(&request[..n]).split_whitespace().nth(1).unwrap_or("").to_owned();
                let (status, body) = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => ("200 OK", body.clone()),
                    None => ("404 Not Found", String::new()),
                };
                let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    }

    async fn server(files: Vec<(String, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve(listener, files));
        url
    }

    fn published() -> Vec<(String, String)> {
        vec![
            (format!("/{DOMAIN}/nodes.json"), NODES.to_owned()),
            (format!("/{DOMAIN}/enrtree-info.json"), INFO.to_owned()),
        ]
    }

    fn resolver(urls: Vec<String>) -> ListResolver {
        let link = link();
        let trees = HashMap::from([(DOMAIN.to_owned(), (link, Default::default()))]);
        ListResolver { urls, client: Egress::direct().client(Purpose::Discovery, LIST_TIMEOUT), trees }
    }

    #[test]
    fn the_rebuilt_tree_carries_the_foundations_signature() {
        let (root, tree) = make_tree(NODES.as_bytes(), INFO.as_bytes()).unwrap();
        assert!(root.verify::<secp256k1::SecretKey>(&link().pubkey));
        assert_eq!(root.sequence_number, 1796292352);
        // Every entry is stored under its own hash, as a DNS name would be.
        assert!(tree.entries.iter().all(|(hash, text)| subdomain(text) == *hash));
        assert_eq!(tree.entries.values().filter(|t| t.starts_with("enr:")).count(), 163);
    }

    #[test]
    fn a_changed_list_does_not_verify() {
        // One record dropped: the tree, so the root, changes and the signature no longer matches.
        let mut nodes: serde_json::Map<String, serde_json::Value> = serde_json::from_str(NODES).unwrap();
        let first = nodes.keys().next().unwrap().clone();
        nodes.remove(&first);
        let (root, _) = make_tree(&serde_json::to_vec(&nodes).unwrap(), INFO.as_bytes()).unwrap();
        assert!(!root.verify::<secp256k1::SecretKey>(&link().pubkey));
    }

    #[test]
    fn small_trees_match_the_go_ethereum_shape() {
        let mut out = HashMap::new();
        assert_eq!(build(vec!["enr:a".into()], &mut out), "enr:a");
        assert!(out.is_empty());
        assert_eq!(build(vec![], &mut out), "enrtree-branch:");
        let two = build(vec!["enr:a".into(), "enr:b".into()], &mut out);
        assert_eq!(two, format!("enrtree-branch:{},{}", subdomain("enr:a"), subdomain("enr:b")));
        // 14 entries: one branch of 13 and the 14th alone, under one top branch of 2.
        let mut out = HashMap::new();
        let many: Vec<String> = (0..14).map(|n| format!("enr:{n}")).collect();
        let top = build(many, &mut out);
        assert_eq!(top.trim_start_matches("enrtree-branch:").split(',').count(), 2);
        assert_eq!(out.len(), 15);
    }

    #[test]
    fn rejects_keys_that_are_not_node_ids() {
        let nodes = r#"{"ABC": {"record": "enr:-x"}}"#;
        assert!(make_tree(nodes.as_bytes(), INFO.as_bytes()).is_err());
        let nodes = format!(r#"{{"{}": {{"record": "enode://x"}}}}"#, "a".repeat(64));
        assert!(make_tree(nodes.as_bytes(), INFO.as_bytes()).is_err());
    }

    #[test]
    fn tells_entry_lookups_from_root_lookups() {
        let hash = subdomain("enr:a");
        assert_eq!(split_entry(&format!("{hash}.{DOMAIN}")), Some((hash.as_str(), DOMAIN)));
        assert_eq!(split_entry(DOMAIN), None);
        assert_eq!(split_entry("snap"), None);
    }

    #[tokio::test]
    async fn answers_root_and_entries_and_falls_through_a_broken_copy() {
        let broken = server(vec![]).await;
        let good = server(published()).await;
        let resolver = resolver(vec![broken, good]);
        let root = resolver.lookup_txt(DOMAIN).await.unwrap();
        let parsed: TreeRootEntry = root.parse().unwrap();
        assert!(parsed.verify::<secp256k1::SecretKey>(&link().pubkey));
        let entry = resolver.lookup_txt(&format!("{}.{DOMAIN}", parsed.enr_root)).await.unwrap();
        assert!(entry.starts_with("enrtree-branch:"));
        // Trees the chain spec does not name are never downloaded.
        assert!(resolver.lookup_txt("all.mainnet.ethdisco.net").await.is_none());
    }

    #[tokio::test]
    async fn an_altered_copy_is_refused() {
        let mut files = published();
        files[1].1 = INFO.replace("1796292352", "1796292353");
        let resolver = resolver(vec![server(files).await]);
        assert!(resolver.lookup_txt(DOMAIN).await.is_none());
    }

    #[tokio::test]
    async fn reth_accepts_the_served_tree_and_yields_its_peers() {
        let resolver = resolver(vec![server(published()).await]);
        let config = DnsDiscoveryConfig {
            max_requests_per_sec: std::num::NonZeroUsize::new(LOOKUPS_PER_SEC).unwrap(),
            bootstrap_dns_networks: Some([LINK.parse().unwrap()].into_iter().collect()),
            ..Default::default()
        };
        let (mut service, _handle) = DnsDiscoveryService::new_pair(Arc::new(resolver), config);
        let mut updates = service.node_record_stream();
        let task = service.spawn();
        let mut seen = std::collections::HashSet::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while seen.len() < 20 {
            match tokio::time::timeout_at(deadline, updates.next()).await {
                Ok(Some(update)) => {
                    seen.insert(update.node_record.id);
                }
                _ => break,
            }
        }
        task.abort();
        assert!(seen.len() >= 20, "reth yielded {} peers from the served list", seen.len());
    }

    /// Downloads the live Sepolia lists from GitHub (network): `cargo test live_github -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_github_lists_verify() {
        let url = "https://raw.githubusercontent.com/ethereum/discv4-dns-lists/master".to_owned();
        for domain in ["all.sepolia.ethdisco.net", "snap.sepolia.ethdisco.net"] {
            let link: LinkEntry = format!("enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@{domain}").parse().unwrap();
            let trees = HashMap::from([(domain.to_owned(), (link, Default::default()))]);
            let resolver = ListResolver { urls: vec![url.clone()], client: Egress::direct().client(Purpose::Discovery, LIST_TIMEOUT), trees };
            let root = resolver.lookup_txt(domain).await.expect("downloaded and verified");
            assert!(root.starts_with("enrtree-root:v1 "));
        }
    }

    /// The same over a running Tor client (127.0.0.1:9150 / 9151, packaging/tor/torrc), with the
    /// direct fallback off, so a download that did not go through Tor fails:
    /// `cargo test live_github_over_tor -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_github_over_tor_lists_verify() {
        use crate::net::{Mode, TorSettings};
        let egress = Egress::new(Some(TorSettings {
            socks: "127.0.0.1:9150".parse().unwrap(),
            control: "127.0.0.1:9151".parse().unwrap(),
            fallback_direct: false,
            startup_wait: Duration::ZERO,
            connect_timeout: Duration::from_secs(10),
            keepalive: Duration::from_secs(60),
            beacon: true,
            discovery: true,
            prewarm: false,
        }));
        egress.check().await;
        assert_eq!(egress.mode(), Mode::Tor, "Tor not ready: {}", egress.status());
        assert!(egress.routes_over_tor(Purpose::Discovery));
        let url = "https://raw.githubusercontent.com/ethereum/discv4-dns-lists/master".to_owned();
        for domain in ["all.sepolia.ethdisco.net", "snap.sepolia.ethdisco.net"] {
            let link: LinkEntry = format!("enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@{domain}").parse().unwrap();
            let trees = HashMap::from([(domain.to_owned(), (link, Default::default()))]);
            let resolver = ListResolver { urls: vec![url.clone()], client: egress.client(Purpose::Discovery, TOR_LIST_TIMEOUT), trees };
            let started = Instant::now();
            let root = resolver.lookup_txt(domain).await.unwrap_or_else(|| panic!("{domain}: no verified root over Tor; {}", egress.status()));
            let parsed: TreeRootEntry = root.parse().unwrap();
            let entry = resolver.lookup_txt(&format!("{}.{domain}", parsed.enr_root)).await;
            println!("{domain}: seq {} verified over Tor in {:.1}s, first branch served: {}", parsed.sequence_number, started.elapsed().as_secs_f64(), entry.is_some());
        }
        let status = egress.status();
        println!("egress: {status}");
        assert_eq!(status["direct_requests"], 0);
    }

    #[test]
    fn the_dns_book_keeps_each_peer_once_and_stays_bounded() {
        let book: DnsBook = Default::default();
        let address: SocketAddr = "192.0.2.1:30303".parse().unwrap();
        let first = reth_network_api::PeerId::repeat_byte(1);
        remember(&book, first, address);
        remember(&book, first, "192.0.2.2:30303".parse().unwrap());
        assert_eq!(book.lock().unwrap().len(), 1);
        assert_eq!(book.lock().unwrap()[0].1.to_string(), "192.0.2.2:30303");
        for n in 0..DNS_BOOK_SIZE as u64 + 5 {
            let mut id = [0u8; 64];
            id[..8].copy_from_slice(&n.to_be_bytes());
            remember(&book, reth_network_api::PeerId::from(id), address);
        }
        assert_eq!(book.lock().unwrap().len(), DNS_BOOK_SIZE);
    }
}
