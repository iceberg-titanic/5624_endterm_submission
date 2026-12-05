// TUNABLE PARAMETERS
/// Defaults of the Tor settings, for profiles that leave them unset. Tor is
/// off unless a profile sets `tor_enabled`.
const TOR_SOCKS_ADDR: &str = "127.0.0.1:9150";
const TOR_CONTROL_ADDR: &str = "127.0.0.1:9151";
const TOR_STARTUP_WAIT_SECS: u64 = 6;
const TOR_FIRST_CONNECT_TIMEOUT_MS: u64 = 10_000;
const TOR_KEEPALIVE_SECS: u64 = 1800;
/// Tor broadcast: sessions kept open, and how long a peer has to ask for an
/// announced transaction before it is sent the body unasked.
const TOR_BROADCAST_SESSIONS: usize = 4;
const TOR_BROADCAST_PULL_TIMEOUT_MS: u64 = 10_000;
/// Web origins allowed to call the local RPC when a profile names none:
/// MetaMask from the Chrome Web Store (Chrome and Brave).
const RPC_ALLOWED_ORIGINS: [&str; 1] = ["chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn"];

use anyhow::Result;
use clap::Parser;
use config::{Config as AppConfig, Environment, File as ConfigFile};
use reth_network::config::{SecretKey as RethSecretKey, rng_secret_key};
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tracing::info;
use tracing_appender::rolling;
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Parser, Debug)]
#[clap(
    name = "eth-p2p-crawler",
    author = "Suyash Nayan",
    version,
    about = "Ethereum P2P Network Crawler and Mempool Analyzer using Reth"
)]
struct CliArgs {
    #[clap(
        long,
        value_enum,
        help = "Ethereum protocol network: mainnet, sepolia, hoodi, custom"
    )]
    chain: Option<Network>,
    #[clap(long, help = "Override node key file path from config")]
    node_key_file: Option<PathBuf>,
    #[clap(long, help = "Override P2P listener address from config")]
    p2p_listen_addr: Option<SocketAddr>,
    #[clap(long, help = "Override Discovery v4 listener address from config")]
    discv4_listen_addr: Option<SocketAddr>,
    #[clap(
        long,
        use_value_delimiter = true,
        value_delimiter = ',',
        help = "Override bootnodes from config"
    )]
    bootnodes: Option<Vec<String>>,
    #[clap(long, help = "Override debug logging setting from config")]
    debug: Option<bool>,
    #[clap(
        long,
        help = "Override tor_enabled from config (the Iceberg app turns Tor off when no Tor client is reachable)"
    )]
    tor_enabled: Option<bool>,
    #[clap(
        long,
        help = "Shut down, as on Ctrl-C, when this process is gone (the Iceberg app passes its own pid)"
    )]
    owner_pid: Option<u32>,
    #[clap(
        long,
        default_value = "config.toml",
        help = "Path to the configuration file"
    )]
    config_path: PathBuf,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Config {
    /// Set only by `--owner-pid`: the process whose exit shuts the crawler down (owner.rs).
    #[serde(skip)]
    pub owner_pid: Option<u32>,
    /// Send execution-provider requests over a local Tor client, and by
    /// default the Beacon API requests and peer-list downloads too. Peer
    /// traffic is not affected.
    #[serde(default)]
    pub tor_enabled: bool,
    #[serde(default = "tor_socks_default")]
    pub tor_socks_addr: SocketAddr,
    /// Asked whether Tor is bootstrapped (cookie authentication).
    #[serde(default = "tor_control_default")]
    pub tor_control_addr: SocketAddr,
    /// While Tor is unreachable or not bootstrapped, send directly, exposing
    /// this IP address (true), or fail those requests (false).
    #[serde(default = "relay_default")]
    pub tor_fallback_direct: bool,
    /// At startup, how long those requests wait for Tor before that applies.
    #[serde(default = "tor_startup_default")]
    pub tor_startup_wait_secs: u64,
    #[serde(default = "tor_connect_default")]
    pub tor_first_connect_timeout_ms: u64,
    /// How long an idle connection over Tor is kept open.
    #[serde(default = "tor_keepalive_default")]
    pub tor_keepalive_secs: u64,
    #[serde(default = "relay_default")]
    pub tor_for_beacon: bool,
    #[serde(default = "relay_default")]
    pub tor_for_discovery: bool,
    /// While a lookup waits for peers, open the wallet's cold connection to
    /// the proof endpoints with a request that names no account.
    #[serde(default = "relay_default")]
    pub tor_prewarm: bool,
    /// Send local transactions to peers through Tor sessions of their own
    /// instead of the main node (broadcast.rs). Needs tor_enabled.
    #[serde(default)]
    pub tor_broadcast: bool,
    #[serde(default = "broadcast_sessions_default")]
    pub tor_broadcast_sessions: usize,
    #[serde(default = "broadcast_pull_default")]
    pub tor_broadcast_pull_timeout_ms: u64,
    /// With tor_broadcast and snap_enabled: wallet SNAP reads use leased
    /// standby Tor sessions before the main node's direct SNAP peers.
    #[serde(default = "relay_default")]
    pub tor_snap_reads: bool,
    /// Origins of web pages and extensions allowed to call the local RPC.
    /// Requests without an Origin header (scripts, the app) are not affected.
    #[serde(default = "allowed_origins_default")]
    pub rpc_allowed_origins: Vec<String>,
    /// Acquire state that is not known yet from SNAP peers. Proof endpoints
    /// are then asked only for what peers could not provide.
    #[serde(default = "relay_default")]
    pub snap_enabled: bool,
    /// Use the configured execution endpoints (`state_rpc_url`,
    /// `proof_rpc_pool`) for what peers and local state cannot answer. Off:
    /// they are never contacted, and such requests fail instead.
    #[serde(default = "relay_default")]
    pub execution_rpc_enabled: bool,
    /// Require a live verified transfer review for local raw submissions.
    #[serde(default)]
    pub strict_review_enabled: bool,
    /// Approved PolicyWallet deployments whose `execute(address,uint256)` strict
    /// mode may review. The runtime code hash is pinned, so any other code at
    /// these addresses is refused.
    #[serde(default)]
    pub strict_policy_wallets: Vec<String>,
    /// Operations kept prepared in advance. `to` is the payee of a plain transfer, or the
    /// approved wallet when `recipient` is set.
    #[serde(default)]
    pub strict_watch: Vec<StrictWatch>,
    /// Contracts whose storage is missed this many times are acquired
    /// completely through SNAP when they hold at most
    /// `auto_complete_storage_slots` slots (0 disables), so later reads need
    /// no further storage lookups.
    #[serde(default = "auto_slots_default")]
    pub auto_complete_storage_slots: usize,
    #[serde(default = "auto_after_default")]
    pub auto_complete_after_misses: u32,
    /// Popular contracts kept completely covered (up to 16 384 slots each).
    #[serde(default)]
    pub preload_contracts: Vec<String>,
    #[serde(default = "journal_default")]
    pub transaction_journal_path: PathBuf,
    #[serde(default = "relay_default")]
    pub relay_enabled: bool,
    /// Addresses whose reads are served from verified block access lists.
    #[serde(default)]
    pub watched_addresses: Vec<String>,
    /// Recent blocks kept as in-memory diff layers (reorg depth handled
    /// without a restart); older blocks are flattened into the disk layer.
    #[serde(default = "head_buffer_default")]
    pub bal_head_buffer: u64,
    /// Size limit of the verified state database; least recently used rows
    /// of unwatched accounts are evicted beyond it.
    #[serde(default = "flat_budget_default")]
    pub flat_state_budget_bytes: u64,
    /// Diff layers saved at shutdown and restored at the next start.
    #[serde(default = "journal_layers_default")]
    pub layers_journal_path: PathBuf,
    /// After downtime, gaps up to this many blocks are bridged by fetching
    /// every missed block; larger gaps start the verified state over.
    #[serde(default = "catch_up_default")]
    pub catch_up_limit_blocks: u64,
    /// Seconds between audits of one random local value against a proof
    /// (default 300, about 12 an hour); 0 disables them.
    #[serde(default = "audit_default")]
    pub audit_interval_secs: u64,
    #[serde(default = "bal_store_default")]
    pub bal_store_path: PathBuf,
    /// Beacon API serving light-client updates (Sepolia only). When set, the
    /// BAL sync follows the consensus-verified head instead of the provider.
    pub beacon_api_url: Option<String>,
    /// Ordered fallback Beacon APIs for verified data and event streams.
    #[serde(default)]
    pub beacon_api_fallback_urls: Vec<String>,
    /// Weak-subjectivity checkpoint (finalized beacon block root). Without it
    /// the saved checkpoint is used, or the API's finalized root on first start.
    pub beacon_checkpoint: Option<String>,
    #[serde(default = "beacon_checkpoint_default")]
    pub beacon_checkpoint_path: PathBuf,
    /// Keyless endpoints for proof-verified state lookups. Empty: state_rpc_url.
    #[serde(default)]
    pub proof_rpc_pool: Vec<String>,
    /// While the sync is behind the verified head (e.g. peers dropped), keep
    /// answering from the last verified block for at most this many blocks.
    #[serde(default = "serving_lag_default")]
    pub max_serving_lag_blocks: u64,
    /// Per request kind (D2): `reads`, `nonce`, `call`, `estimate`. Unset
    /// kinds use max_serving_lag_blocks, estimates at most 1.
    #[serde(default)]
    pub serving_lag_blocks: Option<ServingLagConfig>,
    /// Peers that served verified headers and block access lists, redialed
    /// as trusted peers on the next start.
    #[serde(default = "good_peers_default")]
    pub good_peers_path: PathBuf,
    /// Every known peer (not only good ones), saved every 10 minutes and on
    /// shutdown and dialed at the next start without waiting for discovery.
    #[serde(default = "known_peers_default")]
    pub known_peers_path: PathBuf,
    /// Address advertised to peers so they can dial in: "none" (dial out
    /// only), "upnp" (ask the router), or "extip:<ip>". TCP/UDP must reach
    /// p2p_listen_addr (forward the port on a home router).
    #[serde(default = "nat_default")]
    pub p2p_nat: String,
    /// Random delay between consecutive lookups of one task, in milliseconds.
    #[serde(default = "jitter_default")]
    pub miss_jitter_ms_range: [u64; 2],
    /// Follow the state provider's newest block above the light client's
    /// verified head (its header and block access list come from peers and
    /// are checked against its hash), confirming or replacing it when the
    /// verified head catches up. Needs beacon_api_url and state_rpc_url.
    #[serde(default = "relay_default")]
    pub provisional_tip: bool,
    /// Print every received mempool transaction in full to stdout.
    #[serde(default)]
    pub print_transactions: bool,
    /// Run eth_call / eth_estimateGas / eth_createAccessList in local revm.
    #[serde(default = "relay_default")]
    pub local_execution: bool,
    /// Extra margin added to local gas estimates, in basis points.
    #[serde(default)]
    pub estimate_gas_buffer_bps: u64,
    /// Time allowed for cold lookups of one local execution before the
    /// request is forwarded instead.
    #[serde(default = "budget_default")]
    pub local_execution_budget_ms: u64,
    /// Final headers kept on disk below the final block, filled in the
    /// background, so log queries need no peer for headers (about 650 bytes
    /// per block; 0 disables the background part).
    #[serde(default = "history_blocks_default")]
    pub history_header_blocks: u64,
    /// How far below the final block a log query may extend that archive.
    #[serde(default = "history_max_default")]
    pub history_max_blocks: u64,
    /// Past the budget: forward the request (true) or return an error so the
    /// calldata is not also sent to the provider (false).
    #[serde(default = "relay_default")]
    pub forward_over_budget: bool,
    pub chain_spec_path: Option<PathBuf>,
    pub network_id: Option<u64>,
    /// Where the signed peer lists are downloaded from: a copy of
    /// github.com/ethereum/discv4-dns-lists (one folder per tree, each with
    /// `nodes.json` and `enrtree-info.json`). Set, it replaces DNS lookups of
    /// the trees: reth's plain-DNS discovery is turned off (discovery.rs).
    pub discovery_list_url: Option<String>,
    /// Further copies, tried in order when the first is unreachable or fails the signature check.
    #[serde(default)]
    pub discovery_list_fallback_urls: Vec<String>,
    /// Removed (DNS-over-HTTPS discovery); only read to refuse an old profile
    /// that still sets it, instead of silently changing how peers are found.
    #[serde(default)]
    pub discovery_dns_https_url: Option<String>,
    pub chain: Network,
    pub rpc_listen_addr: SocketAddr,
    pub state_rpc_url: Option<String>,
    /// Optional loopback execution node for stateful bundle simulation.
    pub simulation_rpc_url: Option<String>,
    pub database_url: String,
    pub node_key_file: Option<PathBuf>,
    pub p2p_listen_addr: SocketAddr,
    pub discv4_listen_addr: SocketAddr,
    pub bootnodes: Option<Vec<String>>,
    pub max_peers_outbound: usize,
    pub max_peers_inbound: usize,
    pub debug_logging: bool,
}

fn relay_default() -> bool {
    true
}

fn tor_socks_default() -> SocketAddr {
    TOR_SOCKS_ADDR.parse().expect("valid default address")
}

fn tor_control_default() -> SocketAddr {
    TOR_CONTROL_ADDR.parse().expect("valid default address")
}

fn tor_startup_default() -> u64 {
    TOR_STARTUP_WAIT_SECS
}

fn tor_connect_default() -> u64 {
    TOR_FIRST_CONNECT_TIMEOUT_MS
}

fn tor_keepalive_default() -> u64 {
    TOR_KEEPALIVE_SECS
}

fn broadcast_sessions_default() -> usize {
    TOR_BROADCAST_SESSIONS
}

fn broadcast_pull_default() -> u64 {
    TOR_BROADCAST_PULL_TIMEOUT_MS
}

fn allowed_origins_default() -> Vec<String> {
    RPC_ALLOWED_ORIGINS.map(str::to_owned).to_vec()
}

fn auto_slots_default() -> usize {
    2048
}

fn auto_after_default() -> u32 {
    4
}

fn head_buffer_default() -> u64 {
    32
}

fn flat_budget_default() -> u64 {
    1 << 30
}

fn journal_layers_default() -> PathBuf {
    PathBuf::from(".state/layers.journal")
}

fn catch_up_default() -> u64 {
    512
}

fn audit_default() -> u64 {
    300
}

fn serving_lag_default() -> u64 {
    2
}

#[derive(Deserialize, Debug, Clone, Copy, Default)]
pub struct ServingLagConfig {
    pub reads: Option<u64>,
    pub nonce: Option<u64>,
    pub call: Option<u64>,
    pub estimate: Option<u64>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct StrictWatch {
    pub sender: String,
    pub to: String,
    pub recipient: Option<String>,
}

impl Config {
    /// The Tor settings, or `None` with Tor off. With it on, the SOCKS and
    /// control ports must be local, and an upstream URL routed over Tor must
    /// be HTTPS (an exit relay could read or change plain HTTP) unless it is
    /// an .onion service or on this computer.
    pub fn tor(&self) -> Result<Option<crate::net::TorSettings>> {
        anyhow::ensure!(self.tor_enabled || !self.tor_broadcast, "tor_broadcast needs tor_enabled");
        anyhow::ensure!(
            (1..=60_000).contains(&self.tor_broadcast_pull_timeout_ms) && (2..=16).contains(&self.tor_broadcast_sessions),
            "tor_broadcast_pull_timeout_ms must be 1 to 60000 and tor_broadcast_sessions 2 to 16"
        );
        if !self.tor_enabled {
            return Ok(None);
        }
        anyhow::ensure!(
            self.tor_socks_addr.ip().is_loopback() && self.tor_control_addr.ip().is_loopback(),
            "tor_socks_addr and tor_control_addr must be loopback addresses"
        );
        let beacon = self.beacon_api_url.iter().chain(&self.beacon_api_fallback_urls).filter(|_| self.tor_for_beacon);
        for raw in self.state_rpc_url.iter().chain(&self.proof_rpc_pool).chain(beacon) {
            let url = reqwest::Url::parse(raw)?;
            // The message names the host only: URLs often carry API keys.
            anyhow::ensure!(
                url.scheme() == "https" || crate::net::is_loopback(&url) || crate::net::is_onion(&url),
                "with tor_enabled, the endpoint on {} must use https (plain http only for loopback or .onion)",
                url.host_str().unwrap_or("?")
            );
        }
        Ok(Some(crate::net::TorSettings {
            socks: self.tor_socks_addr,
            control: self.tor_control_addr,
            fallback_direct: self.tor_fallback_direct,
            startup_wait: Duration::from_secs(self.tor_startup_wait_secs),
            connect_timeout: Duration::from_millis(self.tor_first_connect_timeout_ms),
            keepalive: Duration::from_secs(self.tor_keepalive_secs),
            beacon: self.tor_for_beacon,
            discovery: self.tor_for_discovery,
            prewarm: self.tor_prewarm,
        }))
    }

    pub fn apply_execution_rpc_policy(&mut self) {
        if !self.execution_rpc_enabled {
            self.state_rpc_url = None;
            self.proof_rpc_pool.clear();
            self.provisional_tip = false;
            self.forward_over_budget = false;
        }
    }

    pub fn serving_lag(&self) -> crate::bal::ServingLag {
        let base = crate::bal::ServingLag::uniform(self.max_serving_lag_blocks);
        let set = self.serving_lag_blocks.unwrap_or_default();
        crate::bal::ServingLag {
            reads: set.reads.unwrap_or(base.reads),
            nonce: set.nonce.unwrap_or(base.nonce),
            call: set.call.unwrap_or(base.call),
            estimate: set.estimate.unwrap_or(base.estimate),
        }
    }
}

fn good_peers_default() -> PathBuf {
    PathBuf::from(".state/good_peers.json")
}

fn known_peers_default() -> PathBuf {
    PathBuf::from(".state/known_peers.json")
}

fn nat_default() -> String {
    "none".into()
}

/// Parses `p2p_nat`. Only resolvers that ask nobody but the local router are
/// offered: "publicip" would reveal this node to an IP-echo service.
pub fn nat_resolver(setting: &str) -> anyhow::Result<Option<reth_network::types::NatResolver>> {
    use reth_network::types::NatResolver;
    match setting.trim() {
        "" | "none" => Ok(None),
        "upnp" => Ok(Some(NatResolver::Upnp)),
        other => match other.strip_prefix("extip:") {
            Some(ip) => Ok(Some(NatResolver::ExternalIp(ip.parse()?))),
            None => anyhow::bail!("p2p_nat must be \"none\", \"upnp\" or \"extip:<ip>\", not {other:?}"),
        },
    }
}

fn history_blocks_default() -> u64 {
    100_000
}

fn history_max_default() -> u64 {
    1_000_000
}

fn budget_default() -> u64 {
    12_000
}

fn jitter_default() -> [u64; 2] {
    [0, 0]
}

fn beacon_checkpoint_default() -> PathBuf {
    PathBuf::from(".state/beacon_checkpoint")
}

fn bal_store_default() -> PathBuf {
    PathBuf::from(".state/bal_state.sqlite3")
}

fn journal_default() -> PathBuf {
    PathBuf::from(".state/transactions.sqlite3")
}

/// `--tor-enabled`. Off also turns `tor_broadcast` off: the app passes it when no Tor is usable, with a
/// profile that enables both, and the crawler then broadcasts through the main node instead of refusing to start.
/// A profile that sets `tor_broadcast` without `tor_enabled` is still rejected (`Config::tor`).
fn override_tor(
    builder: config::ConfigBuilder<config::builder::DefaultState>,
    tor_enabled: Option<bool>,
) -> Result<config::ConfigBuilder<config::builder::DefaultState>> {
    Ok(match tor_enabled {
        Some(true) => builder.set_override("tor_enabled", true)?,
        Some(false) => builder.set_override("tor_enabled", false)?.set_override("tor_broadcast", false)?,
        None => builder,
    })
}

pub fn load_config() -> Result<Config> {
    let cli_args = CliArgs::parse();

    let config_builder = AppConfig::builder()
        .add_source(ConfigFile::from(cli_args.config_path.clone()).required(false))
        .add_source(Environment::with_prefix("CRAWLER").separator("_"));

    let config_builder = if let Some(chain) = cli_args.chain {
        config_builder.set_override("chain", chain.as_str())?
    } else {
        config_builder
    };

    let config_builder = if let Some(addr) = cli_args.p2p_listen_addr {
        config_builder.set_override("p2p_listen_addr", addr.to_string())?
    } else {
        config_builder
    };
    let config_builder = if let Some(addr) = cli_args.discv4_listen_addr {
        config_builder.set_override("discv4_listen_addr", addr.to_string())?
    } else {
        config_builder
    };
    let config_builder = if let Some(debug) = cli_args.debug {
        config_builder.set_override("debug_logging", debug)?
    } else {
        config_builder
    };
    let config_builder = override_tor(config_builder, cli_args.tor_enabled)?;

    let settings = config_builder
        .set_default("chain", "mainnet")?
        .set_default("rpc_listen_addr", "127.0.0.1:8000")?
        .set_default("p2p_listen_addr", "0.0.0.0:30303")?
        .set_default("discv4_listen_addr", "0.0.0.0:30304")?
        .set_default("max_peers_outbound", 15)?
        .set_default("max_peers_inbound", 10)?
        .set_default("debug_logging", false)?
        .set_default("database_url", "postgres://localhost/mempool")?
        .build()?;

    let mut app_config: Config = settings.try_deserialize()?;

    // A network override must not inherit another network's configured seeds.
    if cli_args.chain.is_some() && cli_args.bootnodes.is_none() {
        app_config.bootnodes = None;
    }

    app_config.owner_pid = cli_args.owner_pid;
    if cli_args.node_key_file.is_some() {
        app_config.node_key_file = cli_args.node_key_file;
    }
    if cli_args.bootnodes.is_some() {
        app_config.bootnodes = cli_args.bootnodes;
    }

    Ok(app_config)
}

#[derive(Deserialize, Debug, Clone, Copy, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    #[serde(alias = "eth", alias = "ethereum")]
    #[value(alias = "eth", alias = "ethereum")]
    Mainnet,
    #[serde(alias = "sep")]
    #[value(alias = "sep")]
    Sepolia,
    Hoodi,
    Custom,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Sepolia => "sepolia",
            Self::Hoodi => "hoodi",
            Self::Custom => "custom",
        }
    }

    pub fn chain_spec(self) -> std::sync::Arc<reth_chainspec::ChainSpec> {
        match self {
            Self::Mainnet => reth_chainspec::MAINNET.clone(),
            Self::Sepolia => crate::chain::sepolia_spec(),
            Self::Hoodi => reth_chainspec::HOODI.clone(),
            Self::Custom => {
                unreachable!("custom networks must be resolved through Config::resolve_chain_spec")
            }
        }
    }
}

impl Config {
    pub fn resolve_chain_spec(&self) -> Result<std::sync::Arc<reth_chainspec::ChainSpec>> {
        if matches!(self.chain, Network::Custom) {
            let path = self.chain_spec_path.as_ref().ok_or_else(|| {
                anyhow::anyhow!("chain=custom requires chain_spec_path to a Geth genesis JSON")
            })?;
            let genesis: alloy_genesis::Genesis =
                serde_json::from_reader(std::fs::File::open(path)?)?;
            anyhow::ensure!(
                self.bootnodes
                    .as_ref()
                    .is_some_and(|nodes| !nodes.is_empty()),
                "custom networks require explicit bootnodes"
            );
            return Ok(std::sync::Arc::new(
                reth_chainspec::ChainSpec::from_genesis(genesis),
            ));
        }
        anyhow::ensure!(
            self.chain_spec_path.is_none(),
            "chain_spec_path is only valid for chain=custom"
        );
        Ok(self.chain.chain_spec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_accepts_only_router_or_fixed_addresses() {
        use reth_network::types::NatResolver;
        assert_eq!(nat_resolver("none").unwrap(), None);
        assert_eq!(nat_resolver("").unwrap(), None);
        assert_eq!(nat_resolver("upnp").unwrap(), Some(NatResolver::Upnp));
        assert_eq!(
            nat_resolver("extip:203.0.113.7").unwrap(),
            Some(NatResolver::ExternalIp("203.0.113.7".parse().unwrap()))
        );
        // Asking an IP-echo service would reveal this node; not offered.
        assert!(nat_resolver("publicip").is_err());
        assert!(nat_resolver("extip:not-an-ip").is_err());
    }

    #[test]
    fn custom_genesis_and_hoodi_are_resolved_without_mainnet_fallback() {
        let mut parsed: Config = AppConfig::builder()
            .add_source(ConfigFile::from_str(
                include_str!("../config.sepolia.toml"),
                config::FileFormat::Toml,
            ))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        parsed.chain = Network::Hoodi;
        assert_eq!(parsed.resolve_chain_spec().unwrap().chain.id(), 560048);
        parsed.chain = Network::Custom;
        assert!(parsed.resolve_chain_spec().is_err());
        parsed.chain_spec_path = Some(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/genesis.dev.json"
        )));
        assert!(parsed.resolve_chain_spec().is_err()); // Explicit custom seeds required.
        parsed.bootnodes = Some(vec!["enode://placeholder@127.0.0.1:30303".into()]);
        assert_eq!(parsed.resolve_chain_spec().unwrap().chain.id(), 1337);
    }

    #[test]
    fn keys_appended_to_the_sepolia_profile_stay_top_level() {
        // scripts/test_rpc_server.py appends state_rpc_url to a copy of this
        // file; with table sections at the end it would land inside them.
        let text = format!(
            "{}
state_rpc_url = \"http://127.0.0.1:9\"
",
            include_str!("../config.sepolia.toml")
                .lines()
                .filter(|line| !line.starts_with("state_rpc_url"))
                .collect::<Vec<_>>()
                .join("
")
        );
        let parsed: Config = AppConfig::builder()
            .add_source(ConfigFile::from_str(&text, config::FileFormat::Toml))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(parsed.state_rpc_url.as_deref(), Some("http://127.0.0.1:9"));
        assert_eq!(parsed.proof_rpc_pool.len(), 3);
    }

    #[test]
    fn the_strict_iceberg_profile_contacts_no_execution_endpoint_and_keeps_its_own_state() {
        let mut config: Config = AppConfig::builder()
            .add_source(ConfigFile::from_str(include_str!("../config.iceberg.sepolia.strict.toml"), config::FileFormat::Toml))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert!(config.strict_review_enabled && !config.execution_rpc_enabled);
        config.apply_execution_rpc_policy();
        assert!(config.state_rpc_url.is_none() && config.proof_rpc_pool.is_empty());
        assert!(!config.provisional_tip && !config.forward_over_budget);
        for path in [&config.transaction_journal_path, &config.bal_store_path, &config.layers_journal_path,
            &config.known_peers_path, &config.good_peers_path, &config.beacon_checkpoint_path] {
            assert!(path.starts_with(".state/iceberg-sepolia-strict"), "{path:?}");
        }
        // Beacon, DNS and the node's own transactions go over Tor, as in the standard profile.
        let tor = config.tor().unwrap().expect("Tor enabled");
        assert!(tor.beacon && tor.discovery && config.tor_broadcast);
    }

    #[test]
    fn the_iceberg_profile_is_the_sepolia_profile_with_its_own_state_files() {
        let settings = |text: &str| -> serde_json::Map<String, serde_json::Value> {
            AppConfig::builder()
                .add_source(ConfigFile::from_str(text, config::FileFormat::Toml))
                .build()
                .unwrap()
                .try_deserialize()
                .unwrap()
        };
        let sepolia = settings(include_str!("../config.sepolia.toml"));
        let mut iceberg = settings(include_str!("../config.iceberg.sepolia.toml"));
        for key in [
            "transaction_journal_path",
            "bal_store_path",
            "layers_journal_path",
            "known_peers_path",
            "good_peers_path",
            "beacon_checkpoint_path",
        ] {
            let path = iceberg.remove(key).unwrap_or_else(|| panic!("{key} is not set"));
            assert!(path.as_str().unwrap().starts_with(".state/iceberg-sepolia/"), "{key}");
            assert!(!sepolia.contains_key(key), "{key}");
        }
        // Everything else is the same, the provider fallback included: without
        // it nothing is answered until the local state has synced.
        assert_eq!(iceberg, sepolia);
        let parsed: Config = AppConfig::builder()
            .add_source(ConfigFile::from_str(
                include_str!("../config.iceberg.sepolia.toml"),
                config::FileFormat::Toml,
            ))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert!(parsed.state_rpc_url.is_some_and(|url| url.starts_with("https://")));
        assert!(parsed.forward_over_budget && parsed.provisional_tip);
    }

    #[test]
    fn network_specs_have_distinct_ids_and_seeds() {
        let mainnet = Network::Mainnet.chain_spec();
        let sepolia = Network::Sepolia.chain_spec();
        assert_eq!(mainnet.chain.id(), 1);
        assert_eq!(sepolia.chain.id(), 11155111);
        assert_ne!(mainnet.genesis_hash(), sepolia.genesis_hash());
        let mainnet_seeds = mainnet.bootnodes().unwrap();
        let sepolia_seeds = sepolia.bootnodes().unwrap();
        assert!(!sepolia_seeds.is_empty());
        assert!(
            sepolia_seeds
                .iter()
                .all(|node| !mainnet_seeds.contains(node))
        );
    }

    #[test]
    fn sepolia_config_selects_testnet_and_automatic_seeds() {
        let settings = AppConfig::builder()
            .add_source(ConfigFile::from_str(
                include_str!("../config.sepolia.toml"),
                config::FileFormat::Toml,
            ))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap();
        let parsed: Config = settings.try_deserialize().unwrap();
        assert!(matches!(parsed.chain, Network::Sepolia));
        assert!(parsed.bootnodes.as_ref().unwrap().is_empty());
        // Top-level keys must not be swallowed by the pool tables.
        assert!(parsed.state_rpc_url.is_some());
        assert!(parsed.beacon_api_url.is_some());
        assert_eq!(parsed.proof_rpc_pool.len(), 3);
        assert_eq!(parsed.max_serving_lag_blocks, 2);
        assert_eq!(
            parsed.serving_lag(),
            crate::bal::ServingLag { reads: 2, nonce: 2, call: 2, estimate: 1 }
        );
        assert_eq!(parsed.bal_head_buffer, 32);
        assert_eq!(parsed.catch_up_limit_blocks, 512);
        assert_eq!(parsed.audit_interval_secs, 300);
        assert_eq!(nat_resolver(&parsed.p2p_nat).unwrap(), None);
        assert_eq!(parsed.miss_jitter_ms_range, [0, 0]);
        assert!(parsed.provisional_tip);
        // Peers first, then the configured execution endpoints.
        assert!(parsed.snap_enabled);
        assert!(parsed.execution_rpc_enabled);
        assert!(!parsed.print_transactions);
        assert_eq!((parsed.auto_complete_storage_slots, parsed.auto_complete_after_misses), (2048, 4));
        assert!(parsed.preload_contracts.is_empty());
        // Tor, falling back to direct requests when it is unavailable.
        let tor = parsed.tor().unwrap().expect("the profile enables Tor");
        assert!(tor.fallback_direct && tor.beacon && tor.discovery && tor.prewarm);
        assert_eq!(tor.startup_wait, Duration::from_secs(6));
        assert_eq!(parsed.rpc_allowed_origins, allowed_origins_default());
        assert!(parsed.tor_broadcast);
        assert_eq!((parsed.tor_broadcast_sessions, parsed.tor_broadcast_pull_timeout_ms), (4, 10_000));
    }

    #[test]
    fn tor_refuses_remote_proxies_and_plain_http_upstreams() {
        let parsed: Config = AppConfig::builder()
            .add_source(ConfigFile::from_str(
                include_str!("../config.sepolia.toml"),
                config::FileFormat::Toml,
            ))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        let with = |change: &dyn Fn(&mut Config)| {
            let mut config = parsed.clone();
            change(&mut config);
            config.tor()
        };
        assert!(with(&|c| c.tor_socks_addr = "192.0.2.1:9150".parse().unwrap()).is_err());
        assert!(with(&|c| c.tor_control_addr = "192.0.2.1:9151".parse().unwrap()).is_err());
        let error = with(&|c| c.state_rpc_url = Some("http://node.example/v2/secret".into())).unwrap_err();
        assert!(error.to_string().contains("node.example") && !error.to_string().contains("secret"));
        assert!(with(&|c| c.proof_rpc_pool = vec!["http://192.168.1.5:8545".into()]).is_err());
        assert!(with(&|c| c.state_rpc_url = Some("http://127.0.0.1:8545".into())).is_ok());
        assert!(with(&|c| c.state_rpc_url = Some("http://abcdef.onion".into())).is_ok());
        // A Beacon API reached directly keeps its own rules.
        assert!(with(&|c| c.beacon_api_url = Some("http://beacon.example".into())).is_err());
        assert!(with(&|c| {
            c.beacon_api_url = Some("http://beacon.example".into());
            c.tor_for_beacon = false;
        })
        .is_ok());
        assert!(with(&|c| c.tor_enabled = false).is_err(), "tor_broadcast needs Tor");
        assert!(with(&|c| { c.tor_enabled = false; c.tor_broadcast = false; }).unwrap().is_none());
        assert!(with(&|c| c.tor_broadcast_sessions = 1).is_err());
    }

    #[test]
    fn tor_enabled_false_from_the_app_also_turns_broadcast_off() {
        let profile = include_str!("../config.iceberg.sepolia.toml");
        let load = |tor: Option<bool>| -> Config {
            let builder = AppConfig::builder()
                .add_source(ConfigFile::from_str(profile, config::FileFormat::Toml))
                .set_default("database_url", "postgres://localhost/unused")
                .unwrap();
            override_tor(builder, tor).unwrap().build().unwrap().try_deserialize().unwrap()
        };
        let off = load(Some(false));
        assert!(!off.tor_enabled && !off.tor_broadcast);
        assert!(off.tor().unwrap().is_none(), "starts with Tor off instead of refusing");
        let on = load(Some(true));
        assert!(on.tor_enabled && on.tor_broadcast);
        let profile_only = load(None);
        assert!(profile_only.tor_enabled && profile_only.tor_broadcast);
    }
}

pub fn setup_logging(debug_logging: bool) {
    let log_file = rolling::daily("./logs", "crawler.log");

    let default_filter = if debug_logging {
        "eth_p2p_crawler=debug,net=trace,discv4=debug,disc::dns=debug,reth_network=debug,reth_discv4=debug,reth_eth_wire=debug,crawler=debug"
    } else {
        "eth_p2p_crawler=info,reth_network=warn,reth_discv4=warn,reth_network::transactions=info,crawler=info"
    };
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default_filter))
        .expect("Failed to parse log filter");

    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_writer(log_file)
                .with_ansi(false)
                .with_target(true),
        )
        .init();

    info!(
        "Logging initialized (debug={}, outputting to ./logs/crawler.log)",
        debug_logging
    );
}

pub fn load_or_generate_key(file_path: Option<PathBuf>) -> Result<RethSecretKey> {
    if let Some(path) = file_path {
        info!("🔑 Loading node key from file: {:?}", path);
        let hex_content = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("Failed to read key file {:?}: {}", path, e))?;
        let bytes = hex::decode(hex_content.trim())
            .map_err(|e| anyhow::anyhow!("Failed to decode hex in key file {:?}: {}", path, e))?;
        RethSecretKey::from_slice(&bytes)
            .map_err(|e| anyhow::anyhow!("Invalid key data in file {:?}: {}", path, e))
    } else {
        info!("🔑 Node key file not provided, generating a new random key.");
        Ok(rng_secret_key())
    }
}
