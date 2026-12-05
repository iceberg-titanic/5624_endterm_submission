//! TEST-ONLY plain minter (milestone M1).
//!
//! This binary holds the WHOLE OpenRouter management key in clear and plays
//! two minters in one process. It exists to exercise the contract, the
//! delivery format and the member client before the two-party protocol
//! exists. It gives none of the privacy properties of the real minter and
//! must never be used with a management key that matters.

// --- TUNABLE PARAMETERS ---
/// Largest block range of one `eth_getLogs` request.
const MAX_BLOCK_RANGE: u64 = 5_000;

mod client;
mod session;
mod state;

use std::path::PathBuf;
use std::time::Duration;

use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::{bail, ensure, Context, Result};
use chain::{Pool, PoolParams};
use clap::Parser;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::client::OpenRouter;
use crate::session::Minter;
use crate::state::State;

#[derive(Parser)]
#[command(about = "TEST-ONLY minter that holds the whole management key. Not the real minter.")]
struct Args {
    /// JSON-RPC endpoint of the chain.
    #[arg(long, env = "RPC_URL", default_value = "http://127.0.0.1:8545")]
    rpc_url: String,
    /// Address of the IcebergPool contract.
    #[arg(long, env = "POOL_ADDRESS")]
    pool: Address,
    /// Private key of the account that pays for attestMint and settle.
    #[arg(long, env = "SENDER_KEY", hide_env_values = true)]
    sender_key: String,
    /// Minter signing keys, comma separated. At least `threshold` of them.
    #[arg(long, env = "MINTER_SIGNING_KEYS", hide_env_values = true, value_delimiter = ',')]
    minter_keys: Vec<String>,
    /// OpenRouter management key (test account only).
    #[arg(long, env = "OPENROUTER_MANAGEMENT_KEY", hide_env_values = true)]
    management_key: String,
    /// OpenRouter host, `name` or `name:port`. Used for TCP, SNI and the Host header.
    #[arg(long, env = "OPENROUTER_HOST", default_value = "openrouter.ai")]
    openrouter_host: String,
    /// PEM file with one more trusted root, for the local mock. Verification stays on.
    #[arg(long)]
    extra_root_ca: Option<PathBuf>,
    /// File that stores the scan position between runs.
    #[arg(long, default_value = "plain-minter-state.json")]
    state_file: PathBuf,
    /// First block to scan when there is no state file (the deployment block).
    #[arg(long, default_value_t = 0)]
    start_block: u64,
    /// Seconds between passes.
    #[arg(long, default_value_t = 5)]
    poll_seconds: u64,
    /// Run one pass and exit.
    #[arg(long)]
    once: bool,
    /// Test hook for failure path F3: exit right after a successful create request.
    #[arg(long)]
    exit_after_create: bool,
}

/// Parses the signing keys and checks them against the minter set of the pool.
fn minter_signers(keys: &[String], params: &PoolParams) -> Result<Vec<PrivateKeySigner>> {
    let mut signers: Vec<PrivateKeySigner> = Vec::new();
    for key in keys {
        // The parse error is dropped: it could quote the key.
        let signer: PrivateKeySigner =
            key.trim().parse().map_err(|_| anyhow::anyhow!("invalid minter signing key"))?;
        ensure!(
            params.minters.contains(&signer.address()),
            "{} is not a minter of this pool",
            signer.address()
        );
        ensure!(
            signers.iter().all(|other| other.address() != signer.address()),
            "minter signing key given twice"
        );
        signers.push(signer);
    }
    if signers.len() < params.threshold {
        bail!("{} signing keys given, the pool needs {}", signers.len(), params.threshold);
    }
    Ok(signers)
}

/// One pass: scan new blocks, then advance every open session.
async fn pass(minter: &Minter, state: &mut State) -> Result<()> {
    let head = minter.pool.head().await?;
    while state.next_block <= head.number {
        let to = head.number.min(state.next_block + MAX_BLOCK_RANGE - 1);
        state.open.extend(minter.pool.session_requests(state.next_block, to).await?);
        state.next_block = to + 1;
    }
    for session_id in state.open.clone() {
        match minter.process(session_id, head.timestamp).await {
            Ok(true) => {
                state.open.remove(&session_id);
            }
            Ok(false) => {}
            // Errors carry status codes and contexts, never key material.
            Err(error) => warn!(session = %session_id, "pass failed: {error:#}"),
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let args = Args::parse();
    warn!("TEST-ONLY plain minter: holds the whole management key, plays two minters in one process");

    let sender: PrivateKeySigner =
        args.sender_key.trim().parse().map_err(|_| anyhow::anyhow!("invalid sender key"))?;
    let pool = Pool::connect(&args.rpc_url, args.pool, sender)?;
    let params = pool.params().await.context("reading pool parameters")?;
    let signers = minter_signers(&args.minter_keys, &params)?;
    let openrouter = OpenRouter::new(
        &args.openrouter_host,
        client::tls_config(args.extra_root_ca.as_deref())?,
        Zeroizing::new(args.management_key),
    )?;
    let minter = Minter {
        domain: attestation::domain(params.chain_id, pool.address()),
        pool,
        openrouter,
        params,
        signers,
        exit_after_create: args.exit_after_create,
    };

    let mut state = State::load(&args.state_file, args.start_block)?;
    info!(next_block = state.next_block, open = state.open.len(), "started");
    loop {
        if let Err(error) = pass(&minter, &mut state).await {
            warn!("pass failed: {error:#}");
        }
        state.save(&args.state_file)?;
        if args.once {
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(args.poll_seconds)) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(minters: [Address; chain::MINTER_COUNT]) -> PoolParams {
        PoolParams {
            chain_id: 1,
            minters,
            threshold: 2,
            mint_deadline_seconds: 1,
            session_lifetime_seconds: 1,
            settle_delay_seconds: 1,
            session_fee: alloy::primitives::U256::ZERO,
        }
    }

    #[test]
    fn signing_keys_must_be_distinct_pool_minters_and_reach_the_threshold() {
        let keys: Vec<String> =
            (0..3).map(|_| hex::encode(PrivateKeySigner::random().to_bytes())).collect();
        let address = |key: &String| key.parse::<PrivateKeySigner>().unwrap().address();
        let pool = params([address(&keys[0]), address(&keys[1]), Address::ZERO]);

        assert_eq!(minter_signers(&keys[..2], &pool).unwrap().len(), 2);
        assert!(minter_signers(&keys[..1], &pool).is_err());
        assert!(minter_signers(&[keys[0].clone(), keys[0].clone()], &pool).is_err());
        assert!(minter_signers(&[keys[0].clone(), keys[2].clone()], &pool).is_err());
        assert!(minter_signers(&["zz".into(), keys[1].clone()], &pool).is_err());
    }
}
