# Tor for the RPC Handler

The Sepolia profiles send the crawler's requests to RPC providers, the Beacon API and the peer-list downloads through a Tor client on this computer, and your own transactions to peers over Tor sessions. Other Ethereum peer traffic does not use Tor. Iceberg does not ship or download Tor.

**The app starts Tor.** At launch, when nothing answers on `127.0.0.1:9150`, the app looks for Tor at `ICEBERG_TOR_BIN` if set, else `tor/tor/tor.exe` in the Iceberg folder (Linux: `tor/tor/tor`), else `tor` on PATH, and runs it with [torrc](torrc) and the data directory `rpc-handler/.state/tor` (output in `rpc-handler/.state/tor.log`). A launch screen shows Tor's progress; the crawler starts only once Tor reports 100 %, so its requests never go out directly while Tor connects. The first bootstrap with an empty data directory took 85 seconds on one network and about 4 minutes on another, a restart with the kept directory 3.3 seconds. The app stops that Tor when it exits, and Tor exits by itself if the app crashes. Set `ICEBERG_TOR=off` to never start it.

When no Tor is found, Tor fails, it is not connected within 300 seconds, or you press **Continue without Tor**, the crawler runs with Tor off for that session (Admin → Network shows "Tor is off"). A Tor already answering on the port is used and left running. A crawler started by hand against a Tor that is missing or not bootstrapped waits 6 seconds and then sends those requests directly, exposing your IP address.

Run Tor in the same environment as the crawler: a crawler in WSL needs Tor in WSL.

## Linux and WSL

Install the distribution's `tor` package (0.4.8 or newer; apt verifies its signature). The app finds `tor` on PATH and starts it. To run it by hand instead, from the Iceberg root:

```sh
make tor-run
```

Wait for `Bootstrapped 100%`. The data directory is `rpc-handler/.state/tor`; keep it. The package also starts a system service on port 9050, which Iceberg does not use.

## Windows

1. Download the Tor Expert Bundle and its `.asc` signature from <https://www.torproject.org/download/tor/>.
2. Verify it before unpacking. The signing key fingerprint is `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290`; check it against the [Tor Project's instructions](https://support.torproject.org/tbb/how-to-verify-signature/).

   ```powershell
   gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
   gpg --verify tor-expert-bundle-<version>.tar.gz.asc tor-expert-bundle-<version>.tar.gz
   ```

3. Unpack it so that `tor\tor.exe` from the bundle lands at `tor\tor\tor.exe` in the Iceberg folder (ignored by git), or set `ICEBERG_TOR_BIN` to its path. The app then starts it. To run it by hand instead, from the Iceberg root:

   ```powershell
   New-Item -ItemType Directory -Force rpc-handler\.state\tor
   tor\tor\tor.exe -f packaging\tor\torrc --DataDirectory "$PWD\rpc-handler\.state\tor"
   ```

No version or hash is pinned in this repository. Record the version you verified, and update it when Tor releases security fixes.

## Check that it is used

In the app, open **Admin**, then **Network**: it shows whether outside requests use Tor, and how many provider requests went directly. `crawler_walletStatus` and `crawler_rpcStatus` report the same under `egress`:

| `mode` | Meaning |
| --- | --- |
| `tor` | Outside requests go through Tor |
| `starting` | Waiting for Tor at startup; those requests wait |
| `direct` | Tor is unreachable or not bootstrapped; requests expose your IP. `reason` says why |
| `blocked` | The same, with `tor_fallback_direct = false`: requests fail |
| `off` | `tor_enabled = false` |

A request that times out over Tor, or is answered HTTP 429 or 403, is retried once on another circuit and then fails (a 403 with a JSON-RPC error body is not retried). A slow proof lookup gets a second attempt beside the first after 3 s. Neither is ever sent directly for being slow or refused.

## Settings

At the top of the crawler profile (`rpc-handler/config.iceberg.sepolia.toml`); the Tor client's own are in [torrc](torrc). Ports 9150 and 9151 are also Tor Browser's: change both files if it runs on the same computer.

## Tests

From `rpc-handler/`, on Linux:

```sh
cargo test net::                                                # fake proxy and control port, no network
unshare -Urn python3 scripts/live_test/tor_leak_test.py         # captures every packet that would leave
python3 scripts/live_test/tor_probe.py probe.jsonl              # real Tor: endpoint blocking and latency
```
