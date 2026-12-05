#!/usr/bin/env bash
# TUNABLE PARAMETERS
INTERVAL_HOURS=4                                     # owner decision, 4 December 2026 (initial value)
NAME=iceberg-verified-rpc-renewal
LABEL=io.iceberg.verified-rpc-renewal                  # macOS launchd label
PROFILE=config.verified.sepolia.toml
HANDLER_RPC_PORT=8020                                # the profile's rpc_listen_addr: answering means the handler runs
TORRC=packaging/tor/torrc                            # this section's own Tor client (never the core flow's 9150/9151)
TOR_SOCKS_PORT=9160                                  # the torrc's SocksPort and the profile's tor_socks_addr
TOR_WAIT_SECONDS=240                                 # Tor must reach "Bootstrapped 100%" within this time
TOR_STOP_SECONDS=5
STATE_DIR=.state/verified-sepolia                    # holds Tor's data folder (tor), its log and the marker
TOR_LOG=tor.renewal.log                              # under STATE_DIR, replaced at each renewal
MARKER=tor.renewal                                   # under STATE_DIR: the page waits while it exists (vrpc.py)

# Background renewal of the Verified RPC demo's consensus checkpoint (verified_rpc/, a separate section; the core
# flow's handler in rpc-handler/ and its Tor client are not touched) while Iceberg is closed:
# a systemd user timer on Linux, a launchd agent on macOS. Every INTERVAL_HOURS hours it runs this script's "run",
# which starts this section's own Tor client (TORRC, port TOR_SOCKS_PORT, data folder STATE_DIR/tor), waits for it
# to connect, runs
#     eth-p2p-crawler --config-path config.verified.sepolia.toml --renew-checkpoint
# in the verified_rpc folder, and stops that Tor again. The handler renews the saved checkpoint once under the light
# client's own rules and exits: a checkpoint older than 256 epochs is refused, never replaced, and no endpoint is
# trusted on first use. Its requests go through Tor only (the profile has no direct fallback); when Tor does not
# connect the renewal is recorded as failed. Nothing happens while this section's handler runs (that one renews
# itself). The outcome is written next to the checkpoint and shown on the app's "Verified RPC · demo" page.
# Runs as your user, no root.
#
#     verified_rpc/packaging/checkpoint-renewal/unix_timer.sh install|remove|status|run
#
# Optional environment, stored in the timer at install time: ICEBERG_VERIFIED_RPC_DIR (default: ../.. from this
# script), ICEBERG_VERIFIED_RPC_WORK_DIR (where it runs and writes STATE_DIR; default: that folder; the installed app
# sets its data folder, because its install folder is not to be written), ICEBERG_VERIFIED_RPC_BIN (default: <dir>/target/release/eth-p2p-crawler), ICEBERG_VERIFIED_RPC_TOR_BIN
# (default: ICEBERG_TOR_BIN, then tor/tor/tor or tor/tor in the Iceberg folder, then tor on PATH; only the
# executable, never another Tor process).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/$(basename "${BASH_SOURCE[0]}")"
dir="$(cd "${ICEBERG_VERIFIED_RPC_DIR:-$here/../..}" && pwd)"
bin="${ICEBERG_VERIFIED_RPC_BIN:-$dir/target/release/eth-p2p-crawler}"
work="${ICEBERG_VERIFIED_RPC_WORK_DIR:-$dir}"
mkdir -p "$work" && work="$(cd "$work" && pwd)"
# The handler runs in $work (its profile's .state/ paths are relative), so it gets the profile by its full path.
profile_path="$dir/$PROFILE"
seconds=$((INTERVAL_HOURS * 3600))

need() {
  [ -x "$bin" ] || { echo "No RPC Handler binary at $bin. Build it first (cargo build --release --locked in verified_rpc)." >&2; exit 1; }
  [ -f "$dir/$PROFILE" ] || { echo "No $PROFILE in $dir." >&2; exit 1; }
}

find_tor() {
  local name value candidate
  for name in ICEBERG_VERIFIED_RPC_TOR_BIN ICEBERG_TOR_BIN; do
    value="${!name:-}"
    if [ -n "$value" ]; then
      [ -x "$value" ] || { echo "$name points to $value, which is not an executable." >&2; return 1; }
      echo "$value"; return 0
    fi
  done
  for candidate in "$dir/../tor/tor/tor" "$dir/../tor/tor"; do
    [ -f "$candidate" ] && [ -x "$candidate" ] && { echo "$(cd "$(dirname "$candidate")" && pwd)/tor"; return 0; }
  done
  command -v tor && return 0
  echo "No Tor client found: put tor in tor/tor/ in the Iceberg folder, install it, or set ICEBERG_VERIFIED_RPC_TOR_BIN." >&2
  return 1
}

port_open() {   # bash's /dev/tcp: no other tool needed
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

write_failed() {   # the same report the handler writes, so the page shows why this renewal did not happen
  local report="$work/$STATE_DIR/beacon_checkpoint.renewal.json" detail
  detail="$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\000-\037')"
  mkdir -p "$(dirname "$report")"
  printf '{"at_unix":%s,"outcome":"failed","detail":"%s"}' "$(date +%s)" "$detail" > "$report.tmp"
  mv -f "$report.tmp" "$report"
}

renew() {
  # Only the profile configures the handler: no CRAWLER_* variable from this environment.
  local v
  for v in $(compgen -e); do case "$v" in CRAWLER_*) unset "$v" ;; esac; done
  cd "$work"
  if port_open "$HANDLER_RPC_PORT" || port_open "$TOR_SOCKS_PORT"; then
    # The handler runs (it records "skipped"), or this section's Tor is already up (the page's, or one started by
    # hand for this section): no second Tor on the same ports and data folder.
    exec "$bin" --config-path "$profile_path" --renew-checkpoint
  fi
  # Globals, not locals: the EXIT trap reads them.
  state="$work/$STATE_DIR"; tor_pid=""
  local tor code=1 waited=0
  if ! tor="$(find_tor)"; then
    write_failed "No Tor client found for this section's own Tor; nothing was sent."
    exit 1
  fi
  mkdir -p "$state/tor"
  echo $$ > "$state/$MARKER"
  cleanup() {
    if [ -n "$tor_pid" ] && kill -0 "$tor_pid" 2>/dev/null; then
      kill -TERM "$tor_pid" 2>/dev/null || true   # by process id: never another Tor
      local i=0
      while kill -0 "$tor_pid" 2>/dev/null && [ "$i" -lt $((TOR_STOP_SECONDS * 10)) ]; do sleep 0.1; i=$((i + 1)); done
      kill -KILL "$tor_pid" 2>/dev/null || true
    fi
    rm -f "$state/$MARKER"   # after Tor has stopped: the page then finds the port free and starts its own
  }
  trap cleanup EXIT
  # Tor exits if this script is stopped (the owning process).
  "$tor" -f "$dir/$TORRC" --DataDirectory "$state/tor" --__OwningControllerProcess $$ > "$state/$TOR_LOG" 2>&1 &
  tor_pid=$!
  while ! grep -q "Bootstrapped 100%" "$state/$TOR_LOG" 2>/dev/null; do
    if ! kill -0 "$tor_pid" 2>/dev/null || [ "$waited" -ge $((TOR_WAIT_SECONDS * 2)) ]; then
      local why="Tor did not connect within $TOR_WAIT_SECONDS s" last
      kill -0 "$tor_pid" 2>/dev/null || why="Tor exited"
      last="$(grep -E '\[(err|warn)\]' "$state/$TOR_LOG" 2>/dev/null | tail -n 1 || true)"
      write_failed "$why (this section's own Tor, port $TOR_SOCKS_PORT; nothing was sent). ${last:+$last }See $STATE_DIR/$TOR_LOG."
      echo "$why. See $state/$TOR_LOG." >&2
      exit 1
    fi
    sleep 0.5
    waited=$((waited + 1))
  done
  "$bin" --config-path "$profile_path" --renew-checkpoint && code=0 || code=$?
  exit "$code"
}

case "$(uname -s):${1:-}" in
  Linux:install)
    need
    tor="$(find_tor)"
    units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$units"
    cat > "$units/$NAME.service" <<EOF
[Unit]
Description=Renew the Iceberg Verified RPC demo's consensus checkpoint through its own Tor (exits at once while its handler runs)

[Service]
Type=oneshot
WorkingDirectory=$work
Environment="ICEBERG_VERIFIED_RPC_DIR=$dir" "ICEBERG_VERIFIED_RPC_WORK_DIR=$work" "ICEBERG_VERIFIED_RPC_BIN=$bin" "ICEBERG_VERIFIED_RPC_TOR_BIN=$tor"
ExecStart=/usr/bin/env bash "$script" run
TimeoutStartSec=600
EOF
    cat > "$units/$NAME.timer" <<EOF
[Unit]
Description=Renew the Iceberg Verified RPC demo's consensus checkpoint every $INTERVAL_HOURS h

[Timer]
OnBootSec=5min
OnUnitActiveSec=${INTERVAL_HOURS}h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now "$NAME.timer"
    echo "Installed $NAME.timer: every $INTERVAL_HOURS h, Tor: $tor. (To run while logged out: loginctl enable-linger \$USER.)"
    ;;
  Linux:remove)
    units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    systemctl --user disable --now "$NAME.timer" 2>/dev/null || true
    rm -f "$units/$NAME.service" "$units/$NAME.timer"
    systemctl --user daemon-reload
    echo "Removed $NAME."
    ;;
  Linux:status)
    systemctl --user list-timers "$NAME.timer" --all || true
    systemctl --user status "$NAME.service" --no-pager || true
    ;;
  Darwin:install)
    need
    tor="$(find_tor)"
    plist="$HOME/Library/LaunchAgents/$LABEL.plist"
    mkdir -p "$(dirname "$plist")"
    cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string><string>$script</string><string>run</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>ICEBERG_VERIFIED_RPC_DIR</key><string>$dir</string>
    <key>ICEBERG_VERIFIED_RPC_WORK_DIR</key><string>$work</string>
    <key>ICEBERG_VERIFIED_RPC_BIN</key><string>$bin</string>
    <key>ICEBERG_VERIFIED_RPC_TOR_BIN</key><string>$tor</string>
  </dict>
  <key>WorkingDirectory</key><string>$work</string>
  <key>StartInterval</key><integer>$seconds</integer>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
    launchctl unload "$plist" 2>/dev/null || true
    launchctl load "$plist"
    echo "Installed $LABEL: every $INTERVAL_HOURS h, Tor: $tor."
    ;;
  Darwin:remove)
    plist="$HOME/Library/LaunchAgents/$LABEL.plist"
    launchctl unload "$plist" 2>/dev/null || true
    rm -f "$plist"
    echo "Removed $LABEL."
    ;;
  Darwin:status)
    launchctl list | grep "$LABEL" || echo "$LABEL is not loaded."
    ;;
  *:run)
    need
    renew
    ;;
  *)
    echo "usage: $0 install|remove|status|run   (Linux or macOS)" >&2
    exit 2
    ;;
esac
