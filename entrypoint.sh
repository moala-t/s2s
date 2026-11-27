#!/bin/bash
# s2s container start-up:
#   1. prepare wg0.conf   2. wait for a subscription + fixed server
#   3. start sing-box (TUN)   4. WireGuard over it, gateway mode + kill switch
#   5. watch both; if one dies, exit so Docker restarts the container cleanly
set -u
log() { echo "[s2s] $*"; }

WG_SRC=${WG_CONF:-/config/wg0.conf}
TUN=${TUN_NAME:-sbtun0}
TABLE=${TUN_TABLE:-2022}
LAN_IF=${LAN_IF:-eth0}
mkdir -p /run/s2s "$SBCTL_HOME"
rm -f /run/wg-over-v2ray-wg0.json          # stale state from a previous run

WG_ARGS="--core sing-box --tun $TUN --table $TABLE --physical $LAN_IF --forward-from $LAN_IF --dns none"
echo "$WG_ARGS" > /run/s2s/wg_args

shutdown() {
    log "stopping ..."
    wg_over_v2ray off || true
    sbctl stop || true
    exit 0
}
trap shutdown TERM INT

fail() { log "ERROR: $*"; log "retrying in 20s (container restart)"; sleep 20; exit 1; }

# 0. Permanent forward guard (stays even while starting, failing or switching):
#    traffic from Server A may only go eth0 -> wg0, never out via sbtun0/eth0.
nft delete table inet s2s_pre 2>/dev/null
nft -f - <<EOF || fail "cannot install forward guard"
table inet s2s_pre {
 chain forward {
  type filter hook forward priority 0; policy drop;
  iifname "$LAN_IF" oifname "wg0" accept
  iifname "wg0" oifname "$LAN_IF" ct state established,related accept
 }
}
EOF

[ "$(sysctl -n net.ipv4.conf.all.src_valid_mark)" = 1 ] ||
    fail "src_valid_mark is not 1 - check 'sysctls:' in docker-compose.yml"

# 1. WireGuard config
[ -f "$WG_SRC" ] || fail "missing $WG_SRC - mount your WireGuard client config there"
prepare_wg "$WG_SRC" /etc/wireguard/wg0.conf /run/s2s/resolv.conf || fail "bad wg0.conf"

# 2. sing-box settings, subscription and server
sbctl set mode tun >/dev/null
sbctl set tun_name "$TUN" >/dev/null
if [ -n "${SUB_URL:-}" ] && sbctl sub list | grep -q '^no subscriptions'; then
    sbctl sub add main "$SUB_URL" || log "could not add SUB_URL"
fi
[ -n "${SERVER:-}" ] && sbctl use "$SERVER"

selected() { sbctl status | awk -F': ' '/^  selected/ {print $2}'; }
while sbctl sub list | grep -q '^no subscriptions' || [ "$(selected)" = "auto" ]; do
    log "waiting: add a subscription and choose a fixed server:"
    log "  docker exec -it s2s sbctl     ->  sub add <name> <url> / start / test / use <n> / exit"
    sleep 15 & wait $!
done
log "server: $(selected)"

# 3. sing-box
if ! sbctl status | grep -q 'sing-box : running'; then
    sbctl start || fail "sing-box did not start (docker exec -it s2s sbctl log 40)"
fi
for _ in $(seq 30); do ip link show "$TUN" >/dev/null 2>&1 && break; sleep 1; done
ip link show "$TUN" >/dev/null 2>&1 || fail "TUN $TUN did not appear"

# DNS of the container: the servers from wg0.conf (reached through wg0)
cat /run/s2s/resolv.conf > /etc/resolv.conf

# 4. WireGuard over sing-box, gateway mode
# shellcheck disable=SC2086
wg_over_v2ray on $WG_ARGS || fail "WireGuard over sing-box failed"
log "READY: traffic from $LAN_IF leaves only through wg0"

# 5. watchdog
while true; do
    sleep 20 & wait $!
    [ -e /run/s2s/switching ] && continue        # "s2s use" is re-routing right now
    if ! sbctl status | grep -q 'sing-box : running'; then fail "sing-box stopped"; fi
    if ! ip link show wg0 >/dev/null 2>&1; then fail "wg0 disappeared"; fi
done
