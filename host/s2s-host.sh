#!/bin/bash
# Server A: send xray's marked traffic (mark 0x2a) into the s2s container.
#   s2s-host.sh up      install the rules once
#   s2s-host.sh watch   install and keep them in place (used by the systemd service)
#   s2s-host.sh down    remove them
#   s2s-host.sh status  show them
# Fail-closed: if the container/bridge is gone, marked traffic hits a blackhole
# route instead of leaving Server A directly.
set -u
MARK=${S2S_MARK:-0x2a}            # = 42, the "mark" in the xray outbound
TABLE=${S2S_TABLE:-200}
PRIO=${S2S_PRIO:-100}
CONTAINER_IP=${S2S_IP:-172.30.0.2}
BRIDGE=${S2S_BRIDGE:-br-s2s}

[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"

ensure() {
    ip -4 rule show | grep -q "fwmark $MARK lookup $TABLE" ||
        ip -4 rule add fwmark "$MARK" lookup "$TABLE" priority "$PRIO"
    # IPv6 is not carried by the tunnel: block it instead of leaking it
    ip -6 rule show 2>/dev/null | grep -q "fwmark $MARK.*blackhole" ||
        ip -6 rule add fwmark "$MARK" priority "$PRIO" blackhole 2>/dev/null || true
    ip -4 route replace blackhole default table "$TABLE" metric 4000
    if ip link show "$BRIDGE" >/dev/null 2>&1; then
        ip -4 route replace default via "$CONTAINER_IP" dev "$BRIDGE" table "$TABLE" metric 10 2>/dev/null
        sysctl -qw "net.ipv4.conf.$BRIDGE.rp_filter=2"
        return 0
    fi
    return 1
}

case "${1:-}" in
  up)
    if ensure; then echo "s2s routing up (mark $MARK -> $CONTAINER_IP)"
    else echo "rules installed, but $BRIDGE does not exist yet - start the container (traffic is blocked until then)"; fi
    [ "$(sysctl -n net.ipv4.conf.all.rp_filter)" = 1 ] &&
        echo "warning: net.ipv4.conf.all.rp_filter=1 (strict) drops replies; set it to 2"
    ;;
  watch)
    while true; do ensure; sleep 10; done ;;
  down)
    while ip -4 rule del fwmark "$MARK" lookup "$TABLE" 2>/dev/null; do :; done
    while ip -6 rule del fwmark "$MARK" priority "$PRIO" blackhole 2>/dev/null; do :; done
    ip -4 route flush table "$TABLE" 2>/dev/null
    echo "s2s routing removed (marked traffic now uses the normal route!)" ;;
  status)
    ip -4 rule show | grep "lookup $TABLE" || echo "no rule"
    ip -4 route show table "$TABLE"
    ip -4 route get 1.1.1.1 mark "$MARK" ;;
  *)
    echo "usage: $0 up | watch | down | status"; exit 1 ;;
esac
