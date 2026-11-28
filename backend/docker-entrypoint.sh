#!/bin/sh
# Runs as root only long enough to
#   1. refuse new outbound connections to internal networks (every tool,
#      headless Chromium and redirects included - the scope checks in Python
#      can't see what a crawled page or a tool's own DNS lookup does), and
#   2. hand the data volumes to the unprivileged "autorec" user,
# then drops to that user with no capabilities for good.
#
# Set AUTOREC_EGRESS_FILTER=0 only if a program's in_scope lists internal ranges.
set -eu
APP_UID=10001

fail() {
    echo "autorec: could not set up the outbound firewall ($1)." >&2
    echo "autorec: the container needs cap_add NET_ADMIN (see docker-compose.yml)," >&2
    echo "autorec: or set AUTOREC_EGRESS_FILTER=0 to run without it (not recommended)." >&2
    exit 1
}

if [ "${AUTOREC_EGRESS_FILTER:-1}" = "1" ]; then
    # Only NEW connections are refused, so replies to the dashboard still flow.
    # 127.0.0.0/8 stays open: Docker's DNS (127.0.0.11) and the API live there.
    for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 \
               0.0.0.0/8 192.0.0.0/24 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
        iptables -A OUTPUT -d "$net" -m conntrack --ctstate NEW -j REJECT || fail "iptables $net"
    done
    for net in fc00::/7 fe80::/10 ff00::/8 ::ffff:0:0/96; do
        ip6tables -A OUTPUT -d "$net" -m conntrack --ctstate NEW -j REJECT 2>/dev/null \
            || echo "autorec: warning: ip6tables unavailable; IPv6 internal ranges not blocked" >&2
    done
else
    echo "autorec: warning: AUTOREC_EGRESS_FILTER=0, scans can reach internal networks" >&2
fi

# All of ~/.config, not just nuclei's: Docker creates it as root for the volume
# mount, and every ProjectDiscovery tool keeps its config there (katana, httpx...).
for dir in /app/data /app/output "$HOME/nuclei-templates" "$HOME/.config"; do
    mkdir -p "$dir"
    [ "$(stat -c %u "$dir")" = "$APP_UID" ] || chown -R "$APP_UID:$APP_UID" "$dir"
done

exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups \
    --inh-caps=-all --bounding-set=-all -- "$@"
