#!/bin/sh
set -eu
# Only this initializer has NET_ADMIN, and it never mounts assessment data.
python - <<'PY' > /tmp/sra-egress.nft
import os
from urllib.parse import urlsplit
rules = []
for key, pin in (("SRA_ROVO_URL", "172.30.231.10"), ("SRA_BEDROCK_URL", "172.30.231.11"),
                 ("SRA_CISO_URL", "172.30.231.12"), ("SRA_GUARDIAN_URL", "172.30.231.13"),
                 ("SRA_WA_DOCS_URL", "172.30.231.14")):
    value = os.environ.get(key, "").strip()
    if value:
        uri = urlsplit(value)
        if uri.hostname != pin or uri.scheme not in ("https", "http") or uri.username or uri.query or uri.fragment:
            raise SystemExit("Unapproved connector address; the network guard did not open any routes.")
        port = uri.port or (443 if uri.scheme == "https" else 80)
        if not 0 < port <= 65535:
            raise SystemExit("Invalid private connector port.")
        rules.append(f"  ip daddr {pin} tcp dport {port} ct state new accept")
print("table inet sra_egress {\n chain outbound {\n  type filter hook output priority filter; policy drop;")
print("  ct state established accept")
print('  oifname "lo" ip daddr 127.0.0.1 tcp dport 8765 accept')
print("\n".join(rules))
print(" }\n}")
PY
nft -f /tmp/sra-egress.nft
if ip -4 route show default | grep -q .; then
  ip -4 route del default
fi
nft list table inet sra_egress >/dev/null
test -z "$(ip -4 route show default)"
touch /tmp/sra-network-locked
exec setpriv --reuid=10001 --regid=10001 --clear-groups --bounding-set=-all --no-new-privs sleep infinity
