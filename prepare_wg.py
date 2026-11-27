#!/usr/bin/env python3
"""Make a container-friendly copy of wg0.conf.

- DNS = ... lines are removed (no resolvconf in the container); the IPv4 DNS
  servers are written to a resolv.conf file instead.
- IPv6 entries are removed from Address / AllowedIPs (the kill switch drops IPv6).
usage: prepare_wg <src wg0.conf> <dst wg0.conf> <resolv.conf output>
"""
import ipaddress
import os
import sys


def main(src, dst, resolv):
    out, dns = [], []
    for line in open(src, encoding="utf-8"):
        text = line.split("#", 1)[0].strip()
        key, _, value = text.partition("=")
        key = key.strip().lower()
        if key == "dns":
            for item in value.split(","):
                item = item.strip()
                try:
                    if ipaddress.ip_address(item).version == 4:
                        dns.append(item)
                except ValueError:
                    pass            # search domains are ignored
            continue
        if key in ("address", "allowedips"):
            v4 = [v.strip() for v in value.split(",") if v.strip() and ":" not in v]
            if not v4:
                sys.exit(f"prepare_wg: {key} in {src} has no IPv4 entry")
            line = f"{text.partition('=')[0].strip()} = {', '.join(v4)}\n"
        out.append(line)
    if not dns:
        print("prepare_wg: no IPv4 DNS in wg0.conf -> using 1.1.1.1 (through the tunnel)")
        dns = ["1.1.1.1"]
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.writelines(out)
    with open(resolv, "w") as f:
        f.write("".join(f"nameserver {d}\n" for d in dns))
    print(f"prepare_wg: wrote {dst}; DNS {', '.join(dns)}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
