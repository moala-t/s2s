# sbctl — sing-box manager with multiple subscriptions

Pure Python 3 (no pip packages). Needs **sing-box ≥ 1.12**.

## Install
```bash
# 1) sing-box: download the linux build from https://github.com/SagerNet/sing-box/releases
tar xzf sing-box-*-linux-amd64.tar.gz
sudo install -m755 sing-box-*/sing-box /usr/local/bin/sing-box
sing-box version

# 2) sbctl
sudo install -m755 sbctl.py /usr/local/bin/sbctl
```
Always run it with `sudo` (TUN needs root, and the data lives in `/root/.sbctl/`).

## Use
```
sudo sbctl                         # interactive shell
sbctl> sub add mysub https://provider/sub?token=xxx
sbctl> sub add other https://...   # as many as you want
sbctl> nodes                       # list all servers with numbers
sbctl> set mode proxy              # (first test without TUN - safer)
sbctl> start
sbctl> test                        # latency of every server
sbctl> use 5                       # pick server #5   (or: use auto / use germany)
sbctl> exit                        # sing-box keeps running
```
Later: `sudo sbctl` again, or one-shot commands: `sudo sbctl status`, `sudo sbctl use 3`, `sudo sbctl stop`.

| command | what it does |
|---|---|
| `sub add/list/update/remove` | manage subscriptions (a plain `vless://…` link works too) |
| `nodes [text]` | list servers, `*` = selected |
| `use <n\|auto\|text>` | choose server (switches live, no restart) |
| `test [text]` | latency test |
| `start / stop / restart / status / log` | control sing-box |
| `set <key> <value>` / `settings` / `config` | settings / show generated config |

## Testing
- Proxy mode: `curl -x socks5h://127.0.0.1:2080 https://ifconfig.me` → should show the VPN server IP.
- TUN mode (`set mode tun`, `restart`): plain `curl https://ifconfig.me` → VPN IP. **All traffic of the machine** goes through the tunnel; if anything breaks, `sudo sbctl stop`.

Supported links: vmess, vless (tcp/ws/grpc/h2/httpupgrade, tls/reality), trojan, ss, hysteria2, tuic, and sing-box JSON subscriptions.
Not supported: Clash YAML subs, xhttp/splithttp/kcp transports, ss plugins (these are skipped and reported).

Files: `~/.sbctl/state.json` (subs + selection), `config.json` (generated), `sing-box.log`.
