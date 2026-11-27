# s2s — route VLESS clients through WireGuard-over-V2Ray in a container

Clients connect to your server with VLESS (xray / 3x-ui). Their traffic is handed to a Docker
container that sends it out through **WireGuard, tunnelled over a V2Ray/sing-box connection**
(server chosen from your subscription). The server's own traffic keeps using its normal interface.

Included tools (also usable on their own):
- **`sbctl.py`**: CLI for sing-box with many subscriptions, server picking, latency test, TUN or proxy mode ([SBCTL.md](SBCTL.md))
- **`wg_over_v2ray.py`**: runs `wg0` over a sing-box/V2Ray TUN with a nftables kill switch; gateway mode for containers
- **container + host scripts**: glue everything together on the server

```
client ─VLESS─► Server A xray ──(outbound mark 42)──► host policy route ─► container 172.30.0.2
container: eth0 ─forward+NAT─► wg0 ─► sbtun0 (sing-box) ─► V2Ray server ─► WireGuard server ─► internet
```
The kill switch in the container lets traffic from Server A out **only through wg0**.
If the container or wg0 is down, the host blackholes the traffic (no leak).

## Files
| file | where |
|---|---|
| `Dockerfile`, `docker-compose.yml`, `entrypoint.sh`, `s2s`, `prepare_wg.py`, `sbctl.py`, `wg_over_v2ray.py` | one folder on Server A, e.g. `/opt/s2s` |
| `wg0.conf` | **your** WireGuard client config, same folder |
| `host/s2s-host.sh`, `host/s2s-host.service` | host routing (Server A) |
| `host/xray-outbound.json` | changes for Server A's xray config |

## 1. Server A requirements
```bash
sudo apt install docker.io docker-compose-v2      # or Docker's own packages
sudo modprobe wireguard && echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf
ls /dev/net/tun                                    # must exist
```

## 2. Build and start the container
```bash
git clone <this repo> /opt/s2s && cd /opt/s2s
cp wg0.conf.example wg0.conf && nano wg0.conf      # your full-tunnel client config (AllowedIPs = 0.0.0.0/0)
cp .env.example .env                               # optional: sing-box image mirror
sudo docker compose up -d --build
sudo docker logs -f s2s                            # it now waits for a subscription
```
Add the subscription and pick a fixed server (in another terminal):
```bash
sudo docker exec -it s2s sbctl
sbctl> sub add mysub https://...
sbctl> start
sbctl> test
sbctl> use 7
sbctl> exit
```
The log should end with `READY: traffic from eth0 leaves only through wg0`.
Check: `sudo docker exec s2s s2s ip` → the WireGuard server's IP.

## 3. Host routing (Server A)
```bash
sudo install -m755 host/s2s-host.sh /usr/local/sbin/s2s-host.sh
sudo install -m644 host/s2s-host.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now s2s-host
sudo s2s-host.sh status        # "1.1.1.1 ... via 172.30.0.2 dev br-s2s"
```

## 4. Xray on Server A
Merge `host/xray-outbound.json` into the xray config (plain xray: `config.json`;
3x-ui: *Xray Configs → Advanced/Outbounds*): the `via-s2s` outbound (freedom, `sockopt.mark = 42`)
must be the **first** outbound / the routing default. Keep your existing inbound as it is.
xray must run as root (or with CAP_NET_ADMIN) to set the mark. Restart xray.

**3x-ui (tested):** Xray Configs → Advanced → put the `via-s2s` object inside `"outbounds": [ ... ]`
(first item), add the rule `{"type":"field","network":"tcp,udp","outboundTag":"via-s2s"}` at the END of
`routing.rules` (keep the `api` rule), add the `dns` block, Save, Restart Xray.
Verify: `grep -n '"via-s2s"' /usr/local/x-ui/bin/config.json` must show it twice
(log error `non existing outTag: via-s2s` = the outbound did not save).

Test from a phone/PC connected with VLESS: the public IP must be the **WireGuard server's IP**.

## Daily use
```bash
sudo docker exec s2s s2s status          # everything
sudo docker exec s2s s2s use 12          # switch V2Ray server + re-route WireGuard
sudo docker exec -it s2s sbctl           # subscriptions, nodes, test
sudo docker logs s2s
```
Do **not** use `sbctl use` alone while running — use `s2s use` (WireGuard must be re-routed).

## Docker Hub / ghcr.io blocked (e.g. Iran: `403 Forbidden`)
Add a Docker Hub mirror to `/etc/docker/daemon.json` (`"registry-mirrors": ["https://docker-mirror.liara.ir"]`,
restart docker) and set `SINGBOX_IMAGE=ghcr-mirror.liara.ir/sagernet/sing-box:latest` in `.env`.

## Troubleshooting
- container keeps restarting: `sudo docker logs s2s` (the reason is printed before each retry)
- `No recent handshake`: the chosen V2Ray server doesn't pass UDP → `s2s use <other>`
- clients connect but no internet: `sudo s2s-host.sh status`, `sysctl net.ipv4.conf.all.rp_filter` (must not be 1)
- stop everything: `sudo docker compose down` (client traffic is then blocked, not leaked);
  `sudo s2s-host.sh down` + remove `via-s2s` from xray to go back to normal.

## License
MIT. Use at your own risk and follow the laws and terms of service that apply to you.
