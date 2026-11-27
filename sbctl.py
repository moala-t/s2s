#!/usr/bin/env python3
"""
sbctl - a small CLI to manage sing-box with many subscriptions.

  * add / update / remove subscriptions (v2rayN-style base64, plain link lists,
    or sing-box JSON)
  * list all servers and pick the one you want (or "auto" = fastest)
  * run sing-box in the background (TUN mode or local proxy mode)
  * exit the CLI any time - sing-box keeps running; come back later with sbctl

Only the Python standard library is used. Needs sing-box >= 1.12.

Run interactively:      sudo python3 sbctl.py
Or one command at once: sudo python3 sbctl.py nodes
"""
import base64
import cmd
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HOME = os.environ.get("SBCTL_HOME", os.path.expanduser("~/.sbctl"))
STATE_FILE = os.path.join(HOME, "state.json")
CONFIG_FILE = os.path.join(HOME, "config.json")
PID_FILE = os.path.join(HOME, "sing-box.pid")
LOG_FILE = os.path.join(HOME, "sing-box.log")
USER_AGENT = "v2rayN/7.0"   # makes most panels return the base64 v2ray format

DEFAULT_SETTINGS = {
    "mode": "tun",                 # tun | proxy
    "mixed_listen": "127.0.0.1",
    "mixed_port": 2080,
    "api": "127.0.0.1:9090",
    "api_secret": "",
    "singbox": "",                 # path to sing-box binary ("" = search PATH)
    "test_url": "https://www.gstatic.com/generate_204",
    "dns": "1.1.1.1",
    "tun_name": "sbtun0",
    "tun_address": "172.19.0.1/30",
    "tun_stack": "mixed",          # system | gvisor | mixed
    "log_level": "info",
}
PROXY_TYPES = {"vmess", "vless", "trojan", "shadowsocks", "hysteria", "hysteria2",
               "tuic", "shadowtls", "anytls", "ssh", "http", "socks"}


class Unsupported(Exception):
    pass


# ----------------------------------------------------------------- state ----
def load_state():
    st = {"settings": dict(DEFAULT_SETTINGS), "subs": {}, "selected": "auto", "delays": {}}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            saved = json.load(f)
        st.update(saved)
        st["settings"] = {**DEFAULT_SETTINGS, **saved.get("settings", {})}
    return st


def save_state(st):
    os.makedirs(HOME, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)           # subscription URLs are secrets
    os.replace(tmp, STATE_FILE)


def all_nodes(st):
    return [n for sub in st["subs"].values() for n in sub["nodes"]]


# --------------------------------------------------------------- parsing ----
def b64decode_any(s):
    s = "".join(s.split())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True).decode("utf-8", "replace")
    except Exception:
        return None


def qdict(query):
    return {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}


def make_transport(net, host="", path="", service="", header_type=""):
    net = (net or "tcp").lower()
    if net in ("tcp", "raw", "none", ""):
        if header_type and header_type != "none":
            raise Unsupported(f"tcp header '{header_type}'")
        return None
    if net == "ws":
        t = {"type": "ws", "path": path or "/"}
        if "?ed=" in t["path"]:
            p, _, ed = t["path"].partition("?ed=")
            try:
                t["max_early_data"] = int(ed.split("&")[0])
                t["early_data_header_name"] = "Sec-WebSocket-Protocol"
                t["path"] = p or "/"
            except ValueError:
                pass
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": service or path or ""}
    if net in ("h2", "http"):
        t = {"type": "http"}
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if path:
            t["path"] = path
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path or "/"}
        if host:
            t["host"] = host
        return t
    raise Unsupported(f"transport '{net}'")


def make_tls(security, sni="", host="", fp="", alpn="", insecure=False, pbk="", sid=""):
    security = (security or "").lower()
    if security not in ("tls", "reality", "xtls"):
        return None
    tls = {"enabled": True}
    name = sni or host
    if name:
        tls["server_name"] = name
    if insecure:
        tls["insecure"] = True
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    if security == "reality":
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
        fp = fp or "chrome"
    if fp and fp != "none":
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _attach(ob, transport, tls):
    if transport:
        ob["transport"] = transport
    if tls:
        ob["tls"] = tls
    return ob


def parse_vmess(link):
    raw = b64decode_any(link[len("vmess://"):])
    if not raw:
        raise ValueError("bad vmess base64")
    j = json.loads(raw)
    ob = {"type": "vmess", "server": j["add"], "server_port": int(j["port"]),
          "uuid": j["id"], "security": j.get("scy") or "auto",
          "alter_id": int(j.get("aid") or 0)}
    tr = make_transport(j.get("net"), j.get("host", ""), j.get("path", ""),
                        j.get("path", ""), j.get("type", ""))
    tls = make_tls(j.get("tls", ""), j.get("sni", ""), j.get("host", ""),
                   j.get("fp", ""), j.get("alpn", ""), False)
    return j.get("ps") or f"{ob['server']}:{ob['server_port']}", _attach(ob, tr, tls)


def _common_url(link):
    u = urllib.parse.urlsplit(link)
    q = qdict(u.query)
    name = urllib.parse.unquote(u.fragment) or f"{u.hostname}:{u.port}"
    return u, q, name


def parse_vless(link):
    u, q, name = _common_url(link)
    ob = {"type": "vless", "server": u.hostname, "server_port": u.port,
          "uuid": urllib.parse.unquote(u.username or ""), "packet_encoding": "xudp"}
    flow = q.get("flow", "")
    if flow.startswith("xtls-rprx-vision"):
        ob["flow"] = "xtls-rprx-vision"
    tr = make_transport(q.get("type"), q.get("host", ""), q.get("path", ""),
                        q.get("serviceName", ""), q.get("headerType", ""))
    tls = make_tls(q.get("security", ""), q.get("sni", ""), q.get("host", ""),
                   q.get("fp", ""), q.get("alpn", ""),
                   q.get("allowInsecure") in ("1", "true"), q.get("pbk", ""), q.get("sid", ""))
    return name, _attach(ob, tr, tls)


def parse_trojan(link):
    u, q, name = _common_url(link)
    ob = {"type": "trojan", "server": u.hostname, "server_port": u.port or 443,
          "password": urllib.parse.unquote(u.username or "")}
    tr = make_transport(q.get("type"), q.get("host", ""), q.get("path", ""),
                        q.get("serviceName", ""), q.get("headerType", ""))
    tls = make_tls(q.get("security") or "tls", q.get("sni") or q.get("peer", ""),
                   q.get("host", ""), q.get("fp", ""), q.get("alpn", ""),
                   q.get("allowInsecure") in ("1", "true"), q.get("pbk", ""), q.get("sid", ""))
    return name, _attach(ob, tr, tls)


def parse_ss(link):
    body = link[len("ss://"):]
    name = ""
    if "#" in body:
        body, name = body.split("#", 1)
        name = urllib.parse.unquote(name)
    if "?" in body:
        body, query = body.split("?", 1)
        if "plugin" in qdict(query):
            raise Unsupported("shadowsocks plugin")
    body = body.rstrip("/")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = b64decode_any(userinfo) or ""
    else:
        dec = b64decode_any(body) or ""
        userinfo, hostport = dec.rsplit("@", 1)
    method, password = userinfo.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    host = host.strip("[]")
    ob = {"type": "shadowsocks", "server": host, "server_port": int(port),
          "method": method, "password": password}
    return name or f"{host}:{port}", ob


def parse_hy2(link):
    u, q, name = _common_url(link)
    pw = urllib.parse.unquote(u.username or "")
    if u.password:
        pw += ":" + urllib.parse.unquote(u.password)
    ob = {"type": "hysteria2", "server": u.hostname, "server_port": u.port or 443,
          "password": pw}
    if q.get("obfs"):
        ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
    tls = {"enabled": True, "server_name": q.get("sni") or u.hostname, "alpn": ["h3"]}
    if q.get("insecure") in ("1", "true"):
        tls["insecure"] = True
    ob["tls"] = tls
    return name, ob


def parse_tuic(link):
    u, q, name = _common_url(link)
    ob = {"type": "tuic", "server": u.hostname, "server_port": u.port or 443,
          "uuid": urllib.parse.unquote(u.username or ""),
          "password": urllib.parse.unquote(u.password or ""),
          "congestion_control": q.get("congestion_control", "bbr"),
          "udp_relay_mode": q.get("udp_relay_mode", "native")}
    tls = {"enabled": True, "server_name": q.get("sni") or u.hostname,
           "alpn": [a for a in (q.get("alpn") or "h3").split(",") if a]}
    if q.get("allow_insecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
        tls["insecure"] = True
    ob["tls"] = tls
    return name, ob


PARSERS = {"vmess": parse_vmess, "vless": parse_vless, "trojan": parse_trojan,
           "ss": parse_ss, "hysteria2": parse_hy2, "hy2": parse_hy2, "tuic": parse_tuic}


def parse_sub_text(text):
    """Return (list of (name, outbound), list of skip reasons)."""
    t = text.strip().lstrip("﻿")
    items, skipped = [], []
    if t.startswith("{"):
        data = json.loads(t)
        for ob in data.get("outbounds", []):
            if ob.get("type") in PROXY_TYPES:
                ob = dict(ob)
                name = ob.pop("tag", "") or f"{ob.get('server')}:{ob.get('server_port')}"
                ob.pop("detour", None)
                items.append((name, ob))
        return items, skipped
    if "proxies:" in t and "://" not in t:
        raise ValueError("this is a Clash YAML subscription - ask your provider for the "
                         "v2ray/base64 link (or add &flag=v2ray / &format=v2ray)")
    if "://" not in t:
        dec = b64decode_any(t)
        if not dec or "://" not in dec:
            raise ValueError("could not understand the subscription content")
        t = dec
    for line in t.split():
        line = line.strip()
        if "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        parser = PARSERS.get(scheme)
        if not parser:
            skipped.append(f"{scheme}: unsupported protocol")
            continue
        try:
            items.append(parser(line))
        except Unsupported as e:
            skipped.append(f"{scheme}: {e}")
        except Exception as e:
            skipped.append(f"{scheme}: parse error ({e})")
    return items, skipped


def fetch_sub(url):
    if not url.startswith(("http://", "https://")):
        return url          # literal links pasted directly
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read().decode("utf-8", "replace")


def refresh_sub(st, name):
    sub = st["subs"][name]
    items, skipped = parse_sub_text(fetch_sub(sub["url"]))
    nodes, seen = [], set()
    for remark, ob in items:
        tag = f"{name} | {remark}".strip()
        base, i = tag, 2
        while tag in seen:
            tag, i = f"{base} #{i}", i + 1
        seen.add(tag)
        ob["tag"] = tag
        nodes.append(ob)
    sub["nodes"] = nodes
    sub["updated"] = int(time.time())
    return len(nodes), skipped


# ---------------------------------------------------------------- config ----
def build_config(st):
    s = st["settings"]
    nodes = all_nodes(st)
    if not nodes:
        raise RuntimeError("no servers yet - add a subscription first (sub add ...)")
    tags = [n["tag"] for n in nodes]
    selected = st.get("selected") if st.get("selected") in tags else "auto"
    inbounds = [{"type": "mixed", "tag": "mixed-in",
                 "listen": s["mixed_listen"], "listen_port": int(s["mixed_port"])}]
    if s["mode"] == "tun":
        inbounds.insert(0, {"type": "tun", "tag": "tun-in",
                            "interface_name": s["tun_name"],
                            "address": [s["tun_address"]], "mtu": 9000,
                            "auto_route": True, "strict_route": True,
                            "stack": s["tun_stack"]})
    return {
        "log": {"level": s["log_level"], "timestamp": True},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": s["dns"], "detour": "select"},
                {"type": "local", "tag": "dns-local"},
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": [
            {"type": "selector", "tag": "select", "outbounds": ["auto"] + tags,
             "default": selected, "interrupt_exist_connections": True},
            {"type": "urltest", "tag": "auto", "outbounds": tags,
             "url": s["test_url"], "interval": "10m"},
            *nodes,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "select",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-local",
        },
        "experimental": {"clash_api": {"external_controller": s["api"],
                                       "secret": s["api_secret"]}},
    }


# --------------------------------------------------------------- process ----
def singbox_bin(s):
    cands = [s.get("singbox"), shutil.which("sing-box"), "/usr/local/bin/sing-box",
             "/usr/bin/sing-box", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sing-box")]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def running_pid():
    try:
        pid = int(open(PID_FILE).read().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return None
    except PermissionError:
        pass  # exists but owned by another user (e.g. root)
    try:
        if b"sing-box" not in open(f"/proc/{pid}/cmdline", "rb").read():
            return None
    except OSError:
        pass
    return pid


def api(st, method, path, body=None, timeout=5):
    s = st["settings"]
    headers = {"Content-Type": "application/json"}
    if s["api_secret"]:
        headers["Authorization"] = f"Bearer {s['api_secret']}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://{s['api']}{path}", data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy
    with opener.open(req, timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def api_alive(st):
    try:
        api(st, "GET", "/version", timeout=1)
        return True
    except Exception:
        return False


def tail(path, n=20):
    try:
        with open(path, "rb") as f:
            lines = f.read().decode("utf-8", "replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return "(no log yet)"


# ------------------------------------------------------------------- CLI ----
class Shell(cmd.Cmd):
    intro = "sbctl - sing-box manager. Type 'help' for commands, 'exit' to leave (sing-box keeps running)."
    prompt = "sbctl> "

    def __init__(self):
        super().__init__()
        self.st = load_state()

    # helpers
    def save(self):
        save_state(self.st)

    def emptyline(self):
        pass

    def default(self, line):
        print(f"unknown command: {line.split()[0]}  (type 'help')")

    def _index(self):
        return all_nodes(self.st)

    def _apply_and_restart_if_running(self):
        if running_pid():
            print("sing-box is running -> restarting with the new server list ...")
            self.do_restart("")

    # ---- subscriptions
    def do_sub(self, arg):
        """sub add <name> <url|links>   add a subscription (or paste vless://... links)
sub list                        show subscriptions
sub update [name]               re-download one or all subscriptions
sub remove <name>               delete a subscription"""
        parts = arg.split(None, 2)
        if not parts:
            return print(self.do_sub.__doc__)
        action = parts[0]
        if action == "add":
            if len(parts) < 3:
                return print("usage: sub add <name> <url>")
            name, url = parts[1], parts[2].strip().strip("'\"")
            if name in self.st["subs"]:
                return print(f"'{name}' already exists (use 'sub update {name}' or another name)")
            self.st["subs"][name] = {"url": url, "nodes": [], "updated": 0}
            try:
                count, skipped = refresh_sub(self.st, name)
            except Exception as e:
                del self.st["subs"][name]
                return print(f"failed: {e}")
            self.save()
            print(f"added '{name}': {count} servers" + (f", {len(skipped)} skipped" if skipped else ""))
            for r in skipped[:10]:
                print("   skipped:", r)
            self._apply_and_restart_if_running()
        elif action == "list":
            if not self.st["subs"]:
                return print("no subscriptions")
            for name, sub in self.st["subs"].items():
                when = time.strftime("%Y-%m-%d %H:%M", time.localtime(sub["updated"])) if sub["updated"] else "never"
                url = sub["url"] if len(sub["url"]) < 60 else sub["url"][:57] + "..."
                print(f"  {name:<15} {len(sub['nodes']):>4} servers   updated {when}   {url}")
        elif action == "update":
            names = [parts[1]] if len(parts) > 1 else list(self.st["subs"])
            changed = False
            for name in names:
                if name not in self.st["subs"]:
                    print(f"no subscription '{name}'")
                    continue
                try:
                    count, skipped = refresh_sub(self.st, name)
                    changed = True
                    print(f"  {name}: {count} servers" + (f", {len(skipped)} skipped" if skipped else ""))
                except Exception as e:
                    print(f"  {name}: failed ({e}) - keeping old list")
            self.save()
            if changed:
                self._apply_and_restart_if_running()
        elif action in ("remove", "rm", "del"):
            if len(parts) < 2 or parts[1] not in self.st["subs"]:
                return print("usage: sub remove <name>  (see 'sub list')")
            del self.st["subs"][parts[1]]
            self.save()
            print(f"removed '{parts[1]}'")
            if running_pid():
                if all_nodes(self.st):
                    self._apply_and_restart_if_running()
                else:
                    print("no servers left -> stopping sing-box")
                    self.do_stop("")
        else:
            print(self.do_sub.__doc__)

    # ---- servers
    def do_nodes(self, arg):
        """nodes [text]   list servers (optionally only those containing text)"""
        nodes = self._index()
        if not nodes:
            return print("no servers - add a subscription first")
        live = None
        if running_pid():
            try:
                live = api(self.st, "GET", "/proxies/select").get("now")
            except Exception:
                pass
        sel = self.st.get("selected", "auto")
        print(f"  {'*' if sel == 'auto' else ' '}    0  auto (fastest)" + (f"  -> now: {live}" if sel == 'auto' and live else ""))
        f = arg.strip().lower()
        for i, n in enumerate(nodes, 1):
            if f and f not in n["tag"].lower():
                continue
            d = self.st["delays"].get(n["tag"])
            dtxt = "" if d is None else ("timeout" if d < 0 else f"{d} ms")
            mark = "*" if n["tag"] == sel else " "
            print(f"  {mark} {i:>4}  {n['tag']:<50} {n['type']:<11} {dtxt}")

    def do_use(self, arg):
        """use <number|auto|text>   choose the server (number from 'nodes')"""
        arg = arg.strip()
        nodes = self._index()
        if not arg:
            return print("usage: use <number|auto|text>")
        if arg in ("0", "auto"):
            tag = "auto"
        elif arg.isdigit():
            i = int(arg)
            if not 1 <= i <= len(nodes):
                return print(f"no server #{i}")
            tag = nodes[i - 1]["tag"]
        else:
            hits = [n["tag"] for n in nodes if arg.lower() in n["tag"].lower()]
            if len(hits) != 1:
                print(f"{len(hits)} servers match '{arg}' - be more specific or use the number")
                for h in hits[:10]:
                    print("   ", h)
                return
            tag = hits[0]
        self.st["selected"] = tag
        self.save()
        if running_pid():
            try:
                api(self.st, "PUT", "/proxies/select", {"name": tag})
                print(f"switched to: {tag}")
            except Exception as e:
                print(f"saved, but live switch failed ({e}); try 'restart'")
        else:
            print(f"selected: {tag}  (will be used on 'start')")

    def do_test(self, arg):
        """test [text]   measure latency of all servers (sing-box must be running)"""
        if not running_pid() or not api_alive(self.st):
            return print("sing-box is not running - 'start' first")
        f = arg.strip().lower()
        nodes = [n for n in self._index() if not f or f in n["tag"].lower()]
        url = urllib.parse.quote(self.st["settings"]["test_url"], safe="")

        def one(tag):
            try:
                r = api(self.st, "GET", f"/proxies/{urllib.parse.quote(tag, safe='')}/delay?timeout=5000&url={url}", timeout=8)
                return tag, int(r.get("delay", -1)) or -1
            except Exception:
                return tag, -1
        print(f"testing {len(nodes)} servers ...")
        with ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(one, [n["tag"] for n in nodes]))
        for tag, d in results:
            self.st["delays"][tag] = d
        self.save()
        ok = sorted([r for r in results if r[1] > 0], key=lambda r: r[1])
        print(f"{len(ok)}/{len(results)} reachable. fastest:")
        index = {n["tag"]: i for i, n in enumerate(self._index(), 1)}
        for tag, d in ok[:10]:
            print(f"   {index[tag]:>4}  {tag:<50} {d} ms")

    # ---- process
    def do_start(self, arg):
        """start   write the config and start sing-box in the background"""
        s = self.st["settings"]
        if running_pid():
            return print("already running (use 'restart')")
        exe = singbox_bin(s)
        if not exe:
            return print("sing-box binary not found. Install it, or: set singbox /path/to/sing-box")
        if s["mode"] == "tun" and os.geteuid() != 0:
            return print("TUN mode needs root: run sbctl with sudo, or 'set mode proxy'")
        try:
            conf = build_config(self.st)
        except RuntimeError as e:
            return print(e)
        os.makedirs(HOME, exist_ok=True)
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(conf, f, ensure_ascii=False, indent=2)
        os.chmod(CONFIG_FILE, 0o600)
        chk = subprocess.run([exe, "check", "-c", CONFIG_FILE], capture_output=True, text=True)
        if chk.returncode != 0:
            print("config check failed:")
            return print(chk.stderr or chk.stdout)
        log = open(LOG_FILE, "ab")
        p = subprocess.Popen([exe, "run", "-c", CONFIG_FILE], stdout=log, stderr=log,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        with open(PID_FILE, "w") as f:
            f.write(str(p.pid))
        for _ in range(50):
            if p.poll() is not None or api_alive(self.st):
                break
            time.sleep(0.1)
        if p.poll() is not None:
            print("sing-box exited right away. last log lines:")
            return print(tail(LOG_FILE))
        try:
            api(self.st, "PUT", "/proxies/select", {"name": self.st.get("selected", "auto")})
        except Exception:
            pass
        print(f"started (pid {p.pid}, mode {s['mode']}). server: {self.st.get('selected', 'auto')}")
        print(f"local proxy: socks5/http://{s['mixed_listen']}:{s['mixed_port']}")

    def do_stop(self, arg):
        """stop   stop sing-box"""
        pid = running_pid()
        if not pid:
            return print("not running")
        try:
            os.kill(pid, signal.SIGTERM)
        except PermissionError:
            return print("permission denied - sing-box was started as root, use sudo")
        for _ in range(50):
            if not running_pid():
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
        try:
            os.remove(PID_FILE)
        except OSError:
            pass
        print("stopped")

    def do_restart(self, arg):
        """restart   stop and start again (picks up new servers/settings)"""
        if running_pid():
            self.do_stop("")
        self.do_start("")

    def do_status(self, arg):
        """status   show whether sing-box is running and which server is used"""
        pid = running_pid()
        s = self.st["settings"]
        print(f"  sing-box : {'running (pid %d)' % pid if pid else 'stopped'}")
        print(f"  mode     : {s['mode']}")
        print(f"  selected : {self.st.get('selected', 'auto')}")
        if pid:
            try:
                print(f"  now using: {api(self.st, 'GET', '/proxies/select').get('now')}")
                v = api(self.st, "GET", "/version")
                print(f"  version  : {v.get('version')}")
            except Exception:
                print("  api      : not reachable")
        print(f"  servers  : {len(self._index())} in {len(self.st['subs'])} subscriptions")

    def do_log(self, arg):
        """log [n]   show the last n lines of the sing-box log (default 20)"""
        print(tail(LOG_FILE, int(arg) if arg.strip().isdigit() else 20))

    # ---- settings
    def do_set(self, arg):
        """set <key> <value>   change a setting (see 'settings'), e.g. set mode proxy"""
        parts = arg.split(None, 1)
        if len(parts) != 2 or parts[0] not in DEFAULT_SETTINGS:
            print("usage: set <key> <value>. keys: " + ", ".join(DEFAULT_SETTINGS))
            return
        k, v = parts
        if k == "mode" and v not in ("tun", "proxy"):
            return print("mode must be 'tun' or 'proxy'")
        self.st["settings"][k] = int(v) if k == "mixed_port" else v
        self.save()
        print(f"{k} = {v}" + ("  (run 'restart' to apply)" if running_pid() else ""))

    def do_settings(self, arg):
        """settings   show all settings"""
        for k, v in self.st["settings"].items():
            print(f"  {k:<13} {v}")

    def do_config(self, arg):
        """config   print the generated sing-box config"""
        try:
            print(json.dumps(build_config(self.st), ensure_ascii=False, indent=2))
        except RuntimeError as e:
            print(e)

    def do_exit(self, arg):
        """exit   leave sbctl (sing-box keeps running in the background)"""
        if running_pid():
            print("bye - sing-box is still running. use 'sbctl stop' to stop it.")
        return True

    do_quit = do_exit

    def do_EOF(self, arg):
        print()
        return self.do_exit(arg)


def main():
    sh = Shell()
    if len(sys.argv) > 1:
        sh.onecmd(" ".join(sys.argv[1:]))
    else:
        try:
            import readline  # noqa: F401  (arrow keys + history)
        except ImportError:
            pass
        try:
            sh.cmdloop()
        except KeyboardInterrupt:
            print()
            sh.do_exit("")


if __name__ == "__main__":
    main()
