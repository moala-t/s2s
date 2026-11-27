#!/usr/bin/env python3
"""Toggle the verified wg0-over-V2Ray setup. Requires Linux and Python 3."""
import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import socket
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace


STATE = Path('/run/wg-over-v2ray-wg0.json')


def read_state():
    return json.loads(STATE.read_text()) if STATE.exists() else None


def save_state(a, owned):
    data = dict(vars(a))
    data['owned_rules'] = owned
    temporary = STATE.with_suffix('.tmp')
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f)
    os.replace(temporary, STATE)


KS_TABLE = 'codex_wg0_guard'
KS_OWNER = 'wg-over-v2ray owned kill switch v1'


def guard_present():
    tables = json.loads(run('nft', '-j', 'list', 'tables'))
    return any(item.get('table', {}).get('family') == 'inet' and
               item.get('table', {}).get('name') == KS_TABLE
               for item in tables.get('nftables', []))


def guard_owned(objects):
    tables = [item['table'] for item in objects if 'table' in item and item['table'].get('name') == KS_TABLE]
    if any(t.get('comment') == KS_OWNER for t in tables):
        return True
    if not tables or any('comment' in t for t in tables):
        return False
    # Older nft (e.g. 1.0.6 in Debian 12) omits table comments from JSON: use the text listing.
    text = run('nft', 'list', 'table', 'inet', KS_TABLE)
    return any(line.strip() == f'comment "{KS_OWNER}"' for line in text.splitlines()[:3])


def check_guard_owner():
    data = json.loads(run('nft', '-j', 'list', 'table', 'inet', KS_TABLE))
    if not guard_owned(data.get('nftables', [])):
        raise RuntimeError('Kill-switch table name is occupied by an unrelated table.')


def verify_guard():
    data = json.loads(run('nft', '-j', 'list', 'table', 'inet', KS_TABLE))
    objects = data.get('nftables', [])
    if not guard_owned(objects):
        raise RuntimeError('Kill-switch ownership verification failed.')
    chains = {item['chain']['name']: item['chain'] for item in objects if 'chain' in item}
    for name in ('output', 'forward'):
        chain = chains.get(name, {})
        if (chain.get('family') != 'inet' or chain.get('table') != KS_TABLE or
                chain.get('type') != 'filter' or chain.get('hook') != name or
                chain.get('policy') != 'drop' or chain.get('prio') != 100):
            raise RuntimeError(f'Kill-switch {name} chain is missing or not enforcing default-drop.')


SB_GROUPS = {'selector', 'urltest'}
SB_UDP_ONLY = {'hysteria', 'hysteria2', 'tuic'}
SB_TCP_AND_UDP = {'shadowsocks'}


def processes(name):
    found = []
    for proc in Path('/proc').iterdir():
        if proc.name.isdigit():
            try:
                if (proc / 'comm').read_text().strip() == name:
                    found.append(proc)
            except OSError:
                continue
    return found


def detect_core(a):
    # 'xray' = V2RayN setup (sing-box TUN + xray proxy); 'sing-box' = sing-box is the proxy (sbctl).
    core = getattr(a, 'core', None) or 'auto'
    if core == 'auto':
        core = 'xray' if processes('xray') else 'sing-box'
    a.core = core
    return core


def singbox_api(config, path):
    api = config.get('experimental', {}).get('clash_api', {})
    controller = api.get('external_controller')
    if not controller:
        return None
    host, _, port = controller.rpartition(':')
    if host in ('', '0.0.0.0', '::', '[::]'):
        host = '127.0.0.1'
    request = urllib.request.Request(f'http://{host}:{port}{path}')
    if api.get('secret'):
        request.add_header('Authorization', 'Bearer ' + api['secret'])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=3) as response:
            return json.loads(response.read() or b'null')
    except (OSError, ValueError):
        return None


def singbox_proxy():
    """Return (server, port, protocols, tag) of the server sing-box is using right now."""
    config = config_for('sing-box')
    outbounds = {o.get('tag'): o for o in config.get('outbounds', []) if o.get('tag')}
    tag = config.get('route', {}).get('final') or (config.get('outbounds') or [{}])[0].get('tag')
    automatic = False
    for _ in range(8):
        out = outbounds.get(tag)
        if out is None:
            raise RuntimeError(f'sing-box outbound {tag!r} not found in its configuration.')
        if out.get('type') not in SB_GROUPS:
            break
        automatic |= out['type'] == 'urltest'
        live = singbox_api(config, '/proxies/' + urllib.parse.quote(tag, safe='')) or {}
        tag = live.get('now') or out.get('default') or (out.get('outbounds') or [None])[0]
    else:
        raise RuntimeError('sing-box outbound groups are nested too deeply.')
    if out.get('detour'):
        raise RuntimeError(f'sing-box outbound {tag!r} is chained (detour); unsupported.')
    if out.get('type') in ('direct', 'block'):
        raise RuntimeError(f'sing-box currently routes through {tag!r}, not a proxy server.')
    server, port = out.get('server'), out.get('server_port')
    if not server or not port:
        raise RuntimeError(f'sing-box outbound {tag!r} ({out.get("type")}) has no server/port.')
    kind = out['type']
    protocols = (['udp'] if kind in SB_UDP_ONLY else
                 ['tcp', 'udp'] if kind in SB_TCP_AND_UDP else ['tcp'])
    if automatic:
        print(f'Warning: sing-box is in "auto" mode (now {tag!r}). If it switches server, '
              'WireGuard will lose its route. Pick a fixed server, e.g. "sbctl use <number>".',
              flush=True)
    return server, int(port), protocols, tag


def proxy_transport(a):
    """Return (port, protocols) the kill switch must allow towards the proxy server."""
    if detect_core(a) == 'xray':
        return transport_ports(), ['tcp']
    server, port, protocols, tag = singbox_proxy()
    try:
        literal = str(ipaddress.IPv4Address(server))
    except ValueError:
        literal = None
    if literal and literal != a.proxy:
        raise RuntimeError(f'sing-box now uses {tag!r} ({literal}), not {a.proxy}. '
                           'Run "off" and then "on" again after changing servers.')
    return port, protocols


def transport_ports():
    ports = set()
    for out in config_for('xray').get('outbounds', []):
        if out.get('tag') != 'proxy':
            continue
        network = out.get('streamSettings', {}).get('network', 'tcp')
        if network not in ('tcp', 'raw', 'ws', 'grpc', 'http', 'h2', 'httpupgrade', 'xhttp', 'splithttp'):
            raise RuntimeError('Kill switch currently supports TCP-based Xray transports only.')
        for key in ('vnext', 'servers'):
            for server in out.get('settings', {}).get(key, []):
                ports.add(int(server['port']))
    if len(ports) != 1 or not 1 <= next(iter(ports)) <= 65535:
        raise RuntimeError('Cannot uniquely discover the Xray transport port.')
    return ports.pop()


def connected_lan_subnets(interface):
    # Only actual connected RFC1918 networks on the selected uplink, never a default route.
    private = [ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'main',
                            'dev', interface, 'scope', 'link'))
    networks = set()
    for route in routes:
        # ip may omit dev/scope because the command already filters by both.
        if (route.get('dev', interface) != interface or route.get('scope', 'link') != 'link' or
                route.get('gateway') or route.get('type', 'unicast') != 'unicast' or
                'linkdown' in route.get('flags', [])):
            continue
        try:
            network = ipaddress.IPv4Network(route.get('dst', ''), strict=False)
        except ValueError:
            continue
        if any(network.subnet_of(block) for block in private):
            networks.add(str(network))
    return sorted(networks)


def guard_rules(a, mark, endpoint_port, proxy_port, replacing=False, protocols=('tcp',)):
    # All untrusted values are validated or quoted, never shell-interpolated.
    for address in (a.endpoint, a.proxy):
        ipaddress.IPv4Address(address)
    for port in (endpoint_port, proxy_port):
        if not 1 <= int(port) <= 65535:
            raise RuntimeError('Invalid transport port.')
    if not protocols or set(protocols) - {'tcp', 'udp'}:
        raise RuntimeError('Invalid proxy transport protocol.')
    mark = int(str(mark), 0)
    if not 0 < mark <= 0xffffffff:
        raise RuntimeError('WireGuard must have a nonzero routing mark.')
    tun, physical = json.dumps(a.tun), json.dumps(a.physical)
    lan_rules = ''
    for subnet in getattr(a, 'lan_subnets', []):
        network = ipaddress.IPv4Network(subnet, strict=True)
        lan_rules += (f'  oifname {physical} ip daddr {network} udp dport {{ 53, 853 }} counter drop\n'
                      f'  oifname {physical} ip daddr {network} tcp dport {{ 53, 853 }} counter drop\n'
                      f'  oifname {physical} ip daddr {network} counter accept\n')
    # Gateway mode: traffic arriving on these interfaces may leave ONLY through wg0 (with NAT).
    forward_rules, nat_chain = '', ''
    for interface in getattr(a, 'forward_from', None) or []:
        if not interface or len(interface) > 15 or not all(c.isalnum() or c in '_.-@' for c in interface):
            raise RuntimeError(f'Invalid --forward-from interface name: {interface!r}')
        name = json.dumps(interface)
        forward_rules += (f'  iifname {name} oifname "wg0" tcp flags syn tcp option maxseg size set rt mtu\n'
                          f'  iifname {name} oifname "wg0" counter accept\n'
                          f'  iifname "wg0" oifname {name} ct state established,related counter accept\n')
    if forward_rules:
        nat_chain = (' chain postrouting {\n'
                     '  type nat hook postrouting priority 100; policy accept;\n'
                     '  oifname "wg0" counter masquerade\n'
                     ' }\n')
    proxy_rules = ''.join(f'  oifname {device} ip daddr {a.proxy} {protocol} dport {int(proxy_port)} counter accept\n'
                          for device in (tun, physical) for protocol in protocols)
    prefix = f'delete table inet {KS_TABLE}\n' if replacing else ''
    return prefix + f'''table inet {KS_TABLE} {{
 comment "{KS_OWNER}"
 chain output {{
  type filter hook output priority 100; policy drop;
  oifname "lo" counter accept
  meta nfproto ipv6 counter drop
  oifname "wg0" counter accept
  oifname {tun} ip daddr {a.endpoint} udp dport {endpoint_port} meta mark {mark} counter accept
{proxy_rules}  meta nfproto ipv4 udp sport 68 udp dport 67 counter accept
{lan_rules}  counter drop
 }}
 chain forward {{
  type filter hook forward priority 100; policy drop;
{forward_rules}  counter drop
 }}
{nat_chain}}}
'''


def enable_guard(a):
    if not shutil.which('nft'):
        raise RuntimeError('Install nftables before enabling the kill switch.')
    if not exists():
        raise RuntimeError('Start wg0 first; existing kill-switch protection is left intact.')
    endpoint_lines = run('wg', 'show', 'wg0', 'endpoints').splitlines()
    if len(endpoint_lines) != 1:
        raise RuntimeError('Kill switch requires exactly one WireGuard peer.')
    address, port = endpoint_lines[0].split()[1].rsplit(':', 1)
    if address != a.endpoint:
        raise RuntimeError('WireGuard endpoint changed. Keep protection active and inspect routing.')
    mark = run('wg', 'show', 'wg0', 'fwmark')
    replacing = guard_present()
    if replacing:
        check_guard_owner()
    a.lan_subnets = connected_lan_subnets(a.physical)
    proxy_port, protocols = proxy_transport(a)
    script = guard_rules(a, mark, int(port), proxy_port, replacing, protocols)
    # Syntax/kernel validation and installation are separate; replacement itself is atomic.
    for flags in (['-c', '-f', '-'], ['-f', '-']):
        result = subprocess.run(['nft', *flags], input=script, text=True,
                                capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError('Cannot install kill switch: ' + result.stderr.strip())
    verify_guard()
    a.kill_switch = True
    save_state(a, getattr(a, 'owned_rules', entries(a)))
    print('Kill switch ACTIVE; LAN: ' + (', '.join(a.lan_subnets) or 'none detected'), flush=True)


def disable_guard():
    if shutil.which('nft') and guard_present():
        check_guard_owner()
        run('nft', 'delete', 'table', 'inet', KS_TABLE)
    print('Kill switch OFF.')


def dns_value(command, interface):
    value = run('resolvectl', command, interface)
    if ':' not in value:
        raise RuntimeError('Unexpected resolvectl output: ' + value)
    return value.split(':', 1)[1].strip()


def restore_dns(a):
    for interface, previous in getattr(a, 'dns_backup', {}).items():
        if subprocess.run(['ip', 'link', 'show', interface], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            continue
        run('resolvectl', 'domain', interface, *(previous['domains'] or ['']))
        run('resolvectl', 'default-route', interface, previous['default_route'])
    run('resolvectl', 'flush-caches')


def fix_dns(a):
    if getattr(a, 'dns', 'resolved') == 'none':
        print('DNS handling skipped (--dns none); /etc/resolv.conf is managed externally.')
        return
    if not exists():
        raise RuntimeError('Start WireGuard before applying DNS protection.')
    if not shutil.which('resolvectl'):
        raise RuntimeError('This DNS protection requires systemd-resolved/resolvectl.')
    # Keep DNS servers from wg0.conf; do not substitute hardcoded resolvers.
    if not dns_value('dns', 'wg0'):
        raise RuntimeError('wg0 has no DNS servers; configure DNS in wg0.conf first.')
    if not getattr(a, 'dns_backup', None):
        a.dns_backup = {}
    for interface in (a.tun, a.physical, 'wg0'):
        if interface not in a.dns_backup:
            a.dns_backup[interface] = {
                'domains': dns_value('domain', interface).split(),
                'default_route': dns_value('default-route', interface),
            }
    # Include newly selected uplinks without overwriting earlier restoration data.
    save_state(a, getattr(a, 'owned_rules', entries(a)))
    try:
        run('resolvectl', 'domain', 'wg0', '~.')
        run('resolvectl', 'default-route', 'wg0', 'yes')
        for interface in (a.tun, a.physical):
            run('resolvectl', 'domain', interface, '')
            run('resolvectl', 'default-route', interface, 'no')
        run('resolvectl', 'flush-caches')
        if dns_value('domain', 'wg0') != '~.':
            raise RuntimeError('WireGuard DNS routing did not apply.')
        for interface in (a.tun, a.physical):
            if dns_value('domain', interface) or dns_value('default-route', interface) != 'no':
                raise RuntimeError('Another service changed DNS settings; recheck V2RayN.')
    except (Exception, KeyboardInterrupt):
        restore_dns(a)
        raise
    print('System DNS now prefers WireGuard exclusively over the TUN and physical link.')
    print('Other VPNs, global DNS, browser Secure DNS, and later V2RayN changes need separate checks.')


def config_for(process):
    candidates = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if (proc / 'comm').read_text().strip() != process:
                continue
            args = (proc / 'cmdline').read_bytes().decode().strip('\0').split('\0')
            for flag in ('-c', '-config', '--config'):
                if flag in args:
                    path = Path(args[args.index(flag) + 1])
                    if not path.is_absolute():
                        path = (proc / 'cwd').resolve() / path
                    candidates.append(path)
                    break
        except (OSError, UnicodeError, IndexError):
            continue
    if len(set(candidates)) != 1:
        raise RuntimeError(f'Cannot uniquely detect {process} configuration; use the corresponding override.')
    return json.loads(candidates[0].read_text())


def resolve_one(host):
    addresses = sorted({r[4][0] for r in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)})
    if len(addresses) != 1:
        raise RuntimeError(f'{host} resolves to multiple IPv4 addresses. Specify the active address explicitly.')
    return addresses[0]


def default_interface(tun):
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'main', 'default'))
    candidates = []
    for route in routes:
        if route.get('type', 'unicast') != 'unicast' or 'linkdown' in route.get('flags', []):
            continue
        hops = route.get('nexthops', [route])
        for hop in hops:
            device = hop.get('dev')
            if device and device not in (tun, 'wg0', 'lo') and not set(hop.get('flags', [])) & {'dead', 'linkdown'}:
                candidates.append((int(route.get('metric', 0)), device))
    if not candidates:
        raise RuntimeError('No usable IPv4 default uplink in Ubuntu main routing table.')
    metric = min(item[0] for item in candidates)
    names = {device for cost, device in candidates if cost == metric}
    if len(names) != 1:
        raise RuntimeError('Equal-cost default uplinks are ambiguous; use --physical INTERFACE.')
    return names.pop()


def refresh_uplink(a, override=None):
    new_interface = override or default_interface(a.tun)
    old_interface = a.physical
    if new_interface == old_interface:
        return a
    if not exists():
        raise RuntimeError('wg0 is down. Recover it with on before refreshing the uplink.')
    old_rule = (20, a.proxy, 'main', old_interface)
    new_rule = (20, a.proxy, 'main', new_interface)
    # Preserve both identities in the journal until the transition completes.
    current = [tuple(entry) for entry in getattr(a, 'owned_rules', entries(a))]
    occupied = [r for r in rules() if r.get('priority') == 20]
    known = matching(*old_rule) + matching(*new_rule)
    if len(occupied) != len(known):
        raise RuntimeError('Priority 20 contains an unrelated rule; uplink unchanged.')
    a.physical = new_interface
    a.owned_rules = list(dict.fromkeys(current + [new_rule]))
    save_state(a, a.owned_rules)
    # The old guard stays enabled throughout. Replacement is atomic and fails closed.
    remove(*old_rule)
    install(*new_rule)
    enable_guard(a)
    fix_dns(a)
    a.owned_rules = [entry for entry in a.owned_rules if tuple(entry) != old_rule]
    save_state(a, a.owned_rules)
    print(f'Uplink updated: {old_interface} -> {new_interface}')
    return a


def discover(a):
    if not a.endpoint:
        if exists():
            eps = [line.split()[1] for line in run('wg', 'show', 'wg0', 'endpoints').splitlines()]
        else:
            # Extract endpoints only; never print private configuration fields.
            eps = [line.split('=', 1)[1].split('#', 1)[0].strip()
                   for line in Path('/etc/wireguard/wg0.conf').read_text().splitlines()
                   if '=' in line and line.split('=', 1)[0].strip().lower() == 'endpoint']
        if len(eps) != 1 or eps[0].startswith('[') or ':' not in eps[0]:
            raise RuntimeError('Automatic detection requires one IPv4 WireGuard peer endpoint.')
        a.endpoint = resolve_one(eps[0].rsplit(':', 1)[0])
    core = detect_core(a)
    if not a.proxy and core == 'sing-box':
        server, _, _, tag = singbox_proxy()
        print(f'sing-box server in use: {tag}', flush=True)
        a.proxy = resolve_one(server)
    if not a.proxy:
        config = config_for('xray')
        hosts = set()
        for outbound in config.get('outbounds', []):
            if outbound.get('tag') != 'proxy':
                continue
            settings = outbound.get('settings', {})
            for key in ('vnext', 'servers'):
                hosts.update(server['address'] for server in settings.get(key, []) if server.get('address'))
        if len(hosts) != 1:
            raise RuntimeError('Cannot identify a single Xray proxy server. Supply --proxy.')
        a.proxy = resolve_one(hosts.pop())
    if not a.tun:
        config = config_for('sing-box')
        names = [i.get('interface_name') for i in config.get('inbounds', []) if i.get('type') == 'tun']
        if len(names) != 1 or not names[0]:
            raise RuntimeError('Cannot identify a single sing-box TUN. Supply --tun.')
        a.tun = names[0]
    if not a.table:
        routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
        tables = {str(r.get('table', 'main')) for r in routes
                  if r.get('dst') == 'default' and r.get('dev') == a.tun}
        if len(tables) != 1 or not next(iter(tables)).isdigit():
            raise RuntimeError('Cannot identify the TUN routing table. Supply --table.')
        a.table = int(tables.pop())
    if not a.physical:
        a.physical = default_interface(a.tun)
    for address in (a.endpoint, a.proxy):
        ipaddress.IPv4Address(address)
    if a.endpoint == a.proxy:
        raise RuntimeError('Shared WireGuard/proxy IP requires port-aware routing; this setup is unsupported.')
    print(f'Detected: core={core}, WireGuard={a.endpoint}, proxy={a.proxy}, TUN={a.tun}, '
          f'table={a.table}, physical={a.physical}', flush=True)
    return a


def run(*args, check=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(args)}: {p.stderr.strip() or p.stdout.strip()}")
    return p.stdout.strip()


def rules():
    return json.loads(run('ip', '-j', '-4', 'rule', 'show'))


def exists():
    return subprocess.run(['ip', 'link', 'show', 'wg0'], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


def matching(priority, destination, table, oif=None):
    return [r for r in rules() if r.get('priority') == priority
            and r.get('dst', '').removesuffix('/32') == destination
            and str(r.get('table')) == str(table)
            and r.get('oif') == oif]


def remove(priority, destination, table, oif=None):
    for _ in range(16):
        if not matching(priority, destination, table, oif):
            return
        run('ip', '-4', 'rule', 'del', 'priority', str(priority),
            'to', destination + '/32', 'lookup', str(table),
            *(['oif', oif] if oif else []))

    raise RuntimeError(f'Could not remove priority {priority} after 16 attempts.')

def install(priority, destination, table, oif=None):
    at_priority = [r for r in rules() if r.get('priority') == priority]
    matches = matching(priority, destination, table, oif)
    if len(at_priority) != len(matches):
        raise RuntimeError(f'Priority {priority} is occupied by an unrelated rule; refusing to change it.')
    if not matches:
        run('ip', '-4', 'rule', 'add', 'priority', str(priority),
            'to', destination + '/32', 'lookup', str(table),
            *(['oif', oif] if oif else []))


def entries(a):
    return [(10, a.endpoint, a.table, None),
            (20, a.proxy, 'main', a.physical),
            (21, a.proxy, a.table, None)]


def status(a):
    active = bool(shutil.which('nft') and guard_present())
    if active:
        verify_guard()
    if not exists():
        print('WireGuard: OFF')
        print('Kill switch: ' + ('ACTIVE' if active else 'OFF'))
        return
    timestamps = [int(line.split()[1]) for line in
                  run('wg', 'show', 'wg0', 'latest-handshakes').splitlines()]
    latest = max(timestamps, default=0)
    age = max(0, int(time.time() - latest)) if latest else None
    if age is None:
        connection = 'waiting for handshake'
    elif age < 180:
        connection = f'connected (handshake {age}s ago)'
    else:
        connection = f'handshake stale ({age}s ago)'
    print('WireGuard: ' + connection)
    print('Kill switch: ' + ('ACTIVE' if active else 'OFF'))
    print('Uplink: ' + (a.physical or 'unknown'))
    try:
        protected = (dns_value('domain', 'wg0') == '~.' and
                     all(not dns_value('domain', i) and dns_value('default-route', i) == 'no'
                         for i in (a.tun, a.physical) if i))
        print('DNS routing: ' + ('WireGuard preferred' if protected else 'needs checking'))
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        print('DNS routing: unavailable')
    if not getattr(a, 'verbose', False):
        return
    print(run('wg', 'show', 'wg0'))
    mark = run('wg', 'show', 'wg0', 'fwmark')
    if a.endpoint and a.proxy:
        for address in (a.endpoint, a.proxy, '1.1.1.1'):
            extra = ['mark', mark] if address == a.endpoint and mark != 'off' else []
            print(run('ip', '-4', 'route', 'get', address, *extra))


def off(a):
    # Leave exceptions in place until WireGuard has been removed.
    if exists():
        run('wg-quick', 'down', 'wg0')
    saved = read_state()
    if saved:
        restore_dns(SimpleNamespace(**saved))
        for entry in reversed(saved.get('owned_rules', [])):
            remove(*entry)
        STATE.unlink(missing_ok=True)
    else:
        print('No saved state; no routing rules were deleted.')
    disable_guard()
    print('WireGuard OFF; matching routing exceptions removed. V2Ray is still running.')


def on(a):
    run('ip', 'link', 'show', a.tun)
    tun_routes = run('ip', '-4', 'route', 'show', 'table', str(a.table))
    if f'dev {a.tun}' not in tun_routes or 'default' not in tun_routes:
        raise RuntimeError('V2Ray TUN default route is missing. Enable V2Ray TUN first.')
    # Permit migration of the original broad priority-20 exception.
    for priority, destination, table, oif in entries(a):
        occupied = [r for r in rules() if r.get('priority') == priority]
        allowed = matching(priority, destination, table, oif)
        if priority == 20:
            allowed += matching(20, a.proxy, 'main')
        if len(occupied) != len(allowed):
            raise RuntimeError(f'Priority {priority} is occupied by an unrelated rule.')
    started = not exists()
    old_mtu = None
    added = []
    try:
        if started:
            # Stale low-priority rules affect wg-quick's automatic priority selection.
            remove(10, a.endpoint, a.table)
            remove(20, a.proxy, 'main')
            remove(20, a.proxy, 'main', a.physical)
            remove(21, a.proxy, a.table)
            remove(100, a.endpoint, a.table)
            run('wg-quick', 'up', 'wg0')
        active_endpoints = [line.split()[1].rsplit(':', 1)[0] for line in run('wg', 'show', 'wg0', 'endpoints').splitlines()]
        if active_endpoints != [a.endpoint]:
            raise RuntimeError('WireGuard endpoint differs from discovery; retry with --endpoint set to its active IPv4.')
        old_mtu = str(json.loads(run('ip', '-j', 'link', 'show', 'wg0'))[0]['mtu'])
        remove(20, a.proxy, 'main')
        for entry in entries(a):
            if not matching(*entry):
                install(*entry)
                added.append(entry)
                save_state(a, entries(a))
        run('ip', 'link', 'set', 'dev', 'wg0', 'mtu', '1280')
        mark = run('wg', 'show', 'wg0', 'fwmark')
        if mark == 'off':
            raise RuntimeError('wg0 has no routing mark; this app expects the standard full-tunnel wg-quick configuration.')
        for address, device, extra in [(a.endpoint, a.tun, ['mark', mark]),
                                       (a.proxy, a.tun, []),
                                       (a.proxy, a.physical, ['oif', a.physical]),
                                       ('1.1.1.1', 'wg0', [])]:
            route = run('ip', '-4', 'route', 'get', address, *extra)
            if f'dev {device} ' not in route + ' ':
                raise RuntimeError(f'Unexpected route for {address}: {route}')
        enable_guard(a)
        save_state(a, entries(a))
        print('Routes installed. Waiting up to 90 seconds for a recent handshake...', flush=True)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            handshakes = run('wg', 'show', 'wg0', 'latest-handshakes')
            if any(0 < time.time() - int(line.split()[1]) < 180
                   for line in handshakes.splitlines()):
                fix_dns(a)
                print('WireGuard ON: recent handshake confirmed.')
                if shutil.which('curl'):
                    result = run('curl', '-4', '--noproxy', '*', '--fail', '--silent',
                                 '--show-error', '--max-time', '15', 'https://api.ipify.org', check=False)
                    print('Public IPv4: ' + (result or 'lookup failed; handshake is established'))
                # Check actual kernel state again after handshake, DNS and public-IP checks.
                verify_guard()
                status(a)
                return
            time.sleep(2)
        if getattr(a, 'verbose', False):
            print(run('wg', 'show', 'wg0'), flush=True)
            print(run('ip', '-4', 'rule', 'show'), flush=True)
        raise RuntimeError('No recent handshake. Check V2Ray UDP support and proxy routing for the WireGuard endpoint.')
    except (Exception, KeyboardInterrupt):
        if shutil.which('nft') and guard_present():
            print('Setup failed; firewall table remains installed. Run status to verify protection, or off to restore normal access.', flush=True)
            raise
        if getattr(a, 'dns_backup', None):
            restore_dns(a)
        if started and exists():
            run('wg-quick', 'down', 'wg0')
        elif old_mtu and exists():
            run('ip', 'link', 'set', 'dev', 'wg0', 'mtu', old_mtu)
        for entry in reversed(added):
            remove(*entry)
        STATE.unlink(missing_ok=True)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['on', 'off', 'status', 'detect', 'dns-fix', 'kill-switch', 'refresh'])
    p.add_argument('--verbose', action='store_true', help='Show detailed WireGuard and routing diagnostics')
    p.add_argument('--endpoint', help='WireGuard server IPv4 (must match wg0.conf)')
    p.add_argument('--proxy', help='Current V2Ray server IPv4')
    p.add_argument('--core', choices=['auto', 'xray', 'sing-box'], default=None,
                   help='Proxy core: xray (V2RayN) or sing-box (sbctl); auto-detected by default')
    p.add_argument('--forward-from', action='append', default=None, metavar='INTERFACE',
                   help='Gateway mode: let traffic from INTERFACE out only through wg0 (NAT); repeatable')
    p.add_argument('--dns', choices=['resolved', 'none'], default='resolved',
                   help='resolved = steer systemd-resolved to wg0 (default); none = leave DNS alone (containers)')
    p.add_argument('--tun', default=None)
    p.add_argument('--table', type=int, default=None)
    p.add_argument('--physical', default=None, help='Override automatic Ubuntu default-uplink detection')
    a = p.parse_args()
    for tool in ('ip', 'wg', 'wg-quick'):
        if not shutil.which(tool):
            p.error(f'Missing command: {tool}')
    if os.geteuid() != 0:
        os.execvp('sudo', ['sudo', sys.executable, os.path.realpath(__file__), *sys.argv[1:]])
    try:
        saved = read_state()
        if saved:
            saved['verbose'] = a.verbose
        if a.action == 'refresh':
            if not saved:
                raise RuntimeError('No saved session; run on first.')
            refreshed = refresh_uplink(SimpleNamespace(**saved), a.physical)
            status(refreshed)
        elif a.action == 'kill-switch':
            if not saved:
                raise RuntimeError('No managed session; run on first.')
            enable_guard(SimpleNamespace(**saved))
        elif a.action == 'dns-fix':
            if not saved:
                raise RuntimeError('No saved session. Run on first to adopt the current connection.')
            fix_dns(SimpleNamespace(**saved))
        elif a.action == 'detect':
            discover(a)
        elif a.action == 'on':
            if saved:
                if exists():
                    refreshed = refresh_uplink(SimpleNamespace(**saved), a.physical)
                    saved = vars(refreshed)
                    enable_guard(SimpleNamespace(**saved))
                    # Reload to retain the newly saved kill-switch flag.
                    saved = read_state()
                    saved['verbose'] = a.verbose
                    fix_dns(SimpleNamespace(**saved))
                    print('Connection already managed; default uplink checked.')
                    status(SimpleNamespace(**saved))
                    return 0
                if shutil.which('nft') and guard_present():
                    print('Recovering wg0 while keeping the kill switch active.')
                    on(SimpleNamespace(**saved))
                    return 0
                off(SimpleNamespace(**saved))
            on(discover(a))
        else:
            {'off': off, 'status': status}[a.action](SimpleNamespace(**saved) if saved else a)
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as e:
        print(f'Error: {e or "interrupted"}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
