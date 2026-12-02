#!/usr/bin/env python3
"""Parse V2Ray-style share links (vless/vmess/trojan/ss/hysteria2) into Clash proxy dicts.

Pure stdlib, no side effects, no network. Used by the airport panel
(admin.py) and by build_configs.py's single-node feature.
"""
import base64
import binascii
import json
import re
import urllib.parse

SUPPORTED = ('vless', 'vmess', 'trojan', 'ss', 'hysteria2')

_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')


def _b64decode(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    return base64.b64decode(s)


def _split_query(qs):
    out = {}
    for k, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
        out[k.lower()] = v
    return out


def _parse_hostport(netloc, default_port=None):
    """Return (server, port) from userinfo-stripped netloc like host:port."""
    if netloc.startswith('['):  # IPv6 [::1]:port
        m = re.match(r'^\[([^\]]+)\](?::(\d+))?$', netloc)
        if not m:
            raise ValueError('地址格式错误')
        host, port = m.group(1), m.group(2)
    elif ':' in netloc:
        host, _, port = netloc.rpartition(':')
    else:
        host, port = netloc, None
    host = host.strip()
    if not host:
        raise ValueError('缺少服务器地址')
    if port is None:
        if default_port is None:
            raise ValueError('缺少端口')
        port = default_port
    try:
        port = int(port)
    except ValueError:
        raise ValueError('端口不是数字')
    if not 1 <= port <= 65535:
        raise ValueError('端口超出范围 (1-65535)')
    return host, port


def _alpn_list(q):
    raw = q.get('alpn')
    if not raw:
        return None
    vals = [a.strip() for a in raw.split(',') if a.strip()]
    return vals or None


def _ws_opts(q):
    path = q.get('path')
    host = q.get('host')
    if not path and not host:
        return None
    opts = {}
    if path:
        opts['path'] = path
    if host:
        opts['headers'] = {'Host': host}
    return opts


def _grpc_opts(q):
    name = q.get('serviceName') or q.get('servicename')
    if not name:
        return None
    return {'grpc-service-name': name}


def _transport(q, proxy):
    """Fill network/tls/ws/grpc fields of a Clash proxy dict from link query params."""
    net = (q.get('type') or q.get('net') or 'tcp').lower()
    proxy['network'] = net
    sec = (q.get('security') or '').lower()
    if sec == 'reality':
        proxy['tls'] = True
        ro = {}
        if q.get('pbk'):
            ro['public-key'] = q['pbk']
        if q.get('sid'):
            ro['short-id'] = q['sid']
        if ro:
            proxy['reality-opts'] = ro
    elif sec == 'tls':
        proxy['tls'] = True
    if q.get('sni') or q.get('servername'):
        proxy['servername'] = q.get('sni') or q.get('servername')
    fp = q.get('fp')
    if fp:
        proxy['client-fingerprint'] = fp
    alpn = _alpn_list(q)
    if alpn:
        proxy['alpn'] = alpn
    if q.get('allowinsecure') == '1' or q.get('allowInsecure') == '1':
        proxy['skip-cert-verify'] = True
    if net == 'ws':
        wo = _ws_opts(q)
        if wo:
            proxy['ws-opts'] = wo
    elif net == 'grpc':
        go = _grpc_opts(q)
        if go:
            proxy['grpc-opts'] = go
    return proxy


def _name(fragment, fallback):
    name = urllib.parse.unquote(fragment or '').strip()
    name = re.sub(r'[\r\n\t]', '', name)
    return name or fallback


def parse_vless(link):
    u = urllib.parse.urlparse(link)
    if not u.username:
        raise ValueError('VLESS 链接缺少 UUID')
    uuid = urllib.parse.unquote(u.username)
    if not _UUID_RE.match(uuid):
        raise ValueError('UUID 格式不正确')
    server, port = _parse_hostport(u.netloc.rsplit('@', 1)[-1])
    q = _split_query(u.query)
    proxy = {'type': 'vless', 'server': server, 'port': port, 'uuid': uuid, 'udp': True}
    if q.get('flow'):
        proxy['flow'] = q['flow']
    _transport(q, proxy)
    return proxy, _name(u.fragment, f'VLESS-{server}')


def parse_vmess(link):
    body = link[len('vmess://'):]
    try:
        raw = _b64decode(body)
        data = json.loads(raw.decode('utf-8'))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError('VMess 链接不是有效的 Base64 JSON')
    if not isinstance(data, dict):
        raise ValueError('VMess 内容不是 JSON 对象')
    uuid = str(data.get('id', '')).strip()
    if not _UUID_RE.match(uuid):
        raise ValueError('VMess 缺少有效的 UUID (id)')
    server = str(data.get('add', '')).strip()
    if not server:
        raise ValueError('VMess 缺少服务器地址 (add)')
    try:
        port = int(data.get('port', 0))
    except (TypeError, ValueError):
        raise ValueError('VMess 端口不是数字')
    if not 1 <= port <= 65535:
        raise ValueError('VMess 端口超出范围 (1-65535)')
    proxy = {'type': 'vmess', 'server': server, 'port': port, 'uuid': uuid, 'udp': True}
    aid = data.get('aid')
    try:
        proxy['alterId'] = int(aid) if aid is not None else 0
    except (TypeError, ValueError):
        proxy['alterId'] = 0
    proxy['cipher'] = str(data.get('scy') or 'auto')
    q = {
        'type': str(data.get('net') or 'tcp').lower(),
        'security': 'tls' if str(data.get('tls', '')).lower() in ('tls', '1', 'true') else '',
        'host': str(data.get('host') or ''),
        'path': str(data.get('path') or ''),
        'sni': str(data.get('sni') or ''),
        'fp': str(data.get('fp') or ''),
        'alpn': str(data.get('alpn') or ''),
        'serviceName': str(data.get('serviceName') or ''),
    }
    if data.get('type'):
        proxy['network'] = q['type']
    _transport(q, proxy)
    return proxy, _name('', str(data.get('ps') or '') or f'VMess-{server}')


def parse_trojan(link):
    u = urllib.parse.urlparse(link)
    if not u.username:
        raise ValueError('Trojan 链接缺少密码')
    password = urllib.parse.unquote(u.username)
    server, port = _parse_hostport(u.netloc.rsplit('@', 1)[-1])
    q = _split_query(u.query)
    proxy = {'type': 'trojan', 'server': server, 'port': port, 'password': password, 'udp': True}
    _transport(q, proxy)
    return proxy, _name(u.fragment, f'Trojan-{server}')


def parse_ss(link):
    body = link[len('ss://'):]
    # ss://base64(method:password@host:port)#name  or  ss://base64(method:password)@host:port#name
    main, _, frag = body.partition('#')
    main, _, query = main.partition('?')
    name = _name(frag, '')
    if '@' in main:
        b64part, _, hostport = main.rpartition('@')
        try:
            userinfo = _b64decode(b64part).decode('utf-8')
        except (binascii.Error, UnicodeDecodeError):
            raise ValueError('SS 链接 Base64 部分无法解码')
        server, port = _parse_hostport(hostport)
    else:
        try:
            decoded = _b64decode(main).decode('utf-8')
        except (binascii.Error, UnicodeDecodeError):
            raise ValueError('SS 链接 Base64 部分无法解码')
        if '@' not in decoded:
            raise ValueError('SS 链接缺少服务器地址')
        userinfo, _, hostport = decoded.rpartition('@')
        server, port = _parse_hostport(hostport)
    if ':' not in userinfo:
        raise ValueError('SS 链接缺少加密方式或密码')
    cipher, _, password = userinfo.partition(':')
    proxy = {'type': 'ss', 'server': server, 'port': port, 'cipher': cipher, 'password': password, 'udp': True}
    q = _split_query(query)
    if q.get('plugin'):
        plugin = urllib.parse.unquote(q['plugin'])
        parts = plugin.split(';')
        proxy['plugin'] = parts[0]
        if len(parts) > 1:
            proxy['plugin-opts'] = {kv.split('=', 1)[0]: kv.split('=', 1)[1] for kv in parts[1:] if '=' in kv}
    return proxy, name or f'SS-{server}'


def parse_hysteria2(link):
    u = urllib.parse.urlparse(link)
    if not u.username:
        raise ValueError('Hysteria2 链接缺少密码')
    password = urllib.parse.unquote(u.username)
    server, port = _parse_hostport(u.netloc.rsplit('@', 1)[-1].split('/', 1)[0])
    q = _split_query(u.query)
    proxy = {'type': 'hysteria2', 'server': server, 'port': port, 'password': password, 'udp': True}
    if q.get('sni'):
        proxy['sni'] = q['sni']
    if q.get('insecure') == '1':
        proxy['skip-cert-verify'] = True
    if q.get('obfs'):
        proxy['obfs'] = q['obfs']
    if q.get('obfs-password'):
        proxy['obfs-password'] = q['obfs-password']
    if q.get('mport'):
        proxy['ports'] = q['mport']
    if q.get('alpn'):
        proxy['alpn'] = [a.strip() for a in q['alpn'].split(',') if a.strip()]
    return proxy, _name(u.fragment, f'Hy2-{server}')


_PARSERS = {
    'vless': parse_vless,
    'vmess': parse_vmess,
    'trojan': parse_trojan,
    'ss': parse_ss,
    'hysteria2': parse_hysteria2,
}


def parse_link(link):
    """Parse one share link. Returns (clash_proxy_dict, display_name).
    Raises ValueError with a human-readable (Chinese) message on bad input."""
    if not isinstance(link, str):
        raise ValueError('链接必须是文本')
    link = link.strip()
    if not link:
        raise ValueError('链接为空')
    scheme = link.split('://', 1)[0].lower() if '://' in link else ''
    fn = _PARSERS.get(scheme)
    if fn is None:
        raise ValueError(f'不支持的协议: {scheme or "未知"}，支持 vless / vmess / trojan / ss / hysteria2')
    proxy, name = fn(link)
    proxy['name'] = name
    return proxy, name


def node_signature(proxy):
    """Dedup key: everything except the display name."""
    return repr(sorted((k, repr(v)) for k, v in proxy.items() if k != 'name'))
