#!/usr/bin/env python3
import base64
import hashlib
import hmac
import html
import http.cookies
import http.server
import ipaddress
import json
import os
import pathlib
import re
import smtplib
import ssl
import threading
from email.message import EmailMessage
from email.utils import formataddr
import urllib.request
from datetime import datetime, timedelta, timezone

import yaml

from v2link import node_signature, parse_link

import panel_db
import qr_png
from rule_overrides import OVERRIDABLE_KEYS, OVERRIDABLE_RULES, key_pairs
from node_loader import (COUNTRY_GROUP_CODES, auto_groups, load_custom_groups, load_node_overrides,
                         load_upstream_nodes, public_group_names, region_of, save_node_overrides, valid_pgroups)
import secrets
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse

BASE = pathlib.Path(__file__).parent
USERS_PUB = pathlib.Path(os.environ.get('AIRPORT_USERS_PUB', str(BASE / 'published' / 'users')))
panel_db.init_db(BASE)
CFG = panel_db.load_config(BASE)
if not CFG:  # 首次迁移兜底：从旧 admin_config.json 导入后以数据库为准
    _cfg_file = BASE / 'admin_config.json'
    if _cfg_file.exists():
        CFG = json.loads(_cfg_file.read_text(encoding='utf-8'))
        panel_db.save_config(BASE, CFG)
VALID_NODE_GROUPS = ['full']  # 订阅已合并为一个全量包，不再分包
# 统一分组模型：全部分组都是数据库记录（公共组副本 + 私有组），不再有内置组常量。
PREFIX = str(CFG.get('path_prefix', '/panel')).rstrip('/')
ADMIN_USER = panel_db.ADMIN_USER  # fallback name only; real admin = first registered user
_OWNER_DEFAULT = object()

AUTH_VERIFY_URL = os.environ.get('AUTH_VERIFY_URL', '').strip()
AUTH_PUBLIC_URL = os.environ.get('AUTH_PUBLIC_URL', '').strip().rstrip('/')
SSO_RETURN_ORIGIN = os.environ.get('SSO_RETURN_ORIGIN', '').strip().rstrip('/')
SSO_COOKIE_DOMAIN = os.environ.get('SSO_COOKIE_DOMAIN', '.1x2y.uk').strip()
SSO_COOKIE_NAME = os.environ.get('SSO_COOKIE_NAME', 'orbital_sso').strip()

_PUBLIC_HOST_RE = re.compile(
    r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
)


def _parse_public_host(raw: str | None) -> str | None:
    """Validate and normalize a Host / X-Forwarded-Host header to a public domain[:port]."""
    h = str(raw or '').split(',')[0].strip()
    if not h or h.startswith('['):
        return None
    host_part, sep, port_part = h.partition(':')
    if sep:
        if not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
            return None
    try:
        ipaddress.ip_address(host_part)
        return None
    except ValueError:
        pass
    if not _PUBLIC_HOST_RE.fullmatch(host_part):
        return None
    if sep and port_part == '443':
        return host_part
    return h


def sso_enabled() -> bool:
    return bool(AUTH_VERIFY_URL and AUTH_PUBLIC_URL)


def resolve_sso_local_user(sso_user: dict) -> str | None:
    if not sso_user:
        return None
    uname = str(sso_user.get('username') or '').strip()
    email = str(sso_user.get('email') or '').strip().lower()
    local_name = canonical_username(uname) if uname else None
    if not local_name and email:
        local_name = panel_db.get_user_by_email(BASE, email)
    if not local_name:
        cand = re.sub(r'[^A-Za-z0-9_.-]', '_', uname)[:32]
        if not cand or len(cand) < 3 or cand.lower() == 'admin':
            cand = f"sso_{sso_user.get('id') or secrets.token_hex(4)}"
        local_name = cand
        if not canonical_username(local_name):
            pw_hash, salt = make_password_hash(secrets.token_urlsafe(32))
            created = datetime.now(timezone.utc).isoformat()
            if not panel_db.create_user(BASE, local_name, pw_hash, created, salt=salt):
                local_name = canonical_username(local_name) or (panel_db.get_user_by_email(BASE, email) if email else None)
            else:
                panel_db.copy_public_groups(BASE, local_name)
                if email:
                    panel_db.set_user_email(BASE, local_name, email, True)
    if not local_name or panel_db.is_disabled(BASE, local_name):
        return None
    return local_name


def admin_username():
    return panel_db.get_admin_user(BASE)


def is_admin_user(username):
    return panel_db.is_admin(BASE, username)
TAB_TITLES = {'sources': '机场来源', 'nodes': '个人节点', 'upnodes': '机场节点',
              'groups': '策略组管理', 'rules-builtin': '内置分流规则', 'rules-personal': '个人分流规则', 'subs': '运营总览', 'users': '账号管理', 'regcodes': '注册码管理', 'account': '账户信息', 'settings': '设置', 'audit': '后台日志', 'log': '发布记录'}

VALID_RULE_TYPES = ['DOMAIN-SUFFIX', 'DOMAIN', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'DST-PORT']
BASE_TARGETS = ['DIRECT', 'REJECT', 'REJECT-DROP']


def valid_pgroups_list(owner=_OWNER_DEFAULT):
    """该用户的全部分组名（panel.db），每次调用现读，新增组无需重启面板。"""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    return valid_pgroups(BASE, owner)


def public_pgroups_list(owner=_OWNER_DEFAULT):
    """该用户的公共组名（pgroups 缺省时的默认加入范围）。"""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    return public_group_names(BASE, owner)


def valid_targets_list(owner=_OWNER_DEFAULT):
    """规则可选目标：DIRECT/REJECT + 该用户的全部分组名。"""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    return BASE_TARGETS + valid_pgroups_list(owner)


def resolve_target_name(valid, name):
    """组被改名/删除后目标可能已不存在：按 自动选择 -> 漏网之鱼 -> DIRECT 兜底。"""
    if name in valid:
        return name
    for cand in ('自动选择', '漏网之鱼'):
        if cand in valid:
            return cand
    return 'DIRECT'


def load_groups(owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    return load_custom_groups(BASE, owner)


def save_groups(items, owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    panel_db.save_custom_groups_list(BASE, items, owner)


def user_merged_path(owner):
    """某用户最新构建的 merged.yaml（users_out 优先，管理员兜底旧版带日期戳文件）。"""
    cand = BASE / 'users_out' / owner / 'merged.yaml'
    if cand.exists():
        return cand
    if is_admin_user(owner):
        fulls = sorted(BASE.glob('merged_full_*.yaml'))
        if fulls:
            return fulls[-1]
    return None


MAIL_REQS = {}  # key -> [count, window_start]（忘记密码/验证邮件限流：每小时 3 次）
REG_DAILY = {}  # ip -> [date_str, count]（同一 IP 每天注册上限，服务器资源有限）
REG_DAILY_LIMIT = 3
LAST_BUILD = {}  # username -> ts（同一用户手动构建的最小间隔）
BUILD_INTERVAL = 600  # 10 分钟
LAST_FETCH = {}  # username -> ts（同一用户单源拉取的最小间隔）
FETCH_INTERVAL = 600  # 10 分钟
_RATE_LOCK = threading.Lock()
_RATE_MAX_KEYS = 4096
_BUILD_SEM = threading.Semaphore(2)
_BUILDING_USERS = set()


def _cap_dict(d: dict, max_keys: int = _RATE_MAX_KEYS):
    while len(d) > max_keys:
        d.pop(next(iter(d)), None)


def js_json(obj) -> str:
    """嵌入 <script> 的 JSON：转义 <>& 防 </script> 注入。"""
    return (json.dumps(obj, ensure_ascii=False)
            .replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026'))


PBKDF2_ITERATIONS = 600000


def make_password_hash(pw: str):
    """生成每用户独立 16 字节 salt 与 600k 迭代 PBKDF2-SHA256 自描述哈希，返回 (stored_hash, salt)。"""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()
    return f'pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}', salt


def hash_password(pw: str, salt: str = None, iterations: int = 100000) -> str:
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), (salt or CFG.get('salt') or '').encode(), iterations).hex()


def _verify_stored_hash(pw: str, stored: str, salt: str = None):
    if not stored:
        return False, False
    if stored.startswith('pbkdf2_sha256$'):
        parts = stored.split('$', 3)
        if len(parts) != 4 or not parts[1].isdigit():
            return False, False
        iters = int(parts[1])
        digest = hashlib.pbkdf2_hmac('sha256', pw.encode(), parts[2].encode(), iters).hex()
        return hmac.compare_digest(digest, parts[3]), iters < PBKDF2_ITERATIONS
    ok = hmac.compare_digest(hash_password(pw, salt, 100000), stored)
    return ok, ok


def verify_user_password(username: str, pw: str) -> bool:
    stored = panel_db.get_user_hash(BASE, username)
    if not stored:
        return False
    ok, needs_upgrade = _verify_stored_hash(pw, stored, panel_db.get_user_salt(BASE, username))
    if ok and needs_upgrade:
        new_hash, new_salt = make_password_hash(pw)
        panel_db.set_user_password(BASE, username, new_hash, new_salt)
    return ok


def verify_password(pw: str) -> bool:
    """管理员留空用户名登录：校验管理员账号独立哈希，仅在未建账号的旧库兜底 config.pass_hash。"""
    adm = admin_username()
    if panel_db.get_user_hash(BASE, adm):
        return verify_user_password(adm, pw)
    legacy = CFG.get('pass_hash')
    if not legacy:
        return False
    return _verify_stored_hash(pw, legacy, CFG.get('salt'))[0]


def purge_user_files(name: str):
    """删除某用户的全部面板数据与文件（订阅源/节点/分组/规则/快照/构建产物）。"""
    panel_db.delete_user_data(BASE, name)
    for f in (BASE / '_subs').glob(f'{name}__*.yaml'):
        try:
            f.unlink()
        except Exception:
            pass
    for d in (BASE / 'users_out' / name, USERS_PUB / name):
        try:
            import shutil as _shutil
            _shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass


SESSION_IDLE_TTL = 1800          # 默认 30 分钟无操作失效
SESSION_ABS_MAX_TTL = 12 * 3600  # 默认会话绝对上限 12 小时
SESSION_REMEMBER_TTL = 7 * 86400 # 勾选“记住登录 7 天”有效期
SESSION_REFRESH_INTERVAL = 60    # 滑动续期节流间隔（秒）


def make_session(username: str = None, remember: bool = False, abs_exp: int = None) -> str:
    username = username or admin_username()
    now = int(time.time())
    if remember:
        a_exp = now + SESSION_REMEMBER_TTL
        i_exp = a_exp
        rem = '1'
    else:
        a_exp = int(abs_exp) if abs_exp else (now + SESSION_ABS_MAX_TTL)
        i_exp = min(now + SESSION_IDLE_TTL, a_exp)
        rem = '0'
    payload = f"{i_exp}|{a_exp}|{username}|{panel_db.get_session_ver(BASE, username)}|{rem}"
    sig = hmac.new(CFG['session_secret'].encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def build_session_cookie(username: str, remember: bool = False, abs_exp: int = None) -> str:
    tok = make_session(username, remember=remember, abs_exp=abs_exp)
    base = f"adm_sess={tok}; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict"
    if remember:
        return f"{base}; Max-Age={SESSION_REMEMBER_TTL}"
    return base


# ---------- 匿名访问模式生命周期与后台日志 ----------
ANON_CLOSE_GRACE = 6
ANON_INITIAL_GRACE = 30
ANON_IDLE_TIMEOUT = 180
ANON_PAGE_STALE_SEC = 180
ANON_MAX_LIFETIME = 12 * 3600
ANON_REAPER_INTERVAL = 2
ANON_CREATE_WINDOW = 600
ANON_CREATE_LIMIT = 10

_ANON_LOCK = threading.Lock()
_ANON_LOG_LOCK = threading.Lock()
ANON_LOG_FILE = BASE / 'logs' / 'anon.log'
ANON_SESSIONS = {}     # username -> dict
ANON_CREATE_RATE = {}  # ip -> [ts, ...]
_ANON_REAPER_STARTED = False


def anon_enabled() -> bool:
    return str(CFG.get('anon_enabled', '1')).strip().lower() not in ('0', 'false', 'off', 'no')


def anon_max_per_ip() -> int:
    try:
        return max(1, min(50, int(CFG.get('anon_max_per_ip') or 3)))
    except (TypeError, ValueError):
        return 3


def anon_max_total() -> int:
    try:
        return max(1, min(500, int(CFG.get('anon_max_total') or 30)))
    except (TypeError, ValueError):
        return 30


def is_anon_user(username: str | None) -> bool:
    if not username:
        return False
    with _ANON_LOCK:
        if username in ANON_SESSIONS:
            return True
    return panel_db.is_anon_user(BASE, username)


def log_anon_event(actor: str, action: str, ip: str = '', detail: str = '', record_db: bool = True):
    parts = []
    if ip and 'ip=' not in str(detail or ''):
        parts.append(f'ip={ip}')
    if detail:
        parts.append(re.sub(r'[\r\n]+', ' ', str(detail)).strip())
    full_detail = ' '.join(parts)
    if record_db:
        try:
            panel_db.log_op(BASE, actor, action, full_detail)
        except Exception:
            pass
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f'[{ts}] [{actor}] [{action}] {full_detail}'.rstrip() + '\n'
    try:
        with _ANON_LOG_LOCK:
            ANON_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(ANON_LOG_FILE, 'a', encoding='utf-8', newline='\n') as f:
                f.write(line)
            if ANON_LOG_FILE.stat().st_size > 5 * 1024 * 1024:
                data = ANON_LOG_FILE.read_bytes()
                ANON_LOG_FILE.write_bytes(data[-4 * 1024 * 1024:])
    except Exception:
        pass
    try:
        sys.stderr.write(line)
        sys.stderr.flush()
    except Exception:
        pass
    if action not in ('anon_start', 'anon_end'):
        with _ANON_LOCK:
            sess = ANON_SESSIONS.get(actor)
            if sess is not None:
                sess['ops'] = int(sess.get('ops', 0)) + 1


def _anon_sources_summary(sources) -> str:
    names = []
    for s in (sources or [])[:6]:
        nm = re.sub(r'[\r\n\s]+', ' ', str(s.get('name') or s.get('id') or '')).strip()[:24]
        host = urllib.parse.urlparse(str(s.get('url') or '')).hostname or ''
        names.append(f'{nm}({host})' if host else nm)
    extra = f'+{len(sources) - 6}' if len(sources or []) > 6 else ''
    return f'count={len(sources or [])} [{",".join(names)}{extra}]'[:180]


def _clean_batch_url(raw: str) -> str | None:
    u = str(raw or '').strip()
    while u and u[0] in '([{':
        u = u[1:]
    u = re.sub(r'[:;,。]+$', '', u)
    for op, cl in (('(', ')'), ('[', ']'), ('{', '}')):
        while u.endswith(cl) and u.count(cl) > u.count(op):
            u = u[:-1]
    u = re.sub(r'[:;,。]+$', '', u)
    if not u:
        return None
    if u[:7].lower() == 'http://':
        u = 'http://' + u[7:]
    elif u[:8].lower() == 'https://':
        u = 'https://' + u[8:]
    else:
        return None
    if any(ch.isspace() for ch in u):
        return None
    try:
        parsed = urllib.parse.urlparse(u)
    except Exception:
        return None
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return None
    return u


def parse_batch_source_links(raw: str) -> tuple[list[dict], int, int]:
    """解析批量粘贴的机场订阅链接（支持逗号、分号、冒号、空格、换行等分隔符）。

    返回 (items, invalid_count, dup_in_batch)，每项为 {'name': str, 'url': str}。
    """
    text = str(raw or '').replace('\r\n', '\n').replace('\r', '\n')
    items = []
    seen_urls = set()
    invalid_count = 0
    dup_in_batch = 0

    for raw_line in text.split('\n'):
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r'^([^,，;；|\s][^,，;；|]{0,40}?)\s*[:：]\s*(https?://\S+)$', line, re.I)
        if m:
            left, right = m.group(1).strip(), m.group(2).strip()
            has_scheme_left = bool(re.search(r'https?://', left, re.I))
            has_delim_right = bool(re.search(r'[,，;；：、|\s]|:(?=https?://)', right, re.I))
            if not has_scheme_left and not has_delim_right:
                cleaned = _clean_batch_url(right)
                if cleaned:
                    if cleaned in seen_urls:
                        dup_in_batch += 1
                    else:
                        seen_urls.add(cleaned)
                        items.append({'name': re.sub(r'[\r\n]', '', left).strip()[:40], 'url': cleaned})
                    continue

        norm = re.sub(r':+(?=https?://)', '\n', line, flags=re.I)
        for tok in re.split(r'[\s,，;；：、|"\'<>（）【】\[\]]+', norm):
            tok = tok.strip()
            if not tok:
                continue
            cleaned = _clean_batch_url(tok)
            if not cleaned:
                invalid_count += 1
                continue
            if cleaned in seen_urls:
                dup_in_batch += 1
                continue
            seen_urls.add(cleaned)
            items.append({'name': '', 'url': cleaned})

    return items, invalid_count, dup_in_batch


def create_anon_session(ip: str, ua: str) -> tuple[str | None, str | None]:
    if not anon_enabled():
        log_anon_event(f'ip:{ip}', 'anon_rejected', ip=ip, detail='reason=disabled')
        return None, '管理员已关闭匿名访问模式'
    now = time.time()
    max_ip = anon_max_per_ip()
    max_tot = anon_max_total()
    with _ANON_LOCK:
        if len(ANON_CREATE_RATE) >= _RATE_MAX_KEYS:
            for k in list(ANON_CREATE_RATE.keys()):
                if not any(now - t < ANON_CREATE_WINDOW for t in ANON_CREATE_RATE[k]):
                    del ANON_CREATE_RATE[k]
        hist = [t for t in ANON_CREATE_RATE.get(ip, []) if now - t < ANON_CREATE_WINDOW]
        if len(hist) >= ANON_CREATE_LIMIT:
            ANON_CREATE_RATE[ip] = hist
            log_anon_event(f'ip:{ip}', 'anon_rejected', ip=ip, detail='reason=rate_limit')
            return None, '匿名访问请求过于频繁，请稍后再试'
        active_ip = sum(1 for v in ANON_SESSIONS.values() if v.get('ip') == ip)
        if active_ip >= max_ip:
            log_anon_event(f'ip:{ip}', 'anon_rejected', ip=ip, detail=f'reason=ip_cap({active_ip}/{max_ip})')
            return None, f'当前 IP 同时在线的匿名会话已达上限（{max_ip} 个），请先关闭其他匿名窗口'
        if len(ANON_SESSIONS) >= max_tot:
            log_anon_event(f'ip:{ip}', 'anon_rejected', ip=ip, detail=f'reason=total_cap({len(ANON_SESSIONS)}/{max_tot})')
            return None, '当前匿名访客人数较多，请稍后再试'
        hist.append(now)
        ANON_CREATE_RATE[ip] = hist

    created = datetime.now(timezone.utc).isoformat()
    uname = None
    for _ in range(5):
        cand = f'anon_{secrets.token_hex(5)}'
        if panel_db.create_anon_user(BASE, cand, created):
            uname = cand
            break
    if not uname:
        return None, '创建匿名会话失败，请重试'
    panel_db.copy_public_groups(BASE, uname)
    clean_ua = re.sub(r'[\r\n]+', ' ', str(ua or '')).strip()[:140]
    with _ANON_LOCK:
        ANON_SESSIONS[uname] = {
            'ip': ip,
            'ua': clean_ua,
            'created_ts': now,
            'last_seen': now,
            'pages': {},
            'close_at': now + ANON_INITIAL_GRACE,
            'ops': 0,
            'pending_end_reason': None,
        }
    log_anon_event(uname, 'anon_start', ip=ip, detail=f'ua="{clean_ua}"')
    return uname, None


def touch_anon_session(username: str, page_id: str | None = None, cancel_close: bool = True, ip: str = ''):
    if not username:
        return
    now = time.time()
    pid = re.sub(r'[^A-Za-z0-9_.-]', '', str(page_id or ''))[:64]
    with _ANON_LOCK:
        sess = ANON_SESSIONS.get(username)
        if sess is None:
            if not panel_db.is_anon_user(BASE, username):
                return
            sess = {
                'ip': ip,
                'ua': '',
                'created_ts': now,
                'last_seen': now,
                'pages': {},
                'close_at': None,
                'ops': 0,
                'pending_end_reason': None,
            }
            ANON_SESSIONS[username] = sess
        elif ip and not sess.get('ip'):
            sess['ip'] = ip
        sess['last_seen'] = now
        if cancel_close:
            sess['close_at'] = None
            sess['pending_end_reason'] = None
        pages = sess['pages']
        for k in [k for k, ts in pages.items() if now - ts > ANON_PAGE_STALE_SEC]:
            del pages[k]
        if pid:
            pages[pid] = now
            while len(pages) > 32:
                oldest = min(pages.items(), key=lambda kv: kv[1])[0]
                del pages[oldest]


def leave_anon_page(username: str, page_id: str | None = None):
    if not username:
        return
    now = time.time()
    pid = re.sub(r'[^A-Za-z0-9_.-]', '', str(page_id or ''))[:64]
    with _ANON_LOCK:
        sess = ANON_SESSIONS.get(username)
        if sess is None:
            return
        pages = sess['pages']
        if pid and pid in pages:
            del pages[pid]
        for k in [k for k, ts in pages.items() if now - ts > ANON_PAGE_STALE_SEC]:
            del pages[k]
        if not pages:
            sess['close_at'] = now + ANON_CLOSE_GRACE


def end_anon_session(username: str, reason: str = 'page_closed', force_now: bool = False) -> bool:
    if not username:
        return False
    if not force_now:
        with _RATE_LOCK:
            if username in _BUILDING_USERS:
                with _ANON_LOCK:
                    if username in ANON_SESSIONS:
                        ANON_SESSIONS[username]['pending_end_reason'] = reason
                return False
    with _ANON_LOCK:
        info = ANON_SESSIONS.pop(username, None)
    existed_db = panel_db.user_exists(BASE, username)
    if info is None and not existed_db:
        return False
    with _RATE_LOCK:
        LAST_BUILD.pop(username, None)
        LAST_FETCH.pop(username, None)
    panel_db.delete_user(BASE, username)
    purge_user_files(username)
    ip = info.get('ip', '') if info else ''
    ops = int(info.get('ops', 0)) if info else 0
    duration = int(max(0, time.time() - info['created_ts'])) if info else 0
    log_anon_event(username, 'anon_end', ip=ip, detail=f'reason={reason} duration={duration}s ops={ops}')
    return True


def cleanup_orphan_anon_users():
    for uname in panel_db.list_anon_usernames(BASE):
        panel_db.delete_user(BASE, uname)
        purge_user_files(uname)
        log_anon_event(uname, 'anon_end', detail='reason=server_restart')
    for d in (BASE / 'users_out', USERS_PUB):
        if d.is_dir():
            for sub in d.iterdir():
                if sub.is_dir() and sub.name.startswith('anon_') and not panel_db.user_exists(BASE, sub.name):
                    import shutil as _shutil
                    _shutil.rmtree(sub, ignore_errors=True)
    subs_dir = BASE / '_subs'
    if subs_dir.is_dir():
        for f in subs_dir.glob('anon_*__*.yaml'):
            owner = f.name.split('__', 1)[0]
            if not panel_db.user_exists(BASE, owner):
                try:
                    f.unlink()
                except Exception:
                    pass


def _anon_reaper_loop():
    while True:
        time.sleep(ANON_REAPER_INTERVAL)
        try:
            now = time.time()
            to_end = []
            with _ANON_LOCK:
                items = list(ANON_SESSIONS.items())
            for uname, sess in items:
                pending = sess.get('pending_end_reason')
                if pending:
                    to_end.append((uname, pending))
                elif sess.get('close_at') is not None and now >= sess['close_at']:
                    to_end.append((uname, 'page_closed'))
                elif now - sess.get('last_seen', now) > ANON_IDLE_TIMEOUT:
                    to_end.append((uname, 'heartbeat_timeout'))
                elif now - sess.get('created_ts', now) > ANON_MAX_LIFETIME:
                    to_end.append((uname, 'max_lifetime'))
            for uname, reason in to_end:
                end_anon_session(uname, reason=reason)
        except Exception:
            pass


def start_anon_reaper():
    global _ANON_REAPER_STARTED
    with _ANON_LOCK:
        if _ANON_REAPER_STARTED:
            return
        _ANON_REAPER_STARTED = True
    cleanup_orphan_anon_users()
    t = threading.Thread(target=_anon_reaper_loop, name='anon-reaper', daemon=True)
    t.start()


CAPTCHA_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'


def make_captcha():
    """生成验证码：返回 (code, cookie 值)。cookie 为 exp.hmac，无状态校验，5 分钟有效。"""
    code = ''.join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(4))
    exp = str(int(time.time()) + 300)
    sig = hmac.new(CFG['session_secret'].encode(), f'{code.lower()}|{exp}'.encode(), hashlib.sha256).hexdigest()
    return code, f'{exp}.{sig}'


USED_CAPTCHAS = {}  # sig -> exp（验证码一次性：成功校验后作废，防重放）


def verify_captcha(cookie_val: str, answer: str) -> bool:
    try:
        exp_s, sig = str(cookie_val or '').split('.', 1)
        exp = int(exp_s)
        if exp < time.time():
            return False
        expect = hmac.new(CFG['session_secret'].encode(),
                          f'{str(answer or "").strip().lower()}|{exp_s}'.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, sig):
            return False
        with _RATE_LOCK:
            if sig in USED_CAPTCHAS:
                return False
            _now = int(time.time())
            for _k in [k for k, v in USED_CAPTCHAS.items() if v < _now]:
                del USED_CAPTCHAS[_k]
            USED_CAPTCHAS[sig] = exp
            _cap_dict(USED_CAPTCHAS, 8192)
        return True
    except Exception:
        return False


def captcha_svg(code: str) -> bytes:
    """把验证码渲染成带干扰线与旋转字符的 SVG（纯标准库，无图片依赖）。"""
    colors = ['#D81B60', '#2563eb', '#dc2626', '#059669', '#7c3aed', '#334155']
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="120" height="44" viewBox="0 0 120 44">',
             '<rect width="120" height="44" fill="#f4f6fa"/>']
    for _ in range(4):
        x1, y1 = secrets.randbelow(120), secrets.randbelow(44)
        x2, y2 = secrets.randbelow(120), secrets.randbelow(44)
        parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{secrets.choice(colors)}" stroke-width="1" opacity="0.45"/>')
    for i, ch in enumerate(code):
        x = 14 + i * 26
        y = 30 + secrets.randbelow(7) - 3
        rot = secrets.randbelow(41) - 20
        parts.append(f'<text x="{x}" y="{y}" font-family="monospace" font-size="24" font-weight="bold" '
                     f'fill="{secrets.choice(colors)}" transform="rotate({rot} {x} {y})">{ch}</text>')
    for _ in range(24):
        parts.append(f'<circle cx="{secrets.randbelow(120)}" cy="{secrets.randbelow(44)}" r="1" fill="{secrets.choice(colors)}" opacity="0.5"/>')
    parts.append('</svg>')
    return ''.join(parts).encode('utf-8')


def mail_configured() -> bool:
    return bool(str(CFG.get('smtp_host') or '').strip() and str(CFG.get('smtp_from') or '').strip())


def send_mail(to_addr: str, subject: str, body: str):
    """通过配置的 SMTP 发送纯文本邮件；返回 (ok, error)。"""
    host = str(CFG.get('smtp_host') or '').strip()
    from_addr = str(CFG.get('smtp_from') or '').strip()
    if not host or not from_addr:
        return False, '邮件发送未配置'
    try:
        port = int(CFG.get('smtp_port') or 587)
    except (TypeError, ValueError):
        port = 587
    tls = str(CFG.get('smtp_tls') or 'starttls').lower()
    user = str(CFG.get('smtp_user') or '').strip()
    pw = str(CFG.get('smtp_pass') or '')
    msg = EmailMessage()
    msg['From'] = formataddr((str(CFG.get('mail_from_name') or '多订阅分组分流系统'), from_addr))
    msg['To'] = to_addr
    msg['Subject'] = subject
    msg.set_content(body)
    try:
        if tls == 'ssl':
            server = smtplib.SMTP_SSL(host, port, timeout=15)
        else:
            server = smtplib.SMTP(host, port, timeout=15)
        with server:
            if tls == 'starttls':
                server.starttls()
            if user:
                server.login(user, pw)
            server.send_message(msg)
        return True, ''
    except Exception as e:
        return False, f'{type(e).__name__}: {e}'[:200]


def _mail_link(path: str, token: str) -> str:
    origin = SSO_RETURN_ORIGIN or f"https://{CFG.get('domain') or 'example.com'}"
    return f"{origin}{PREFIX}{path}?token={token}"


def valid_email(addr: str) -> bool:
    return bool(re.fullmatch(r'[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}', str(addr or '').strip()))


def send_verify_email(username: str, email: str):
    token = panel_db.create_mail_token(BASE, 'verify', username, email, 86400)
    link = _mail_link('/verify-email', token)
    body = (f"你好，{username}：\n\n"
            f"请点击下面的链接验证你的邮箱（24 小时内有效）：\n{link}\n\n"
            f"验证后即可用邮箱找回密码。如果这不是你本人的操作，请忽略这封邮件。\n\n多订阅分组分流系统")
    return send_mail(email, '验证你的邮箱 - 多订阅分组分流系统', body)


def send_reset_email(username: str, email: str):
    token = panel_db.create_mail_token(BASE, 'reset', username, email, 1800)
    link = _mail_link('/reset', token)
    body = (f"你好，{username}：\n\n"
            f"你申请了重置密码，请点击下面的链接设置新密码（30 分钟内有效，只能用一次）：\n{link}\n\n"
            f"如果这不是你本人的操作，请忽略这封邮件，你的密码不会被修改。\n\n多订阅分组分流系统")
    return send_mail(email, '重置密码 - 多订阅分组分流系统', body)


def mail_rate_ok(*keys) -> bool:
    now = time.time()
    with _RATE_LOCK:
        if len(MAIL_REQS) >= _RATE_MAX_KEYS:
            for k in [k for k, v in MAIL_REQS.items() if now - v[1] >= 3600]:
                del MAIL_REQS[k]
        for key in keys:
            rec = MAIL_REQS.get(key)
            if rec and now - rec[1] < 3600 and rec[0] >= 3:
                return False
        for key in keys:
            rec = MAIL_REQS.get(key)
            if not rec or now - rec[1] >= 3600:
                MAIL_REQS[key] = [1, now]
            else:
                rec[0] += 1
        _cap_dict(MAIL_REQS)
        return True


def canonical_username(typed: str):
    """按大小写不敏感匹配返回数据库中的标准用户名；不存在返回 None。"""
    t = str(typed or '').strip().lower()
    for u in panel_db.list_usernames(BASE):
        if u.lower() == t:
            return u
    return None


def clean_groups(raw, region=''):
    # 订阅不再分包：只保留 full；空列表补 full（个人节点无分组即进全量）。
    groups = [g for g in (raw or []) if g in VALID_NODE_GROUPS]
    if not groups:
        groups = ['full']
    return groups


def region_for_groups(groups):
    # 订阅不再分包：地区不再由分组推导（个人节点地区由构建时按名称推导）。
    return ''


def load_nodes(owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    try:
        items = panel_db.load_single_nodes_list(BASE, owner)
    except Exception:
        return []
    for it in items:
        it['groups'] = clean_groups(it.get('groups'), it.get('region') or '')
        it['pgroups'] = clean_pgroups(it.get('pgroups'), it.get('owner') or owner or admin_username())
    return items


def save_nodes(items, owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    panel_db.save_single_nodes_list(BASE, items, owner)


def clean_pgroups(raw, owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    valid = set(valid_pgroups_list(owner))
    groups = [g for g in (raw or []) if g in valid]
    return groups or public_pgroups_list(owner)


def load_overrides(owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    try:
        items = panel_db.load_rule_overrides_list(BASE, owner)
        return items if isinstance(items, list) else []
    except Exception:
        return []


def save_overrides(items, owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    panel_db.save_rule_overrides_list(BASE, items, owner)


def live_rule_targets(owner=_OWNER_DEFAULT):
    """{(kind, value): target} from the user's newest merged yaml (first match wins)."""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    path = user_merged_path(owner)
    if not path:
        return {}
    out = {}
    try:
        text = path.read_text(encoding='utf-8')
    except Exception:
        return {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith('- '):
            continue
        rule = line[2:].strip()
        if len(rule) >= 2 and rule[0] in '"\'' and rule[-1] == rule[0]:
            rule = rule[1:-1]
        if rule.startswith('MATCH,'):
            out.setdefault(('MATCH', ''), rule.split(',', 1)[1].strip())
            continue
        parts = rule.split(',')
        if len(parts) >= 3 and parts[0] != 'AND':
            out.setdefault((parts[0], parts[1]), parts[2])
    return out


def builtin_rules(owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    overrides = {o['key']: o for o in load_overrides(owner)
                 if isinstance(o, dict) and o.get('enabled', True) and o.get('key') in OVERRIDABLE_KEYS}
    live = live_rule_targets(owner)
    valid = set(valid_targets_list(owner))
    db_defaults = panel_db.load_builtin_defaults(BASE)
    out = []
    for e in panel_db.load_builtin_rules(BASE):
        key = e['key']
        e = {**e, 'default': resolve_target_name(valid, db_defaults.get(key, e['default']))}
        eff = overrides[key]['target'] if key in overrides else e['default']
        eff = resolve_target_name(valid, eff)
        lives = {live.get(p) for p in key_pairs(key) if live.get(p)}
        if len(lives) == 1:
            live_t = lives.pop()
        elif len(lives) > 1:
            live_t = '混合'
        else:
            live_t = None
        _kind = key.split(':', 1)[0]
        _source = 'link' if _kind in ('RULE-SET', 'GEOIP') else 'builtin' if _kind == 'MATCH' else 'inline'
        out.append({'key': key, 'label': e['label'], 'match': e['match'], 'default': e['default'],
                    'effective': eff, 'live': live_t, 'modified': eff != e['default'],
                    'default_custom': key in db_defaults, 'source': _source,
                    'count': len(key_pairs(key)) if _kind == 'GROUP' else None})
    return out


def public_node(it):
    p = it.get('clash') or {}
    return {'id': it.get('id'), 'name': it.get('name'), 'type': p.get('type'),
            'server': p.get('server'), 'port': p.get('port'), 'owner': it.get('owner'),
            'groups': it.get('groups') or ['full'], 'pgroups': it.get('pgroups') or public_pgroups_list(it.get('owner') or admin_username()),
            'enabled': bool(it.get('enabled', True))}


def public_upstream(n):
    p = n.get('proxy') or {}
    groups = n.get('groups') if n.get('groups') is not None else auto_groups(n.get('region'))
    if not groups:
        disp_region = '无分组'
    elif n.get('region'):
        disp_region = n.get('region')
    else:
        disp_region = '全量' 
    pg = n.get('pgroups')
    pgroups = list(pg) if isinstance(pg, list) else public_pgroups_list(n.get('owner') or admin_username())
    return {'id': n.get('id'), 'name': p.get('name'), 'type': p.get('type'),
            'server': p.get('server'), 'port': p.get('port'), 'owner': n.get('owner'),
            'tag': n.get('tag'), 'ai': bool(n.get('ai')),
            'region': disp_region, 'auto_region': n.get('auto_region') or n.get('region') or '',
            'enabled': bool(n.get('enabled', True)),
            'groups': groups, 'pgroups': pgroups, 'overridden': bool(n.get('overridden'))}


def load_fetch_meta(owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    try:
        return panel_db.load_fetch_meta(BASE, owner)
    except Exception:
        return {}


def save_fetch_meta(meta, owner=_OWNER_DEFAULT):
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    panel_db.save_fetch_meta(BASE, meta, owner)


_SNAPSHOT_CACHE = {}  # (path_str, mtime_ns, size) -> (count, countries)


def _snapshot_meta(owner, sid):
    """从快照推导：节点数、国家覆盖分布与文件修改时间（带 mtime 缓存）。"""
    p = BASE / '_subs' / f'{owner}__{sid}.yaml'
    if not p.exists():
        return None
    try:
        st = p.stat()
        ck = (str(p), st.st_mtime_ns, st.st_size)
        cached = _SNAPSHOT_CACHE.get(ck)
        if cached is None:
            data = yaml.safe_load(p.read_text(encoding='utf-8'))
            proxies = data.get('proxies') or [] if isinstance(data, dict) else []
            count = len(proxies)
            cc = {}
            for pr in proxies:
                if not isinstance(pr, dict):
                    continue
                code = region_of(str(pr.get('name') or ''))
                if code:
                    cc[code] = cc.get(code, 0) + 1
            countries = [{'code': k, 'count': v} for k, v in sorted(cc.items(), key=lambda kv: (-kv[1], kv[0]))]
            if len(_SNAPSHOT_CACHE) >= 200:
                _SNAPSHOT_CACHE.clear()
            _SNAPSHOT_CACHE[ck] = (count, countries)
        else:
            count, countries = cached
        ts = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        return {'time': ts, 'mtime': st.st_mtime, 'count': count, 'ok': True,
                'last_ok_time': ts, 'countries': countries}
    except Exception:
        return None


def fetch_meta_all(sources):
    """{owner:sid -> 拉取记录}；按来源的 owner 分别读取（含国家分布、上次成功时间与变化数）。"""
    metas = {}
    out = {}
    for s in sources:
        sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', '')))
        if not sid:
            continue
        owner = s.get('owner') or admin_username()
        if owner not in metas:
            metas[owner] = load_fetch_meta(owner)
        meta = metas[owner]
        key = f'{owner}:{sid}'
        sm = _snapshot_meta(owner, sid)
        if sid in meta:
            entry = dict(meta[sid])
            if entry.get('count') is None and sm:  # 拉取失败且无历史计数时用快照节点数兜底
                entry['count'] = sm['count']
        elif sm:
            entry = dict(sm)
        else:
            continue
        entry['countries'] = sm['countries'] if sm else []
        if not entry.get('last_ok_time'):
            if entry.get('ok'):
                entry['last_ok_time'] = entry.get('time')
            elif sm:
                entry['last_ok_time'] = sm['time']
        cnt = entry.get('count')
        prev_cnt = entry.get('prev_count')
        if type(cnt) is int and type(prev_cnt) is int:
            entry['delta'] = cnt - prev_cnt
        else:
            entry['delta'] = None
        entry['snapshot_mtime'] = sm['mtime'] if sm else None
        out[key] = entry
    return out


def fetch_one_source(raw_sid, owner=_OWNER_DEFAULT):
    """拉取单个订阅源并更新快照 + fetch_meta。返回 (ok, 节点数或错误信息)。"""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(raw_sid or ''))
    sources = panel_db.load_sources_list(BASE, owner)
    it = next((s for s in sources if re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', ''))) == sid), None)
    if not it:
        return False, '订阅源不存在'
    try:
        import build_configs as _bc
        ctx = ssl.create_default_context()
        if it.get('insecure'):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        text = _bc._fetch_url(str(it.get('url', '')), ctx=ctx).decode('utf-8')
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or not data.get('proxies'):
            raise ValueError('返回内容不是含 proxies 的 Clash 配置')
        path = BASE / '_subs' / f'{owner}__{sid}.yaml'
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix('.tmp')
        tmp.write_text(text, encoding='utf-8', newline='\n')
        tmp.replace(path)
        count = len(data['proxies'])
        panel_db.record_fetch(BASE, sid, True, count=count, owner=owner)
        return True, count
    except Exception as e:
        msg = '返回内容不是有效的 Clash 配置' if isinstance(e, yaml.YAMLError) else str(e)[:200]
        panel_db.record_fetch(BASE, sid, False, error=msg, owner=owner)
        return False, msg


def _build_overview(me, sources, nodes, fetch_meta, builtin):
    """计算首页运营总览的健康指标、异常源列表与待发布状态。"""
    airports_total = len(sources)
    airports_enabled = sum(1 for s in sources if s.get('enabled', True))
    failed_sources = []
    for s in sources:
        if not s.get('enabled', True):
            continue
        owner = s.get('owner') or me
        sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', '')))
        fm = fetch_meta.get(f'{owner}:{sid}') or {}
        if fm.get('ok') is False:
            failed_sources.append({
                'id': s.get('id'),
                'name': s.get('name') or sid,
                'error': fm.get('error') or '拉取失败',
                'time': fm.get('time'),
                'last_ok_time': fm.get('last_ok_time'),
                'count': fm.get('count'),
            })
    up_nodes, _ = load_upstream_nodes(BASE, me)
    up_total = len(up_nodes)
    up_enabled = sum(1 for n in up_nodes if n.get('enabled', True))
    up_disabled = up_total - up_enabled
    up_modified = sum(1 for n in up_nodes if n.get('overridden'))
    personal_total = len(nodes)
    personal_enabled = sum(1 for n in nodes if n.get('enabled', True))
    groups_count = len(load_groups(me))

    last_publish_time = None
    last_publish_trigger = ''
    last_publish_summary = ''
    logf = BASE / 'users_out' / me / 'build.log'
    if logf.is_file():
        text = logf.read_text(encoding='utf-8', errors='replace')
        pat = re.compile(r'^===== (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) 构建（用户 (.+?)）=====$', re.M)
        matches = list(pat.finditer(text))
        if matches:
            last_m = matches[-1]
            last_publish_time = last_m.group(1)
            who = last_m.group(2)
            if who.endswith(' · 手动'):
                last_publish_trigger = 'manual'
            elif who.endswith(' · 自动'):
                last_publish_trigger = 'auto'
            body = text[last_m.end():]
            m = re.search(r'merged\.yaml: 节点 (\d+)', body)
            if m:
                last_publish_summary = f"节点 {m.group(1)}"
            if '[无变化]' in body:
                last_publish_summary = '无变化'
            fails = body.count('[拉取失败]')
            if fails:
                last_publish_summary = (last_publish_summary + ' · ' if last_publish_summary else '') + f"{fails} 个源拉取失败"

    merged_path = user_merged_path(me)
    if not last_publish_time and merged_path and merged_path.is_file():
        last_publish_time = datetime.fromtimestamp(merged_path.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S')

    pending_publish = any(b.get('live') and b.get('live') != b.get('effective') for b in builtin)
    if not pending_publish:
        if merged_path and merged_path.is_file():
            merged_mtime = merged_path.stat().st_mtime
            for s in sources:
                if not s.get('enabled', True):
                    continue
                owner = s.get('owner') or me
                sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', '')))
                fm = fetch_meta.get(f'{owner}:{sid}') or {}
                sm_mtime = fm.get('snapshot_mtime')
                if sm_mtime and sm_mtime > merged_mtime + 1:
                    pending_publish = True
                    break
        elif airports_enabled > 0 or personal_enabled > 0:
            pending_publish = True

    return {
        'airports_total': airports_total,
        'airports_enabled': airports_enabled,
        'airports_failed': len(failed_sources),
        'failed_sources': failed_sources,
        'up_total': up_total,
        'up_enabled': up_enabled,
        'up_disabled': up_disabled,
        'up_modified': up_modified,
        'personal_total': personal_total,
        'personal_enabled': personal_enabled,
        'nodes_available': up_enabled + personal_enabled,
        'groups_count': groups_count,
        'last_publish_time': last_publish_time,
        'last_publish_trigger': last_publish_trigger,
        'last_publish_summary': last_publish_summary,
        'pending_publish': pending_publish,
    }


def airport_page_html(raw_sid, owner=_OWNER_DEFAULT):
    """订阅自带分组查看页：展示某订阅源快照里的节点概览、自带分组与节点明细。
    owner=None 表示不限（管理员查看任意用户的源）。"""
    if owner is _OWNER_DEFAULT:
        owner = admin_username()
    sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(raw_sid or ''))
    sources = panel_db.load_sources_list(BASE, owner)
    src = next((s for s in sources if s.get('id') == sid), None)
    name = (src.get('name') if src else None) or sid
    esc = html.escape
    snap_owner = (src.get('owner') if src else None) or owner or admin_username()

    page_css = """
:root{
  --console-accent:#2563EB;--console-accent-hover:#1D4ED8;
  --console-accent-soft:rgba(37,99,235,.10);--console-accent-border:rgba(37,99,235,.32);
  --console-surface:#FFFFFF;--console-surface-alt:#F8FAFC;
  --console-ok:#16A34A;--console-ok-soft:rgba(22,163,74,.12);
  --console-err:#DC2626;--console-err-soft:rgba(220,38,38,.12);
  --console-warn:#D97706;--console-warn-soft:rgba(217,119,6,.14);
}
html[data-bs-theme=light]{
  --bs-body-bg:#F1F5F9;--bs-body-color:#0F172A;
  --bs-secondary-bg:#E2E8F0;--bs-tertiary-bg:#F8FAFC;
  --bs-border-color:#CBD5E1;--bs-primary:#2563EB;--bs-primary-rgb:37,99,235;
}
html[data-bs-theme=dark]{
  --console-accent:#3B82F6;--console-accent-hover:#2563EB;
  --console-accent-soft:rgba(59,130,246,.14);--console-accent-border:rgba(59,130,246,.42);
  --console-surface:#111B2E;--console-surface-alt:#162033;
  --console-ok:#22C55E;--console-ok-soft:rgba(34,197,94,.16);
  --console-err:#EF4444;--console-err-soft:rgba(239,68,68,.16);
  --console-warn:#F59E0B;--console-warn-soft:rgba(245,158,11,.16);
  --bs-body-bg:#0B1120;--bs-body-color:#E2E8F0;
  --bs-secondary-bg:#162033;--bs-tertiary-bg:#111827;--bs-border-color:#243247;
  --bs-card-bg:#111B2E;--bs-modal-bg:#111B2E;--bs-table-bg:transparent;
  --bs-primary:#3B82F6;--bs-primary-rgb:59,130,246;
}
body{background:var(--bs-body-bg);color:var(--bs-body-color);font-variant-numeric:tabular-nums}
.btn-primary{--bs-btn-bg:var(--console-accent);--bs-btn-border-color:var(--console-accent);--bs-btn-hover-bg:var(--console-accent-hover);--bs-btn-hover-border-color:var(--console-accent-hover)}
.btn-outline-primary{--bs-btn-color:var(--console-accent);--bs-btn-border-color:var(--console-accent);--bs-btn-hover-bg:var(--console-accent);--bs-btn-hover-border-color:var(--console-accent)}
.ap-header{position:sticky;top:0;z-index:1030;background:rgba(241,245,249,.88);backdrop-filter:blur(12px);border-bottom:1px solid var(--bs-border-color);padding:.75rem 1.25rem}
html[data-bs-theme=dark] .ap-header{background:rgba(11,17,32,.88)}
.ap-header-inner{max-width:1440px;margin:0 auto;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem}
.ap-main{max-width:1440px;margin:0 auto;padding:1rem 1.25rem 2.5rem}
.ap-brand{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap}
.ap-crumb{font-size:.88rem;color:#64748B;display:flex;align-items:center;gap:.4rem}
html[data-bs-theme=dark] .ap-crumb{color:#94A3B8}
.circle-btn{width:36px;height:36px;border-radius:10px;border:1px solid var(--bs-border-color);background:var(--console-surface);color:var(--bs-body-color);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;font-weight:700;font-size:.88rem}
.circle-btn:hover{color:var(--console-accent);border-color:var(--console-accent-border)}
.card{border-radius:14px;border:1px solid var(--bs-border-color);background:var(--console-surface);box-shadow:0 2px 10px rgba(0,0,0,.06)}
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.75rem}
@media (max-width:991.98px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi-card{background:var(--console-surface);border:1px solid var(--bs-border-color);border-top:3px solid var(--console-accent);border-radius:12px;padding:.85rem 1rem}
.kpi-card.kpi-ok{border-top-color:var(--console-ok)}.kpi-card.kpi-err{border-top-color:var(--console-err)}.kpi-card.kpi-warn{border-top-color:var(--console-warn)}
.kpi-title{font-size:.8rem;color:#64748B;display:flex;align-items:center;justify-content:space-between}
html[data-bs-theme=dark] .kpi-title{color:#94A3B8}
.kpi-val{font-size:1.45rem;font-weight:700;margin:.25rem 0 .15rem;line-height:1.25}
.kpi-val.kpi-val-sm{font-size:1.05rem;line-height:1.45}
.kpi-sub{font-size:.78rem;color:#64748B}
html[data-bs-theme=dark] .kpi-sub{color:#94A3B8}
.badge-ok{background:var(--console-ok-soft);color:var(--console-ok);border:1px solid rgba(34,197,94,.35);font-weight:600}
.badge-err{background:var(--console-err-soft);color:var(--console-err);border:1px solid rgba(239,68,68,.4);font-weight:600}
.badge-warn{background:var(--console-warn-soft);color:var(--console-warn);border:1px solid rgba(245,158,11,.4);font-weight:600}
.badge-muted{background:rgba(148,163,184,.15);color:#94A3B8;border:1px solid rgba(148,163,184,.28);font-weight:500}
.pill-bar{display:flex;flex-wrap:wrap;gap:.35rem}
.reg-pill{border:1px solid var(--bs-border-color);background:var(--console-surface-alt);color:var(--bs-body-color);border-radius:999px;padding:.24rem .7rem;font-size:.8rem;cursor:pointer;display:inline-flex;align-items:center;gap:.35rem;transition:all .15s}
.reg-pill:hover{border-color:var(--console-accent-border);color:var(--console-accent)}
.reg-pill.active{background:var(--console-accent-soft);border-color:var(--console-accent);color:var(--console-accent);font-weight:600}
.group-card{overflow:hidden}
.group-card .card-header{background:var(--console-surface-alt);border-bottom:1px solid var(--bs-border-color)}
.grp-btn{padding:.75rem 1rem;color:var(--bs-body-color);font-weight:600}
.grp-btn:hover{background:var(--console-accent-soft)}
.grp-chev{transition:transform .2s}
button.collapsed .grp-chev{transform:rotate(-90deg)}
.node-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(235px,1fr));gap:.55rem}
.node-card{display:flex;align-items:center;justify-content:space-between;gap:.45rem;width:100%;text-align:left;padding:.5rem .7rem;border-radius:10px;border:1px solid var(--bs-border-color);background:var(--console-surface-alt);color:var(--bs-body-color);cursor:pointer;transition:border-color .15s,background .15s,transform .1s}
.node-card:hover{border-color:var(--console-accent);background:var(--console-accent-soft);transform:translateY(-1px)}
.node-main{display:flex;align-items:center;gap:.4rem;min-width:0;flex:1}
.node-reg{flex:0 0 auto;font-size:.7rem;font-weight:700;padding:.1rem .38rem;border-radius:5px;background:var(--console-accent-soft);color:var(--console-accent);border:1px solid var(--console-accent-border)}
.node-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.86rem;font-weight:500}
.node-proto{flex:0 0 auto;font-size:.7rem;font-family:var(--bs-font-monospace);padding:.1rem .4rem;border-radius:5px;background:rgba(148,163,184,.14);color:#94A3B8}
.ref-chip{display:inline-flex;align-items:center;gap:.35rem;padding:.45rem .7rem;border-radius:10px;border:1px dashed var(--bs-border-color);background:transparent;color:#94A3B8;font-size:.82rem}
.pg-chip{display:inline-block;padding:.12rem .42rem;border-radius:6px;font-size:.74rem;background:var(--console-surface-alt);border:1px solid var(--bs-border-color);white-space:nowrap}
pre.logbox{max-height:260px;overflow:auto;white-space:pre-wrap;font-size:.82rem}
"""

    head = (
        '<!DOCTYPE html><html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(str(name))} · 机场快照详情</title>'
        "<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;"
        "if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}"
        "document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>"
        '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">'
        '<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">'
        f'<style>{page_css}</style></head><body>'
        '<header class="ap-header"><div class="ap-header-inner">'
        '<div class="ap-brand">'
        f'<a class="btn btn-sm btn-outline-secondary" href="{esc(PREFIX)}/sources"><i class="bi bi-arrow-left"></i> 返回机场来源</a>'
        '<div class="ap-crumb">'
        f'<a class="text-decoration-none" href="{esc(PREFIX)}/sources">机场来源</a>'
        '<span>/</span>'
        f'<strong class="text-body">{esc(str(name))}</strong>'
        '<span>· 快照节点与自带分组</span>'
        '</div></div>'
        '<div class="d-flex align-items-center gap-2">'
        f'<a class="btn btn-sm btn-outline-primary" href="{esc(PREFIX)}/upnodes"><i class="bi bi-hdd-stack"></i> 机场节点管理</a>'
        '<button type="button" class="circle-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）"><span id="themeCycleIcon">A</span></button>'
        '</div></div></header><main class="ap-main">'
    )
    theme_js = (
        "<script>"
        "function themeEffective(m){if(m==='auto'){var h=new Date().getHours();return(h>=6&&h<18)?'light':'dark';}return m;}"
        "function applyThemeMode(){var m=localStorage.getItem('panelTheme')||'auto';"
        "document.documentElement.setAttribute('data-bs-theme',themeEffective(m));"
        "var ti=document.getElementById('themeCycleIcon');"
        "if(ti)ti.innerHTML=m==='auto'?'A':m==='light'?'<i class=\"bi bi-sun\"></i>':'<i class=\"bi bi-moon\"></i>';}"
        "function cycleTheme(){var ms=['auto','light','dark'],c=localStorage.getItem('panelTheme')||'auto';"
        "localStorage.setItem('panelTheme',ms[(ms.indexOf(c)+1)%3]);applyThemeMode();}"
        "applyThemeMode();"
        "</script>"
    )

    snap = BASE / '_subs' / f'{snap_owner}__{sid}.yaml'
    if not snap.exists():
        return (
            head
            + f'<div class="card"><div class="card-body"><h5 class="mb-2">{esc(str(name))}</h5>'
            '<div class="alert alert-warning mb-3"><i class="bi bi-exclamation-triangle"></i> 还没有这个订阅源的快照，请先在「机场来源」点击「拉取」或构建一次。</div>'
            f'<a class="btn btn-primary" href="{esc(PREFIX)}/sources"><i class="bi bi-arrow-left"></i> 返回机场来源</a>'
            '</div></div></main>' + theme_js + '</body></html>'
        )
    try:
        data = yaml.safe_load(snap.read_text(encoding='utf-8')) or {}
    except Exception as e:
        return (
            head
            + f'<div class="card"><div class="card-body"><h5 class="mb-2">{esc(str(name))}</h5>'
            f'<div class="alert alert-danger mb-3"><i class="bi bi-x-octagon"></i> 快照解析失败：{esc(str(e)[:200])}</div>'
            f'<a class="btn btn-primary" href="{esc(PREFIX)}/sources"><i class="bi bi-arrow-left"></i> 返回机场来源</a>'
            '</div></div></main>' + theme_js + '</body></html>'
        )

    proxies = [p for p in (data.get('proxies') or []) if isinstance(p, dict)]
    groups = [g for g in (data.get('proxy-groups') or []) if isinstance(g, dict)]
    by_name = {str(p.get('name')): p for p in proxies if p.get('name')}
    from datetime import timedelta
    mtime = datetime.fromtimestamp(snap.stat().st_mtime, tz=timezone(timedelta(hours=8)))
    fm = load_fetch_meta(snap_owner).get(sid) or {}

    proto_counts = {}
    reg_counts = {}
    node_groups = {}
    for p in proxies:
        pname = str(p.get('name') or '')
        ptype = str(p.get('type') or 'unknown')
        proto_counts[ptype] = proto_counts.get(ptype, 0) + 1
        reg = region_of(pname) or 'OTHER'
        reg_counts[reg] = reg_counts.get(reg, 0) + 1
        node_groups[pname] = []

    grouped = set()
    for g in groups:
        gn = str(g.get('name') or '')
        for m in (g.get('proxies') or []):
            ms = str(m)
            if ms in by_name:
                grouped.add(ms)
                node_groups.setdefault(ms, []).append(gn)

    ungrouped = [str(p.get('name')) for p in proxies if p.get('name') and str(p.get('name')) not in grouped]
    sorted_protos = sorted(proto_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    sorted_regs = sorted(reg_counts.items(), key=lambda kv: (-kv[1], kv[0]))

    # Sanitized node metadata for Node Detail Modal & Flat Table View
    _SAFE_EXTRA_KEYS = ('network', 'tls', 'sni', 'servername', 'udp', 'cipher', 'alpn', 'flow', 'client-fingerprint', 'skip-cert-verify')
    node_meta = {}
    flat_nodes = []
    for idx_n, p in enumerate(proxies):
        pname = str(p.get('name') or '')
        ptype = str(p.get('type') or '')
        preg = region_of(pname) or 'OTHER'
        srv = str(p.get('server') or '')
        prt = str(p.get('port') or '')
        summary_dict = {'name': pname, 'type': ptype, 'server': srv, 'port': p.get('port')}
        for k in _SAFE_EXTRA_KEYS:
            if k in p and p[k] is not None:
                summary_dict[k] = p[k]
        rec = {
            'idx': idx_n,
            'name': pname,
            'type': ptype,
            'region': preg,
            'server': srv,
            'port': prt,
            'groups': node_groups.get(pname, []),
            'yaml': yaml.safe_dump(summary_dict, allow_unicode=True, sort_keys=False),
        }
        node_meta[pname] = rec
        flat_nodes.append(rec)

    def member_item(m, idx):
        ms = str(m)
        if ms in by_name:
            p = by_name[ms]
            ptype = str(p.get('type') or '')
            preg = region_of(ms) or 'OTHER'
            srv = str(p.get('server') or '')
            reg_badge = f'<span class="node-reg">{esc(preg)}</span>' if preg != 'OTHER' else '<span class="node-reg">—</span>'
            return (
                f'<button type="button" class="node-card" data-kind="node" '
                f'data-name="{esc(ms)}" data-proto="{esc(ptype)}" data-region="{esc(preg)}" '
                f'data-server="{esc(srv)}" data-idx="{idx}" title="{esc(ms)}" '
                f'onclick="openNodeDetail(this.dataset.name)">'
                f'<span class="node-main">{reg_badge}<span class="node-name">{esc(ms)}</span></span>'
                f'<span class="node-proto">{esc(ptype)}</span></button>'
            )
        icon = 'bi-shield-check' if ms == 'DIRECT' else 'bi-slash-circle' if ms.startswith('REJECT') else 'bi-arrow-return-right'
        return (
            f'<span class="ref-chip" data-kind="ref" data-name="{esc(ms)}" data-proto="" data-region="" '
            f'data-server="" data-idx="{idx}" title="{esc(ms)}">'
            f'<i class="bi {icon}"></i><span class="node-name">{esc(ms)}</span></span>'
        )

    def group_card(idx, gname, gtype, members, use, expanded):
        chips = ''.join(member_item(m, i) for i, m in enumerate(members))
        if use:
            chips += (f'<div class="text-secondary small mt-2">使用 proxy-provider：'
                      f'{esc(", ".join(str(u) for u in use))}</div>')
        if not chips:
            chips = '<div class="text-secondary small">（无成员列表）</div>'
        show = ' show' if expanded else ''
        collapsed = '' if expanded else ' collapsed'
        type_badge = f'<span class="badge badge-muted me-2">{esc(str(gtype))}</span>' if gtype else ''
        return (
            f'<div class="card mb-3 group-card" data-total="{len(members)}">'
            f'<div class="card-header p-0"><button class="btn w-100 text-start d-flex justify-content-between align-items-center grp-btn{collapsed}" '
            f'type="button" data-bs-toggle="collapse" data-bs-target="#grp-{idx}" aria-expanded="{str(expanded).lower()}">'
            f'<span><i class="bi bi-chevron-down me-2 grp-chev"></i>{esc(str(gname))}</span>'
            f'<span class="d-flex align-items-center">{type_badge}'
            f'<span class="badge badge-ok grp-count">{len(members)} 个</span></span></button></div>'
            f'<div class="collapse{show}" id="grp-{idx}"><div class="card-body p-3">'
            f'<div class="node-grid chips-wrap">{chips}</div></div></div></div>'
        )

    cards = []
    gi = 0
    for g in groups:
        cards.append(group_card(gi, g.get('name', ''), g.get('type', ''),
                                g.get('proxies') or [], g.get('use') or [], gi == 0))
        gi += 1
    if ungrouped:
        cards.append(group_card(gi, '未分组节点', '', ungrouped, [], gi == 0))

    proto_top = ' · '.join(f'{esc(k)} {v}' for k, v in sorted_protos[:3]) or '—'
    reg_only = [(k, v) for k, v in sorted_regs if k != 'OTHER']
    reg_top = ' · '.join(esc(k) for k, _ in reg_only[:4]) or '—'
    fetch_ok = fm.get('ok')
    status_cls = 'kpi-err' if fetch_ok is False else 'kpi-ok'
    status_badge = (
        '<span class="badge badge-err">最近拉取失败</span>' if fetch_ok is False
        else '<span class="badge badge-ok">快照正常</span>'
    )
    proto_opts = '<option value="all">全部协议</option>' + ''.join(
        f'<option value="{esc(k)}">{esc(k)}（{v}）</option>' for k, v in sorted_protos
    )
    reg_opts = '<option value="all">全部地区</option>' + ''.join(
        f'<option value="{esc(k)}">{esc("其他/未识别" if k == "OTHER" else k)}（{v}）</option>' for k, v in sorted_regs
    )
    pill_items = [('all', f'全部 ({len(proxies)})')] + [
        (k, f'{"其他" if k == "OTHER" else k} ({v})') for k, v in sorted_regs[:12]
    ]
    pills_html = ''.join(
        f'<button type="button" class="reg-pill{" active" if k == "all" else ""}" data-reg="{esc(k)}" onclick="selectRegion(\'{esc(k)}\')">{esc(lbl)}</button>'
        for k, lbl in pill_items
    )

    kpis_html = (
        '<div class="kpi-grid mb-3">'
        '<div class="kpi-card kpi-ok">'
        '<div class="kpi-title"><span>快照节点数</span><i class="bi bi-hdd-network"></i></div>'
        f'<div class="kpi-val">{len(proxies)}</div>'
        f'<div class="kpi-sub">{proto_top}</div></div>'
        '<div class="kpi-card">'
        '<div class="kpi-title"><span>覆盖地区</span><i class="bi bi-globe2"></i></div>'
        f'<div class="kpi-val">{len(reg_only)} <span class="fs-6 fw-normal text-secondary">个地区</span></div>'
        f'<div class="kpi-sub">{reg_top}</div></div>'
        '<div class="kpi-card">'
        '<div class="kpi-title"><span>自带分组</span><i class="bi bi-diagram-3"></i></div>'
        f'<div class="kpi-val">{len(groups)}</div>'
        f'<div class="kpi-sub">{"未分组 " + str(len(ungrouped)) + " 个" if ungrouped else "全部节点均已分组"}</div></div>'
        f'<div class="kpi-card {status_cls}">'
        '<div class="kpi-title"><span>快照时间</span><i class="bi bi-clock-history"></i></div>'
        f'<div class="kpi-val kpi-val-sm">{mtime.strftime("%Y-%m-%d %H:%M")}</div>'
        f'<div class="kpi-sub d-flex align-items-center gap-2">{status_badge}<span>北京时间</span></div></div>'
        '</div>'
    )

    filter_bar = (
        '<div class="card mb-3"><div class="card-body p-3">'
        '<div class="d-flex flex-wrap gap-2 align-items-center mb-2">'
        '<div class="input-group flex-grow-1" style="min-width:220px">'
        '<span class="input-group-text"><i class="bi bi-search"></i></span>'
        '<input id="apSearch" class="form-control" placeholder="筛选：节点名称 / 协议 / 服务器 / 地区…" oninput="applyFilters()"></div>'
        f'<select id="apProto" class="form-select w-auto" onchange="applyFilters()">{proto_opts}</select>'
        f'<select id="apRegion" class="form-select w-auto" onchange="selectRegion(this.value)">{reg_opts}</select>'
        '<select id="apSort" class="form-select w-auto" onchange="sortAll(this.value)" title="节点排序">'
        '<option value="orig">原始顺序</option><option value="name-asc">名称 A→Z</option>'
        '<option value="name-desc">名称 Z→A</option><option value="len-asc">长度短→长</option>'
        '<option value="len-desc">长度长→短</option></select>'
        '<div class="btn-group" role="group">'
        '<button type="button" class="btn btn-primary" id="btnViewGroups" onclick="setView(\'groups\')"><i class="bi bi-diagram-3"></i> 按自带分组</button>'
        '<button type="button" class="btn btn-outline-secondary" id="btnViewTable" onclick="setView(\'table\')"><i class="bi bi-table"></i> 节点明细表</button>'
        '</div>'
        '<div id="grpCollapseBtns" class="d-flex gap-2">'
        '<button type="button" class="btn btn-outline-secondary text-nowrap" onclick="setAll(true)">全部展开</button>'
        '<button type="button" class="btn btn-outline-secondary text-nowrap" onclick="setAll(false)">全部收起</button>'
        '</div></div>'
        f'<div class="d-flex flex-wrap justify-content-between align-items-center gap-2">'
        f'<div class="pill-bar" id="regPills">{pills_html}</div>'
        f'<div class="small text-secondary" id="filterStats">显示 {len(proxies)} / {len(proxies)} 个节点</div>'
        '</div></div></div>'
    )

    modal_and_toast = (
        '<div class="modal fade" id="nodeModal" tabindex="-1" aria-hidden="true">'
        '<div class="modal-dialog"><div class="modal-content">'
        '<div class="modal-header"><h5 class="modal-title" id="nmTitle">节点详情</h5>'
        '<button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>'
        '<div class="modal-body" id="nmBody"></div>'
        '<div class="modal-footer">'
        '<button type="button" class="btn btn-outline-secondary" onclick="copyCurrentNode()"><i class="bi bi-clipboard"></i> 复制节点名称</button>'
        '<button type="button" class="btn btn-primary" data-bs-dismiss="modal">关闭</button>'
        '</div></div></div></div>'
        '<div class="toast-container position-fixed bottom-0 end-0 p-3">'
        '<div id="apToast" class="toast align-items-center text-bg-success border-0" role="alert" aria-live="assertive" aria-atomic="true">'
        '<div class="d-flex"><div class="toast-body" id="apToastBody"></div>'
        '<button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>'
        '</div></div></div>'
    )

    table_view = (
        '<div id="tableView" class="card mb-3" style="display:none"><div class="card-body p-0">'
        '<div class="table-responsive"><table class="table table-hover align-middle mb-0">'
        '<thead><tr><th style="width:52px">#</th><th>节点名称</th><th>协议</th><th>地区</th><th>服务器:端口</th><th>自带分组</th><th>操作</th></tr></thead>'
        '<tbody id="apTableBody"></tbody></table></div></div></div>'
    )

    page_js = (
        "<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js\" integrity=\"sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz\" crossorigin=\"anonymous\"></script>"
        + theme_js
        + "<script>"
        + f"const NODE_META = {js_json(node_meta)};\n"
        + f"const FLAT_NODES = {js_json(flat_nodes)};\n"
        + r"""
let currentView = 'groups';
let currentSort = 'orig';
let _curNodeName = '';
let _nodeModal = null;

function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function showToast(msg){
  const el = document.getElementById('apToast');
  document.getElementById('apToastBody').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(el, {delay:2000}).show();
}
function copyText(txt){
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(()=>showToast('已复制：' + txt)).catch(()=>{});
  }
}
function copyCurrentNode(){ if(_curNodeName) copyText(_curNodeName); }
function openNodeDetail(name){
  const n = NODE_META[name];
  if(!n) return;
  _curNodeName = n.name;
  document.getElementById('nmTitle').textContent = n.name;
  const grps = (n.groups && n.groups.length)
    ? n.groups.map(g=>`<span class="pg-chip me-1 mb-1">${esc(g)}</span>`).join('')
    : '<span class="text-secondary small">未加入任何自带分组</span>';
  document.getElementById('nmBody').innerHTML = `
    <div class="row g-2 small mb-3">
      <div class="col-4 text-secondary">协议</div><div class="col-8"><code>${esc(n.type)}</code></div>
      <div class="col-4 text-secondary">地区</div><div class="col-8"><strong>${esc(n.region === 'OTHER' ? '其他/未识别' : n.region)}</strong></div>
      <div class="col-4 text-secondary">服务器</div><div class="col-8"><code>${esc(n.server)}:${esc(n.port)}</code></div>
      <div class="col-4 text-secondary">自带分组</div><div class="col-8">${grps}</div>
    </div>
    <div class="small text-secondary mb-1">配置摘要（已脱敏）</div>
    <pre class="logbox border rounded p-2 mb-0">${esc(n.yaml)}</pre>`;
  if(!_nodeModal) _nodeModal = new bootstrap.Modal(document.getElementById('nodeModal'));
  _nodeModal.show();
}
function setAll(open){
  document.querySelectorAll('.group-card .collapse').forEach(el=>{
    bootstrap.Collapse.getOrCreateInstance(el, {toggle:false})[open ? 'show' : 'hide']();
  });
}
function setView(v){
  currentView = v;
  document.getElementById('groupsView').style.display = v === 'groups' ? '' : 'none';
  document.getElementById('tableView').style.display = v === 'table' ? '' : 'none';
  document.getElementById('grpCollapseBtns').style.display = v === 'groups' ? 'flex' : 'none';
  const bg = document.getElementById('btnViewGroups'), bt = document.getElementById('btnViewTable');
  bg.className = 'btn ' + (v === 'groups' ? 'btn-primary' : 'btn-outline-secondary');
  bt.className = 'btn ' + (v === 'table' ? 'btn-primary' : 'btn-outline-secondary');
  if(v === 'table') renderTable();
}
function selectRegion(code){
  const sel = document.getElementById('apRegion');
  if(sel) sel.value = code;
  document.querySelectorAll('#regPills .reg-pill').forEach(btn=>{
    btn.classList.toggle('active', btn.dataset.reg === code);
  });
  applyFilters();
}
function nodeMatches(name, proto, reg, server, q, pf, rf){
  if(pf !== 'all' && proto !== pf) return false;
  if(rf !== 'all' && reg !== rf) return false;
  if(!q) return true;
  return (name + ' ' + proto + ' ' + reg + ' ' + server).toLowerCase().includes(q);
}
function applyFilters(){
  const q = (document.getElementById('apSearch').value || '').trim().toLowerCase();
  const pf = document.getElementById('apProto').value;
  const rf = document.getElementById('apRegion').value;
  const filtering = !!(q || pf !== 'all' || rf !== 'all');
  const seenNodes = new Set();
  document.querySelectorAll('.group-card').forEach(c=>{
    let shown = 0;
    const total = +(c.dataset.total || 0);
    c.querySelectorAll('[data-kind]').forEach(el=>{
      const kind = el.dataset.kind;
      const name = el.dataset.name || '';
      const proto = el.dataset.proto || '';
      const reg = el.dataset.region || '';
      const srv = el.dataset.server || '';
      let ok = false;
      if(kind === 'node'){
        ok = nodeMatches(name, proto, reg, srv, q, pf, rf);
        if(ok) seenNodes.add(name);
      } else {
        ok = (pf === 'all' && rf === 'all') && (!q || name.toLowerCase().includes(q));
      }
      el.style.display = ok ? '' : 'none';
      if(ok) shown++;
    });
    c.style.display = (!filtering || shown > 0) ? '' : 'none';
    const badge = c.querySelector('.grp-count');
    if(badge) badge.textContent = filtering ? `${shown} / ${total} 个` : `${total} 个`;
    if(filtering && shown > 0){
      const col = c.querySelector('.collapse');
      if(col) bootstrap.Collapse.getOrCreateInstance(col, {toggle:false}).show();
    }
  });
  const matchedFlat = FLAT_NODES.filter(n=>nodeMatches(n.name, n.type, n.region, n.server, q, pf, rf));
  const statsEl = document.getElementById('filterStats');
  if(statsEl) statsEl.textContent = `显示 ${matchedFlat.length} / ${FLAT_NODES.length} 个节点`;
  if(currentView === 'table') renderTable(matchedFlat);
}
function cmpNodes(a, b, mode){
  if(mode === 'name-asc') return a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'name-desc') return b.name.localeCompare(a.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'len-asc') return a.name.length - b.name.length || a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'len-desc') return b.name.length - a.name.length || a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  return a.idx - b.idx;
}
function sortAll(mode){
  currentSort = mode;
  document.querySelectorAll('.chips-wrap').forEach(w=>{
    const items = [...w.querySelectorAll('[data-kind]')];
    items.sort((a, b)=>cmpNodes(
      {name: a.dataset.name||'', idx: +(a.dataset.idx||0)},
      {name: b.dataset.name||'', idx: +(b.dataset.idx||0)},
      mode
    ));
    items.forEach(el=>w.appendChild(el));
  });
  if(currentView === 'table') renderTable();
}
function renderTable(filtered){
  const q = (document.getElementById('apSearch').value || '').trim().toLowerCase();
  const pf = document.getElementById('apProto').value;
  const rf = document.getElementById('apRegion').value;
  const rows = (filtered || FLAT_NODES.filter(n=>nodeMatches(n.name, n.type, n.region, n.server, q, pf, rf)))
    .slice().sort((a, b)=>cmpNodes(a, b, currentSort));
  const tb = document.getElementById('apTableBody');
  if(!tb) return;
  if(!rows.length){
    tb.innerHTML = '<tr><td colspan="7" class="text-center text-secondary py-4">没有匹配的节点</td></tr>';
    return;
  }
  tb.innerHTML = rows.map((n, i)=>{
    const gs = n.groups || [];
    const grpHtml = gs.length
      ? gs.slice(0, 2).map(g=>`<span class="pg-chip me-1">${esc(g)}</span>`).join('') + (gs.length > 2 ? `<span class="badge badge-muted">+${gs.length - 2}</span>` : '')
      : '<span class="text-secondary">—</span>';
    const regDisp = n.region === 'OTHER' ? '—' : esc(n.region);
    return `<tr>
      <td class="text-secondary">${i + 1}</td>
      <td><button type="button" class="btn btn-link p-0 text-start text-decoration-none fw-semibold" data-name="${esc(n.name)}" onclick="openNodeDetail(this.dataset.name)">${esc(n.name)}</button></td>
      <td><code>${esc(n.type)}</code></td>
      <td><span class="node-reg">${regDisp}</span></td>
      <td class="small font-monospace text-secondary">${esc(n.server)}:${esc(n.port)}</td>
      <td>${grpHtml}</td>
      <td style="white-space:nowrap">
        <button type="button" class="btn btn-sm btn-outline-primary" data-name="${esc(n.name)}" onclick="openNodeDetail(this.dataset.name)">详情</button>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-name="${esc(n.name)}" onclick="copyText(this.dataset.name)"><i class="bi bi-clipboard"></i></button>
      </td>
    </tr>`;
  }).join('');
}
</script>"""
    )

    anon_js = ""
    if is_anon_user(owner):
        anon_js = (
            "<script>(function(){"
            f"const P={js_json(PREFIX)};"
            f"const END_URL=P+{js_json('/anon' if sso_enabled() else '/')};"
            "const PID=(window.crypto&&crypto.randomUUID)?crypto.randomUUID():(Date.now()+'-'+Math.random().toString(36).slice(2));"
            "let _left=false;"
            "async function hb(){try{const r=await fetch(P+'/api/anon/heartbeat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({page_id:PID}),keepalive:true});if(r.status===401)location.href=END_URL;}catch(e){}}"
            "function lv(){if(_left)return;_left=true;try{if(navigator.sendBeacon){navigator.sendBeacon(P+'/api/anon/leave',new Blob([JSON.stringify({page_id:PID})],{type:'text/plain'}));}else{fetch(P+'/api/anon/leave',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({page_id:PID}),keepalive:true});}}catch(e){}}"
            "hb();setInterval(hb,15000);"
            "document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')hb();});"
            "window.addEventListener('pageshow',e=>{_left=false;if(e.persisted)hb();});"
            "window.addEventListener('pagehide',lv);"
            "window.addEventListener('beforeunload',lv);"
            "})();</script>"
        )

    return (
        head
        + kpis_html
        + filter_bar
        + '<div id="groupsView">' + ''.join(cards) + '</div>'
        + table_view
        + modal_and_toast
        + '</main>'
        + page_js
        + anon_js
        + '</body></html>'
    )


def parse_session(token: str):
    """校验会话并返回信息字典；无效返回 None。格式 idle_exp|abs_exp|username|session_ver|remember。"""
    if not token or '.' not in token:
        return None
    payload, sig = token.rsplit('.', 1)
    expected = hmac.new(CFG['session_secret'].encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    parts = payload.split('|')
    if len(parts) != 5:
        return None
    idle_exp_s, abs_exp_s, username, ver, rem_s = parts
    now = int(time.time())
    if not idle_exp_s.isdigit() or not abs_exp_s.isdigit():
        return None
    idle_exp = int(idle_exp_s)
    abs_exp = int(abs_exp_s)
    if idle_exp < now or abs_exp < now:
        return None
    if not ver.isdigit() or int(ver) != panel_db.get_session_ver(BASE, username):
        return None
    if rem_s not in ('0', '1'):
        return None
    if panel_db.get_user_hash(BASE, username) is None:
        return None  # 账号已删除：旧会话立即失效
    if panel_db.is_disabled(BASE, username):
        return None
    return {'username': username, 'idle_exp': idle_exp, 'abs_exp': abs_exp, 'remember': rem_s == '1'}


def session_user(token: str):
    info = parse_session(token)
    return info['username'] if info else None


def verify_session(token: str) -> bool:
    return session_user(token) is not None


LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>多订阅分组分流系统登录</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-card .input-group-text{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-right:none;color:#EC407A;border-radius:12px 0 0 12px}
html[data-bs-theme=light] .auth-card .input-group-text{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);color:inherit;border-radius:12px;padding:.62rem .8rem}
.auth-card .input-group .form-control{border-left:none;border-radius:0 12px 12px 0}
html[data-bs-theme=light] .auth-card .form-control{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control::placeholder{color:inherit;opacity:.5}
.auth-card .form-control:focus{background:rgba(255,255,255,.12);border-color:#EC407A;box-shadow:0 0 0 .2rem rgba(236,64,122,.25);color:inherit}
html[data-bs-theme=light] .auth-card .form-control:focus{background:rgba(255,255,255,.8)}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.12em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
.cap-img{height:44px;border-radius:12px;border:1px solid rgba(255,255,255,.25);cursor:pointer;background:#f4f6fa}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5">
<div class="text-center">
<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:50%" onerror="this.outerHTML='<i class=\'bi bi-globe2\'></i>'"></div>
<div class="auth-title">多订阅分组分流系统</div>
<div class="auth-sub">订阅融合与分流规则管理</div>
</div>
<form method="POST" action="__PREFIX__/login">
__ERR__
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-person"></i></span><input type="text" class="form-control" name="username" placeholder="用户名或邮箱" autocomplete="username" autofocus></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-lock"></i></span><input type="password" class="form-control" name="password" placeholder="请输入密码" autocomplete="current-password" required></div>
<div class="d-flex gap-2 mb-3">
<div class="input-group flex-grow-1"><span class="input-group-text"><i class="bi bi-shield-check"></i></span><input type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required></div>
<img class="cap-img" src="__PREFIX__/captcha" alt="验证码" title="点击刷新验证码" onclick="this.src='__PREFIX__/captcha?t='+Date.now()">
</div>
<div class="form-check mb-3"><input class="form-check-input" type="checkbox" name="remember" value="1" id="rememberMe"><label class="form-check-label small" for="rememberMe">记住登录 7 天</label></div>
<button type="submit" class="btn auth-btn w-100">登录</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/register">注册账号</a><span class="mx-2 opacity-50">·</span><a class="auth-link" href="__PREFIX__/forgot">忘记密码</a><span class="mx-2 opacity-50">·</span><a class="auth-link" href="__PREFIX__/resend-verify">重发验证邮件</a><span class="mx-2 opacity-50">·</span><a class="auth-link" href="__PREFIX__/guide">使用说明</a></div><div class="text-center mt-2"><a class="auth-link fs-4" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram"></i></a><span class="mx-3"></span><a class="auth-link fs-4" href="https://x.com/capybalago" target="_blank" title="X" aria-label="X"><i class="bi bi-twitter-x"></i></a><span class="mx-3"></span><a class="auth-link fs-4" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" title="GitHub" aria-label="GitHub"><i class="bi bi-github"></i></a></div>
</form>
__ANON_BTN__
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'多订阅分组分流系统登录':'Multi-Subscription Group Routing System Login','多订阅分组分流系统':'Multi-Subscription Group Routing System','订阅融合与分流规则管理':'Subscription Merging & Routing Rules','用户名':'Username','用户名或邮箱':'Username or Email',
'请输入密码':'Enter password','登录':'Log In','记住登录 7 天':'Remember me for 7 days','注册账号':'Create Account','用户名或密码错误':'Wrong username or password',
'验证码':'Captcha','验证码不正确':'Incorrect captcha','点击刷新验证码':'Click to refresh captcha','使用说明':'User Guide','忘记密码':'Forgot Password','重发验证邮件':'Resend Verification Email','邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or','重新发送验证邮件':'resend the verification email','邮箱（找回密码用）':'Email (for password recovery)','邮箱格式不正确':'Invalid email address','邮箱已被使用':'Email already in use','密码已重置，请登录':'Password reset. Please log in.','注册成功，验证邮件已发送，请查收并点击链接完成验证':'Registered. A verification email has been sent — click the link to verify.',
'尝试次数过多，请 15 分钟后再试':'Too many attempts. Try again in 15 minutes.','用户名（3-32 位字母/数字/._-）':'Username (3-32 letters/digits/._-)',
'密码（至少 8 位）':'Password (min 8 chars)','再次输入密码':'Confirm Password','注册码':'Reg Code','注册':'Register',
'返回登录':'Back to Login','注册未开放，请联系管理员':'Registration is closed. Contact the admin.','注册成功，请登录':'Registered. Please log in.',
'注册未开放':'Registration closed','用户名需为 3-32 位字母、数字或 ._-，且不能为 admin':'Username must be 3-32 letters/digits/._- and cannot be admin',
'用户名已存在':'Username already exists','密码至少 8 位':'Password must be at least 8 characters','两次输入的密码不一致':'Passwords do not match',
'注册码不正确':'Incorrect reg code','注册码需为 4-64 位字母、数字或 -_':'Reg code must be 4-64 letters/digits/-_',
'注册码已用完':'Reg code exhausted','注册码已禁用':'Reg code disabled',
'匿名访问（关闭网页即结束服务）':'Anonymous Access (Ends When Closed)'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  document.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
})();
window.addEventListener('pageshow',function(e){if(e.persisted)location.reload();});
</script>
</body></html>"""


def login_anon_btn_html():
    if not anon_enabled():
        return ''
    return ('<form method="POST" action="__PREFIX__/anon/start" class="mt-3">'
            '<button type="submit" class="btn btn-outline-light w-100" style="border-radius:12px;padding:.55rem;font-weight:600">'
            '<i class="bi bi-incognito"></i> 匿名访问（关闭网页即结束服务）</button></form>')


def render_login_html(err_html=''):
    return (LOGIN_HTML.replace('__ANON_BTN__', login_anon_btn_html())
            .replace('__PREFIX__', PREFIX)
            .replace('__ERR__', err_html))


ANON_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>匿名访问模式 · 多订阅分组分流系统</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.08em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5">
<div class="text-center">
<div class="auth-logo"><i class="bi bi-incognito"></i></div>
<div class="auth-title">匿名访问模式</div>
<div class="auth-sub">无需注册 · 完整功能 · 关闭网页即结束服务</div>
</div>
__ERR__
__FORM__
<div class="text-center mt-3"><a class="auth-link" href="__LOGIN_URL__">账号登录</a><span class="mx-2 opacity-50">·</span><a class="auth-link" href="__PREFIX__/guide">使用说明</a></div>
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'匿名访问模式 · 多订阅分组分流系统':'Anonymous Mode · Multi-Subscription Group Routing System',
'匿名访问模式':'Anonymous Mode','无需注册 · 完整功能 · 关闭网页即结束服务':'No Sign-Up · Full Features · Ends When Closed',
'进入匿名模式':'Enter Anonymous Mode','账号登录':'Account Login','使用说明':'User Guide',
'匿名模式提供与登录用户一致的完整功能（订阅源、节点、策略组、分流规则与订阅构建），关闭全部面板网页后将自动销毁本次服务与数据。':'Anonymous mode provides the exact same features as a logged-in account (sources, nodes, policy groups, routing rules, and builds). Closing all panel tabs automatically terminates the service and deletes all data.',
'当前管理员已关闭匿名访问模式，请使用账号登录。':'Anonymous access is currently disabled by the admin. Please log in with an account.'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
})();
</script>
</body></html>"""


def render_anon_html(err_html=''):
    if anon_enabled():
        form = (
            '<div class="small opacity-75 mb-3">匿名模式提供与登录用户一致的完整功能（订阅源、节点、策略组、分流规则与订阅构建），关闭全部面板网页后将自动销毁本次服务与数据。</div>'
            '<form method="POST" action="__PREFIX__/anon/start">'
            '<button type="submit" class="btn auth-btn w-100"><i class="bi bi-incognito"></i> 进入匿名模式</button>'
            '</form>'
        )
    else:
        form = '<div class="alert alert-warning py-2 mb-0">当前管理员已关闭匿名访问模式，请使用账号登录。</div>'
    login_url = f'{AUTH_PUBLIC_URL}/#/login' if sso_enabled() else (PREFIX + '/')
    return (ANON_HTML.replace('__FORM__', form)
            .replace('__LOGIN_URL__', html.escape(login_url, quote=True))
            .replace('__PREFIX__', PREFIX)
            .replace('__ERR__', err_html))


REGISTER_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>注册账号</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-card .input-group-text{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-right:none;color:#EC407A;border-radius:12px 0 0 12px}
html[data-bs-theme=light] .auth-card .input-group-text{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);color:inherit;border-radius:12px;padding:.62rem .8rem}
.auth-card .input-group .form-control{border-left:none;border-radius:0 12px 12px 0}
html[data-bs-theme=light] .auth-card .form-control{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control::placeholder{color:inherit;opacity:.5}
.auth-card .form-control:focus{background:rgba(255,255,255,.12);border-color:#EC407A;box-shadow:0 0 0 .2rem rgba(236,64,122,.25);color:inherit}
html[data-bs-theme=light] .auth-card .form-control:focus{background:rgba(255,255,255,.8)}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.12em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
.cap-img{height:44px;border-radius:12px;border:1px solid rgba(255,255,255,.25);cursor:pointer;background:#f4f6fa}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5">
<div class="text-center">
<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:50%" onerror="this.outerHTML='<i class=\'bi bi-person-plus\'></i>'"></div>
<div class="auth-title">注册账号</div>
<div class="auth-sub">订阅融合与分流规则管理</div>
</div>
__ERR__
__FORM__
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'多订阅分组分流系统登录':'Multi-Subscription Group Routing System Login','多订阅分组分流系统':'Multi-Subscription Group Routing System','订阅融合与分流规则管理':'Subscription Merging & Routing Rules','用户名':'Username','用户名或邮箱':'Username or Email',
'请输入密码':'Enter password','登录':'Log In','注册账号':'Create Account','用户名或密码错误':'Wrong username or password',
'验证码':'Captcha','验证码不正确':'Incorrect captcha','点击刷新验证码':'Click to refresh captcha','使用说明':'User Guide','忘记密码':'Forgot Password','重发验证邮件':'Resend Verification Email','邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or','重新发送验证邮件':'resend the verification email','邮箱（找回密码用）':'Email (for password recovery)','邮箱格式不正确':'Invalid email address','邮箱已被使用':'Email already in use','密码已重置，请登录':'Password reset. Please log in.','注册成功，验证邮件已发送，请查收并点击链接完成验证':'Registered. A verification email has been sent — click the link to verify.',
'尝试次数过多，请 15 分钟后再试':'Too many attempts. Try again in 15 minutes.','用户名（3-32 位字母/数字/._-）':'Username (3-32 letters/digits/._-)',
'密码（至少 8 位）':'Password (min 8 chars)','再次输入密码':'Confirm Password','注册码':'Reg Code','注册':'Register',
'返回登录':'Back to Login','注册未开放，请联系管理员':'Registration is closed. Contact the admin.','注册成功，请登录':'Registered. Please log in.',
'注册未开放':'Registration closed','用户名需为 3-32 位字母、数字或 ._-，且不能为 admin':'Username must be 3-32 letters/digits/._- and cannot be admin',
'用户名已存在':'Username already exists','密码至少 8 位':'Password must be at least 8 characters','两次输入的密码不一致':'Passwords do not match',
'注册码不正确':'Incorrect reg code','注册码需为 4-64 位字母、数字或 -_':'Reg code must be 4-64 letters/digits/-_',
'注册码已用完':'Reg code exhausted','注册码已禁用':'Reg code disabled',
'匿名访问模式':'Anonymous Mode','匿名访客':'Anonymous Guest','结束服务':'End Service','结束匿名服务':'End Anonymous Service',
'后台日志':'Backend Logs','当前在线匿名会话':'Active Anonymous Sessions','匿名访问模式设置':'Anonymous Mode Settings',
'启用匿名访问模式':'Enable Anonymous Mode','单 IP 并发上限':'Max Concurrent per IP','全站并发上限':'Global Concurrent Limit',
'全部日志':'All Logs','仅匿名访问':'Anonymous Only','账号与管理':'Accounts & Admin','查询':'Search',
'会话标识':'Session ID','客户端 IP':'Client IP','页面数':'Open Tabs','操作次数':'Actions','空闲秒数':'Idle (s)',
'操作者':'Actor','动作':'Action','详情':'Detail','强制结束':'Terminate','暂无在线匿名会话':'No active anonymous sessions',
'暂无后台日志':'No backend logs yet','开始匿名会话':'Started Anonymous Session','结束匿名会话':'Ended Anonymous Session',
'所有操作功能与登录用户一致；关闭全部面板网页后将自动结束服务并清除本次数据与订阅链接。':'Full feature parity with logged-in users. Closing all panel tabs ends the service and deletes all data and subscription links.',
'批量添加订阅':'Batch Add Subscriptions','批量添加':'Batch Add',
'支持逗号、分号、冒号、空格或换行分隔多个链接，自动识别并默认加入全部策略组':'Separate links with commas, semicolons, colons, spaces, or newlines; auto-detected and added to all policy groups by default',
'一次粘贴多个机场订阅链接，支持逗号、分号、冒号、空格或换行分隔（可选「名称: 链接」格式）':'Paste multiple subscription URLs separated by commas, semicolons, colons, spaces, or newlines (optional "Name: URL" per line)',
'已识别 0 个链接':'0 links detected','请先粘贴至少一个机场订阅链接':'Please paste at least one subscription URL','批量添加失败':'Batch add failed'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  document.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
})();
</script>
</body></html>"""


REGISTER_FORM = """<form method="POST" action="__PREFIX__/register">
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-person"></i></span><input type="text" class="form-control" name="username" placeholder="用户名（3-32 位字母/数字/._-）" autocomplete="username" required autofocus></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-lock"></i></span><input type="password" class="form-control" name="password" placeholder="密码（至少 8 位）" autocomplete="new-password" required></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-lock-fill"></i></span><input type="password" class="form-control" name="password2" placeholder="再次输入密码" autocomplete="new-password" required></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-envelope"></i></span><input type="email" class="form-control" name="email" placeholder="邮箱（找回密码用）" autocomplete="email" required></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-key"></i></span><input type="text" class="form-control" name="reg_code" placeholder="注册码（向管理员索取）" autocomplete="off" autocapitalize="none" spellcheck="false" required></div>
<div class="d-flex gap-2 mb-3">
<div class="input-group flex-grow-1"><span class="input-group-text"><i class="bi bi-shield-check"></i></span><input type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required></div>
<img class="cap-img" src="__PREFIX__/captcha" alt="验证码" title="点击刷新验证码" onclick="this.src='__PREFIX__/captcha?t='+Date.now()">
</div>
<button type="submit" class="btn auth-btn w-100">注册</button>
</form>"""


def register_form_html():
    """注册页主体：只有存在可用注册码时才给出表单，否则提示未开放注册。

    注意：调用方必须先替换 __FORM__ 再替换 __PREFIX__，否则表单里的
    __PREFIX__（action / 验证码图片地址）会原样残留。
    """
    if panel_db.any_reg_code_open(BASE):
        return REGISTER_FORM
    return ('<div class="alert alert-warning py-2">当前未开放注册：'
            '需要管理员提供有效注册码才能注册。</div>'
            '<a class="auth-link d-block text-center" href="__PREFIX__/">返回登录</a>')


FORGOT_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>忘记密码</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-card .input-group-text{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-right:none;color:#EC407A;border-radius:12px 0 0 12px}
html[data-bs-theme=light] .auth-card .input-group-text{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);color:inherit;border-radius:12px;padding:.62rem .8rem}
.auth-card .input-group .form-control{border-left:none;border-radius:0 12px 12px 0}
html[data-bs-theme=light] .auth-card .form-control{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control::placeholder{color:inherit;opacity:.5}
.auth-card .form-control:focus{background:rgba(255,255,255,.12);border-color:#EC407A;box-shadow:0 0 0 .2rem rgba(236,64,122,.25);color:inherit}
html[data-bs-theme=light] .auth-card .form-control:focus{background:rgba(255,255,255,.8)}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.12em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
.cap-img{height:44px;border-radius:12px;border:1px solid rgba(255,255,255,.25);cursor:pointer;background:#f4f6fa}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5">
<div class="text-center">
<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:50%" onerror="this.outerHTML='<i class=\'bi bi-envelope\'></i>'"></div>
<div class="auth-title">忘记密码</div>
<div class="auth-sub">订阅融合与分流规则管理</div>
</div>
<form method="POST" action="__PREFIX__/forgot">
__ERR__
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-person"></i></span><input type="text" class="form-control" name="account" placeholder="用户名或邮箱" autocomplete="username" autofocus required></div>
<div class="d-flex gap-2 mb-3">
<div class="input-group flex-grow-1"><span class="input-group-text"><i class="bi bi-shield-check"></i></span><input type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required></div>
<img class="cap-img" src="__PREFIX__/captcha" alt="验证码" title="点击刷新验证码" onclick="this.src='__PREFIX__/captcha?t='+Date.now()">
</div>
<button type="submit" class="btn auth-btn w-100">发送重置链接</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</form>
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'忘记密码':'Forgot Password','重发验证邮件':'Resend Verification Email','邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or','重新发送验证邮件':'resend the verification email','重置密码':'Reset Password','多订阅分组分流系统':'Multi-Subscription Group Routing System','订阅融合与分流规则管理':'Subscription Merging & Routing Rules',
'用户名或邮箱':'Username or Email','验证码':'Captcha','验证码不正确':'Incorrect captcha','发送重置链接':'Send Reset Link','点击刷新验证码':'Click to refresh captcha',
'如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）':'If the account exists and has a verified email, a reset link has been sent (valid 30 minutes).',
'重发验证邮件':'Resend Verification Email','发送验证邮件':'Send Verification Email','如果该账号存在且邮箱未验证，验证邮件已发送，请查收':'If the account exists and its email is unverified, a verification email has been sent.',
'请求太频繁，请稍后再试':'Too many requests. Please try again later.',
'新密码（至少 8 位）':'New Password (min 8 chars)','再次输入新密码':'Confirm New Password','确认重置':'Reset Password',
'两次输入的新密码不一致':'Passwords do not match','新密码至少 8 位':'New password must be at least 8 characters',
'密码已重置，请登录':'Password reset. Please log in.','链接无效或已过期，请重新申请':'Invalid or expired link. Please request a new one.',
'邮箱验证成功，现在可以用邮箱找回密码了':'Email verified. You can now recover your password by email.',
'验证链接无效或已过期，请登录后重新绑定邮箱':'Invalid or expired verification link. Log in and bind your email again.',
'提示':'Notice','返回登录':'Back to Login','返回首页':'Home'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  document.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
})();
</script>
</body></html>"""


RESET_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>重置密码</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-card .input-group-text{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-right:none;color:#EC407A;border-radius:12px 0 0 12px}
html[data-bs-theme=light] .auth-card .input-group-text{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);color:inherit;border-radius:12px;padding:.62rem .8rem}
.auth-card .input-group .form-control{border-left:none;border-radius:0 12px 12px 0}
html[data-bs-theme=light] .auth-card .form-control{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control::placeholder{color:inherit;opacity:.5}
.auth-card .form-control:focus{background:rgba(255,255,255,.12);border-color:#EC407A;box-shadow:0 0 0 .2rem rgba(236,64,122,.25);color:inherit}
html[data-bs-theme=light] .auth-card .form-control:focus{background:rgba(255,255,255,.8)}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.12em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
.cap-img{height:44px;border-radius:12px;border:1px solid rgba(255,255,255,.25);cursor:pointer;background:#f4f6fa}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5">
<div class="text-center">
<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:50%" onerror="this.outerHTML='<i class=\'bi bi-key\'></i>'"></div>
<div class="auth-title">重置密码</div>
<div class="auth-sub">订阅融合与分流规则管理</div>
</div>
<form method="POST" action="__PREFIX__/reset">
__ERR__
<input type="hidden" name="token" value="__TOKEN__">
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-lock"></i></span><input type="password" class="form-control" name="password" placeholder="新密码（至少 8 位）" autocomplete="new-password" required autofocus></div>
<div class="input-group mb-3"><span class="input-group-text"><i class="bi bi-lock-fill"></i></span><input type="password" class="form-control" name="password2" placeholder="再次输入新密码" autocomplete="new-password" required></div>
<button type="submit" class="btn auth-btn w-100">确认重置</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</form>
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'忘记密码':'Forgot Password','重发验证邮件':'Resend Verification Email','邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or','重新发送验证邮件':'resend the verification email','重置密码':'Reset Password','多订阅分组分流系统':'Multi-Subscription Group Routing System','订阅融合与分流规则管理':'Subscription Merging & Routing Rules',
'用户名或邮箱':'Username or Email','验证码':'Captcha','验证码不正确':'Incorrect captcha','发送重置链接':'Send Reset Link','点击刷新验证码':'Click to refresh captcha',
'如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）':'If the account exists and has a verified email, a reset link has been sent (valid 30 minutes).',
'重发验证邮件':'Resend Verification Email','发送验证邮件':'Send Verification Email','如果该账号存在且邮箱未验证，验证邮件已发送，请查收':'If the account exists and its email is unverified, a verification email has been sent.',
'请求太频繁，请稍后再试':'Too many requests. Please try again later.',
'新密码（至少 8 位）':'New Password (min 8 chars)','再次输入新密码':'Confirm New Password','确认重置':'Reset Password',
'两次输入的新密码不一致':'Passwords do not match','新密码至少 8 位':'New password must be at least 8 characters',
'密码已重置，请登录':'Password reset. Please log in.','链接无效或已过期，请重新申请':'Invalid or expired link. Please request a new one.',
'邮箱验证成功，现在可以用邮箱找回密码了':'Email verified. You can now recover your password by email.',
'验证链接无效或已过期，请登录后重新绑定邮箱':'Invalid or expired verification link. Log in and bind your email again.',
'提示':'Notice','返回登录':'Back to Login','返回首页':'Home'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  document.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
})();
</script>
</body></html>"""


RESEND_HTML = FORGOT_HTML.replace('忘记密码', '重发验证邮件').replace('发送重置链接', '发送验证邮件').replace('action="__PREFIX__/forgot"', 'action="__PREFIX__/resend-verify"').replace('bi-envelope', 'bi-envelope-check')


MSG_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>提示</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.bg-overlay{position:fixed;inset:0;z-index:-1;background:linear-gradient(160deg,rgba(8,12,24,.62) 0%,rgba(8,12,24,.38) 55%,rgba(30,24,8,.5) 100%)}
.auth-card{width:min(94vw,460px);border-radius:22px;border:1px solid rgba(255,255,255,.22);background:rgba(16,20,32,.55);backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);box-shadow:0 24px 60px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12);color:#eef1f6}
html[data-bs-theme=light] .auth-card{background:rgba(255,255,255,.68);border-color:rgba(255,255,255,.65);color:#1c2433;box-shadow:0 24px 60px rgba(20,30,60,.28),inset 0 1px 0 rgba(255,255,255,.7)}
.auth-logo{width:58px;height:58px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.7rem;color:#fff;background:linear-gradient(135deg,#EC407A,#D81B60 60%,#AD1457);box-shadow:0 10px 24px rgba(216,27,96,.45)}
.auth-title{font-size:1.35rem;font-weight:800;letter-spacing:.04em;margin:.7rem 0 .15rem}
.auth-sub{font-size:.82rem;opacity:.72;margin-bottom:1.15rem}
.auth-card .input-group-text{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-right:none;color:#EC407A;border-radius:12px 0 0 12px}
html[data-bs-theme=light] .auth-card .input-group-text{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);color:inherit;border-radius:12px;padding:.62rem .8rem}
.auth-card .input-group .form-control{border-left:none;border-radius:0 12px 12px 0}
html[data-bs-theme=light] .auth-card .form-control{background:rgba(255,255,255,.55);border-color:rgba(30,40,60,.14)}
.auth-card .form-control::placeholder{color:inherit;opacity:.5}
.auth-card .form-control:focus{background:rgba(255,255,255,.12);border-color:#EC407A;box-shadow:0 0 0 .2rem rgba(236,64,122,.25);color:inherit}
html[data-bs-theme=light] .auth-card .form-control:focus{background:rgba(255,255,255,.8)}
.auth-btn{background:linear-gradient(135deg,#EC407A,#D81B60);border:none;border-radius:12px;padding:.62rem;font-weight:700;letter-spacing:.12em;color:#fff;box-shadow:0 10px 22px rgba(216,27,96,.4)}
.auth-btn:hover,.auth-btn:focus{background:linear-gradient(135deg,#F06292,#C2185B);color:#fff}
.auth-link{color:#EC407A;text-decoration:none;font-size:.9rem}
.auth-link:hover{color:#F48FB1;text-decoration:underline}
.cap-img{height:44px;border-radius:12px;border:1px solid rgba(255,255,255,.25);cursor:pointer;background:#f4f6fa}
</style>
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp"><source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video><div class="bg-overlay"></div>
<div class="auth-card">
<div class="p-4 p-sm-5 text-center">
<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:50%" onerror="this.outerHTML='<i class=\'bi bi-info-circle\'></i>'"></div>
<div class="auth-title">提示</div>
<div class="auth-sub">订阅融合与分流规则管理</div>
__MSG__
<div class="mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</div>
</div>
<button type="button" onclick="toggleLang()" title="Language / 语言" class="btn btn-outline-light rounded-pill" style="position:fixed;top:1rem;right:1rem;z-index:10;min-width:3rem"><span id="langBtnLabel">EN</span></button>
<script>
const I18N_EN = {
'忘记密码':'Forgot Password','重发验证邮件':'Resend Verification Email','邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or','重新发送验证邮件':'resend the verification email','重置密码':'Reset Password','多订阅分组分流系统':'Multi-Subscription Group Routing System','订阅融合与分流规则管理':'Subscription Merging & Routing Rules',
'用户名或邮箱':'Username or Email','验证码':'Captcha','验证码不正确':'Incorrect captcha','发送重置链接':'Send Reset Link','点击刷新验证码':'Click to refresh captcha',
'如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）':'If the account exists and has a verified email, a reset link has been sent (valid 30 minutes).',
'重发验证邮件':'Resend Verification Email','发送验证邮件':'Send Verification Email','如果该账号存在且邮箱未验证，验证邮件已发送，请查收':'If the account exists and its email is unverified, a verification email has been sent.',
'请求太频繁，请稍后再试':'Too many requests. Please try again later.',
'新密码（至少 8 位）':'New Password (min 8 chars)','再次输入新密码':'Confirm New Password','确认重置':'Reset Password',
'两次输入的新密码不一致':'Passwords do not match','新密码至少 8 位':'New password must be at least 8 characters',
'密码已重置，请登录':'Password reset. Please log in.','链接无效或已过期，请重新申请':'Invalid or expired link. Please request a new one.',
'邮箱验证成功，现在可以用邮箱找回密码了':'Email verified. You can now recover your password by email.',
'验证链接无效或已过期，请登录后重新绑定邮箱':'Invalid or expired verification link. Log in and bind your email again.',
'提示':'Notice','返回登录':'Back to Login','返回首页':'Home'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  document.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
})();
</script>
</body></html>"""


GUIDE_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>使用说明 · 多订阅分组分流系统</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.btn-primary{--bs-btn-bg:#D81B60;--bs-btn-border-color:#D81B60;--bs-btn-hover-bg:#C2185B;--bs-btn-hover-border-color:#C2185B;--bs-btn-active-bg:#AD1457;--bs-btn-active-border-color:#AD1457}
html[data-bs-theme=light] body{background:#fff}
.guide-wrap{max-width:880px;margin:0 auto;padding:1.5rem 1rem 3rem}
.guide-wrap .card{border-radius:16px}
.guide-wrap h2{font-size:1.15rem;font-weight:700;color:#D81B60;margin-bottom:.6rem}
html[data-bs-theme=dark] .guide-wrap h2{color:#EC407A}
.guide-wrap ol,.guide-wrap ul{margin-bottom:.4rem}
.step-num{display:inline-flex;width:1.5rem;height:1.5rem;border-radius:50%;background:#D81B60;color:#fff;align-items:center;justify-content:center;font-size:.85rem;font-weight:700;margin-right:.4rem}
code{background:rgba(216,27,96,.12);padding:.05rem .35rem;border-radius:6px}
</style>
</head><body>
<div class="guide-wrap">
<div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3">
<h1 class="h4 mb-0"><i class="bi bi-book text-warning"></i> <span class="lang-zh">多订阅分组分流系统 · 使用说明</span><span class="lang-en" style="display:none">Multi-Subscription Group Routing System · User Guide</span></h1>
<div class="d-flex gap-2">
<button type="button" class="btn btn-outline-secondary rounded-pill" onclick="toggleLang()"><span id="langBtnLabel">EN</span></button>
<a class="btn btn-primary rounded-pill" href="__PREFIX__/"><i class="bi bi-house"></i> <span class="lang-zh">返回首页</span><span class="lang-en" style="display:none">Home</span></a>
</div>
</div>

<div class="lang-zh">
<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-info-circle"></i> 这是什么</h2>
<p class="mb-1">把多个机场订阅和零散的个人节点合并成<b>一份</b>订阅，统一分组和分流规则，生成 Clash、V2Ray、Shadowrocket 三种格式。客户端只需要导入一份链接，就能用到全部节点，并按服务（Google、Meta、Claude、Apple、AI、YouTube 等）自动分流。</p>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-rocket-takeoff"></i> 快速开始（5 步）</h2>
<ol class="mb-1">
<li><span class="step-num">1</span><b>注册</b>：在注册页填写用户名、密码和邮箱（邮箱用于找回密码，注册后会收到一封验证邮件，点击链接验证后才能登录）。</li>
<li><span class="step-num">2</span><b>添加订阅</b>：进入「订阅管理」，点「添加订阅」，粘贴你的机场订阅链接并保存。</li>
<li><span class="step-num">3</span><b>构建</b>：回到「主页」，点「立即构建并发布订阅」，等构建完成（可在「构建日志」看进度）。</li>
<li><span class="step-num">4</span><b>复制链接</b>：在主页的「HTTPS 订阅地址」里点击对应格式的链接即可复制。</li>
<li><span class="step-num">5</span><b>导入客户端</b>：把链接粘贴到 Clash / Shadowrocket 等客户端的订阅（配置）里并更新，选好节点即可使用。</li>
</ol>
<p class="small text-secondary mb-0">没有机场订阅也可以只用「个人节点」：粘贴节点分享链接（ss://、vmess://、vless://、trojan://、hysteria2://、anytls:// 等）添加，然后构建。</p>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-grid"></i> 各页面说明</h2>
<ul>
<li><b>主页</b>：你的三条订阅链接（Clash / V2Ray / Shadowrocket，点击复制）、构建按钮、推荐客户端列表。</li>
<li><b>订阅管理</b>：管理机场订阅源——添加、编辑、启用/停用；「拉取最新」可立即重新拉取该订阅的节点；编辑时可勾选该订阅的节点加入哪些策略组（默认加入全部公共组）。</li>
<li><b>个人节点</b>：粘贴分享链接添加零散节点，可改名、停用、设置加入的策略组。</li>
<li><b>机场节点</b>：查看全部节点，按来源/国家/状态筛选和搜索；可改名、停用某个节点、调整它加入的策略组。改完记得重新构建。</li>
<li><b>分组管理</b>：策略组就是客户端里选节点的列表。类型有手动选择、自动选择（测速选最快）、故障转移（坏了自动换）。<b>公共组</b>是模板，新用户注册时自动获得一份；<b>私有组</b>只有自己可见。所有国家的组在界面上合并显示为一个「国家分组」。组里的「包含国家分组」勾上后，该组可直接选某个国家组。</li>
<li><b>内置规则</b>：系统预置的分流规则（哪些域名/IP 走哪个组）。「默认分组」是系统默认，「当前分组」是你自己的设置，点「修改」可改；带「自定义」标记表示和默认不同。来源徽章：内联＝规则写在订阅里，链接＝客户端定时拉取的规则集，内置＝客户端自带数据。</li>
<li><b>个人规则</b>：添加你自己的规则，例如让某个域名直连或走某个组，优先级高于内置规则。</li>
<li><b>构建日志</b>：每次构建的记录（手动/自动）和详情，保留最近 30 天。构建失败时先来这里看原因。</li>
<li><b>账号管理</b>（仅管理员）：查看用户与邮箱，可禁用或删除账号（禁用后该用户无法登录，订阅链接停止提供）。</li>
<li><b>账户信息</b>：查看自己的注册时间，修改邮箱与密码，或删除自己的账号（需输入确认文字；订阅链接、节点、分组等数据会一并删除）。</li>
<li><b>设置</b>（仅管理员）：配置邮件发送（SMTP），用于邮箱验证与密码重置邮件。</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-phone"></i> 客户端导入</h2>
<ul>
<li><b>Clash 系列</b>（Clash Verge、FlClash、Clash Meta 等）：配置 → 新建 → 粘贴 Clash 订阅链接 → 更新。</li>
<li><b>Shadowrocket（小火箭）</b>：首页右上角 + → 类型选 Subscribe → 粘贴 Shadowrocket 链接。</li>
<li><b>V2Ray 系列</b>（v2rayNG、v2rayN 等）：订阅 → 添加订阅链接 → 更新订阅。</li>
<li>下载的订阅文件名是你的用户名（如 <code>alice.yaml</code>），方便区分。</li>
<li>主页的「推荐客户端」卡片按平台列出了常用客户端及官网链接。</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-arrow-repeat"></i> 更新机制</h2>
<ul>
<li>系统每 6 小时自动拉取全部订阅并重新构建，你的订阅链接不变，客户端更新订阅即可拿到最新节点。</li>
<li>你手动改了订阅、节点、分组或规则后，需要点「立即构建并发布订阅」才会生效，之后在客户端更新一次订阅。</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-shield-lock"></i> 安全说明</h2>
<ul>
<li><b>订阅链接会被别人盗用吗？</b>链接本身就是钥匙：任何拿到链接的人都能拉取你的订阅。链接是 32 位随机字符，无法被猜出；请不要把链接发到群聊、论坛或截图里。如果怀疑泄露，在主页点「重置订阅链接」，旧链接立即失效，然后在各客户端重新导入新链接即可。</li>
<li><b>链接会泄露给第三方吗？</b>全站使用 HTTPS 加密传输；你的订阅链接和数据只保存在你自己的服务器和你自己的客户端中，不会发送给任何第三方。验证/重置邮件经 Brevo 发送，邮件里只有一次性链接，不包含订阅链接。</li>
<li><b>我的密码安全吗？</b>密码以 PBKDF2 哈希形式存放在服务器上，管理员也看不到原文。登录有验证码和失败锁定（5 次失败锁定 15 分钟）；修改或重置密码后，其他设备上的登录状态会立即失效。</li>
<li><b>别人能看到我的订阅和节点吗？</b>账号之间数据隔离，普通用户互相看不到对方的数据；管理员只能看到账号信息（用户名、注册时间、邮箱及验证状态），看不到你的订阅源、节点、分组和订阅链接，也看不到任何人的密码。</li>
<li><b>注册为什么要验证邮箱？</b>防止冒用他人邮箱注册账号；未点击验证链接的账号无法登录。忘记密码时，通过邮箱收到的一次性链接重置（30 分钟内有效，用过即失效）。</li>
<li><b>账号被禁用/删除会怎样？</b>被管理员禁用的账号无法登录，订阅链接也停止提供；账号被删除（管理员删除或自己在「账户信息」里删除）后，其订阅链接、订阅源、节点、分组、规则和构建记录会全部删除，无法恢复。</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-question-circle"></i> 常见问题</h2>
<ul>
<li><b>订阅里没有节点</b>：检查是否已添加订阅链接（主页会有提醒），以及是否构建成功（看构建日志）。</li>
<li><b>改了设置没生效</b>：先点「立即构建并发布订阅」，再在客户端更新订阅；两者缺一不可。</li>
<li><b>某个节点超时</b>：在客户端里对分组做一次测速，换一个节点；自动选择/故障转移组会自动避开坏节点。机场节点本身失效时，等下次自动拉取或联系机场。</li>
<li><b>某个网站打不开</b>：在「个人规则」里给它加一条规则（指定走某个组或直连），构建后更新订阅再试。</li>
<li><b>忘记密码</b>：在登录页点「忘记密码」，输入用户名或邮箱，重置链接会发到你绑定的邮箱（30 分钟有效）；没绑定邮箱或收不到邮件时联系管理员。邮箱可在右上角用户菜单「绑定邮箱」里设置；新注册账号需先点击验证邮件中的链接验证邮箱，之后才能登录，验证邮件没收到可在登录页点「重发验证邮件」。</li>
<li><b>注册后无法登录</b>：请先点击验证邮件中的链接完成邮箱验证；没收到可在登录页点「重发验证邮件」。</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-chat-dots"></i> 联系管理员</h2>
<p>使用中遇到问题？联系网站管理员：</p>
<p>本项目开源在 GitHub：<a href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank">lotus8777/multi-sub-group-manager</a>（欢迎 Star / 提 Issue）</p>
<img src="__PREFIX__/static/tg-qr.png" alt="Telegram 二维码" style="width:160px;height:160px;border-radius:12px" onerror="this.remove()">
<p class="d-flex gap-2 mt-3 mb-0"><a class="btn btn-outline-primary btn-lg" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram fs-4"></i></a><a class="btn btn-outline-dark btn-lg" href="https://x.com/capybalago" target="_blank" title="X" aria-label="X"><i class="bi bi-twitter-x fs-4"></i></a><a class="btn btn-outline-secondary btn-lg" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" title="GitHub" aria-label="GitHub"><i class="bi bi-github fs-4"></i></a></p>
</div></div>
</div>

<div class="lang-en" style="display:none">
<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-info-circle"></i> What is this</h2>
<p class="mb-1">Merge multiple airport subscriptions and loose personal nodes into <b>one</b> subscription with unified groups and routing rules, generated in Clash, V2Ray and Shadowrocket formats. Import a single link in your client and route traffic per service (Google, Meta, Claude, Apple, AI, YouTube, …) automatically.</p>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-rocket-takeoff"></i> Quick start (5 steps)</h2>
<ol class="mb-1">
<li><span class="step-num">1</span><b>Register</b>: sign up with a username, password and email (the email is for password recovery; click the verification link in the email before logging in).</li>
<li><span class="step-num">2</span><b>Add a subscription</b>: go to “Subscriptions”, click “Add Subscription”, paste your airport subscription URL and save.</li>
<li><span class="step-num">3</span><b>Build</b>: back on “Home”, click “Build &amp; Publish Now” and wait for the build (see “Build Log” for progress).</li>
<li><span class="step-num">4</span><b>Copy the link</b>: click a link under “HTTPS Subscription URLs” on Home to copy it.</li>
<li><span class="step-num">5</span><b>Import into your client</b>: paste the link into Clash / Shadowrocket etc. as a subscription/profile and update.</li>
</ol>
<p class="small text-secondary mb-0">No airport subscription? Use “Personal Nodes” instead: paste node share links (ss://, vmess://, vless://, trojan://, hysteria2://, anytls://, …), then build.</p>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-grid"></i> Pages</h2>
<ul>
<li><b>Home</b>: your three subscription links (Clash / V2Ray / Shadowrocket, click to copy), the build button, and recommended clients.</li>
<li><b>Subscriptions</b>: manage airport sources — add, edit, enable/disable; “Fetch Latest” re-pulls a source immediately; when editing, choose which groups its nodes join (all public groups by default).</li>
<li><b>Personal Nodes</b>: add loose nodes by share link; rename, disable, or set their groups.</li>
<li><b>Nodes</b>: browse all nodes, filter by source/country/status, search; rename, disable, or change group membership. Rebuild after changes.</li>
<li><b>Groups</b>: policy groups are the node lists you pick from in the client — manual select, auto-select (fastest by latency), or fallback. <b>Public groups</b> are templates copied to new users at registration; <b>private groups</b> are visible only to you. All country groups appear as one “Country Groups” entry. “Include Country Groups” lets a group reference the country groups.</li>
<li><b>Built-in Rules</b>: preset routing rules (which domains/IPs go to which group). “Default Group” is the system default, “Current Group” is yours — click “Modify” to change it; a “Custom” badge means it differs. Source badges: Inline = written into the subscription, Link = rule-sets the client fetches periodically, Built-in = client data.</li>
<li><b>Personal Rules</b>: your own rules (e.g. send a domain direct or to a group); they take precedence over built-in rules.</li>
<li><b>Build Log</b>: every build (manual/auto) with details, kept for 30 days. Check here first when a build fails.</li>
<li><b>Accounts</b> (admin only): view users and their emails; disable or delete accounts (a disabled user cannot log in and their subscription links stop working).</li>
<li><b>Account</b>: see your registration date, change your email or password, or delete your own account (type the confirmation text; all your links, nodes, groups and other data are removed with it).</li>
<li><b>Settings</b> (admin only): configure outgoing mail (SMTP) for email verification and password resets.</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-phone"></i> Importing into clients</h2>
<ul>
<li><b>Clash family</b> (Clash Verge, FlClash, Clash Meta, …): Profiles → New → paste the Clash link → update.</li>
<li><b>Shadowrocket</b>: + (top right) → type Subscribe → paste the Shadowrocket link.</li>
<li><b>V2Ray family</b> (v2rayNG, v2rayN, …): Subscriptions → add the V2Ray link → update.</li>
<li>Downloaded subscription files are named after your username (e.g. <code>alice.yaml</code>).</li>
<li>The “Recommended Clients” card on Home lists popular clients per platform with official links.</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-arrow-repeat"></i> Updates</h2>
<ul>
<li>The system re-fetches all sources and rebuilds every 6 hours; your links stay the same — just update the subscription in your client.</li>
<li>After changing subscriptions, nodes, groups or rules, click “Build &amp; Publish Now”, then update the subscription in your client.</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-shield-lock"></i> Security</h2>
<ul>
<li><b>Can someone steal my subscription link?</b> The link itself is the key: anyone who has it can fetch your subscription. It is a 32-character random string that cannot be guessed; just don't post it in chats, forums or screenshots. If you suspect a leak, click “Reset Subscription Links” on Home — the old links stop working immediately, then import the new ones into your clients.</li>
<li><b>Will my links leak to third parties?</b> The whole site uses HTTPS; your links and data live only on your own server and in your own clients, and are never sent to any third party. Verification/reset emails go through Brevo and contain only one-time links, never your subscription links.</li>
<li><b>Is my password safe?</b> Passwords are stored as PBKDF2 hashes on the server — not even the admin can see them. Login has a captcha and lockout (5 failures lock for 15 minutes); after a password change or reset, logins on other devices are invalidated immediately.</li>
<li><b>Can others see my subscriptions and nodes?</b> Accounts are isolated — regular users cannot see each other's data. The admin can only see account info (username, registration date, email and verification status) — never your sources, nodes, groups, subscription links, or anyone's password.</li>
<li><b>Why verify email at registration?</b> It stops people registering with someone else's email; unverified accounts cannot log in. Forgot your password? Reset it via the one-time link emailed to you (valid 30 minutes, single use).</li>
<li><b>What if an account is disabled or deleted?</b> A disabled account cannot log in and its subscription links stop working. When an account is deleted (by the admin, or by yourself under “Account”), all its subscription links, sources, nodes, groups, rules and build records are removed permanently.</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-question-circle"></i> FAQ</h2>
<ul>
<li><b>No nodes in the subscription</b>: make sure you added a subscription source (Home warns you) and the build succeeded (check the Build Log).</li>
<li><b>Changes have no effect</b>: you need both steps — “Build &amp; Publish Now”, then update the subscription in your client.</li>
<li><b>A node times out</b>: run a latency test in your client and switch nodes; auto-select/fallback groups avoid dead nodes automatically.</li>
<li><b>A website won’t load</b>: add a Personal Rule for it (a specific group or DIRECT), rebuild, update, retry.</li>
<li><b>Forgot password</b>: click “Forgot Password” on the login page and enter your username or email — a reset link is sent to your bound email (valid 30 minutes). No bound email or no mail received? Contact the admin. Bind your email under the user menu (top right) → “Bind Email”. New accounts must click the verification link before logging in; use “Resend Verification Email” on the login page if it never arrived.</li>
<li><b>Can't log in after registering</b>: click the verification link in the email first; use “Resend Verification Email” on the login page if it never arrived.</li>
</ul>
</div></div>

<div class="card mb-3"><div class="card-body">
<h2><i class="bi bi-chat-dots"></i> Contact the Admin</h2>
<p>Having trouble? Contact the site admin:</p>
<p>This project is open source on GitHub: <a href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank">lotus8777/multi-sub-group-manager</a> (stars and issues welcome)</p>
<img src="__PREFIX__/static/tg-qr.png" alt="Telegram QR code" style="width:160px;height:160px;border-radius:12px" onerror="this.remove()">
<p class="d-flex gap-2 mt-3 mb-0"><a class="btn btn-outline-primary btn-lg" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram fs-4"></i></a><a class="btn btn-outline-dark btn-lg" href="https://x.com/capybalago" target="_blank" title="X" aria-label="X"><i class="bi bi-twitter-x fs-4"></i></a><a class="btn btn-outline-secondary btn-lg" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" title="GitHub" aria-label="GitHub"><i class="bi bi-github fs-4"></i></a></p>
</div></div>
</div>

</div>
<script>
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  document.title = 'User Guide · Multi-Subscription Group Routing System';
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.querySelectorAll('.lang-zh').forEach(el=>el.style.display='none');
  document.querySelectorAll('.lang-en').forEach(el=>el.style.display='');
})();
</script>
</body></html>"""


APP_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TAB_TITLE__ · 多订阅分组分流系统</title>
<link rel="icon" href="__PREFIX__/static/kitty-icon.png">
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<style>
.url-cell{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

:root{
  --console-accent:#2563EB;
  --console-accent-hover:#1D4ED8;
  --console-accent-soft:rgba(37,99,235,.10);
  --console-accent-border:rgba(37,99,235,.32);
  --console-surface:#FFFFFF;
  --console-surface-alt:#F8FAFC;
  --console-ok:#16A34A;
  --console-ok-soft:rgba(22,163,74,.12);
  --console-err:#DC2626;
  --console-err-soft:rgba(220,38,38,.12);
  --console-warn:#D97706;
  --console-warn-soft:rgba(217,119,6,.14);
}
html[data-bs-theme=light]{
  --bs-body-bg:#F1F5F9;
  --bs-body-color:#0F172A;
  --bs-secondary-bg:#E2E8F0;
  --bs-tertiary-bg:#F8FAFC;
  --bs-border-color:#CBD5E1;
  --bs-primary:#2563EB;
  --bs-primary-rgb:37,99,235;
}
html[data-bs-theme=dark]{
  --console-accent:#3B82F6;
  --console-accent-hover:#2563EB;
  --console-accent-soft:rgba(59,130,246,.14);
  --console-accent-border:rgba(59,130,246,.42);
  --console-surface:#111B2E;
  --console-surface-alt:#162033;
  --console-ok:#22C55E;
  --console-ok-soft:rgba(34,197,94,.16);
  --console-err:#EF4444;
  --console-err-soft:rgba(239,68,68,.16);
  --console-warn:#F59E0B;
  --console-warn-soft:rgba(245,158,11,.16);
  --bs-body-bg:#0B1120;
  --bs-body-color:#E2E8F0;
  --bs-secondary-bg:#162033;
  --bs-tertiary-bg:#111827;
  --bs-border-color:#243247;
  --bs-card-bg:#111B2E;
  --bs-modal-bg:#111B2E;
  --bs-dropdown-bg:#111B2E;
  --bs-table-bg:transparent;
  --bs-primary:#3B82F6;
  --bs-primary-rgb:59,130,246;
}
body{background:var(--bs-body-bg);color:var(--bs-body-color);font-variant-numeric:tabular-nums}
.btn-primary{--bs-btn-bg:var(--console-accent);--bs-btn-border-color:var(--console-accent);--bs-btn-hover-bg:var(--console-accent-hover);--bs-btn-hover-border-color:var(--console-accent-hover);--bs-btn-active-bg:#1E40AF;--bs-btn-active-border-color:#1E40AF;--bs-btn-disabled-bg:var(--console-accent);--bs-btn-disabled-border-color:var(--console-accent)}
.btn-outline-primary{--bs-btn-color:var(--console-accent);--bs-btn-border-color:var(--console-accent);--bs-btn-hover-bg:var(--console-accent);--bs-btn-hover-border-color:var(--console-accent);--bs-btn-active-bg:var(--console-accent-hover);--bs-btn-active-border-color:var(--console-accent-hover)}
.panel-header{display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:1rem;padding:.75rem 1.25rem;position:sticky;top:0;z-index:1030;background:rgba(241,245,249,.86);backdrop-filter:blur(12px);border-bottom:1px solid var(--bs-border-color)}
html[data-bs-theme=dark] .panel-header{background:rgba(11,17,32,.86)}
.logo-pill{justify-self:start;background:var(--console-surface);border:1px solid var(--bs-border-color);border-radius:10px;padding:.42rem .85rem;font-weight:700;font-size:.98rem;color:var(--bs-body-color);box-shadow:0 2px 8px rgba(0,0,0,.08);white-space:nowrap;display:flex;align-items:center;gap:.45rem}
.logo-brand-icon{width:22px;height:22px;border-radius:6px;object-fit:cover;flex:0 0 auto;opacity:.9}
.panel-links{display:flex;flex-wrap:wrap;gap:.2rem;background:var(--console-surface);border:1px solid var(--bs-border-color);border-radius:12px;padding:.25rem;box-shadow:0 2px 8px rgba(0,0,0,.06);max-width:100%}
button.panel-link{background:none;border:none;cursor:pointer;font:inherit}
.panel-link{color:#64748B;text-decoration:none;padding:.38rem .78rem;border-radius:8px;white-space:nowrap;font-size:.9rem;display:flex;align-items:center;gap:.35rem;transition:all .15s}
.panel-link:hover{color:var(--console-accent);background:var(--console-accent-soft)}
.panel-link.active{color:var(--console-accent);font-weight:600;background:var(--console-accent-soft);box-shadow:inset 0 0 0 1px var(--console-accent-border)}
html[data-bs-theme=dark] .panel-link{color:#94A3B8}
.header-actions{justify-self:end;display:flex;align-items:center;gap:.5rem}
.circle-btn{width:38px;height:38px;border-radius:10px;border:1px solid var(--bs-border-color);background:var(--console-surface);color:var(--bs-body-color);display:flex;align-items:center;justify-content:center;box-shadow:0 1px 4px rgba(0,0,0,.06);text-decoration:none;cursor:pointer;font-weight:700;flex:0 0 auto;font-size:.9rem}
.circle-btn:hover{color:var(--console-accent);border-color:var(--console-accent-border)}
.user-btn{background:var(--console-accent-soft);color:var(--console-accent);border-color:var(--console-accent-border)}
.dropdown-menu{border-radius:12px;border:1px solid var(--bs-border-color);padding:.4rem;min-width:210px}
.dropdown-item{border-radius:8px;padding:.5rem .7rem}
.dropdown-item:active,.dropdown-item.active{background:var(--console-accent);color:#fff}
.panel-main{padding:1rem 1.25rem 2.5rem;max-width:1440px;margin:0 auto}
.card{border-radius:14px;border:1px solid var(--bs-border-color);background:var(--console-surface);box-shadow:0 2px 10px rgba(0,0,0,.06)}
.card-body{padding:1.25rem}
.card-title{font-size:1.08rem;font-weight:600}
.pipeline-bar{display:flex;align-items:center;flex-wrap:wrap;gap:.45rem;padding:.55rem .85rem;background:var(--console-surface);border:1px solid var(--bs-border-color);border-radius:12px}
.pipeline-label{font-size:.78rem;color:#64748B;font-weight:600;margin-right:.25rem}
html[data-bs-theme=dark] .pipeline-label{color:#94A3B8}
.pipeline-step{display:inline-flex;align-items:center;gap:.35rem;padding:.28rem .65rem;border-radius:8px;border:1px solid var(--bs-border-color);background:var(--console-surface-alt);color:var(--bs-body-color);text-decoration:none;font-size:.82rem;transition:all .15s}
.pipeline-step:hover{border-color:var(--console-accent-border);color:var(--console-accent)}
.pipeline-step.active{background:var(--console-accent-soft);border-color:var(--console-accent);color:var(--console-accent);font-weight:600}
.pipeline-arrow{color:#64748B;font-size:.78rem}
.kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:.75rem}
@media (max-width:1199.98px){.kpi-grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:575.98px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi-card{display:flex;flex-direction:column;justify-content:space-between;background:var(--console-surface);border:1px solid var(--bs-border-color);border-top:3px solid var(--console-accent);border-radius:12px;padding:.9rem 1rem;cursor:pointer;text-decoration:none;color:inherit;transition:transform .12s,border-color .15s,box-shadow .15s}
.kpi-card:hover{transform:translateY(-1px);box-shadow:0 4px 14px rgba(0,0,0,.12)}
.kpi-card.kpi-ok{border-top-color:var(--console-ok)}
.kpi-card.kpi-err{border-top-color:var(--console-err)}
.kpi-card.kpi-warn{border-top-color:var(--console-warn)}
.kpi-title{font-size:.8rem;color:#64748B;display:flex;align-items:center;justify-content:space-between;gap:.4rem}
html[data-bs-theme=dark] .kpi-title{color:#94A3B8}
.kpi-val{font-size:1.55rem;font-weight:700;line-height:1.25;margin:.3rem 0 .2rem}
.kpi-val.kpi-val-sm{font-size:1.12rem;line-height:1.45}
.kpi-sub{font-size:.78rem;color:#64748B}
html[data-bs-theme=dark] .kpi-sub{color:#94A3B8}
.anomaly-banner{background:var(--console-err-soft);border:1px solid rgba(239,68,68,.45);border-left:4px solid var(--console-err);border-radius:12px;padding:.85rem 1rem}
.anomaly-item{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.65rem;padding:.55rem .75rem;border-radius:9px;background:var(--console-surface);border:1px solid rgba(239,68,68,.28)}
.anomaly-item + .anomaly-item{margin-top:.5rem}
.badge-ok{background:var(--console-ok-soft);color:var(--console-ok);border:1px solid rgba(34,197,94,.35);font-weight:600}
.badge-err{background:var(--console-err-soft);color:var(--console-err);border:1px solid rgba(239,68,68,.4);font-weight:600}
.badge-warn{background:var(--console-warn-soft);color:var(--console-warn);border:1px solid rgba(245,158,11,.4);font-weight:600}
.badge-muted{background:rgba(148,163,184,.15);color:#94A3B8;border:1px solid rgba(148,163,184,.28);font-weight:500}
.pg-summary{display:inline-flex;flex-wrap:wrap;align-items:center;gap:.25rem}
.pg-chip{display:inline-block;padding:.15rem .45rem;border-radius:6px;font-size:.75rem;background:var(--console-surface-alt);border:1px solid var(--bs-border-color);color:var(--bs-body-color);white-space:nowrap}
.pg-more-btn{display:inline-block;padding:.15rem .48rem;border-radius:6px;font-size:.75rem;font-weight:600;background:var(--console-accent-soft);border:1px solid var(--console-accent-border);color:var(--console-accent);cursor:pointer;white-space:nowrap;line-height:1.25}
.pg-more-btn:hover{background:var(--console-accent);color:#fff}
.bulk-bar{display:none;align-items:center;flex-wrap:wrap;gap:.5rem;padding:.6rem .85rem;margin-bottom:.75rem;border-radius:10px;background:var(--console-accent-soft);border:1px solid var(--console-accent-border)}
.bulk-bar.active{display:flex}
.build-progress-banner{display:none;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.75rem;background:var(--console-accent-soft);border:1px solid var(--console-accent-border);border-left:4px solid var(--console-accent);border-radius:12px;padding:.85rem 1rem}
.build-progress-banner.active{display:flex}
.anon-banner{display:none;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.75rem;background:var(--console-warn-soft);border:1px solid rgba(245,158,11,.4);border-left:4px solid var(--console-warn);border-radius:12px;padding:.75rem 1rem}
.anon-banner.active{display:flex}
.impact-note{font-size:.8rem;color:#64748B;display:flex;align-items:center;gap:.35rem;flex-wrap:wrap}
html[data-bs-theme=dark] .impact-note{color:#94A3B8}
@media (max-width:991.98px){
  .panel-header{grid-template-columns:1fr auto;grid-template-areas:"logo actions" "nav nav"}
  .logo-pill{grid-area:logo}
  .header-actions{grid-area:actions}
  .panel-links{grid-area:nav;justify-self:stretch}
}
.tab-panel{display:none}
.tab-panel.active{display:block}
.sub-panel{display:none}
.sub-panel.active{display:block}
pre.logbox{max-height:300px;overflow:auto;white-space:pre-wrap}
.badge-toggle{cursor:pointer}
.sub-qr-btn{background:#fff;border:1px solid var(--bs-border-color);border-radius:10px;padding:4px;cursor:pointer;flex:0 0 auto;line-height:0;transition:border-color .15s,box-shadow .15s}
.sub-qr-btn:hover{border-color:var(--console-accent);box-shadow:0 2px 8px rgba(37,99,235,.22)}
.sub-qr-btn img{width:88px;height:88px;display:block;image-rendering:pixelated;border-radius:6px}
.qr-modal-img{display:block;width:240px;max-width:100%;height:auto;image-rendering:pixelated;background:#fff;padding:6px;border-radius:12px;border:1px solid var(--bs-border-color);margin:0 auto}
</style></head><body>
<header class="panel-header">
  <div class="logo-pill"><img class="logo-brand-icon" src="__PREFIX__/static/kitty-icon.png" alt="" onerror="this.remove()">多订阅分组分流系统</div>
  <nav class="panel-links">
    <a class="panel-link" data-tab="subs" href="__PREFIX__/subs"><i class="bi bi-speedometer2"></i> 运营总览</a>
    <a class="panel-link" data-tab="sources" href="__PREFIX__/sources"><i class="bi bi-cloud-arrow-down"></i> 机场来源</a>
    <div class="dropdown">
      <button type="button" class="panel-link dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false" data-group="upnodes,nodes"><i class="bi bi-hdd-network"></i> 节点资源</button>
      <ul class="dropdown-menu shadow">
        <li><a class="dropdown-item" data-tab="upnodes" href="__PREFIX__/upnodes"><i class="bi bi-hdd-stack"></i> 机场节点</a></li>
        <li><a class="dropdown-item" data-tab="nodes" href="__PREFIX__/nodes"><i class="bi bi-puzzle"></i> 个人节点</a></li>
      </ul>
    </div>
    <div class="dropdown">
      <button type="button" class="panel-link dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false" data-group="groups,rules-builtin,rules-personal"><i class="bi bi-diagram-3"></i> 策略与规则</button>
      <ul class="dropdown-menu shadow">
        <li><a class="dropdown-item" data-tab="groups" href="__PREFIX__/groups"><i class="bi bi-people"></i> 策略组管理</a></li>
        <li><a class="dropdown-item" data-tab="rules-builtin" href="__PREFIX__/rules-builtin"><i class="bi bi-list-check"></i> 内置分流规则</a></li>
        <li><a class="dropdown-item" data-tab="rules-personal" href="__PREFIX__/rules-personal"><i class="bi bi-pencil-square"></i> 个人分流规则</a></li>
      </ul>
    </div>
    <a class="panel-link" data-tab="log" href="__PREFIX__/log"><i class="bi bi-clock-history"></i> 发布记录</a>
  </nav>
  <div class="header-actions">
    <a class="circle-btn" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram"></i></a>
    <a class="circle-btn" href="https://x.com/capybalago" target="_blank" title="X" aria-label="X"><i class="bi bi-twitter-x"></i></a>
    <a class="circle-btn" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" title="GitHub" aria-label="GitHub"><i class="bi bi-github"></i></a>
    <button type="button" class="circle-btn" onclick="toggleLang()" title="Language / 语言"><span id="langBtnLabel">EN</span></button>
    <button type="button" class="circle-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）"><span id="themeCycleIcon">A</span></button>
    <div class="dropdown">
      <button type="button" class="circle-btn user-btn" data-bs-toggle="dropdown" aria-expanded="false" title="用户菜单"><i class="bi bi-person"></i></button>
      <ul class="dropdown-menu dropdown-menu-end shadow">
        <li><span class="dropdown-item-text fw-bold"><i class="bi bi-person-circle"></i> <span id="menuUsername"></span></span></li>
        <li><hr class="dropdown-divider"></li>
        <li id="menuAdminUsers"><a class="dropdown-item" href="__PREFIX__/users"><i class="bi bi-person-gear"></i> 账号管理</a></li>
        <li id="menuAdminRegCodes"><a class="dropdown-item" href="__PREFIX__/regcodes"><i class="bi bi-key"></i> 注册码管理</a></li>
        <li id="menuAdminSettings"><a class="dropdown-item" href="__PREFIX__/settings"><i class="bi bi-gear"></i> 设置</a></li>
        <li id="menuAdminAudit"><a class="dropdown-item" href="__PREFIX__/audit"><i class="bi bi-journal-text"></i> 后台日志</a></li>
        <li id="menuSsoCenter" style="display:none"><a class="dropdown-item" id="menuSsoCenterLink" href="#"><i class="bi bi-shield-lock"></i> 统一账号中心</a></li>
        <li id="menuAccount"><a class="dropdown-item" href="__PREFIX__/account"><i class="bi bi-person-vcard"></i> 账户信息</a></li>
        <li id="menuChangePw"><button type="button" class="dropdown-item" onclick="openChangePwModal()"><i class="bi bi-lock"></i> 修改密码</button></li>
        <li id="menuBindEmail"><button type="button" class="dropdown-item" onclick="openEmailModal()"><i class="bi bi-envelope"></i> 绑定邮箱</button></li>
        <li><hr class="dropdown-divider"></li>
        <li><form method="POST" action="__PREFIX__/logout" class="m-0"><button type="submit" id="logoutBtn" class="dropdown-item"><i class="bi bi-box-arrow-right"></i> 退出登录</button></form></li>
      </ul>
    </div>
  </div>
</header>
<main class="panel-main">
  <div id="anonBanner" class="anon-banner mb-3" role="status">
    <div class="d-flex align-items-center gap-2">
      <i class="bi bi-incognito fs-5 text-warning flex-shrink-0"></i>
      <div>
        <div class="fw-semibold">匿名访问模式</div>
        <div class="small text-secondary">所有操作功能与登录用户一致；关闭全部面板网页后将自动结束服务并清除本次数据与订阅链接。</div>
      </div>
    </div>
    <form method="POST" action="__PREFIX__/logout" class="m-0">
      <button type="submit" class="btn btn-sm btn-outline-warning"><i class="bi bi-power"></i> 结束服务</button>
    </form>
  </div>
  <div id="pipelineBar" class="pipeline-bar mb-3"></div>
  <div id="buildProgressBanner" class="build-progress-banner mb-3" role="status" aria-live="polite">
    <div class="d-flex align-items-center gap-2">
      <span class="spinner-border spinner-border-sm text-primary flex-shrink-0" role="status" aria-hidden="true"></span>
      <div>
        <div class="fw-semibold" id="buildProgressTitle">正在构建并发布订阅，请稍候…</div>
        <div class="small text-secondary" id="buildProgressDesc">正在拉取上游订阅源并生成最新配置，完成后将自动刷新构建记录。</div>
      </div>
    </div>
    <div class="d-flex align-items-center gap-2">
      <span class="badge text-bg-primary" id="buildProgressElapsed">已用时 0 秒</span>
      <a class="btn btn-sm btn-outline-primary" id="buildProgressLogLink" href="__PREFIX__/log" style="display:none"><i class="bi bi-clock-history"></i> 查看发布记录</a>
    </div>
  </div>

  <div class="tab-panel" id="tab-sources">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">机场来源</h2>
        <div class="impact-note"><i class="bi bi-diagram-2"></i><span>拉取并合并上游订阅源，直接影响「节点资源」与后续策略组分配（需发布生效）</span></div>
      </div>
      <button class="btn btn-primary" onclick="openAddSourceModal()"><i class="bi bi-plus-lg"></i> 添加订阅</button>
    </div>
    <div class="border rounded-3 p-3 mb-3" style="background:var(--console-surface-alt)">
      <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
        <div class="small fw-semibold"><i class="bi bi-list-ul"></i> 批量添加订阅 <span class="text-secondary fw-normal">支持逗号、分号、冒号、空格或换行分隔多个链接，自动识别并默认加入全部策略组</span></div>
        <span id="batchSrcCount" class="badge badge-muted">已识别 0 个链接</span>
      </div>
      <textarea id="batchSrcInput" class="form-control form-control-sm font-monospace" rows="3" placeholder="一次粘贴多个机场订阅链接，支持逗号、分号、冒号、空格或换行分隔（可选「名称: 链接」格式）" oninput="updateBatchSrcPreview()"></textarea>
      <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-2">
        <div id="batchSrcPreview" class="small text-secondary"></div>
        <div class="d-flex gap-2">
          <button type="button" class="btn btn-sm btn-outline-secondary" onclick="clearBatchSrcInput()">清空</button>
          <button type="button" class="btn btn-sm btn-primary" id="btnBatchAddSrc" onclick="batchAddSources()"><i class="bi bi-plus-circle"></i> 批量添加</button>
        </div>
      </div>
    </div>
    <div id="srcAnomalyZone" class="mb-3" style="display:none"></div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th onclick="sortBy('src','status')" style="cursor:pointer">状态 <span data-sort-arrow="src:status"></span></th>
        <th onclick="sortBy('src','name')" style="cursor:pointer">名称 <span data-sort-arrow="src:name"></span></th>
        <th onclick="sortBy('src','count')" style="cursor:pointer">节点数 <span data-sort-arrow="src:count"></span></th>
        <th onclick="sortBy('src','countries')" style="cursor:pointer">覆盖国家 <span data-sort-arrow="src:countries"></span></th>
        <th onclick="sortBy('src','last_ok')" style="cursor:pointer">最后成功时间 <span data-sort-arrow="src:last_ok"></span></th>
        <th onclick="sortBy('src','delta')" style="cursor:pointer">变化数 <span data-sort-arrow="src:delta"></span></th>
        <th onclick="sortBy('src','groups')" style="cursor:pointer">策略组 <span data-sort-arrow="src:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="srcBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-nodes">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">个人节点 <small class="text-secondary fw-normal">粘贴分享链接，自动转为 Clash 节点并随订阅发布</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2"></i><span>影响链路：个人节点 → 策略组 → 订阅发布</span></div>
      </div>
      <button class="btn btn-primary" onclick="openAddNodeModal()"><i class="bi bi-plus-lg"></i> 添加个人节点</button>
    </div>
    <div id="nodeBulkBar" class="bulk-bar">
      <span class="fw-semibold small" id="nodeBulkCount">已选 0 个</span>
      <button type="button" class="btn btn-sm btn-outline-success" onclick="batchPersonalAction('enable')"><i class="bi bi-check-circle"></i> 批量启用</button>
      <button type="button" class="btn btn-sm btn-outline-warning" onclick="batchPersonalAction('disable')"><i class="bi bi-pause-circle"></i> 批量停用</button>
      <button type="button" class="btn btn-sm btn-primary" onclick="openBatchPersonalGroupModal()"><i class="bi bi-diagram-3"></i> 批量分组</button>
      <button type="button" class="btn btn-sm btn-outline-secondary ms-auto" onclick="clearNodeSelection()">清空选择</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th style="width:36px"><input class="form-check-input" type="checkbox" id="nodeCheckAll" onchange="toggleSelectAllNodes(this.checked)" title="全选"></th>
        <th onclick="sortBy('node','enabled')" style="cursor:pointer">状态 <span data-sort-arrow="node:enabled"></span></th>
        <th onclick="sortBy('node','name')" style="cursor:pointer">名称 <span data-sort-arrow="node:name"></span></th>
        <th onclick="sortBy('node','groups')" style="cursor:pointer">策略组 <span data-sort-arrow="node:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="nodeBody"></tbody>
    </table></div>
    <pre id="nodePreview" class="logbox border rounded p-2 mt-3" style="display:none"></pre>
    <div class="small text-secondary mt-2">个人节点随全量订阅发布；策略组决定节点加入 Clash 配置里的哪些策略组。默认全部加入。添加后点“立即构建并发布订阅”生效。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-upnodes">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
      <div>
        <h2 class="card-title h5 mb-1">机场节点 <small class="text-secondary fw-normal">搜索、停用、批量分配策略组；改完需发布生效</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2"></i><span>来自「机场来源」快照，支持多选批量启用/停用/分配策略组，变更将在下次构建发布后写入订阅</span></div>
      </div>
      <button class="btn btn-outline-secondary" onclick="loadUpnodes()"><i class="bi bi-arrow-clockwise"></i> 刷新列表</button>
    </div>
    <div class="d-flex flex-wrap gap-2 mb-2">
      <select id="upSource" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部来源</option>
      </select>
      <select id="upCountry" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部国家</option>
      </select>
      <input id="upFilter" class="form-control" placeholder="搜索：名称 / 服务器 / 协议 / 来源，例如 日本、洛杉矶、vless" style="flex:1;min-width:260px" oninput="applyUpFilter()">
      <select id="upStatus" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部节点</option>
        <option value="enabled">仅已启用</option>
        <option value="disabled">仅已停用</option>
        <option value="modified">仅已修改</option>
      </select>
    </div>
    <div id="upStats" class="small text-secondary mb-2"></div>
    <div id="upBulkBar" class="bulk-bar">
      <span class="fw-semibold small" id="upBulkCount">已选 0 个</span>
      <button type="button" class="btn btn-sm btn-outline-primary" onclick="selectAllFilteredUp()"><i class="bi bi-check2-square"></i> 全选当前筛选</button>
      <button type="button" class="btn btn-sm btn-outline-success" onclick="batchUpAction('enable')"><i class="bi bi-check-circle"></i> 批量启用</button>
      <button type="button" class="btn btn-sm btn-outline-warning" onclick="batchUpAction('disable')"><i class="bi bi-pause-circle"></i> 批量停用</button>
      <button type="button" class="btn btn-sm btn-primary" onclick="openBatchUpGroupModal()"><i class="bi bi-diagram-3"></i> 批量分组</button>
      <button type="button" class="btn btn-sm btn-outline-secondary" onclick="batchUpAction('reset')"><i class="bi bi-arrow-counterclockwise"></i> 恢复默认</button>
      <button type="button" class="btn btn-sm btn-outline-secondary ms-auto" onclick="clearUpSelection()">清空选择</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th style="width:36px"><input class="form-check-input" type="checkbox" id="upCheckAll" onchange="toggleSelectAllVisibleUp(this.checked)" title="全选当前筛选"></th>
        <th onclick="sortBy('up','enabled','renderUpnodes')" style="cursor:pointer">状态 <span data-sort-arrow="up:enabled"></span></th>
        <th onclick="sortBy('up','name','renderUpnodes')" style="cursor:pointer">名称 <span data-sort-arrow="up:name"></span></th>
        <th onclick="sortBy('up','type','renderUpnodes')" style="cursor:pointer">协议 <span data-sort-arrow="up:type"></span></th>
        <th onclick="sortBy('up','region','renderUpnodes')" style="cursor:pointer">地区 <span data-sort-arrow="up:region"></span></th>
        <th onclick="sortBy('up','groups','renderUpnodes')" style="cursor:pointer">策略组 <span data-sort-arrow="up:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="upBody"></tbody>
    </table></div>
    <div id="upEmpty" class="small text-secondary py-2" style="display:none">没有匹配的节点，换个关键字试试。</div>
    <div class="small text-secondary mt-2">节点状态与策略组修改保存在覆盖规则中，点击「立即构建并发布订阅」后写入最终订阅。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-groups">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
      <div>
        <h2 class="card-title h5 mb-1">策略组管理 <small class="text-secondary fw-normal">全部分组可编辑；公共组新用户注册时自动获得一份，私有组只有自己可见；改完需点“立即构建并发布订阅”生效</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2"></i><span>策略组聚合「节点资源」并被「分流规则」引用，调整后需在运营总览或发布记录页重新发布</span></div>
      </div>
      <button class="btn btn-outline-secondary" onclick="loadGroups()"><i class="bi bi-arrow-clockwise"></i> 刷新</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th onclick="sortBy('group','idx','renderGroups')" style="cursor:pointer">序号 <span data-sort-arrow="group:idx"></span></th>
        <th onclick="sortBy('group','name','renderGroups')" style="cursor:pointer">组名 <span data-sort-arrow="group:name"></span></th>
        <th onclick="sortBy('group','type','renderGroups')" style="cursor:pointer">类型 <span data-sort-arrow="group:type"></span></th>
        <th onclick="sortBy('group','visibility','renderGroups')" style="cursor:pointer">属性 <span data-sort-arrow="group:visibility"></span></th>
        <th onclick="sortBy('group','sortorder','renderGroups')" style="cursor:pointer">排序 <span data-sort-arrow="group:sortorder"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="groupBody"></tbody>
    </table></div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-primary" onclick="openAddGroupModal()"><i class="bi bi-plus-lg"></i> 新建分组</button>
    </div>
    <div class="small text-secondary mt-2">节点加入哪个组由订阅源/节点的「策略组」勾选决定（缺省 = 全部公共组）。公共组是模板：新用户注册时复制一份，之后各自修改互不影响；私有组只在创建人名下。分组也可作为分流规则的目标。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-rules-builtin">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-1">内置分流规则 <small class="text-secondary fw-normal">修改内置规则目标；同时生效于 Clash 与 Shadowrocket</small></h2>
      <div class="impact-note mb-2"><i class="bi bi-diagram-2"></i><span>影响链路：内置规则目标 → 策略组 → 订阅发布（改目标后需重新构建并发布生效）</span></div>
      <div class="d-flex flex-wrap gap-2 mb-2 align-items-center">
        <input id="builtinFilter" class="form-control" placeholder="筛选：服务 / 匹配内容 / 目标，例如 Apple、YouTube、DIRECT" style="flex:1;min-width:240px" oninput="applyBuiltinFilter()">
        <button class="btn btn-outline-primary" id="btnRefreshRules" onclick="refreshRules()"><i class="bi bi-cloud-arrow-down"></i> 更新规则</button>
        <button class="btn btn-outline-secondary" onclick="resetAllOverrides()"><i class="bi bi-arrow-counterclockwise"></i> 全部恢复默认</button>
      </div>
      <div class="table-responsive"><table class="table table-hover align-middle">
        <thead><tr>
          <th onclick="sortBuiltin('idx')" style="cursor:pointer"># <span id="sortArrow-idx"></span></th>
          <th onclick="sortBuiltin('label')" style="cursor:pointer">服务 <span id="sortArrow-label"></span></th>
          <th onclick="sortBuiltin('match')" style="cursor:pointer">匹配 <span id="sortArrow-match"></span></th>
          <th onclick="sortBuiltin('default')" style="cursor:pointer">默认分组 <span id="sortArrow-default"></span></th>
          <th onclick="sortBuiltin('effective')" style="cursor:pointer">当前分组 <span id="sortArrow-effective"></span></th>
          <th>操作</th></tr></thead>
        <tbody id="builtinBody"></tbody>
      </table></div>
      <div id="builtinEmpty" class="small text-secondary py-2" style="display:none">没有匹配的内置规则，换个关键字试试。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-rules-personal">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-1">个人分流规则 <small class="text-secondary fw-normal">高优先级；同时生效于 Clash 与 Shadowrocket</small></h2>
      <div class="impact-note mb-2"><i class="bi bi-diagram-2"></i><span>影响链路：个人规则（优先匹配）→ 策略组 → 订阅发布</span></div>
      <div class="d-flex flex-wrap gap-2 mb-2">
        <input id="ruleFilter" class="form-control" placeholder="筛选：类型 / 匹配内容 / 目标 / 备注，例如 apple、DOMAIN" style="flex:1;min-width:240px" oninput="applyPersonalFilter()">
      </div>
      <div class="table-responsive"><table class="table table-hover align-middle">
        <thead><tr>
          <th onclick="sortBy('rule','enabled')" style="cursor:pointer">状态 <span data-sort-arrow="rule:enabled"></span></th>
          <th onclick="sortBy('rule','type')" style="cursor:pointer">类型 <span data-sort-arrow="rule:type"></span></th>
          <th onclick="sortBy('rule','value')" style="cursor:pointer">匹配内容 <span data-sort-arrow="rule:value"></span></th>
          <th onclick="sortBy('rule','target')" style="cursor:pointer">目标策略 <span data-sort-arrow="rule:target"></span></th>
          <th onclick="sortBy('rule','comment')" style="cursor:pointer">备注 <span data-sort-arrow="rule:comment"></span></th>
          <th>操作</th></tr></thead>
        <tbody id="ruleBody"></tbody>
      </table></div>
      <div id="ruleEmpty" class="small text-secondary py-2" style="display:none">没有匹配的个人规则，换个关键字试试。</div>
      <div class="d-flex flex-wrap gap-2 mt-3">
        <button class="btn btn-primary" onclick="openAddRuleModal()"><i class="bi bi-plus-lg"></i> 添加规则</button>
      </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-users">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">已注册账号</h2>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr>
        <th onclick="sortBy('users','username')" style="cursor:pointer">用户名 <span data-sort-arrow="users:username"></span></th>
        <th onclick="sortBy('users','created')" style="cursor:pointer">注册时间 <span data-sort-arrow="users:created"></span></th>
        <th onclick="sortBy('users','email')" style="cursor:pointer">邮箱 <span data-sort-arrow="users:email"></span></th>
        <th onclick="sortBy('users','disabled')" style="cursor:pointer">状态 <span data-sort-arrow="users:disabled"></span></th>
        <th style="width:190px">操作</th></tr></thead>
      <tbody id="usersBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-regcodes">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 d-flex justify-content-between align-items-center">注册码 <small class="text-secondary fw-normal">注册必须凭有效注册码；没有可用注册码时注册页不提供表单</small>
      <button class="btn btn-outline-secondary" onclick="loadRegCodes()"><i class="bi bi-arrow-clockwise"></i> 刷新</button></h2>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr>
        <th>注册码</th><th>可用次数</th><th>已用</th><th>状态</th><th>备注</th><th>创建时间</th><th style="width:230px">操作</th></tr></thead>
      <tbody id="regCodesBody"></tbody>
    </table></div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-primary" onclick="openAddRegCodeModal()"><i class="bi bi-plus-lg"></i> 新增注册码</button>
    </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-account">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">账户信息</h2>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">用户名</div>
      <div class="col-sm-9"><strong id="accUsername">—</strong> <span id="accAdminBadge"></span></div>
    </div>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">注册时间</div>
      <div class="col-sm-9" id="accCreated">—</div>
    </div>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">邮箱</div>
      <div class="col-sm-9"><span id="accEmail">—</span> <button class="btn btn-outline-primary" onclick="openEmailModal()"><i class="bi bi-envelope"></i> 修改邮箱</button></div>
    </div>
    <div class="row g-3 align-items-center">
      <div class="col-sm-3 text-secondary">密码</div>
      <div class="col-sm-9"><button class="btn btn-outline-primary" onclick="openChangePwModal()"><i class="bi bi-lock"></i> 修改密码</button></div>
    </div>
  </div></div>
  <div class="card mb-3 border-danger"><div class="card-body">
    <h2 class="card-title h5 text-danger">删除账号</h2>
    <p class="text-secondary mb-3">删除后，你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除，无法恢复。</p>
    <div id="accDeleteZone"></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-settings">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">匿名访问模式设置</h2>
    <p class="text-secondary small mb-3">开启后，未登录访客可直接以匿名身份体验全部订阅管理与构建功能，关闭网页后自动结束服务并记录后台日志。</p>
    <div class="row g-3 align-items-end">
      <div class="col-md-4">
        <div class="form-check form-switch mb-2">
          <input class="form-check-input" type="checkbox" id="anonEnabled" checked>
          <label class="form-check-label" for="anonEnabled">启用匿名访问模式</label>
        </div>
      </div>
      <div class="col-md-3"><label class="form-label">单 IP 并发上限</label><input type="number" class="form-control" id="anonMaxPerIp" min="1" max="50" value="3"></div>
      <div class="col-md-3"><label class="form-label">全站并发上限</label><input type="number" class="form-control" id="anonMaxTotal" min="1" max="500" value="30"></div>
      <div class="col-md-2"><button class="btn btn-primary w-100" onclick="saveAnonSettings()"><i class="bi bi-save"></i> 保存设置</button></div>
    </div>
  </div></div>
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">邮件发送设置（SMTP）</h2>
    <p class="text-secondary small mb-3">用于发送邮箱验证和密码重置邮件。Brevo 示例：服务器 <code>smtp-relay.brevo.com</code>，端口 <code>587</code>，加密 STARTTLS，账号为 Brevo 登录邮箱，密码为 Brevo 的 SMTP 密钥。</p>
    <div class="row g-2">
      <div class="col-md-4"><label class="form-label">SMTP 服务器</label><input type="text" class="form-control" id="smtpHost" placeholder="smtp-relay.brevo.com"></div>
      <div class="col-md-2"><label class="form-label">端口</label><input type="text" class="form-control" id="smtpPort" placeholder="587"></div>
      <div class="col-md-3"><label class="form-label">加密方式</label><select class="form-select" id="smtpTls"><option value="starttls">STARTTLS</option><option value="ssl">SSL</option><option value="none">无</option></select></div>
      <div class="col-md-3"><label class="form-label">发件人名称</label><input type="text" class="form-control" id="smtpFromName" placeholder="多订阅分组分流系统"></div>
      <div class="col-md-4"><label class="form-label">账号</label><input type="text" class="form-control" id="smtpUser" autocomplete="off"></div>
      <div class="col-md-4"><label class="form-label">密码 / 密钥</label><input type="password" class="form-control" id="smtpPass" autocomplete="new-password" placeholder="留空不修改"></div>
      <div class="col-md-4"><label class="form-label">发件人邮箱</label><input type="email" class="form-control" id="smtpFrom" placeholder="you@example.com"></div>
    </div>
    <div class="d-flex gap-2 flex-wrap align-items-center mt-3">
      <button class="btn btn-primary" onclick="saveSmtp()"><i class="bi bi-save"></i> 保存设置</button>
      <input type="email" class="form-control" id="smtpTestTo" placeholder="测试收件邮箱（留空发给自己）" style="max-width:260px">
      <button class="btn btn-outline-secondary" onclick="testSmtp()"><i class="bi bi-send"></i> 发送测试邮件</button>
    </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-audit">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">当前在线匿名会话</h2>
        <div class="impact-note"><i class="bi bi-incognito"></i><span>关闭全部面板网页或心跳超时后自动销毁会话与订阅产物</span></div>
      </div>
      <button class="btn btn-outline-secondary" onclick="loadAudit()"><i class="bi bi-arrow-clockwise"></i> 刷新</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr><th>会话标识</th><th>客户端 IP</th><th>页面数</th><th>操作次数</th><th>空闲秒数</th><th>状态</th><th>User-Agent</th><th>操作</th></tr></thead>
      <tbody id="activeAnonBody"></tbody>
    </table></div>
  </div></div>
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <h2 class="card-title h5 mb-0">后台日志</h2>
      <div class="d-flex flex-wrap gap-2">
        <select id="auditCategory" class="form-select form-select-sm" style="width:auto" onchange="loadAudit()">
          <option value="all">全部日志</option>
          <option value="anon">仅匿名访问</option>
          <option value="account">账号与管理</option>
        </select>
        <input id="auditQuery" class="form-control form-control-sm" placeholder="搜索会话 / IP / 动作 / 详情" style="width:220px" onkeydown="if(event.key==='Enter')loadAudit()">
        <button class="btn btn-sm btn-primary" onclick="loadAudit()"><i class="bi bi-search"></i> 查询</button>
      </div>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>详情</th></tr></thead>
      <tbody id="auditLogBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-log">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
      <div>
        <h2 class="card-title h5 mb-1">发布记录</h2>
        <div class="impact-note"><i class="bi bi-diagram-2"></i><span>汇总机场来源、节点资源与策略分流规则，生成最终 Clash / V2Ray / Shadowrocket 订阅</span></div>
      </div>
      <button class="btn btn-primary" id="btnLogRebuild" onclick="rebuild()"><i class="bi bi-arrow-clockwise"></i> 立即构建并发布订阅</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr><th>序号</th><th>时间</th><th>类型</th><th>摘要</th></tr></thead>
      <tbody id="buildRecordsBody"></tbody>
    </table></div>
    <div id="buildPager" class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-2"></div>
    <div id="buildRecordsEmpty" class="text-secondary py-2" style="display:none">（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）</div>
  </div></div>
  <div class="card mb-3" id="logCard"><div class="card-body">
    <h2 class="card-title h5">构建日志详情</h2>
    <pre id="buildLog" class="logbox border rounded p-2 mb-0"></pre>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-subs">
  <div id="anomalyZone" class="mb-3" style="display:none"></div>
  <div id="noSourceAlert" class="alert alert-warning mb-3" style="display:none">
    <i class="bi bi-exclamation-triangle"></i> 还没有订阅链接或个人节点，构建出的订阅将没有节点。请至少添加一个订阅链接或个人节点。
    <a class="alert-link" href="__PREFIX__/sources">去添加</a>
  </div>
  <div id="healthKpis" class="kpi-grid mb-3"></div>
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2">
      <div>
        <h2 class="card-title h5 mb-1">HTTPS 订阅地址（复制、扫码或一键导入）</h2>
        <div class="impact-note" id="overviewSubNote"><i class="bi bi-clock"></i><span>系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布</span></div>
      </div>
      <div class="d-flex flex-wrap gap-2">
      <a class="btn btn-outline-primary" href="__PREFIX__/guide" target="_blank"><i class="bi bi-book"></i> 使用说明</a>
      <button class="btn btn-outline-danger" onclick="resetSubToken()"><i class="bi bi-arrow-repeat"></i> 重置订阅链接</button>
      <button class="btn btn-primary" id="btnRebuild" onclick="rebuild()"><i class="bi bi-arrow-clockwise"></i> 立即构建并发布订阅</button>
      </div>
    </div>
    <div id="subLinks" class="mt-3"></div>
  </div></div>
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">推荐客户端</h2>
    <div class="small text-secondary mb-2">系统</div>
    <div class="row g-2" id="clientPlatforms"></div>
    <hr>
    <div class="small text-secondary mb-2" id="clientListTitle">客户端</div>
    <div id="clientList"></div>
  </div></div>
  </div>
</main>

<div class="toast-container position-fixed bottom-0 end-0 p-3">
  <div id="toast" class="toast align-items-center text-bg-success border-0" role="alert" aria-live="assertive" aria-atomic="true">
    <div class="d-flex">
      <div class="toast-body" id="toastBody"></div>
      <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
    </div>
  </div>
</div>

<div class="modal fade" id="appModal" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog">
    <div class="modal-content">
      <div class="modal-header">
        <h5 class="modal-title" id="modalTitle"></h5>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body" id="modalBody"></div>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="modalCancelBtn" data-bs-dismiss="modal">取消</button>
        <button type="button" class="btn btn-primary" id="modalSaveBtn" onclick="modalSave()">保存</button>
      </div>
    </div>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js" integrity="sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz" crossorigin="anonymous"></script>
<script>
const P = "__PREFIX__";
const ACTIVE_TAB = "__ACTIVE_TAB__";
const ME = __ME__;
const IS_ADMIN = __IS_ADMIN__;
const IS_ANON = __IS_ANON__;
const SSO_AUTH_URL = __SSO_AUTH_URL__;
const RULE_TYPES = __RULE_TYPES__;
const TARGETS = __TARGETS__;
const SUBS = __SUBS__;
const PGROUPS = __PGROUPS__;
const PUBLIC_PGROUPS = __PUBLIC_PGROUPS__;
const COUNTRY_GROUPS = __COUNTRY_GROUPS__;
let state = {sources: [], rules: [], nodes: [], overrides: [], builtin: [], users: []};
let builtinSort = {key: null, dir: 1};
function sortBuiltin(key){
  if(builtinSort.key === key) builtinSort.dir *= -1;
  else builtinSort = {key, dir: 1};
  render();
  ['idx','label','match','default','effective'].forEach(k=>{
    const el = document.getElementById('sortArrow-' + k);
    if(el) el.textContent = builtinSort.key === k ? (builtinSort.dir > 0 ? '▲' : '▼') : '';
  });
}
const tableSorts = {group: {key:'idx', dir:1}};
function sortRows(rows, table, getters){
  const s = tableSorts[table];
  if(!s || !s.key || !getters[s.key]) return rows;
  const g = getters[s.key];
  return rows.slice().sort((a, b)=>{
    const va = g(a), vb = g(b);
    const c = (typeof va === 'number' && typeof vb === 'number') ? va - vb
      : String(va ?? '').localeCompare(String(vb ?? ''), 'zh', {numeric: true});
    return c * s.dir;
  });
}
function sortBy(table, key, fn){
  const s = tableSorts[table] || {key: null, dir: 1};
  if(s.key === key) s.dir *= -1; else { s.key = key; s.dir = 1; }
  tableSorts[table] = s;
  (fn ? window[fn] : render)();
  document.querySelectorAll(`[data-sort-arrow^="${table}:"]`).forEach(el=>{
    const k = el.dataset.sortArrow.split(':')[1];
    el.textContent = s.key === k ? (s.dir > 0 ? '▲' : '▼') : '';
  });
}

// ---- i18n (zh default; en via text-node dictionary) ----
const I18N_EN = {
'多订阅分组分流系统':'Multi-Subscription Group Routing System',
'运营总览':'Overview','机场来源':'Airports','节点资源':'Nodes','策略与规则':'Policies & Rules','发布记录':'Publish Log',
'策略组管理':'Policy Groups','内置分流规则':'Built-in Rules','个人分流规则':'Personal Rules',
'拉取失败':'Fetch Failed','重试':'Retry','查看错误':'View Error','最后成功时间':'Last Success','覆盖国家':'Countries','变化数':'Delta','策略组':'Policy Groups',
'机场数':'Airports','可用节点':'Available Nodes','异常数':'Anomalies','最近发布时间':'Last Published','尚未发布':'Not published yet',
'操作方式':'Action','调整方式':'Mode','覆盖为所选策略组':'Replace with selected groups','追加所选策略组':'Add selected groups','从所选策略组移除':'Remove selected groups','目标策略组':'Target Policy Groups',
'全部健康':'All healthy','需要处理':'Needs attention','待发布变更':'Pending publish','已同步':'Synced','立即发布':'Publish Now',
'全选当前筛选':'Select Filtered','批量启用':'Enable Selected','批量停用':'Disable Selected','批量分组':'Assign Groups','恢复默认':'Reset Default','清空选择':'Clear Selection',
'调度链路':'Pipeline','1. 机场来源':'1. Airports','2. 节点资源':'2. Nodes','3. 策略组':'3. Policy Groups','4. 订阅发布':'4. Publish',
'拉取并合并上游订阅源，直接影响「节点资源」与后续策略组分配（需发布生效）':'Fetch & merge upstream sources; affects Nodes and Policy Groups (requires publish).',
'影响链路：个人节点 → 策略组 → 订阅发布':'Impact: Personal Nodes → Policy Groups → Publish',
'来自「机场来源」快照，支持多选批量启用/停用/分配策略组，变更将在下次构建发布后写入订阅':'From Airport snapshots; supports multi-select enable/disable/group assignment (published on next build).',
'策略组聚合「节点资源」并被「分流规则」引用，调整后需在运营总览或发布记录页重新发布':'Policy groups aggregate Nodes and are referenced by Rules; republish after changes.',
'影响链路：内置规则目标 → 策略组 → 订阅发布（改目标后需重新构建并发布生效）':'Impact: Built-in Rule Target → Policy Groups → Publish (republish to apply).',
'影响链路：个人规则（优先匹配）→ 策略组 → 订阅发布':'Impact: Personal Rules (high priority) → Policy Groups → Publish',
'汇总机场来源、节点资源与策略分流规则，生成最终 Clash / V2Ray / Shadowrocket 订阅':'Aggregates Airports, Nodes and Policy Rules into Clash / V2Ray / Shadowrocket subscriptions.',
'系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布':'Auto-fetches & publishes every 6 hours; manually publish after source/node/policy edits.',
'节点状态与策略组修改保存在覆盖规则中，点击「立即构建并发布订阅」后写入最终订阅。':'Node status and group overrides take effect in subscriptions after Build & Publish Now.',
'主页':'Home','订阅管理':'Subscriptions','节点管理':'Nodes','机场节点':'Airport Nodes','个人节点':'Personal Nodes','分组分流':'Groups & Rules',
'分组管理':'Groups','内置规则':'Built-in Rules','个人规则':'Personal Rules','构建日志':'Build Log',
'构建记录':'Build Records','构建日志详情':'Build Log Detail','手动构建':'Manual','自动构建':'Auto','摘要':'Summary','时间':'Time','无变化':'No changes','今天':'Today','昨天':'Yesterday','包含国家分组（成员后引用全部国家分组）':'Include country groups (reference all country groups after members)','默认分组':'Default Group','当前分组':'Current Group','默认分组（管理员）':'Default Group (Admin)','改默认分组对全部用户生效。':'Changing the default applies to all users.','待构建':'Pending build','自定义':'Custom','内联':'Inline','链接':'Link','内置':'Built-in',
'账号管理':'Accounts','设置':'Settings','序号':'No.','排序':'Order','更新规则':'Update Rules','确认文字不正确':'Confirmation text does not match','请输入「':'Type “','」确认删除':'” to confirm deletion','账户信息':'Account','状态':'Status','正常':'Active','已禁用':'Disabled','禁用':'Disable','启用':'Enable','已禁用':'Disabled','已启用':'Enabled','删除账号':'Delete Account','删除我的账号':'Delete My Account','修改邮箱':'Change Email','账号已删除':'Account deleted','删除失败':'Delete failed','请输入密码':'Please enter your password','输入密码确认':'Enter password to confirm','管理员账号不能删除。':'The admin account cannot be deleted.','管理员账号不能禁用':'The admin account cannot be disabled','只有管理员可以禁用账号':'Only the admin can disable accounts','账号已被禁用，请联系管理员':'Account disabled. Please contact the admin.','删除后，你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除，无法恢复。':'Deleting removes all your subscription links, sources, nodes, groups, rules and build records. This cannot be undone.','此操作无法撤销：你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除。':'This cannot be undone: all your subscription links, sources, nodes, groups, rules and build records will be deleted.','联系管理员':'Contact Admin','重置订阅链接':'Reset Subscription Links','订阅链接已重置':'Subscription links reset','重置失败':'Reset failed','确定重置订阅链接？旧链接将立即失效，所有客户端需要重新导入新链接。怀疑链接泄露时使用。':'Reset your subscription links? The old links stop working immediately and every client must import the new ones. Use this if you suspect a leak.','欢迎回来':'Welcome back','上午好':'Good morning','中午好':'Good noon','下午好':'Good afternoon','晚上好':'Good evening','夜深了':'Working late','上一页':'Prev','下一页':'Next','关闭':'Close','正在拉取规则文件并检测全部链接规则集，请稍候…':'Fetching rule files and checking all linked rule sets…','已更新':'Updated','沿用旧快照':'Old snapshot kept','正常':'OK','失效':'Broken','面板拉取的规则文件':'Rule files fetched by the panel','链接规则集检测':'Linked rule set check','序号（排序，数字越小越靠前）':'Order (smaller = earlier)','留空自动排到最后':'Leave empty to append at the end','序号（起始号，之后依次递增）':'Order (starting number, then increments)','注册码管理':'Reg Codes','退出登录':'Log Out','修改密码':'Change Password','用户菜单':'User Menu',
'主题：自动 / 浅色 / 深色（点击切换）':'Theme: Auto / Light / Dark (click to switch)',
'纯净专线':'Clean Line','专线自动选择':'Premium Auto','自动选择':'Auto Select','漏网之鱼':'Catch-All','故障转移':'Fallback',
'挖矿专用':'Mining','国家分组':'Country Groups','其他国家自动选择':'Other Countries Auto',
'US自动选择':'US Auto','JP自动选择':'JP Auto','SG自动选择':'SG Auto','TW自动选择':'TW Auto','KR自动选择':'KR Auto',
'HK自动选择':'HK Auto','GB自动选择':'GB Auto','IN自动选择':'IN Auto','DE自动选择':'DE Auto',
'保存':'Save','取消':'Cancel','确定':'OK','确认':'Confirm','删除':'Delete','编辑':'Edit','添加':'Add','新建':'New',
'复制':'Copy','刷新':'Refresh','刷新列表':'Refresh List','拉取':'Fetch','拉取最新':'Fetch Latest','拉取中':'Fetching','查看':'View','查看节点':'View Nodes',
'重置':'Reset','清空':'Clear','全选':'Select All','全部展开':'Expand All','全部收起':'Collapse All',
'全部恢复默认':'Reset All to Default','立即构建并发布订阅':'Build & Publish Now','使用说明':'User Guide','绑定邮箱':'Bind Email','邮箱':'Email','已验证':'Verified','未验证':'Unverified','未绑定':'Not bound','当前邮箱':'Current Email','新邮箱（找回密码用）':'New Email (for password recovery)','保存后会向新邮箱发送验证邮件，点击邮件中的链接完成验证。':'A verification email will be sent to the new address; click the link in it to verify.','请输入邮箱':'Please enter an email','验证邮件已发送，请到邮箱点击链接完成验证':'Verification email sent — click the link in your email to verify.','邮箱已保存':'Email saved','邮箱格式不正确':'Invalid email address','邮箱已被使用':'Email already in use','请求太频繁，请稍后再试':'Too many requests. Please try again later.','邮件发送设置（SMTP）':'Mail (SMTP) Settings','SMTP 服务器':'SMTP Host','端口':'Port','加密方式':'Encryption','发件人名称':'From Name','账号':'Username','密码 / 密钥':'Password / Key','发件人邮箱':'From Email','留空不修改':'Leave blank to keep','已保存（留空不修改）':'Saved (leave blank to keep)','保存设置':'Save Settings','发送测试邮件':'Send Test Email','测试邮件已发送':'Test email sent','发送失败':'Send failed','保存失败':'Save failed','测试收件邮箱（留空发给自己）':'Test recipient (blank = yourself)','收件邮箱格式不正确':'Invalid recipient email','端口必须是数字':'Port must be a number','只有管理员可以修改邮件设置':'Only the admin can change mail settings','验证邮件发送失败：':'Failed to send verification email: ','生成注册码':'Generate Code',
'添加注册码':'Add Code','添加订阅':'Add Subscription','添加个人节点':'Add Personal Node','添加规则':'Add Rule',
'添加个人规则':'Add Personal Rule','编辑个人规则':'Edit Personal Rule','新建分组':'New Group','去添加':'Add One','返回登录':'Back to Login',
'登录':'Log In','注册':'Register','编辑订阅源':'Edit Subscription','添加订阅源':'Add Subscription',
'名称':'Name','订阅名称':'Subscription Name','订阅链接':'Subscription URL','节点链接':'Node Link','协议':'Protocol',
'服务器':'Server','端口':'Port','类型':'Type','组名':'Group Name','属性':'Visibility','备注':'Note','备注（可选）':'Note (optional)',
'状态':'Status','操作':'Actions','分组':'Groups','节点数':'Nodes','最后拉取':'Last Fetched','创建时间':'Created',
'注册时间':'Registered','用户名':'Username','用户名或邮箱':'Username or Email','所属用户':'Owner','匹配':'Match','匹配内容':'Match Value',
'目标策略':'Target','当前目标':'Current Target','默认目标':'Default Target','地区':'Region','地区过滤':'Region Filter',
'引用国家组':'Include Country Group','节点信息':'Node Info','加入的策略组':'Policy Groups','系统':'System','客户端':'Clients',
'服务':'Service','节点排序':'Sort Nodes','已用数量':'Used','允许数量':'Max Uses','注册码':'Reg Code',
'公共':'Public','私有':'Private','公共（新用户注册时自动获得）':'Public (auto-granted to new users)','私有（只有自己）':'Private (only me)',
'启用':'Enable','禁用':'Disable','停用':'Disable','已启用':'Enabled','已停用':'Disabled','已禁用':'Disabled',
'可用':'Available','已用完':'Used Up','失败':'Failed','已修改':'Modified','已改':'Modified','待构建':'Pending Build',
'不限':'Unlimited','无分组':'No Group','未分组节点':'Ungrouped Nodes','全部来源':'All Sources','全部国家':'All Countries',
'全部节点':'All Nodes','全量':'All','全部国家组':'All Country Groups','其他国家':'Other Countries','不限地区':'Any Region',
'除香港外':'Excl. Hong Kong','亚洲国家组':'Asian Countries','亚洲（JP/SG/TW/KR/HK）':'Asia (JP/SG/TW/KR/HK)','不引用':'None',
'多种':'Multiple','仅已启用':'Enabled Only','仅已停用':'Disabled Only','仅已修改':'Modified Only','原始顺序':'Original Order',
'名称 A→Z':'Name A→Z','名称 Z→A':'Name Z→A','长度短→长':'Length Short→Long','长度长→短':'Length Long→Short',
'select（手动选）':'select (manual)','url-test（自动测速）':'url-test (auto)','fallback（故障转移）':'fallback',
'HTTPS 订阅地址（复制、扫码或一键导入）':'HTTPS Subscription URLs (copy, scan QR or one-click import)','一键导入':'One-Click Import','Clash 一键导入':'Clash One-Click','正在唤起客户端（链接已同步复制，若未弹出请直接粘贴）':'Launching client (URL copied to clipboard as fallback)','桌面端 v2rayN 暂不支持协议唤起，请点击「复制」后粘贴导入':'Desktop v2rayN has no URI scheme — please click Copy and paste manually','扫码导入':'Scan QR','点击放大二维码':'Click to enlarge QR code','通用链接':'Direct URL','Clash 一键导入 (clash://)':'Clash One-Click (clash://)','小火箭扫码 (sub://)':'Shadowrocket (sub://)','小火箭配置 (shadowrocket://)':'Shadowrocket Config (shadowrocket://)','复制当前链接':'Copy Current Link','打开客户端扫一扫即可导入；二维码包含你的订阅凭证，请勿分享给他人。':'Scan with your client to import. This QR code contains your private subscription token — do not share it.','我的 Clash 订阅':'My Clash Subscription',
'我的 V2Ray/Shadowrocket 订阅':'My V2Ray/Shadowrocket Subscription','我的 Shadowrocket 原生规则 (.conf)':'My Shadowrocket Rules (.conf)',
'推荐客户端':'Recommended Clients','构建输出日志':'Build Output Log','已注册账号':'Registered Accounts','订阅源':'Subscription Sources',
'节点与规则管理后台':'Node & Rules Admin','使用 proxy-provider：':'Use proxy-provider: ','启用该订阅源':'Enable this source','启用该规则':'Enable this rule',
'无节点成员':'No members','请至少添加一个订阅链接':'Please add at least one subscription link','请先添加订阅链接或个人节点':'Add a subscription link or a personal node first','还没有订阅链接或个人节点，构建出的订阅将没有节点。请至少添加一个订阅链接或个人节点。':'No subscription links or personal nodes yet — the built subscription would have no nodes. Please add at least one.','（北京时间）':'(Beijing Time)',
'原密码':'Current Password','新密码（至少 8 位）':'New Password (min 8 chars)','再次输入新密码':'Confirm New Password',
'密码（至少 8 位）':'Password (min 8 chars)','再次输入密码':'Confirm Password','用户名（3-32 位字母/数字/._-）':'Username (3-32 letters/digits/._-)',
'注册码（留空自动生成）':'Reg Code (blank = auto-generate)','允许数量（0=不限）':'Max Uses (0 = unlimited)',
'测速间隔秒（可选，url-test/fallback）':'Test Interval Sec (optional, url-test/fallback)','容差（可选，url-test）':'Tolerance (optional, url-test)',
'名称（留空用链接里的名字）':'Name (blank = use link name)',
'前置引用（逗号分隔，可填组名/DIRECT/REJECT，如: 专线自动选择，故障转移）':'Prepend Refs (comma-separated, group names/DIRECT/REJECT)',
'后置引用（逗号分隔，如: DIRECT）':'Append Refs (comma-separated, e.g. DIRECT)','成员含香港等跨区节点（宽池）':'Wide pool (include cross-region nodes like HK)',
'跳过证书':'Skip Cert Verify','混合':'Mixed','默认 180 / 300':'Default 180 / 300','默认 25':'Default 25',
'筛选节点…':'Filter nodes…','如: 新订阅':'e.g. New Airport','如: 游戏加速':'e.g. Game Boost',
'搜索：名称 / 服务器 / 协议 / 来源，例如 日本、洛杉矶、vless':'Search: name / server / protocol / source, e.g. Japan, LA, vless',
'筛选：服务 / 匹配内容 / 目标，例如 Apple、YouTube、DIRECT':'Filter: service / match / target, e.g. Apple, YouTube, DIRECT',
'筛选：类型 / 匹配内容 / 目标 / 备注，例如 apple、DOMAIN':'Filter: type / match / target / note, e.g. apple, DOMAIN',
'域名/关键词/IP-CIDR (如 example.com)':'Domain / keyword / IP-CIDR (e.g. example.com)',
'粘贴 vless:// / vmess:// / trojan:// / ss:// / hysteria2:// 链接':'Paste a vless:// / vmess:// / trojan:// / ss:// / hysteria2:// link',
'美国':'United States','日本':'Japan','新加坡':'Singapore','香港':'Hong Kong','台湾':'Taiwan','韩国':'South Korea',
'英国':'United Kingdom','印度':'India','德国':'Germany','法国':'France','荷兰':'Netherlands','澳大利亚':'Australia',
'加拿大':'Canada','巴西':'Brazil','俄罗斯':'Russia','土耳其':'Turkey','越南':'Vietnam','泰国':'Thailand',
'菲律宾':'Philippines','马来西亚':'Malaysia','印度尼西亚':'Indonesia','西班牙':'Spain','意大利':'Italy',
'瑞士':'Switzerland','瑞典':'Sweden','希腊':'Greece','以色列':'Israel','沙特':'Saudi Arabia','阿联酋':'UAE',
'南非':'South Africa','墨西哥':'Mexico','阿根廷':'Argentina','智利':'Chile','哥伦比亚':'Colombia','尼日利亚':'Nigeria',
'US 美国':'US United States','JP 日本':'JP Japan','SG 新加坡':'SG Singapore','HK 香港':'HK Hong Kong','TW 台湾':'TW Taiwan',
'KR 韩国':'KR South Korea','GB 英国':'GB United Kingdom','IN 印度':'IN India','DE 德国':'DE Germany',
'已保存':'Saved','已删除':'Deleted','已复制':'Copied','已更新':'Updated','保存失败':'Save failed','删除失败':'Delete failed',
'修改失败':'Update failed','添加失败':'Add failed','新建失败':'Create failed','更新失败':'Update failed','操作失败':'Operation failed',
'密码已修改':'Password changed','已恢复默认':'Restored to default','已全部恢复默认':'All restored to default','已生效':'Applied',
'已更新，构建后生效':'Updated, takes effect after build','策略组已更新':'Policy groups updated','分组已保存':'Group saved',
'国家分组已保存':'Country groups saved','规则已保存':'Rule saved','订阅列表已保存':'Subscriptions saved',
'已移出全部策略组':'Removed from all policy groups','构建发布成功':'Build & publish succeeded','构建出错':'Build error',
'正在拉取并构建订阅，请稍候...':'Fetching & building, please wait...','正在执行 publish.py --force ...':'Running publish.py --force ...',
'正在构建并发布订阅，请稍候…':'Building & publishing subscriptions, please wait…',
'正在拉取上游订阅源并生成最新配置，完成后将自动刷新构建记录。':'Fetching upstream sources and generating configs. Build records will refresh automatically when done.',
'查看发布记录':'View Build Log','正在构建中…':'Building…','构建已完成':'Build finished',
'构建请求失败或超时，请稍后刷新查看构建日志':'Build request failed or timed out — refresh later to check the build log',
'原密码不正确':'Current password is incorrect','两次输入的新密码不一致':'New passwords do not match','两次输入的密码不一致':'Passwords do not match',
'新密码至少 8 位':'New password must be at least 8 characters','密码至少 8 位':'Password must be at least 8 characters',
'请填写组名':'Please enter a group name','请填写匹配内容':'Please enter a match value','请填写名称和订阅地址':'Please enter name and subscription URL',
'请粘贴一条 V2Ray 链接':'Please paste a V2Ray link','请至少选择一个策略组':'Select at least one policy group',
'至少要加入一个分组':'Join at least one group','至少要加入一个策略组':'Join at least one policy group','请输入密码':'Please enter password',
'组名不能为空':'Group name cannot be empty','没有匹配的节点，换个关键字试试。':'No matching nodes, try another keyword.',
'没有匹配的内置规则，换个关键字试试。':'No matching built-in rules, try another keyword.',
'没有匹配的个人规则，换个关键字试试。':'No matching personal rules, try another keyword.','没有可更新的内容':'Nothing to update',
'暂无注册账号':'No registered accounts','暂无注册码，点「生成注册码」或直接添加':'No reg codes yet. Click Generate Code or add one.',
'（无成员列表）':'(no member list)','（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）':'(No build records yet. Click Build & Publish Now and your build log will be kept here.)',
'确定删除该个人节点？':'Delete this personal node?','确定删除该订阅源？':'Delete this subscription source?',
'确定把全部内置规则恢复默认吗？':'Reset all built-in rules to default?',
'全部分组可编辑；公共组新用户注册时自动获得一份，私有组只有自己可见；改完需点“立即构建并发布订阅”生效':'All groups are editable. Public groups are auto-granted to new users; private groups are only visible to you. Click Build & Publish Now to apply.',
'个人节点随全量订阅发布；策略组决定节点加入 Clash 配置里的哪些策略组。默认全部加入。添加后点“立即构建并发布订阅”生效。':'Single nodes are published with the full subscription. Policy groups decide which Clash groups a node joins (all by default). Click Build & Publish Now to apply.',
'订阅节点：搜索、停用、移动分组；改完需点“立即构建并发布订阅”生效':'Upstream nodes: search, disable, move groups. Click Build & Publish Now to apply.',
'修改内置规则目标；同时生效于 Clash 与 Shadowrocket':'Change built-in rule targets; applies to both Clash and Shadowrocket.',
'高优先级；同时生效于 Clash 与 Shadowrocket':'High priority; applies to both Clash and Shadowrocket.',
'改目标后需点“立即构建并发布订阅”生效':'Click Build & Publish Now after changing targets.',
'粘贴 V2Ray 链接，自动转成 Clash 节点，随订阅一起发布':'Paste a V2Ray link to auto-convert it to a Clash node, published with your subscription.',
'他人凭注册码可在登录页注册账号；可生成多个注册码，分别限制允许注册数量（0 = 不限），用完或禁用后自动失效。当前状态：':'Others can register with a code on the login page. Multiple codes with per-code limits (0 = unlimited); exhausted or disabled codes stop working. Status: ',
'分组已新建，刷新页面后可在各处勾选':'Group created. Refresh the page to select it everywhere.',
'注册未开放，请联系管理员':'Registration is closed. Contact the admin.','注册成功，请登录':'Registered. Please log in.',
'用户名或密码错误':'Wrong username or password','尝试次数过多，请 15 分钟后再试':'Too many attempts. Try again in 15 minutes.'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
function i18nTranslate(root){
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p) return NodeFilter.FILTER_REJECT;
      const tag = p.tagName;
      if(tag==='SCRIPT'||tag==='STYLE'||tag==='TEXTAREA'||tag==='PRE'||tag==='CODE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue;
    const key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  root.querySelectorAll('[placeholder]').forEach(el=>{
    const v = el.getAttribute('placeholder');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('placeholder', I18N_EN[v.trim()]);
  });
  root.querySelectorAll('[title]').forEach(el=>{
    const v = el.getAttribute('title');
    if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute('title', I18N_EN[v.trim()]);
  });
}
function applyI18N(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = document.title.split(' · ').map(p=> I18N_EN[p.trim()] || p).join(' · ');
  i18nTranslate(document.body);
  let scheduled = false;
  const obs = new MutationObserver(()=>{
    if(scheduled) return;
    scheduled = true;
    requestAnimationFrame(()=>{
      scheduled = false;
      obs.disconnect();
      i18nTranslate(document.body);
      obs.observe(document.body, {childList:true, subtree:true, characterData:true});
    });
  });
  obs.observe(document.body, {childList:true, subtree:true, characterData:true});
}
applyI18N();
// ---- /i18n ----

const TABS = ['sources', 'nodes', 'upnodes', 'groups', 'rules-builtin', 'rules-personal', 'subs', 'users', 'regcodes', 'account', 'settings', 'audit', 'log'];
function showTab(name){
  if(!TABS.includes(name)) name = 'sources';
  TABS.forEach(t=>{
    document.getElementById('tab-' + t).classList.toggle('active', t === name);
    const navEl = document.querySelector('[data-tab="' + t + '"]'); if(navEl) navEl.classList.toggle('active', t === name);
  });
  document.querySelectorAll('.panel-link[data-group]').forEach(btn=>{
    btn.classList.toggle('active', btn.dataset.group.split(',').includes(name));
  });
  try{ localStorage.setItem('panel-tab', name); }catch(e){}
  renderPipeline(name);
  if(name === 'upnodes') loadUpnodes();
  if(name === 'groups') loadGroups();
}

function rowMatches(tr, kw, cellIdx){
  if(!kw) return true;
  const text = cellIdx.map(i=>tr.cells[i] ? tr.cells[i].textContent : '').join(' ').toLowerCase();
  return text.includes(kw);
}
function applyBuiltinFilter(){
  const kw=(document.getElementById('builtinFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#builtinBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('builtinEmpty').style.display = shown ? 'none' : 'block';
}
function applyPersonalFilter(){
  const kw=(document.getElementById('ruleFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#ruleBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,3,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('ruleEmpty').style.display = shown ? 'none' : 'block';
}

function toast(msg, err=false){
  const t=document.getElementById('toast');
  t.classList.toggle('text-bg-danger', err);
  t.classList.toggle('text-bg-success', !err);
  document.getElementById('toastBody').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(t, {delay:2400}).show();
}

let _modalSave = null, _bsModal = null;
function openModal(title, bodyHTML, onSave, saveLabel){
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHTML;
  document.getElementById('modalSaveBtn').textContent = saveLabel || '保存';
  const cancelBtn = document.getElementById('modalCancelBtn');
  if(cancelBtn) cancelBtn.style.display = onSave ? '' : 'none';
  _modalSave = onSave;
  if(!_bsModal) _bsModal = new bootstrap.Modal(document.getElementById('appModal'));
  _bsModal.show();
  const first = document.querySelector('#modalBody input[type=text], #modalBody select');
  if(first) setTimeout(()=>first.focus(), 350);
}
function closeModal(){
  if(_bsModal) _bsModal.hide();
  _modalSave = null;
}
async function modalSave(){
  if(!_modalSave){ closeModal(); return; }
  const ok = await _modalSave();
  if(ok !== false) closeModal();
}
function confirmModal(msg, onOk){
  openModal('确认', `<div>${esc(msg)}</div>`, async ()=>{ await onOk(); }, '确定');
}
function openChangePwModal(){
  if(SSO_AUTH_URL){ window.open(SSO_AUTH_URL + '/#/', '_blank'); return; }
  const body = `<div class="mb-3"><label class="form-label">原密码</label><input type="password" class="form-control" id="cpOld" autocomplete="current-password"></div>
  <div class="mb-3"><label class="form-label">新密码（至少 8 位）</label><input type="password" class="form-control" id="cpNew" autocomplete="new-password"></div>
  <div class="mb-1"><label class="form-label">再次输入新密码</label><input type="password" class="form-control" id="cpNew2" autocomplete="new-password"></div>`;
  openModal('修改密码', body, async ()=>{
    const old_password = document.getElementById('cpOld').value;
    const new_password = document.getElementById('cpNew').value;
    const new_password2 = document.getElementById('cpNew2').value;
    if(new_password.length < 8){ toast('新密码至少 8 位', true); return false; }
    if(new_password !== new_password2){ toast('两次输入的新密码不一致', true); return false; }
    const r = await api('/api/change_password', {old_password, new_password, new_password2});
    if(r && r.ok){ toast('密码已修改'); return true; }
    toast(r?.error || '修改失败', true); return false;
  }, '保存');
}
function openEmailModal(){
  if(SSO_AUTH_URL){ window.open(SSO_AUTH_URL + '/#/', '_blank'); return; }
  const cur = state.my_email || '';
  const badge = !cur ? '<span class="badge text-bg-secondary">未绑定</span>'
    : state.my_email_verified ? '<span class="badge text-bg-success">已验证</span>' : '<span class="badge text-bg-warning">未验证</span>';
  const body = `<div class="mb-3"><label class="form-label">当前邮箱 ${badge}</label><input type="text" class="form-control" value="${esc(cur)}" disabled></div>
  <div class="mb-1"><label class="form-label">新邮箱（找回密码用）</label><input type="email" class="form-control" id="bindEmail" autocomplete="email" placeholder="you@example.com"></div>
  <div class="form-text">保存后会向新邮箱发送验证邮件，点击邮件中的链接完成验证。</div>`;
  openModal('绑定邮箱', body, async ()=>{
    const email = document.getElementById('bindEmail').value.trim();
    if(!email){ toast('请输入邮箱', true); return false; }
    const r = await api('/api/email/bind', {email});
    if(r && r.ok){ toast(r.verified ? '邮箱已保存' : '验证邮件已发送，请到邮箱点击链接完成验证'); load(); return true; }
    toast(r?.error || '保存失败', true); return false;
  }, '保存');
}
function collapseCountry(list){
  // 国家组齐全时合并显示为一个「国家分组」
  if(!COUNTRY_GROUPS.length || !COUNTRY_GROUPS.every(g=>list.includes(g))) return list;
  const out = [];
  let done = false;
  list.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g)){
      if(!done){ out.push('国家分组'); done = true; }
    } else out.push(g);
  });
  return out;
}
function pgCheckboxes(cls, checkedList){
  const hasCountry = COUNTRY_GROUPS.length && COUNTRY_GROUPS.every(g=>checkedList.includes(g));
  const items = [];
  PGROUPS.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g)){
      if(!items.includes('__COUNTRY__')) items.push('__COUNTRY__');
    } else items.push(g);
  });
  const boxes = items.map(g=>{
    const isC = g === '__COUNTRY__';
    const checked = isC ? hasCountry : checkedList.includes(g);
    return `<div class="form-check"><input class="form-check-input ${cls}" type="checkbox" value="${esc(g)}" id="pg-${cls}-${esc(g)}" ${checked?'checked':''}><label class="form-check-label" for="pg-${cls}-${esc(g)}">${isC ? '国家分组' : esc(g)}</label></div>`;
  }).join('');
  return `<div class="d-flex flex-wrap gap-2">${boxes}</div>
  <div class="mt-2"><button class="btn btn-outline-secondary" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=true)">全选</button>
  <button class="btn btn-outline-secondary" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=false)">清空</button></div>`;
}
function checkedValues(cls){
  const out = [];
  document.querySelectorAll('.' + cls).forEach(c=>{
    if(!c.checked) return;
    if(c.value === '__COUNTRY__') out.push(...COUNTRY_GROUPS);
    else out.push(c.value);
  });
  return out;
}

let _qrCurrentText = '';
function copySubUrl(i){
  const s = SUBS[i];
  if(!s) return;
  navigator.clipboard.writeText(s.url);
  toast('已复制');
}
function switchSubQrMode(i, mode){
  const s = SUBS[i];
  if(!s) return;
  const isScheme = mode === 'scheme' && !!s.scheme_qr;
  _qrCurrentText = isScheme ? s.scheme_url : s.url;
  const img = document.getElementById('subQrModalImg');
  if(img) img.src = isScheme ? s.scheme_qr : s.qr;
  const code = document.getElementById('subQrModalCode');
  if(code) code.textContent = _qrCurrentText;
  const btnUrl = document.getElementById('subQrModeUrl');
  const btnScheme = document.getElementById('subQrModeScheme');
  if(btnUrl){
    btnUrl.classList.toggle('btn-primary', !isScheme);
    btnUrl.classList.toggle('btn-outline-secondary', isScheme);
  }
  if(btnScheme){
    btnScheme.classList.toggle('btn-primary', isScheme);
    btnScheme.classList.toggle('btn-outline-secondary', !isScheme);
  }
}
function openSubQr(i){
  const s = SUBS[i];
  if(!s) return;
  _qrCurrentText = s.url;
  const switchHtml = s.scheme_qr ? `<div class="btn-group mb-3" role="group">
    <button type="button" class="btn btn-sm btn-primary" id="subQrModeUrl" onclick="switchSubQrMode(${i},'url')">通用链接</button>
    <button type="button" class="btn btn-sm btn-outline-secondary" id="subQrModeScheme" onclick="switchSubQrMode(${i},'scheme')">${esc(s.scheme_label)}</button>
  </div>` : '';
  const body = `<div class="text-center">
    ${switchHtml}
    <div><img id="subQrModalImg" class="qr-modal-img" src="${s.qr}" alt="QR"></div>
    <div class="mt-3"><code id="subQrModalCode" class="text-break small d-block p-2 border rounded bg-body-tertiary">${esc(s.url)}</code></div>
    <div class="mt-2"><button type="button" class="btn btn-sm btn-outline-secondary" onclick="navigator.clipboard.writeText(_qrCurrentText);toast('已复制')"><i class="bi bi-clipboard"></i> 复制当前链接</button></div>
    <div class="small text-secondary mt-2">打开客户端扫一扫即可导入；二维码包含你的订阅凭证，请勿分享给他人。</div>
  </div>`;
  openModal(s.label, body, null, '关闭');
}
function launchClientImport(subIdx, impIdx){
  const s = SUBS[subIdx];
  const imp = (s && s.imports || [])[impIdx];
  if(!s || !imp) return;
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(s.url).catch(()=>{});
  }
  toast('正在唤起客户端（链接已同步复制，若未弹出请直接粘贴）');
  window.location.href = imp.url;
}
function renderImportBtn(s, i){
  const imps = s.imports || [];
  if(!imps.length) return '';
  if(imps.length === 1){
    return `<button type="button" class="btn btn-sm btn-primary text-nowrap" onclick="launchClientImport(${i}, 0)"><i class="bi bi-box-arrow-up-right"></i> 一键导入</button>`;
  }
  const menuItems = imps.map((imp, j)=>
    `<li><button type="button" class="dropdown-item" onclick="launchClientImport(${i}, ${j})"><i class="bi bi-box-arrow-up-right"></i> ${esc(imp.name)}</button></li>`
  ).join('');
  const noteItem = s.import_note
    ? `<li><hr class="dropdown-divider"></li><li><span class="dropdown-item-text small text-secondary" style="white-space:normal;max-width:240px">${esc(s.import_note)}</span></li>`
    : '';
  if(s.split_import){
    return `<div class="btn-group btn-group-sm">
      <button type="button" class="btn btn-primary text-nowrap" onclick="launchClientImport(${i}, 0)"><i class="bi bi-box-arrow-up-right"></i> 一键导入</button>
      <button type="button" class="btn btn-primary dropdown-toggle dropdown-toggle-split" data-bs-toggle="dropdown" aria-expanded="false"><span class="visually-hidden">More</span></button>
      <ul class="dropdown-menu shadow">${menuItems}${noteItem}</ul>
    </div>`;
  }
  return `<div class="dropdown">
    <button type="button" class="btn btn-sm btn-primary dropdown-toggle text-nowrap" data-bs-toggle="dropdown" aria-expanded="false"><i class="bi bi-box-arrow-up-right"></i> 一键导入</button>
    <ul class="dropdown-menu shadow">${menuItems}${noteItem}</ul>
  </div>`;
}
function initSelects(){
  document.getElementById('subLinks').innerHTML = SUBS.map((s, i)=>
    `<div class="d-flex flex-wrap justify-content-between align-items-center gap-3 border rounded p-3 mb-2">
      <div class="flex-grow-1" style="min-width:220px">
        <div class="fw-bold mb-1">${esc(s.label)}</div>
        <div><code class="text-break small">${esc(s.url)}</code></div>
        <div class="d-flex flex-wrap gap-2 mt-2 align-items-center">
          <button type="button" class="btn btn-sm btn-outline-secondary text-nowrap" onclick="copySubUrl(${i})"><i class="bi bi-clipboard"></i> 复制</button>
          <button type="button" class="btn btn-sm btn-outline-primary text-nowrap" onclick="openSubQr(${i})"><i class="bi bi-qr-code"></i> 扫码导入</button>
          ${renderImportBtn(s, i)}
        </div>
      </div>
      <button type="button" class="sub-qr-btn" onclick="openSubQr(${i})" title="点击放大二维码"><img src="${s.qr}" alt="QR"></button>
    </div>`
  ).join('');
  showClients('ios');
}

// apps: [名称, 官网/GitHub 链接, 图标文件名（/static/ 下）]
const CLIENTS = {
  ios: {label:'iOS', icon:'bi-apple', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['Shadowrocket','https://apps.apple.com/app/shadowrocket/id932747118','client-shadowrocket.png'],
    ['Clash','https://apps.apple.com/app/clash-rule-based-proxy/id6794257189','client-clash.png'],
    ['Clash Mi','https://apps.apple.com/app/clash-mi/id6744321968','client-clashmi.png'],
    ['Stash','https://stash.ws','client-stash.png'],
    ['Surge','https://nssurge.com','client-surge.png'],
    ['Quantumult X','https://apps.apple.com/app/quantumult-x/id1443988620','client-quantumultx.png'],
    ['Loon','https://apps.apple.com/app/loon/id1373567447','client-loon.png'],
    ['Egern','https://apps.apple.com/app/egern/id1616105820','client-egern.png'],
    ['Karing','https://apps.apple.com/app/karing/id6472431552','client-karing.png'],
    ['Streisand','https://apps.apple.com/app/streisand/id6450534064','client-streisand.png'],
    ['Happ','https://apps.apple.com/app/happ-proxy-utility/id6504287215','client-happ.png'],
    ['Hiddify','https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532','client-hiddify.png'],
    ['V2Box','https://apps.apple.com/app/v2box-v2ray-client/id6446814690','client-v2box.png'],
  ]},
  android: {label:'Android', icon:'bi-android2', bg:'#e2f6e9', color:'#1faa59', apps:[
    ['Clash Meta for Android','https://github.com/MetaCubeX/ClashMetaForAndroid','client-cmfa.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['v2rayNG','https://github.com/2dust/v2rayNG','client-v2rayng.png'],
    ['NekoBox','https://github.com/MatsuriDayo/NekoBoxForAndroid','client-nekobox.png'],
    ['Surfboard','https://github.com/getsurfboard/surfboard','client-surfboard.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
    ['Happ','https://happ.su','client-happ.png'],
  ]},
  macos: {label:'MacOS', icon:'bi-laptop', bg:'#eeeeee', color:'#555555', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Stash','https://stash.ws','client-stash.png'],
    ['Surge','https://nssurge.com','client-surge.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
  ]},
  windows: {label:'Windows', icon:'bi-windows', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
    ['GUI.for.Clash','https://github.com/GUI-for-Cores/GUI.for.Clash','client-guiforclash.png'],
    ['Happ','https://happ.su','client-happ.png'],
  ]},
  linux: {label:'Linux', icon:'bi-terminal', bg:'#fdeee2', color:'#e06c00', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['v2rayA','https://github.com/v2rayA/v2rayA','client-v2raya.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
  ]},
  openwrt: {label:'OpenWrt', icon:'bi-router', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['OpenClash','https://github.com/vernesong/OpenClash','client-openclash.png'],
    ['Nikki','https://github.com/nikkinikki-org/OpenWrt-nikki','client-nikki.png'],
    ['PassWall','https://github.com/Openwrt-Passwall/openwrt-passwall','client-passwall.png'],
    ['PassWall2','https://github.com/Openwrt-Passwall/openwrt-passwall2','client-passwall.png'],
    ['HomeProxy','https://github.com/immortalwrt/homeproxy','client-homeproxy.png'],
    ['SSR-Plus','https://github.com/fw876/helloworld','client-ssrplus.png'],
  ]},
};
let clientPlatform = 'ios';
function renderClientPlatforms(){
  const el = document.getElementById('clientPlatforms');
  if(!el) return;
  el.innerHTML = Object.entries(CLIENTS).map(([k,v])=>
    `<div class="col-4 col-md-2"><button type="button" class="w-100 border rounded p-3 text-center ${k===clientPlatform?'border-primary bg-primary-subtle':'bg-transparent'}" onclick="showClients('${k}')">
      <span class="d-inline-flex align-items-center justify-content-center rounded-circle" style="width:52px;height:52px;background:${v.bg};color:${v.color};font-size:24px"><i class="bi ${v.icon}"></i></span>
      <span class="d-block mt-2">${v.label}</span></button></div>`).join('');
}
function showClients(k){
  clientPlatform = k;
  renderClientPlatforms();
  const title = document.getElementById('clientListTitle');
  if(title) title.textContent = CLIENTS[k].label + (PANEL_LANG === 'en' ? ' Clients' : ' 客户端');
  const el = document.getElementById('clientList');
  if(!el) return;
  el.innerHTML = '<div class="d-flex flex-wrap gap-2">' + CLIENTS[k].apps.map(([name, url, icon])=>
    `<a class="d-block border rounded p-2 text-center text-decoration-none text-body" style="width:144px" href="${url}" target="_blank" rel="noopener">
      <img src="${P}/static/${icon}" width="48" height="48" class="rounded" alt="" loading="lazy" onerror="this.style.display='none'">
      <span class="d-block mt-1 small">${name}</span></a>`
  ).join('') + '</div>';
}
function renderPipeline(activeTab){
  const bar = document.getElementById('pipelineBar');
  if(!bar) return;
  const opTabs = ['subs','sources','upnodes','nodes','groups','rules-builtin','rules-personal','log'];
  const cur = activeTab || ACTIVE_TAB;
  if(!opTabs.includes(cur)){ bar.style.display = 'none'; return; }
  bar.style.display = '';
  const ov = (state && state.overview) || null;
  const stepActive = id => {
    if(id === 'sources') return cur === 'sources';
    if(id === 'nodes') return cur === 'upnodes' || cur === 'nodes';
    if(id === 'groups') return cur === 'groups' || cur === 'rules-builtin' || cur === 'rules-personal';
    if(id === 'publish') return cur === 'subs' || cur === 'log';
    return false;
  };
  const errBadge = ov && ov.airports_failed > 0 ? `<span class="badge badge-err">${ov.airports_failed}</span>` : '';
  const srcCnt = ov ? `<span class="badge badge-muted">${ov.airports_enabled}/${ov.airports_total}</span>` : '';
  const nodeCnt = ov ? `<span class="badge badge-muted">${ov.nodes_available}</span>` : '';
  const grpCnt = ov ? `<span class="badge badge-muted">${ov.groups_count}</span>` : '';
  const pubBadge = ov && ov.pending_publish
    ? `<span class="badge badge-warn">${PANEL_LANG === 'en' ? 'Pending' : '待发布'}</span>`
    : (ov && ov.last_publish_time ? `<span class="badge badge-ok">${PANEL_LANG === 'en' ? 'Synced' : '已同步'}</span>` : '');
  bar.innerHTML = `<span class="pipeline-label">${PANEL_LANG === 'en' ? 'Pipeline' : '调度链路'}</span>
    <a class="pipeline-step${stepActive('sources')?' active':''}" href="${P}/sources"><i class="bi bi-cloud-arrow-down"></i> <span>${PANEL_LANG === 'en' ? '1. Airports' : '1. 机场来源'}</span> ${srcCnt}${errBadge}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right"></i></span>
    <a class="pipeline-step${stepActive('nodes')?' active':''}" href="${P}/upnodes"><i class="bi bi-hdd-network"></i> <span>${PANEL_LANG === 'en' ? '2. Nodes' : '2. 节点资源'}</span> ${nodeCnt}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right"></i></span>
    <a class="pipeline-step${stepActive('groups')?' active':''}" href="${P}/groups"><i class="bi bi-diagram-3"></i> <span>${PANEL_LANG === 'en' ? '3. Policy Groups' : '3. 策略组'}</span> ${grpCnt}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right"></i></span>
    <a class="pipeline-step${stepActive('publish')?' active':''}" href="${P}/subs"><i class="bi bi-broadcast"></i> <span>${PANEL_LANG === 'en' ? '4. Publish' : '4. 订阅发布'}</span> ${pubBadge}</a>`;
}

function renderOverview(){
  const ov = (state && state.overview) || null;
  const az = document.getElementById('anomalyZone');
  const kpiEl = document.getElementById('healthKpis');
  if(!ov){
    if(az) az.style.display = 'none';
    if(kpiEl) kpiEl.innerHTML = '';
    return;
  }
  const failed = ov.failed_sources || [];
  if(az){
    if(failed.length){
      az.style.display = '';
      az.innerHTML = `<div class="anomaly-banner">
        <div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
          <strong class="text-danger"><i class="bi bi-exclamation-octagon-fill"></i> ${PANEL_LANG === 'en' ? `Source Fetch Anomalies (${failed.length})` : `机场拉取异常（${failed.length} 项待处理）`}</strong>
          <a class="small text-decoration-none" href="${P}/sources">${PANEL_LANG === 'en' ? 'Go to Airports →' : '前往机场来源 →'}</a>
        </div>
        ${failed.map(f=>{
          const sidEsc = esc(f.id);
          const snapTxt = f.count != null
            ? (PANEL_LANG === 'en' ? `Snapshot kept: ${f.count} nodes` : `沿用快照 ${f.count} 个节点`)
            : (PANEL_LANG === 'en' ? 'No snapshot' : '无旧快照');
          const lastOk = f.last_ok_time ? fmtFetchTime(f.last_ok_time) : '—';
          return `<div class="anomaly-item">
            <div style="min-width:220px;flex:1">
              <div class="fw-semibold text-danger">${esc(f.name)}${PANEL_LANG === 'en' ? ' fetch failed' : '拉取失败'}</div>
              <div class="small text-secondary text-break">${esc(f.error)} · ${snapTxt} · ${PANEL_LANG === 'en' ? 'Last OK: ' : '上次成功: '}${esc(lastOk)}</div>
            </div>
            <div class="d-flex flex-wrap gap-2">
              <button type="button" class="btn btn-sm btn-danger" onclick="retryOverviewSource('${sidEsc}', this)"><i class="bi bi-arrow-clockwise"></i> 重试</button>
              <button type="button" class="btn btn-sm btn-outline-secondary" onclick="showSourceError('${sidEsc}', '${esc(ME)}')"><i class="bi bi-info-circle"></i> 查看错误</button>
            </div>
          </div>`;
        }).join('')}
      </div>`;
    } else {
      az.style.display = 'none';
      az.innerHTML = '';
    }
  }
  if(kpiEl){
    const airCls = ov.airports_failed > 0 ? 'kpi-err' : (ov.airports_enabled > 0 ? 'kpi-ok' : 'kpi-warn');
    const airSub = ov.airports_failed > 0
      ? (PANEL_LANG === 'en' ? `${ov.airports_failed} failed` : `${ov.airports_failed} 个异常`)
      : (PANEL_LANG === 'en' ? `${ov.airports_enabled} enabled` : `已启用 ${ov.airports_enabled} 个`);
    const nodeCls = ov.nodes_available > 0 ? 'kpi-ok' : 'kpi-warn';
    const nodeSub = PANEL_LANG === 'en'
      ? `Airports ${ov.up_enabled} · Personal ${ov.personal_enabled} · Disabled ${ov.up_disabled}`
      : `机场 ${ov.up_enabled} · 个人 ${ov.personal_enabled} · 停用 ${ov.up_disabled}`;
    const errCls = ov.airports_failed > 0 ? 'kpi-err' : 'kpi-ok';
    const errSub = ov.airports_failed > 0
      ? (PANEL_LANG === 'en' ? 'Needs attention' : '需要处理')
      : (PANEL_LANG === 'en' ? 'All healthy' : '全部健康');
    const customCnt = (state.builtin || []).filter(b=>b.modified).length + (state.rules || []).length;
    const grpSub = PANEL_LANG === 'en'
      ? `${customCnt} custom rules`
      : `含分流规则 ${customCnt} 条自定义`;
    const pubCls = ov.pending_publish ? 'kpi-warn' : (ov.last_publish_time ? 'kpi-ok' : 'kpi-warn');
    const pubVal = ov.last_publish_time ? ov.last_publish_time.slice(5, 16) : (PANEL_LANG === 'en' ? 'None' : '尚未发布');
    const pubSub = ov.pending_publish
      ? `<span style="color:var(--console-warn);font-weight:600">${PANEL_LANG === 'en' ? 'Pending publish' : '有变更待发布'}</span>`
      : `<span style="color:var(--console-ok)">${PANEL_LANG === 'en' ? 'Synced' : '已同步'}${ov.last_publish_summary ? ' · ' + esc(ov.last_publish_summary) : ''}</span>`;
    kpiEl.innerHTML = `
      <a class="kpi-card ${airCls}" href="${P}/sources">
        <div class="kpi-title"><span>机场数</span><i class="bi bi-cloud-arrow-down"></i></div>
        <div class="kpi-val">${ov.airports_enabled} <span class="fs-6 fw-normal text-secondary">/ ${ov.airports_total}</span></div>
        <div class="kpi-sub">${airSub}</div>
      </a>
      <a class="kpi-card ${nodeCls}" href="${P}/upnodes">
        <div class="kpi-title"><span>可用节点</span><i class="bi bi-hdd-network"></i></div>
        <div class="kpi-val">${ov.nodes_available}</div>
        <div class="kpi-sub">${nodeSub}</div>
      </a>
      <a class="kpi-card ${errCls}" href="${P}/sources">
        <div class="kpi-title"><span>异常数</span><i class="bi bi-shield-exclamation"></i></div>
        <div class="kpi-val" style="color:${ov.airports_failed > 0 ? 'var(--console-err)' : 'var(--console-ok)'}">${ov.airports_failed}</div>
        <div class="kpi-sub">${errSub}</div>
      </a>
      <a class="kpi-card" href="${P}/groups">
        <div class="kpi-title"><span>策略组</span><i class="bi bi-diagram-3"></i></div>
        <div class="kpi-val">${ov.groups_count}</div>
        <div class="kpi-sub">${grpSub}</div>
      </a>
      <a class="kpi-card ${pubCls}" href="${P}/log">
        <div class="kpi-title"><span>最近发布时间</span><i class="bi bi-clock-history"></i></div>
        <div class="kpi-val kpi-val-sm">${esc(pubVal)}</div>
        <div class="kpi-sub">${pubSub}</div>
      </a>`;
  }
  const noteEl = document.getElementById('overviewSubNote');
  if(noteEl){
    if(IS_ANON){
      noteEl.innerHTML = `<i class="bi bi-incognito"></i><span>${PANEL_LANG === 'en' ? 'Anonymous mode: build & publish manually after edits; closing all panel webpages ends the service and invalidates links.' : '匿名访问模式：修改后需手动点「立即构建并发布订阅」；关闭全部面板网页即结束服务，订阅链接同步失效'}</span>`;
    } else {
      noteEl.innerHTML = ov.airports_enabled === 0
        ? `<i class="bi bi-pause-circle"></i><span>${PANEL_LANG === 'en' ? 'No enabled subscription URLs — 6-hour auto-build is paused until an airport source is enabled.' : '当前无已启用的订阅地址，已暂停每 6 小时自动构建；添加并启用订阅地址后自动恢复'}</span>`
        : `<i class="bi bi-clock"></i><span>${PANEL_LANG === 'en' ? 'Auto-fetches & publishes every 6 hours; manually publish after source/node/policy edits.' : '系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布'}</span>`;
    }
  }
}

async function retryOverviewSource(sid, btn){
  const s = (state.sources || []).find(x=>x.id === sid);
  const name = s ? s.name : sid;
  if(btn){ btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> ' + (PANEL_LANG === 'en' ? 'Retrying' : '重试中'); }
  const r = await api('/api/sources/fetch', {id: sid});
  if(r && r.ok){ toast(`「${name}」已拉取 ${r.count} 个节点，构建后发布到订阅`); }
  else { toast(`「${name}」拉取失败：${r?.error||'未知错误'}`, true); }
  await load();
}

function showSourceError(sid, owner){
  const fm = (state.fetch_meta || {})[(owner || ME) + ':' + sid] || {};
  const s = (state.sources || []).find(x=>x.id === sid && (!x.owner || x.owner === (owner || ME))) || {};
  const err = fm.error || '拉取失败';
  const lastTry = fm.time ? fmtFetchTime(fm.time) : '—';
  const lastOk = fm.last_ok_time ? fmtFetchTime(fm.last_ok_time) : '—';
  const snap = fm.count != null ? `${fm.count} 个节点（旧快照兜底中）` : '无旧快照';
  openModal((s.name || sid) + ' — 拉取异常详情',
    `<div class="alert alert-danger py-2 text-break mb-3">${esc(err)}</div>
     <div class="small mb-2"><strong>订阅地址：</strong><code class="text-break">${esc(s.url || '—')}</code></div>
     <div class="small mb-2"><strong>最近尝试：</strong>${esc(lastTry)}</div>
     <div class="small mb-2"><strong>最后成功时间：</strong>${esc(lastOk)}</div>
     <div class="small text-secondary"><strong>当前兜底状态：</strong>${esc(snap)}</div>`,
    null, '关闭');
}

let isRebuilding = false, _serverBuilding = false, _buildingUiActive = false, _buildTimer = null, _buildStartTs = 0, _buildPollTimer = null;

function renderSubsExtras(){
  renderPipeline(ACTIVE_TAB);
  renderOverview();
  const el = document.getElementById('noSourceAlert');
  if(!el || !state) return;
  const own = (state.sources||[]).filter(s=>!s.owner||s.owner===ME);
  const ownNodes = (state.nodes||[]).filter(n=>!n.owner||n.owner===ME);
  const nothingToBuild = !own.length && !ownNodes.length;
  el.style.display = nothingToBuild ? '' : 'none';
  const btn = document.getElementById('btnRebuild');
  if(btn && !isRebuilding && !_serverBuilding){ btn.disabled = nothingToBuild; btn.title = nothingToBuild ? '请先添加订阅链接或个人节点' : ''; }
}

async function api(path, body=null){
  const opt = body ? {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)} : {};
  const r = await fetch(P + path, opt);
  if(r.status === 401){ location.href = P + (IS_ANON && SSO_AUTH_URL ? '/anon' : '/'); return null; }
  return await r.json();
}

async function load(){
  const d = await api('/api/state');
  if(!d) return;
  state = d;
  render();
  renderUsers();
  renderAccount();
  renderSubsExtras();
  if(!isRebuilding && d.building !== undefined){ syncServerBuilding(!!d.building); }
}

function renderUsers(){
  const tb = document.getElementById('usersBody');
  if(!tb) return;
  const users = sortRows(state.users || [], 'users', {
    username: u=>u.username || '', created: u=>u.created || '', email: u=>u.email || '',
    disabled: u=>u.disabled ? 1 : 0,
  });
  tb.innerHTML = users.length ? users.map(u=>`<tr>
    <td>${esc(u.username)}${u.is_admin ? ' <span class="badge text-bg-primary">管理员</span>' : ''}</td><td>${esc((u.created||'').replace('T',' ').slice(0,19))}</td>
    <td>${u.email ? esc(u.email) + ' ' + (u.email_verified ? '<span class="badge text-bg-success">已验证</span>' : '<span class="badge text-bg-warning">未验证</span>') : '<span class="text-secondary">未绑定</span>'}</td>
    <td>${u.disabled ? '<span class="badge text-bg-danger">已禁用</span>' : '<span class="badge text-bg-success">正常</span>'}</td>
    <td style="white-space:nowrap">${u.is_admin ? '' : `<button class="btn btn-sm ${u.disabled ? 'btn-outline-success' : 'btn-outline-warning'}" onclick="toggleUserDisabled('${esc(u.username)}', ${!u.disabled})">${u.disabled ? '启用' : '禁用'}</button> <button class="btn btn-sm btn-outline-danger" onclick="delUser('${esc(u.username)}')"><i class="bi bi-trash"></i> 删除</button>`}</td></tr>`).join('')
    : '<tr><td colspan="5" class="text-secondary">暂无注册账号</td></tr>';
  fillSmtp();
  fillAnonSettings();
}

function fillAnonSettings(){
  const a = state.anon_settings; if(!a) return;
  const en = document.getElementById('anonEnabled'); if(en) en.checked = !!a.enabled;
  const ip = document.getElementById('anonMaxPerIp'); if(ip && document.activeElement !== ip) ip.value = a.max_per_ip || 3;
  const tot = document.getElementById('anonMaxTotal'); if(tot && document.activeElement !== tot) tot.value = a.max_total || 30;
}
async function saveAnonSettings(){
  const r = await api('/api/anon/settings', {
    enabled: !!document.getElementById('anonEnabled').checked,
    max_per_ip: parseInt(document.getElementById('anonMaxPerIp').value || '3', 10),
    max_total: parseInt(document.getElementById('anonMaxTotal').value || '30', 10),
  });
  if(r && r.ok){ toast('已保存'); load(); }
  else toast(r?.error || '保存失败', true);
}

const AUDIT_ACTION_LABELS = {
  anon_start: '开始匿名会话', anon_end: '结束匿名会话', anon_rejected: '拒绝匿名会话',
  anon_admin_kick: '管理员结束匿名会话', anon_settings_save: '更新匿名访问设置',
  anon_sub_fetch: '拉取订阅文件', anon_sub_reset_token: '重置订阅链接',
  anon_sources_save: '保存机场来源', anon_sources_batch_add: '批量添加机场来源', anon_source_fetch: '拉取机场源',
  anon_node_add: '添加个人节点', anon_node_groups: '修改个人节点分组', anon_node_pgroups: '修改个人节点策略组',
  anon_node_toggle: '切换个人节点状态', anon_node_delete: '删除个人节点', anon_node_batch: '批量修改个人节点',
  anon_upnode_set: '修改机场节点', anon_upnode_reset: '重置机场节点', anon_upnode_batch: '批量修改机场节点',
  anon_group_add: '新建策略组', anon_group_update: '修改策略组', anon_group_delete: '删除策略组',
  anon_rules_save: '保存个人规则', anon_override_set: '修改内置规则', anon_override_reset: '恢复内置规则',
  anon_rebuild: '构建并发布订阅'
};
async function loadAudit(){
  const cat = (document.getElementById('auditCategory') || {}).value || 'all';
  const q = ((document.getElementById('auditQuery') || {}).value || '').trim();
  const r = await api('/api/admin/audit?category=' + encodeURIComponent(cat) + '&q=' + encodeURIComponent(q) + '&limit=200');
  if(!r || !r.ok) return;
  renderAudit(r.active_anon || [], r.logs || []);
}
function renderAudit(active, logs){
  const ab = document.getElementById('activeAnonBody');
  if(ab){
    ab.innerHTML = active.length ? active.map(s=>{
      const st = s.building ? '<span class="badge text-bg-primary">构建中</span>'
        : (s.closing ? '<span class="badge text-bg-warning">关闭宽限中</span>' : '<span class="badge text-bg-success">在线</span>');
      return `<tr>
        <td><code>${esc(s.username)}</code></td>
        <td><code>${esc(s.ip)}</code></td>
        <td>${s.pages}</td>
        <td>${s.ops}</td>
        <td>${s.idle_sec}s</td>
        <td>${st}</td>
        <td class="small text-secondary text-truncate" style="max-width:240px" title="${esc(s.ua||'')}">${esc(s.ua||'—')}</td>
        <td><button class="btn btn-sm btn-outline-danger" onclick="kickAnon('${esc(s.username)}')"><i class="bi bi-power"></i> 强制结束</button></td>
      </tr>`;
    }).join('') : '<tr><td colspan="8" class="text-secondary">暂无在线匿名会话</td></tr>';
  }
  const lb = document.getElementById('auditLogBody');
  if(lb){
    lb.innerHTML = logs.length ? logs.map(l=>{
      const ts = (l.time || '').replace('T', ' ').slice(0, 19);
      const actLabel = AUDIT_ACTION_LABELS[l.action] || l.action;
      return `<tr>
        <td class="text-nowrap small">${esc(ts)}</td>
        <td><code>${esc(l.actor)}</code></td>
        <td><span class="badge text-bg-secondary">${esc(actLabel)}</span> <span class="small text-secondary">${esc(l.action)}</span></td>
        <td class="small text-break">${esc(l.detail || '')}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="4" class="text-secondary">暂无后台日志</td></tr>';
  }
}
async function kickAnon(uname){
  const r = await api('/api/admin/anon/end', {username: uname});
  if(r && r.ok){ toast('已结束匿名会话'); loadAudit(); }
  else toast(r?.error || '操作失败', true);
}

function fillSmtp(){
  const sm = state.smtp; if(!sm) return;
  const set = (id, v)=>{ const el = document.getElementById(id); if(el && document.activeElement !== el) el.value = v || ''; };
  set('smtpHost', sm.host); set('smtpPort', sm.port); set('smtpUser', sm.user);
  set('smtpFrom', sm.from); set('smtpFromName', sm.from_name);
  const tls = document.getElementById('smtpTls'); if(tls) tls.value = sm.tls || 'starttls';
  const pw = document.getElementById('smtpPass'); if(pw) pw.placeholder = sm.has_pass ? '已保存（留空不修改）' : 'SMTP 密钥';
}
async function saveSmtp(){
  const r = await api('/api/smtp/save', {
    host: document.getElementById('smtpHost').value.trim(),
    port: document.getElementById('smtpPort').value.trim(),
    tls: document.getElementById('smtpTls').value,
    user: document.getElementById('smtpUser').value.trim(),
    pass: document.getElementById('smtpPass').value,
    from: document.getElementById('smtpFrom').value.trim(),
    from_name: document.getElementById('smtpFromName').value.trim(),
  });
  if(r && r.ok){ toast('已保存'); document.getElementById('smtpPass').value=''; load(); }
  else toast(r?.error || '保存失败', true);
}
async function testSmtp(){
  const to = document.getElementById('smtpTestTo').value.trim();
  const r = await api('/api/smtp/test', {to});
  if(r && r.ok) toast('测试邮件已发送');
  else toast(r?.error || '发送失败', true);
}
async function toggleUserDisabled(name, disabled){
  const r = await api('/api/users/toggle_disabled', {username: name, disabled});
  if(r && r.ok){ toast(disabled ? '已禁用' : '已启用'); load(); } else toast(r?.error || '操作失败', true);
}

// ---- 注册码管理（仅管理员）。用索引传参，不把注册码拼进内联 onclick：
//      esc() 会把 ' 编成 &#39;，HTML 解析器在 JS 执行前会解码回 '，直接拼接可逃逸 JS 字符串 ----
let regCodes = [];
async function loadRegCodes(){
  const tb = document.getElementById('regCodesBody');
  if(!tb) return;
  const r = await api('/api/reg_codes');
  if(!r || !r.codes){
    regCodes = [];
    tb.innerHTML = `<tr><td colspan="7" class="text-danger">${esc((r && r.error) || '加载失败')}</td></tr>`;
    return;
  }
  regCodes = r.codes;
  renderRegCodes();
}
function renderRegCodes(){
  const tb = document.getElementById('regCodesBody');
  if(!tb) return;
  tb.innerHTML = regCodes.length ? regCodes.map((c, i)=>`<tr>
    <td><code class="text-break">${esc(c.code)}</code></td>
    <td>${c.max_uses ? esc(String(c.max_uses)) : '<span class="text-secondary">不限</span>'}</td>
    <td>${esc(String(c.used))}</td>
    <td>${c.enabled ? '<span class="badge text-bg-success">启用</span>' : '<span class="badge text-bg-secondary">已停用</span>'}</td>
    <td class="text-secondary">${esc(c.note || '')}</td>
    <td>${esc((c.created || '').replace('T', ' ').slice(0, 19))}</td>
    <td style="white-space:nowrap">
      <button class="btn btn-sm btn-outline-secondary" onclick="openEditRegCodeModal(${i})"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-sm ${c.enabled ? 'btn-outline-warning' : 'btn-outline-success'}" onclick="toggleRegCode(${i}, ${!c.enabled})">${c.enabled ? '停用' : '启用'}</button>
      <button class="btn btn-sm btn-outline-danger" onclick="delRegCode(${i})"><i class="bi bi-trash"></i> 删除</button>
    </td></tr>`).join('')
    : '<tr><td colspan="7" class="text-secondary">还没有注册码，点「新增注册码」创建；没有可用注册码时注册页不提供表单</td></tr>';
}
function _regCodeMaxUses(){
  const raw = (document.getElementById('rcMax').value || '').trim();
  const n = parseInt(raw === '' ? '0' : raw, 10);
  if(isNaN(n) || n < 0 || n > 100000){ toast('可用次数必须是 0–100000 的整数', true); return null; }
  return n;
}
function openAddRegCodeModal(){
  const body = `<div class="mb-3"><label class="form-label">注册码（留空自动生成）</label><input type="text" class="form-control" id="rcCode" autocomplete="off" spellcheck="false" placeholder="留空则随机生成"></div>
  <div class="mb-3"><label class="form-label">可用次数（0 = 不限）</label><input type="number" class="form-control" id="rcMax" min="0" max="100000" value="1"></div>
  <div class="mb-1"><label class="form-label">备注</label><input type="text" class="form-control" id="rcNote" maxlength="100" placeholder="可选，例如：给朋友"></div>`;
  openModal('新增注册码', body, async ()=>{
    const max_uses = _regCodeMaxUses(); if(max_uses === null) return false;
    const r = await api('/api/reg_codes/add', {code: document.getElementById('rcCode').value.trim(), max_uses, note: document.getElementById('rcNote').value.trim()});
    if(r && r.ok){ toast('已新增注册码：' + r.code); loadRegCodes(); return true; }
    toast(r?.error || '新增失败', true); return false;
  }, '新增');
}
function openEditRegCodeModal(i){
  const c = regCodes[i]; if(!c) return;
  const body = `<div class="mb-3"><label class="form-label">注册码</label><div><code class="text-break">${esc(c.code)}</code></div></div>
  <div class="mb-3"><label class="form-label">可用次数（0 = 不限）</label><input type="number" class="form-control" id="rcMax" min="0" max="100000" value="${esc(String(c.max_uses))}"></div>
  <div class="mb-1"><label class="form-label">备注</label><input type="text" class="form-control" id="rcNote" maxlength="100" value="${esc(c.note || '')}"></div>`;
  openModal('编辑注册码', body, async ()=>{
    const max_uses = _regCodeMaxUses(); if(max_uses === null) return false;
    const r = await api('/api/reg_codes/update', {code: c.code, max_uses, note: document.getElementById('rcNote').value.trim()});
    if(r && r.ok){ toast('已保存'); loadRegCodes(); return true; }
    toast(r?.error || '保存失败', true); return false;
  });
}
async function toggleRegCode(i, enabled){
  const c = regCodes[i]; if(!c) return;
  const r = await api('/api/reg_codes/toggle', {code: c.code, enabled});
  if(r && r.ok){ toast(enabled ? '已启用' : '已停用'); loadRegCodes(); } else toast(r?.error || '操作失败', true);
}
function delRegCode(i){
  const c = regCodes[i]; if(!c) return;
  confirmModal(`确定删除注册码 ${c.code}？已经用它注册的账号不受影响。`, async ()=>{
    const r = await api('/api/reg_codes/delete', {code: c.code});
    if(r && r.ok){ toast('已删除'); loadRegCodes(); } else toast(r?.error || '删除失败', true);
  });
}

function renderAccount(){
  const un = document.getElementById('accUsername');
  if(!un || !state) return;
  un.textContent = ME;
  document.getElementById('accAdminBadge').innerHTML = IS_ADMIN ? '<span class="badge text-bg-primary">管理员</span>' : '';
  document.getElementById('accCreated').textContent = (state.my_created || '').replace('T', ' ').slice(0, 19) || '—';
  document.getElementById('accEmail').innerHTML = state.my_email
    ? esc(state.my_email) + ' ' + (state.my_email_verified ? '<span class="badge text-bg-success">已验证</span>' : '<span class="badge text-bg-warning">未验证</span>')
    : '<span class="text-secondary">未绑定</span>';
  document.getElementById('accDeleteZone').innerHTML = IS_ADMIN
    ? '<span class="text-secondary">管理员账号不能删除。</span>'
    : '<button class="btn btn-danger" onclick="deleteMyAccount()"><i class="bi bi-trash"></i> 删除我的账号</button>';
}

function deleteMyAccount(){
  const phrase = '我确定要删除账号' + ME;
  openModal('删除我的账号',
    `<div class="alert alert-danger py-2">此操作无法撤销：你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除。</div>
     <div class="mb-3"><label class="form-label">请输入「${esc(phrase)}」确认删除</label><input type="text" class="form-control" id="m_del_confirm" autocomplete="off" placeholder="${esc(phrase)}"></div>`,
    async ()=>{
      const v = document.getElementById('m_del_confirm').value.trim();
      if(v !== phrase){ toast('确认文字不正确', true); return false; }
      const r = await api('/api/account/delete', {confirm: v});
      if(r && r.ok){ toast('账号已删除'); setTimeout(()=>{ location.href = P + '/'; }, 600); }
      else { toast(r?.error || '删除失败', true); return false; }
    });
}

function delUser(name){
  confirmModal('确定删除账号「' + name + '」？', async ()=>{
    const r = await api('/api/users/delete', {username: name});
    if(r && r.ok){ toast('已删除'); load(); } else toast(r?.error || '删除失败', true);
  });
}

function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// 主题：auto（A，按时间：6:00–18:00 浅色，其余深色）/ light（太阳）/ dark（月亮）
function themeEffective(mode){
  if(mode==='auto'){ const h=new Date().getHours(); return (h>=6 && h<18) ? 'light' : 'dark'; }
  return mode;
}
function applyThemeMode(){
  const mode = localStorage.getItem('panelTheme') || 'auto';
  document.documentElement.setAttribute('data-bs-theme', themeEffective(mode));
  [['themeAuto','auto'],['themeLight','light'],['themeDark','dark']].forEach(([id,m])=>{
    const el=document.getElementById(id); if(el) el.classList.toggle('active', m===mode);
  });
  const ti=document.getElementById('themeCycleIcon');
  if(ti) ti.innerHTML = mode==='auto' ? 'A' : mode==='light' ? '<i class="bi bi-sun"></i>' : '<i class="bi bi-moon"></i>';
}
function setThemeMode(mode){ localStorage.setItem('panelTheme', mode); applyThemeMode(); }
function cycleTheme(){
  const modes=['auto','light','dark'];
  const cur=localStorage.getItem('panelTheme')||'auto';
  setThemeMode(modes[(modes.indexOf(cur)+1)%3]);
}

// 策略组折叠摘要与语义徽标
const _pgPopupStore = {};
let _pgPopupSeq = 0;
function renderPgSummary(list, title){
  if(!list || !list.length) return '<span class="text-secondary">—</span>';
  const shown = list.slice(0, 3);
  const rest = list.length - shown.length;
  let moreHtml = '';
  if(rest > 0){
    const pid = 'pg_' + (++_pgPopupSeq);
    _pgPopupStore[pid] = {title: title || '', list: list.slice()};
    moreHtml = `<button type="button" class="pg-more-btn" onclick="openPgPopup('${pid}')">+${rest}</button>`;
  }
  return `<span class="pg-summary">${shown.map(g=>`<span class="pg-chip">${esc(g)}</span>`).join('')}${moreHtml}</span>`;
}
function openPgPopup(pid){
  const item = _pgPopupStore[pid];
  if(!item) return;
  const chips = item.list.map(g=>`<span class="pg-chip m-1">${esc(g)}</span>`).join('');
  openModal((item.title ? item.title + ' — ' : '') + (PANEL_LANG === 'en' ? `Policy Groups (${item.list.length})` : `策略组（共 ${item.list.length} 个）`),
    `<div class="d-flex flex-wrap">${chips}</div>`, null, '关闭');
}
function renderCountrySummary(countries, name, owner, sid){
  if(!countries || !countries.length) return '<span class="text-secondary">—</span>';
  const top = countries.slice(0, 3).map(c=>esc(c.code)).join(' · ');
  const rest = countries.length > 3 ? ` +${countries.length - 3}` : '';
  const unit = PANEL_LANG === 'en' ? `${countries.length}` : `${countries.length} 国`;
  return `<button type="button" class="pg-more-btn" onclick="openSrcCountriesModal('${esc(owner)}','${esc(sid)}','${esc(name)}')" title="${esc(countries.map(c=>c.code+':'+c.count).join(', '))}">${unit} · ${top}${rest}</button>`;
}
function openSrcCountriesModal(owner, sid, name){
  const fm = (state.fetch_meta || {})[(owner || ME) + ':' + sid] || {};
  const list = fm.countries || [];
  const rows = list.map(c=>`<tr><td><strong>${esc(countryLabel(c.code))}</strong></td><td class="text-end">${c.count}</td></tr>`).join('');
  openModal((name || sid) + (PANEL_LANG === 'en' ? ' — Country Coverage' : ' — 覆盖国家分布'),
    list.length
      ? `<div class="table-responsive" style="max-height:360px;overflow:auto"><table class="table table-sm mb-0"><thead><tr><th>地区</th><th class="text-end">节点数</th></tr></thead><tbody>${rows}</tbody></table></div>`
      : '<div class="text-secondary">暂无地区分布数据</div>',
    null, '关闭');
}
function renderDeltaBadge(delta){
  if(delta === null || delta === undefined) return '<span class="text-secondary">—</span>';
  if(delta > 0) return `<span class="badge badge-ok">+${delta}</span>`;
  if(delta < 0) return `<span class="badge badge-warn">${delta}</span>`;
  return '<span class="badge badge-muted">0</span>';
}

// 国家代码 → 中文名（下拉显示如 US美国、JP日本）
const COUNTRY_ZH = {'JP':'日本','SG':'新加坡','US':'美国','HK':'香港','TW':'台湾','KR':'韩国','GB':'英国','IN':'印度','DE':'德国','FR':'法国','BR':'巴西','MX':'墨西哥','AE':'阿联酋','CA':'加拿大','AU':'澳大利亚','SA':'沙特','IL':'以色列','IT':'意大利','ES':'西班牙','SE':'瑞典','ZA':'南非','VN':'越南','TH':'泰国','MY':'马来西亚','RU':'俄罗斯','PH':'菲律宾','NG':'尼日利亚','TR':'土耳其','AR':'阿根廷','NL':'荷兰','CL':'智利','CH':'瑞士','CO':'哥伦比亚','ID':'印度尼西亚','GR':'希腊'};
function countryLabel(c){ return c==='NONE' ? '全量' : c + (COUNTRY_ZH[c] || ''); }

function isMine(o){ return !o || o === ME; }
function ownerBadge(o){ return (o && o !== ME) ? ` <span class="badge badge-warn" title="所属用户">${esc(o)}</span>` : ''; }

const selectedNodeIds = new Set();
function toggleNodeSelect(id, checked){
  if(checked) selectedNodeIds.add(id); else selectedNodeIds.delete(id);
  updateNodeBulkBar();
}
function toggleSelectAllNodes(checked){
  document.querySelectorAll('.node-chk').forEach(cb=>{
    cb.checked = checked;
    if(checked) selectedNodeIds.add(cb.value); else selectedNodeIds.delete(cb.value);
  });
  updateNodeBulkBar();
}
function clearNodeSelection(){
  selectedNodeIds.clear();
  document.querySelectorAll('.node-chk').forEach(cb=>{ cb.checked = false; });
  const allCb = document.getElementById('nodeCheckAll');
  if(allCb) allCb.checked = false;
  updateNodeBulkBar();
}
function updateNodeBulkBar(){
  const bar = document.getElementById('nodeBulkBar');
  const cntEl = document.getElementById('nodeBulkCount');
  if(!bar) return;
  const n = selectedNodeIds.size;
  bar.classList.toggle('active', n > 0);
  if(cntEl) cntEl.textContent = PANEL_LANG === 'en' ? `${n} selected` : `已选 ${n} 个`;
}
async function batchPersonalAction(action){
  const ids = [...selectedNodeIds];
  if(!ids.length) return;
  const r = await api('/api/nodes/batch', {ids, action});
  if(r && r.ok){ toast(`已更新 ${r.updated} 个个人节点`); load(); }
  else toast(r?.error || '操作失败', true);
}
function openBatchPersonalGroupModal(){
  const ids = [...selectedNodeIds];
  if(!ids.length) return;
  openModal(`批量调整策略组（已选 ${ids.length} 个个人节点）`,
    `<div class="mb-3"><label class="form-label">调整方式</label><select class="form-select" id="m_bnode_mode">
      <option value="set_pgroups">覆盖为所选策略组</option>
      <option value="add_pgroups">追加所选策略组</option>
      <option value="remove_pgroups">从所选策略组移除</option>
    </select></div>
    <div class="mb-2"><label class="form-label">目标策略组</label>${pgCheckboxes('m-bnode-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const action = document.getElementById('m_bnode_mode').value;
      const pgroups = checkedValues('m-bnode-pg');
      if(action === 'set_pgroups' && !pgroups.length){ toast('请至少选择一个策略组', true); return false; }
      const r = await api('/api/nodes/batch', {ids, action, pgroups});
      if(r && r.ok){ toast(`已更新 ${r.updated} 个个人节点`); load(); }
      else { toast(r?.error || '更新失败', true); return false; }
    });
}

function render(){
  _pgPopupSeq = 0;
  const brows = state.builtin.map((b, i)=>({...b, _i: i}));
  if(builtinSort.key){
    const k = builtinSort.key;
    brows.sort((a, b)=>{
      const va = k === 'idx' ? a._i : String(a[k] || '');
      const vb = k === 'idx' ? b._i : String(b[k] || '');
      return (typeof va === 'number' ? va - vb : va.localeCompare(vb, 'zh')) * builtinSort.dir;
    });
  }
  document.getElementById('builtinBody').innerHTML = brows.map((b, i)=>`<tr>
    <td>${i+1}</td>
    <td><strong>${esc(b.label)}</strong></td>
    <td><code>${esc(b.match)}</code> ${b.source==='link'?'<span class="badge text-bg-primary">链接</span>':b.source==='builtin'?'<span class="badge badge-muted">内置</span>':'<span class="badge badge-muted">内联</span>'}${b.count?` <span class="text-secondary">${b.count} 条</span>`:''}</td>
    <td>${esc(b.default)}</td>
    <td>${esc(b.effective)}${b.modified?' <span class="badge badge-warn">自定义</span>':''}${b.live && b.live!==b.effective?' <span class="badge badge-warn">待构建</span>':''}</td>
    <td><button class="btn btn-outline-primary btn-sm" onclick="openBuiltinModal('${esc(b.key)}')">修改</button></td>
  </tr>`).join('');
  applyBuiltinFilter();

  const mineNodeIds = new Set((state.nodes||[]).filter(n=>isMine(n.owner)).map(n=>n.id));
  for(const id of [...selectedNodeIds]) if(!mineNodeIds.has(id)) selectedNodeIds.delete(id);
  document.getElementById('nodeBody').innerHTML = sortRows(state.nodes, 'node', {
    enabled: n=>n.enabled ? 1 : 0, name: n=>n.name || '', groups: n=>(n.pgroups||[]).join(','),
  }).map((n)=>{
    const pgSummary = renderPgSummary(collapseCountry(n.pgroups || []), n.name);
    const mine = isMine(n.owner);
    const chk = mine ? `<input class="form-check-input node-chk" type="checkbox" value="${esc(n.id)}" ${selectedNodeIds.has(n.id)?'checked':''} onchange="toggleNodeSelect('${esc(n.id)}', this.checked)">` : '';
    return `<tr>
    <td>${chk}</td>
    <td><span class="badge ${mine?'badge-toggle ':''}${n.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleNode('${n.id}', ${!n.enabled})"`:''}>${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong>${ownerBadge(n.owner)}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">${mine?`
      <button class="btn btn-outline-secondary btn-sm" onclick="openEditNodeModal('${n.id}')"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-outline-danger btn-sm" onclick="delNode('${n.id}')"><i class="bi bi-trash"></i> 删除</button>`:''}
    </td>
  </tr>`;
  }).join('');
  updateNodeBulkBar();

  const srcAnomalyEl = document.getElementById('srcAnomalyZone');
  const failedSrcRows = [];
  const srcRows = state.sources.map((s,i)=>{
    const fm = (state.fetch_meta || {})[(s.owner||ME)+':'+s.id];
    const isErr = s.enabled && fm && fm.ok === false;
    if(isErr) failedSrcRows.push({s, i, fm});
    return {s, i, fm, isErr};
  });
  if(srcAnomalyEl){
    if(failedSrcRows.length){
      srcAnomalyEl.style.display = '';
      srcAnomalyEl.innerHTML = `<div class="anomaly-banner">
        ${failedSrcRows.map(({s, i, fm})=>`<div class="anomaly-item">
          <div style="flex:1;min-width:220px">
            <strong class="text-danger">${esc(s.name)}${PANEL_LANG === 'en' ? ' fetch failed' : '拉取失败'}</strong>
            <div class="small text-secondary text-break">${esc(fm.error || '拉取失败')}</div>
          </div>
          <div class="d-flex gap-2">
            ${isMine(s.owner)?`<button type="button" class="btn btn-sm btn-danger" onclick="fetchSource(${i}, this)"><i class="bi bi-arrow-clockwise"></i> 重试</button>`:''}
            <button type="button" class="btn btn-sm btn-outline-secondary" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')"><i class="bi bi-info-circle"></i> 查看错误</button>
          </div>
        </div>`).join('')}
      </div>`;
    } else {
      srcAnomalyEl.style.display = 'none';
      srcAnomalyEl.innerHTML = '';
    }
  }

  updateBatchSrcPreview();
  document.getElementById('srcBody').innerHTML = sortRows(srcRows, 'src', {
    status: p=> !p.s.enabled ? 0 : (p.isErr ? 2 : 1),
    name: p=>p.s.name || '',
    count: p=> p.fm && p.fm.count != null ? p.fm.count : -1,
    countries: p=> (p.fm && p.fm.countries ? p.fm.countries.length : -1),
    last_ok: p=> (p.fm && p.fm.last_ok_time) || '',
    delta: p=> (p.fm && p.fm.delta !== null && p.fm.delta !== undefined) ? p.fm.delta : -999999,
    groups: p=>(Array.isArray(p.s.pgroups) ? p.s.pgroups : PUBLIC_PGROUPS).join(','),
  }).map(({s, i, fm, isErr})=>{
    const eff = Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
    const ordered = [...PUBLIC_PGROUPS, ...eff.filter(g=>!PUBLIC_PGROUPS.includes(g))];
    const shown = ordered.filter(g=>eff.includes(g));
    const pgSummary = renderPgSummary(collapseCountry(shown), s.name);
    const cntCell = fm && fm.count != null ? fm.count : '—';
    const ctryCell = renderCountrySummary(fm && fm.countries, s.name, s.owner||ME, s.id);
    const lastOkCell = fm && fm.last_ok_time ? fmtFetchTime(fm.last_ok_time) : '—';
    const deltaCell = renderDeltaBadge(fm ? fm.delta : null);
    const mine = isMine(s.owner);
    const statusBadge = !s.enabled
      ? `<span class="badge ${mine?'badge-toggle ':''}badge-muted"${mine?` onclick="toggleSrc(${i})"`:''}>停用</span>`
      : isErr
        ? `<span class="badge badge-err badge-toggle" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')" title="${esc(fm.error||'')}">拉取失败</span>`
        : `<span class="badge ${mine?'badge-toggle ':''}badge-ok"${mine?` onclick="toggleSrc(${i})"`:''}>正常</span>`;
    const errInline = isErr ? `<div class="small text-danger text-break mt-1">${esc(fm.error || '')}</div>` : '';
    const fetchBtn = mine
      ? (isErr
        ? `<button class="btn btn-danger btn-sm" onclick="fetchSource(${i}, this)"><i class="bi bi-arrow-clockwise"></i> 重试</button>`
        : `<button class="btn btn-outline-primary btn-sm" onclick="fetchSource(${i}, this)"><i class="bi bi-cloud-download"></i> 拉取</button>`)
      : '';
    const errBtn = isErr
      ? ` <button class="btn btn-outline-secondary btn-sm" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')"><i class="bi bi-info-circle"></i> 查看错误</button>`
      : '';
    return `<tr>
    <td>${statusBadge}</td>
    <td><strong>${esc(s.name)}</strong>${ownerBadge(s.owner)}${errInline}</td>
    <td>${cntCell}</td>
    <td>${ctryCell}</td>
    <td style="white-space:nowrap">${lastOkCell}</td>
    <td>${deltaCell}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">
      ${fetchBtn}${errBtn}
      <button class="btn btn-outline-info btn-sm" onclick="window.open(P+'/airport?id='+encodeURIComponent(state.sources[${i}].id),'_blank')"><i class="bi bi-eye"></i> 查看</button>
      ${mine?`<button class="btn btn-outline-secondary btn-sm" onclick="openEditSrcModal(${i})"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-outline-danger btn-sm" onclick="delSrc(${i})"><i class="bi bi-trash"></i> 删除</button>`:''}
    </td>
  </tr>`;
  }).join('');

  document.getElementById('ruleBody').innerHTML = sortRows(state.rules.map((r,i)=>({r, i})), 'rule', {
    enabled: p=>p.r.enabled ? 1 : 0, type: p=>p.r.type || '', value: p=>p.r.value || '',
    target: p=>p.r.target || '', comment: p=>p.r.comment || '',
  }).map(({r, i})=>{
    const mine = isMine(r.owner);
    return `<tr>
    <td><span class="badge ${mine?'badge-toggle ':''}${r.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleRule(${i})"`:''}>${r.enabled?'启用':'停用'}</span></td>
    <td><code>${esc(r.type)}</code></td>
    <td><code>${esc(r.value)}</code>${ownerBadge(r.owner)}</td>
    <td><strong>${esc(r.target)}</strong></td>
    <td class="text-secondary">${esc(r.comment)}</td>
    <td style="white-space:nowrap">${mine?`
      <button class="btn btn-outline-secondary btn-sm" onclick="moveRule(${i},-1)"><i class="bi bi-arrow-up"></i></button>
      <button class="btn btn-outline-secondary btn-sm" onclick="moveRule(${i},1)"><i class="bi bi-arrow-down"></i></button>
      <button class="btn btn-outline-secondary btn-sm" onclick="openEditRuleModal(${i})"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-outline-danger btn-sm" onclick="delRule(${i})"><i class="bi bi-trash"></i> 删除</button>`:''}
    </td>
  </tr>`;}).join('');
  applyPersonalFilter();
}

function fmtFetchTime(iso){
  if(!iso) return '—';
  const d = new Date(iso);
  if(isNaN(d)) return '—';
  const p = n => String(n).padStart(2,'0');
  return `${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
async function fetchSource(i, btn){
  const s = state.sources[i];
  if(!s) return;
  btn.disabled = true;
  const old = btn.innerHTML;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> 拉取中';
  const r = await api('/api/sources/fetch', {id: s.id});
  btn.disabled = false;
  btn.innerHTML = old;
  if(r && r.ok){ toast(`「${s.name}」已拉取 ${r.count} 个节点，构建后发布到订阅`); load(); }
  else { toast(`「${s.name}」拉取失败：${r?.error||'未知错误'}`, true); load(); }
}
async function saveSources(){
  const r = await api('/api/sources', {sources: state.sources});
  if(r && r.ok){ toast('订阅列表已保存'); render(); } else toast(r?.error||'保存失败', true);
}
async function saveRules(){
  const r = await api('/api/rules', {rules: state.rules});
  if(r && r.ok){ toast('规则已保存'); render(); return true; }
  toast(r?.error||'保存失败', true);
  return false;
}

function srcFormHTML(s){
  s = s || {};
  const eff = Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
  return `<div class="small text-secondary mb-2">影响链路：该机场来源拉取的节点将按此默认加入策略组，构建发布后写入订阅。</div>
  <div class="mb-3"><label class="form-label">订阅名称</label><input type="text" class="form-control" id="m_s_name" value="${esc(s.name||'')}" placeholder="如: 新订阅"></div>
  <div class="mb-3"><label class="form-label">订阅链接</label><input type="text" class="form-control" id="m_s_url" value="${esc(s.url||'')}" placeholder="https://..."></div>
  <div class="mb-3"><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_enabled" ${s.enabled!==false?'checked':''}><label class="form-check-label" for="m_s_enabled">启用该订阅源</label></div>
  ${IS_ADMIN ? `<div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_ins" ${s.insecure?'checked':''}><label class="form-check-label" for="m_s_ins">跳过证书</label></div>` : ''}</div>
  <div class="mb-3"><label class="form-label">加入的策略组（该源节点默认加入）</label>${pgCheckboxes('m-s-pg', eff)}</div>`;
}
function readSrcForm(){
  return {name: document.getElementById('m_s_name').value.trim(),
          url: document.getElementById('m_s_url').value.trim(),
          enabled: document.getElementById('m_s_enabled').checked,
          insecure: document.getElementById('m_s_ins')?.checked || false,
          pgroups: checkedValues('m-s-pg')};
}
function normSrcPgroups(rec, pg){
  // 恰为全部内置组时不写 pgroups（=缺省全部），与后端保存规则一致
  if(pg.length === PUBLIC_PGROUPS.length && PUBLIC_PGROUPS.every(g=>pg.includes(g))) delete rec.pgroups;
  else rec.pgroups = pg;
}
function openAddSourceModal(){
  openModal('添加订阅源', srcFormHTML(null), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = {id:'sub_'+Date.now(), name:f.name, url:f.url, ai:false, insecure:f.insecure, enabled:f.enabled};
    normSrcPgroups(rec, f.pgroups);
    state.sources.push(rec);
    saveSources();
  }, '添加');
}
function _cleanBatchUrl(raw){
  let u = String(raw || '').trim();
  while(u && '([{'.includes(u[0])) u = u.slice(1);
  u = u.replace(/[:;,。]+$/, '');
  for(const [op, cl] of [['(',')'],['[',']'],['{','}']]){
    while(u.endsWith(cl) && u.split(cl).length - 1 > u.split(op).length - 1) u = u.slice(0, -1);
  }
  u = u.replace(/[:;,。]+$/, '');
  if(!/^https?:\/\//i.test(u) || /\s/.test(u)) return null;
  u = u.replace(/^https?:\/\//i, m=>m.toLowerCase());
  try{
    const parsed = new URL(u);
    if((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) return null;
    return u;
  }catch(e){ return null; }
}
function parseBatchSourceLinks(raw){
  const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const items = [], seen = new Set();
  let invalid = 0, dupInBatch = 0;
  for(const rawLine of text.split('\n')){
    const line = rawLine.trim();
    if(!line) continue;
    const m = line.match(/^([^,，;；|\s][^,，;；|]{0,40}?)\s*[:：]\s*(https?:\/\/\S+)$/i);
    if(m){
      const left = m[1].trim(), right = m[2].trim();
      if(!/https?:\/\//i.test(left) && !/[,，;；：、|\s]|:(?=https?:\/\/)/i.test(right)){
        const cleaned = _cleanBatchUrl(right);
        if(cleaned){
          if(seen.has(cleaned)) dupInBatch++;
          else { seen.add(cleaned); items.push({name: left.slice(0, 40), url: cleaned}); }
          continue;
        }
      }
    }
    const norm = line.replace(/:+(?=https?:\/\/)/ig, '\n');
    for(const tok of norm.split(/[\s,，;；：、|"'<>（）【】\[\]]+/)){
      const t = tok.trim();
      if(!t) continue;
      const cleaned = _cleanBatchUrl(t);
      if(!cleaned){ invalid++; continue; }
      if(seen.has(cleaned)){ dupInBatch++; continue; }
      seen.add(cleaned);
      items.push({name: '', url: cleaned});
    }
  }
  return {items, invalid, dupInBatch};
}
function updateBatchSrcPreview(){
  const inp = document.getElementById('batchSrcInput');
  const cntEl = document.getElementById('batchSrcCount');
  const prevEl = document.getElementById('batchSrcPreview');
  if(!inp || !cntEl || !prevEl) return;
  const parsed = parseBatchSourceLinks(inp.value);
  const existing = new Set((state.sources || []).filter(s=>isMine(s.owner)).map(s=>s.url));
  const dupExisting = parsed.items.filter(it=>existing.has(it.url)).length;
  const newCount = parsed.items.length - dupExisting;
  cntEl.className = 'badge ' + (parsed.items.length ? 'badge-ok' : 'badge-muted');
  cntEl.textContent = PANEL_LANG === 'en' ? `${parsed.items.length} links detected` : `已识别 ${parsed.items.length} 个链接`;
  if(!inp.value.trim()){ prevEl.textContent = ''; return; }
  const parts = [];
  parts.push(PANEL_LANG === 'en' ? `New: ${newCount}` : `可新增 ${newCount} 个`);
  if(dupExisting) parts.push(PANEL_LANG === 'en' ? `Existing dup: ${dupExisting}` : `已存在重复 ${dupExisting} 个`);
  if(parsed.dupInBatch) parts.push(PANEL_LANG === 'en' ? `Input dup: ${parsed.dupInBatch}` : `输入重复 ${parsed.dupInBatch} 个`);
  if(parsed.invalid) parts.push(PANEL_LANG === 'en' ? `Ignored invalid: ${parsed.invalid}` : `忽略非链接 ${parsed.invalid} 项`);
  prevEl.textContent = parts.join(' · ');
}
function clearBatchSrcInput(){
  const inp = document.getElementById('batchSrcInput');
  if(inp) inp.value = '';
  updateBatchSrcPreview();
}
async function batchAddSources(){
  const inp = document.getElementById('batchSrcInput');
  const btn = document.getElementById('btnBatchAddSrc');
  const text = inp ? inp.value : '';
  if(!text.trim()){ toast('请先粘贴至少一个机场订阅链接', true); return; }
  if(btn) btn.disabled = true;
  try{
    const r = await api('/api/sources/batch_add', {text});
    if(r && r.ok){
      if(inp) inp.value = '';
      updateBatchSrcPreview();
      let msg = PANEL_LANG === 'en'
        ? `Batch added ${r.added_count} airport(s) (joined all policy groups)`
        : `已批量添加 ${r.added_count} 个机场订阅（默认进入所有策略组）`;
      if(r.skipped_dup){
        msg += PANEL_LANG === 'en' ? `, skipped ${r.skipped_dup} duplicate(s)` : `，跳过 ${r.skipped_dup} 个重复`;
      }
      toast(msg);
      await load();
    } else if(r){
      toast(r.error || '批量添加失败', true);
    }
  } finally {
    if(btn) btn.disabled = false;
  }
}
function openEditSrcModal(i){
  openModal('编辑订阅源', srcFormHTML(state.sources[i]), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = state.sources[i];
    rec.name = f.name; rec.url = f.url; rec.insecure = f.insecure; rec.enabled = f.enabled;
    normSrcPgroups(rec, f.pgroups);
    saveSources();
  });
}
function toggleSrc(i){ state.sources[i].enabled = !state.sources[i].enabled; saveSources(); }
function delSrc(i){
  confirmModal('确定删除该订阅源？', async ()=>{ state.sources.splice(i,1); saveSources(); });
}

let groupState = {groups: []};
async function loadGroups(){
  const d = await api('/api/groups');
  if(!d) return;
  groupState = d;
  renderGroups();
}
function srcEffPgroups(s){
  return Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
}
function renderGroups(){
  const raw = (groupState.groups || []).map((g,i)=>({...g, _i: i}));
  const visBadge = v => v === 'public'
    ? '<span class="badge text-bg-primary">公共</span>'
    : '<span class="badge text-bg-secondary">私有</span>';
  // collapse country groups into one display row per owner, in server (sort) order
  const items = [];
  const countrySeen = new Set();
  raw.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g.name)){
      const key = g.owner || ME;
      if(countrySeen.has(key)) return;
      countrySeen.add(key);
      const cgs = raw.filter(x=>COUNTRY_GROUPS.includes(x.name) && (x.owner || ME) === key);
      const _sos = cgs.map(x=>x.sort_order).filter(v=>typeof v === 'number');
      items.push({country: true, g, cgs, _i: g._i,
        sort_order: _sos.length ? Math.min(..._sos) : 0,
        sort_disp: _sos.length ? (Math.min(..._sos) === Math.max(..._sos) ? String(_sos[0]) : Math.min(..._sos) + '-' + Math.max(..._sos)) : '',
        name: '国家分组',
        type: [...new Set(cgs.map(x=>x.type))].length === 1 ? cgs[0].type : '多种',
        visibility: cgs.every(x=>x.visibility === 'public') ? 'public' : 'private'});
      return;
    }
    items.push({country: false, g, _i: g._i, sort_order: (typeof g.sort_order === 'number' ? g.sort_order : 0), sort_disp: (typeof g.sort_order === 'number' ? String(g.sort_order) : ''), name: g.name || '', type: g.type || '', visibility: g.visibility || ''});
  });
  items.forEach((it,i)=>{ it.rank = i + 1; });
  const sorted = sortRows(items, 'group', {
    idx: it=>it.rank, name: it=>it.name, type: it=>it.type, visibility: it=>it.visibility, sortorder: it=>it.sort_order,
  });
  const rows = sorted.map(it=>{
    const g = it.g;
    const mine = isMine(g.owner);
    if(it.country){
      const ops = mine
        ? `<button class="btn btn-outline-secondary btn-sm me-1" onclick="openEditCountryModal()"><i class="bi bi-pencil"></i> 编辑</button><button class="btn btn-outline-danger btn-sm" onclick="delCountryGroups()"><i class="bi bi-trash"></i> 删除</button>`
        : '';
      return `<tr>
        <td>${it.rank}</td>
        <td><strong>国家分组</strong>${ownerBadge(g.owner)}</td>
        <td><code>${esc(it.type)}</code></td>
        <td>${visBadge(it.visibility)}</td>
        <td>${esc(it.sort_disp)}</td>
        <td>${ops}</td>
      </tr>`;
    }
    const ops = mine
      ? `<button class="btn btn-outline-secondary btn-sm me-1" onclick="openEditGroupModal(${it._i})"><i class="bi bi-pencil"></i> 编辑</button><button class="btn btn-outline-danger btn-sm" onclick="delGroup(${it._i})"><i class="bi bi-trash"></i> 删除</button>`
      : '';
    return `<tr>
      <td>${it.rank}</td>
      <td><strong>${esc(g.name)}</strong>${ownerBadge(g.owner)}</td>
      <td><code>${esc(g.type)}</code></td>
      <td>${visBadge(g.visibility)}</td>
      <td>${esc(it.sort_disp)}</td>
      <td>${ops}</td>
    </tr>`;
  });
  document.getElementById('groupBody').innerHTML = rows.join('');
}
function myCountryGroups(){
  return (groupState.groups||[]).filter(g=>COUNTRY_GROUPS.includes(g.name) && isMine(g.owner));
}
function openEditCountryModal(){
  const cgs = myCountryGroups();
  if(!cgs.length){ toast('国家分组不存在', true); return; }
  const g0 = cgs[0];
  const visField = IS_ADMIN
    ? `<div class="mb-3"><label class="form-label">属性</label><select class="form-select" id="m_c_vis">
         <option value="private" ${g0.visibility !== 'public' ? 'selected' : ''}>私有（只有自己）</option>
         <option value="public" ${g0.visibility === 'public' ? 'selected' : ''}>公共（新用户注册时自动获得）</option></select></div>`
    : '';
  openModal('编辑国家分组（共 ' + cgs.length + ' 个国家组，统一设置）',
    `<div class="mb-3"><label class="form-label">类型</label><select class="form-select" id="m_c_type">
       <option value="select" ${g0.type === 'select' ? 'selected' : ''}>select（手动选）</option>
       <option value="url-test" ${g0.type === 'url-test' ? 'selected' : ''}>url-test（自动测速）</option>
       <option value="fallback" ${g0.type === 'fallback' ? 'selected' : ''}>fallback（故障转移）</option></select></div>
     ${visField}
     <div class="mb-3"><label class="form-label">测速间隔秒（可选，url-test/fallback）</label><input type="text" class="form-control" id="m_c_interval" value="${g0.interval ? g0.interval : ''}" placeholder="默认 180 / 300"></div>
     <div class="mb-3"><label class="form-label">容差（可选，url-test）</label><input type="text" class="form-control" id="m_c_tolerance" value="${g0.tolerance ? g0.tolerance : ''}" placeholder="默认 25"></div>
     <div class="mb-3"><label class="form-label">序号（起始号，之后依次递增）</label><input type="number" min="1" class="form-control" id="m_c_sort" value="${Math.min(...cgs.map(x=>x.sort_order || 9999))}"></div>
     <div class="small text-secondary">每个国家组的地区过滤保持不变；这里只统一修改类型、测速参数${IS_ADMIN ? '与属性' : ''}。</div>`,
    async ()=>{
      const type = document.getElementById('m_c_type').value;
      const interval = document.getElementById('m_c_interval').value.trim();
      const tolerance = document.getElementById('m_c_tolerance').value.trim();
      const visEl = document.getElementById('m_c_vis');
      const sortStart = parseInt(document.getElementById('m_c_sort').value, 10);
      let sortIdx = 0;
      for(const g of cgs){
        const body = {old_name: g.name, name: g.name, type, region: g.region || '',
          prefix: (g.prefix||[]).join(','), include_country: g.include_country || '',
          suffix: (g.suffix||[]).join(','), wide: !!g.wide};
        if(sortStart >= 1) body.sort_order = sortStart + (sortIdx++);
        if(visEl) body.visibility = visEl.value;
        else if(g.visibility) body.visibility = g.visibility;
        if(interval) body.interval = interval;
        if(tolerance) body.tolerance = tolerance;
        const r = await api('/api/groups/update', body);
        if(!r || !r.ok){ toast((r && r.error) || '保存失败', true); return false; }
      }
      toast('国家分组已保存'); load(); loadGroups();
    }, '保存');
}
function delCountryGroups(){
  const cgs = myCountryGroups();
  confirmModal('确定删除全部 ' + cgs.length + ' 个国家分组？相关订阅源与个人节点的国家组归属会一并清除。', async ()=>{
    for(const g of cgs){
      const r = await api('/api/groups/delete', {name: g.name});
      if(!r || !r.ok){ toast((r && r.error) || '删除失败', true); return; }
    }
    toast('已删除'); load(); loadGroups();
  });
}
function groupModalHtml(g){
  const visField = IS_ADMIN
    ? `<div class="mb-3"><label class="form-label">属性</label><select class="form-select" id="m_g_vis">
         <option value="private" ${!g || g.visibility !== 'public' ? 'selected' : ''}>私有（只有自己）</option>
         <option value="public" ${g && g.visibility === 'public' ? 'selected' : ''}>公共（新用户注册时自动获得）</option></select></div>`
    : '';
  return `<div class="mb-3"><label class="form-label">组名</label><input type="text" class="form-control" id="m_g_name" value="${g ? esc(g.name) : ''}" placeholder="如: 游戏加速"></div>
     <div class="mb-3"><label class="form-label">序号（排序，数字越小越靠前）</label><input type="number" min="1" class="form-control" id="m_g_sort" value="${g && g.sort_order ? g.sort_order : ''}" placeholder="留空自动排到最后"></div>
     <div class="mb-3"><label class="form-label">类型</label><select class="form-select" id="m_g_type">
       <option value="select" ${!g || g.type === 'select' ? 'selected' : ''}>select（手动选）</option>
       <option value="url-test" ${g && g.type === 'url-test' ? 'selected' : ''}>url-test（自动测速）</option>
       <option value="fallback" ${g && g.type === 'fallback' ? 'selected' : ''}>fallback（故障转移）</option></select></div>
     ${visField}
     <div class="mb-3 form-check"><input type="checkbox" class="form-check-input" id="m_g_inc_country" ${!g || g.include_country !== 'none' ? 'checked' : ''}><label class="form-check-label" for="m_g_inc_country">包含国家分组（成员后引用全部国家分组）</label></div>
     <div class="mb-3"><label class="form-label">前置引用（逗号分隔，可填组名/DIRECT/REJECT，如: 专线自动选择，故障转移）</label><input type="text" class="form-control" id="m_g_prefix" value="${g ? esc((g.prefix||[]).join(',')) : ''}"></div>
     <div class="mb-3"><label class="form-label">后置引用（逗号分隔，如: DIRECT）</label><input type="text" class="form-control" id="m_g_suffix" value="${g ? esc((g.suffix||[]).join(',')) : ''}"></div>
     <div class="mb-3"><label class="form-label">测速间隔秒（可选，url-test/fallback）</label><input type="text" class="form-control" id="m_g_interval" value="${g && g.interval ? g.interval : ''}" placeholder="默认 180 / 300"></div>
     <div class="mb-3"><label class="form-label">容差（可选，url-test）</label><input type="text" class="form-control" id="m_g_tolerance" value="${g && g.tolerance ? g.tolerance : ''}" placeholder="默认 25"></div>`;
}
function groupModalBody(g){
  const body = {name: document.getElementById('m_g_name').value.trim(),
    type: document.getElementById('m_g_type').value,
    region: g ? (g.region || '') : '',
    prefix: document.getElementById('m_g_prefix').value,
    include_country: document.getElementById('m_g_inc_country').checked ? '' : 'none',
    suffix: document.getElementById('m_g_suffix').value,
    wide: false};
  const vis = document.getElementById('m_g_vis');
  if(vis) body.visibility = vis.value;
  const interval = document.getElementById('m_g_interval').value.trim();
  const tolerance = document.getElementById('m_g_tolerance').value.trim();
  if(interval) body.interval = interval;
  if(tolerance) body.tolerance = tolerance;
  const sortEl = document.getElementById('m_g_sort');
  if(sortEl && sortEl.value.trim()) body.sort_order = sortEl.value.trim();
  return body;
}
function openAddGroupModal(){
  openModal('新建分组', groupModalHtml(null), async ()=>{
    const body = groupModalBody(null);
    if(!body.name){ toast('请填写组名', true); return false; }
    const r = await api('/api/groups/add', body);
    if(r && r.ok){ toast('分组已新建，刷新页面后可在各处勾选'); loadGroups(); }
    else { toast(r?.error||'新建失败', true); return false; }
  }, '新建');
}
function openEditGroupModal(idx){
  const g = (groupState.groups||[])[idx];
  if(!g || !isMine(g.owner)){ toast('分组不存在', true); return; }
  const name = g.name;
  openModal('编辑分组 — ' + name, groupModalHtml(g), async ()=>{
    const body = groupModalBody(g);
    if(!body.name){ toast('请填写组名', true); return false; }
    body.old_name = name;
    const r = await api('/api/groups/update', body);
    if(r && r.ok){ toast('分组已保存'); load(); loadGroups(); }
    else { toast(r?.error||'保存失败', true); return false; }
  }, '保存');
}
function delGroup(idx){
  const g = (groupState.groups||[])[idx];
  if(!g || !isMine(g.owner)){ toast('分组不存在', true); return; }
  const name = g.name;
  confirmModal('确定删除分组「'+name+'」？相关订阅源与个人节点的该组归属会一并清除，指向它的规则构建时会自动改走漏网之鱼。', async ()=>{
    const r = await api('/api/groups/delete', {name});
    if(r && r.ok){ toast('已删除'); load(); loadGroups(); } else toast(r?.error||'删除失败', true);
  });
}

function openAddNodeModal(){
  openModal('添加个人节点',
    `<div class="mb-3"><label class="form-label">节点链接</label><input type="text" class="form-control font-monospace" id="m_n_link" placeholder="粘贴 vless:// / vmess:// / trojan:// / ss:// / hysteria2:// 链接"></div>
     <div class="mb-3"><label class="form-label">名称（留空用链接里的名字）</label><input type="text" class="form-control" id="m_n_name"></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-n-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const link=document.getElementById('m_n_link').value.trim();
      const name=document.getElementById('m_n_name').value.trim();
      const pgroups=checkedValues('m-n-pg');
      if(!link){ toast('请粘贴一条 V2Ray 链接', true); return false; }
      if(!pgroups.length){ toast('请至少选择一个策略组', true); return false; }
      const r = await api('/api/nodes/add', {link, name, groups:['full'], pgroups});
      if(r && r.ok){
        const pv=document.getElementById('nodePreview');
        pv.style.display='block'; pv.textContent='已转换为 Clash 节点：\n' + r.yaml;
        toast('个人节点已添加：' + r.node.name);
        load();
      } else { toast(r?.error||'添加失败', true); return false; }
    }, '添加');
}
function openEditNodeModal(id){
  const n = state.nodes.find(x=>x.id===id);
  if(!n) return;
  openModal('编辑个人节点 — ' + n.name,
    `<div class="mb-3"><label class="form-label">名称</label><input type="text" class="form-control" value="${esc(n.name)}" readonly></div>
     <div class="mb-3"><label class="form-label">协议</label><input type="text" class="form-control" value="${esc(n.type)}" readonly></div>
     <div class="mb-3"><label class="form-label">服务器</label><input type="text" class="form-control" value="${esc(n.server)}" readonly></div>
     <div class="mb-3"><label class="form-label">端口</label><input type="text" class="form-control" value="${esc(n.port)}" readonly></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-node-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-node-pg');
      if(!pgroups.length){ toast('至少要加入一个策略组', true); return false; }
      const r = await api('/api/nodes/pgroups', {id, pgroups});
      if(r && r.ok){ toast('已更新'); load(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
function openBuiltinModal(key){
  const b = (state.builtin||[]).find(x=>x.key===key);
  if(!b){ toast('规则不存在', true); return; }
  const opts = sel => TARGETS.map(t=>`<option value="${esc(t)}" ${t===sel?'selected':''}>${esc(t)}</option>`).join('');
  const defField = IS_ADMIN
    ? `<div class="mb-3"><label class="form-label">默认分组（管理员）</label><select class="form-select" id="m_b_default">${opts(b.default)}</select><div class="form-text">改默认分组对全部用户生效。</div></div>`
    : '';
  openModal('修改内置规则 — ' + b.label,
    `<div class="mb-3"><label class="form-label">规则</label><div><strong>${esc(b.label)}</strong> <code>${esc(b.match)}</code></div></div>
     <div class="mb-3"><label class="form-label">当前分组</label><select class="form-select" id="m_b_target">${opts(b.effective)}</select></div>
     ${defField}`,
    async ()=>{
      const target = document.getElementById('m_b_target').value;
      if(target !== b.effective){
        const r = await api('/api/overrides/set', {key, target});
        if(!r || !r.ok){ toast((r && r.error) || '保存失败', true); return false; }
      }
      const defEl = document.getElementById('m_b_default');
      if(defEl && defEl.value !== b.default){
        const r2 = await api('/api/overrides/default', {key, target: defEl.value});
        if(!r2 || !r2.ok){ toast((r2 && r2.error) || '保存默认分组失败', true); return false; }
      }
      toast('已保存，构建后生效'); load();
    }, '保存');
}
async function refreshRules(){
  openModal('更新规则', '<div class="text-center py-4"><div class="spinner-border" role="status"></div><div class="mt-2 text-secondary">正在拉取规则文件并检测全部链接规则集，请稍候…</div></div>', null, '关闭');
  const r = await api('/api/rules/refresh', {});
  if(!r || r.error){ document.getElementById('modalBody').innerHTML = '<div class="alert alert-danger">更新失败：' + esc((r && r.error) || '无响应') + '</div>'; return; }
  const fileRows = (r.files||[]).map(f=>`<tr><td>${esc(f.file)}</td><td>${f.ok ? '<span class="badge text-bg-success">已更新</span>' : '<span class="badge text-bg-warning">沿用旧快照</span>'}</td><td class="small text-secondary">${esc(f.msg||'')}</td></tr>`).join('');
  const bad = (r.links||[]).filter(x=>!x.ok);
  const linkRows = (r.links||[]).map(x=>`<tr><td>${esc(x.name)}</td><td>${x.ok ? '<span class="badge text-bg-success">正常</span>' : '<span class="badge text-bg-danger">失效</span>'}</td><td class="small text-secondary">${esc(x.detail||'')}</td></tr>`).join('');
  document.getElementById('modalBody').innerHTML =
    `<div class="alert ${r.ok ? 'alert-success' : 'alert-warning'} py-2">规则文件已刷新并重新构建发布。链接规则集共 ${(r.links||[]).length} 个，失效 ${bad.length} 个。链接类规则由客户端每天自动拉取最新内容，这里检测的是链接本身是否可用。</div>
     <h3 class="h6 mt-3">面板拉取的规则文件</h3><div class="table-responsive"><table class="table table-sm"><tbody>${fileRows}</tbody></table></div>
     <h3 class="h6 mt-3">链接规则集检测</h3><div class="table-responsive" style="max-height:320px;overflow:auto"><table class="table table-sm"><tbody>${linkRows}</tbody></table></div>`;
  load();
}
function resetAllOverrides(){
  confirmModal('确定把全部内置规则恢复默认吗？', async ()=>{
    const r = await api('/api/overrides/reset', {all: true});
    if(r && r.ok){ toast('已全部恢复默认'); load(); } else { toast(r?.error||'操作失败', true); load(); }
  });
}
async function toggleNode(id, enabled){
  const r = await api('/api/nodes/toggle', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); load(); } else toast(r?.error||'操作失败', true);
}
function delNode(id){
  confirmModal('确定删除该个人节点？', async ()=>{
    const r = await api('/api/nodes/delete', {id});
    if(r && r.ok){ toast('已删除'); load(); } else toast(r?.error||'删除失败', true);
  });
}

let upnodes = [];
const selectedUpIds = new Set();
async function loadUpnodes(){
  const d = await api('/api/upstream_nodes');
  if(!d) return;
  upnodes = d.nodes || [];
  const validIds = new Set(upnodes.filter(n=>isMine(n.owner)).map(n=>n.id));
  for(const id of [...selectedUpIds]) if(!validIds.has(id)) selectedUpIds.delete(id);
  // 来源筛选下拉：按节点出现顺序列出订阅源（带节点数），保留当前选择
  const srcSel = document.getElementById('upSource');
  const curSrc = srcSel.value;
  const srcCounts = {};
  upnodes.forEach(n=>{ srcCounts[n.tag] = (srcCounts[n.tag]||0) + 1; });
  const srcTags = [...new Set(upnodes.map(n=>n.tag))];
  srcSel.innerHTML = '<option value="all">全部来源</option>' + srcTags.map(t=>`<option value="${esc(t)}">${esc(t)}（${srcCounts[t]}）</option>`).join('');
  srcSel.value = srcTags.includes(curSrc) ? curSrc : 'all';
  // 国家筛选下拉：按节点数从多到少，保留当前选择；无地区归入「全量」
  const ctrySel = document.getElementById('upCountry');
  const curCtry = ctrySel.value;
  const ctryCounts = {};
  upnodes.forEach(n=>{ const c = n.region || 'NONE'; ctryCounts[c] = (ctryCounts[c]||0) + 1; });
  const ctryCodes = Object.keys(ctryCounts).sort((a,b)=>ctryCounts[b]-ctryCounts[a]);
  ctrySel.innerHTML = '<option value="all">全部国家</option>' + ctryCodes.map(c=>`<option value="${esc(c)}">${esc(countryLabel(c))}（${ctryCounts[c]}）</option>`).join('');
  ctrySel.value = ctryCodes.includes(curCtry) ? curCtry : 'all';
  const st = d.stats || {};
  document.getElementById('upStats').textContent =
    `共 ${upnodes.length} 个节点 · 已停用 ${upnodes.filter(n=>!n.enabled).length} 个 · 已修改 ${upnodes.filter(n=>n.overridden).length} 个 · 快照 ${st.snapshots||0} 个订阅源 / ${st.raw||0} 条原始记录（其中香港 ${st.hk||0} 个、广告词 ${st.badword||0}、重复 ${st.dup||0}）`;
  renderUpnodes();
}
function upDisplayRegion(n){
  return n.region || '全量';
}
function renderUpnodes(){
  upnodes = sortRows(upnodes, 'up', {
    enabled: n=>n.enabled ? 1 : 0, name: n=>n.name || '', type: n=>n.type || '',
    region: n=>upDisplayRegion(n), groups: n=>(n.pgroups||[]).join(','),
  });
  document.getElementById('upBody').innerHTML = upnodes.map((n)=>{
    const pgSummary = renderPgSummary(collapseCountry(n.pgroups || []), n.name);
    const mine = isMine(n.owner);
    const chk = mine ? `<input class="form-check-input up-chk" type="checkbox" value="${esc(n.id)}" ${selectedUpIds.has(n.id)?'checked':''} onchange="toggleUpSelect('${esc(n.id)}', this.checked)">` : '';
    return `<tr class="up-row" data-id="${esc(n.id)}">
    <td>${chk}</td>
    <td><span class="badge ${mine?'badge-toggle ':''}${n.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleUpnode('${n.id}', ${!n.enabled})"`:''}>${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong>${ownerBadge(n.owner)}${n.overridden?' <span class="badge badge-warn">已修改</span>':''}</td>
    <td><code>${esc(n.type)}</code></td>
    <td>${esc(upDisplayRegion(n))}${n.overridden && n.auto_region ? ` <span class="text-secondary small">(自动:${esc(n.auto_region)})</span>` : ''}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">${mine?`<button class="btn btn-outline-secondary btn-sm" onclick="openEditUpModal('${n.id}')"><i class="bi bi-pencil"></i> 编辑</button> <button class="btn ${n.enabled?'btn-outline-danger':'btn-outline-success'} btn-sm" onclick="toggleUpnode('${n.id}', ${!n.enabled})">${n.enabled?'禁用':'启用'}</button>`:''}</td>
  </tr>`;
  }).join('');
  applyUpFilter();
}
function applyUpFilter(){
  const kw=(document.getElementById('upFilter').value||'').trim().toLowerCase();
  const st=document.getElementById('upStatus').value;
  const src=document.getElementById('upSource').value;
  const ctry=document.getElementById('upCountry').value;
  let shown=0;
  document.querySelectorAll('#upBody tr.up-row').forEach((tr, i)=>{
    const n=upnodes[i];
    if(!n){ tr.style.display='none'; return; }
    const hitKw=!kw || [n.name, n.server, n.type, n.tag].join(' ').toLowerCase().includes(kw);
    const hitSt=st==='all' || (st==='enabled' && n.enabled) || (st==='disabled' && !n.enabled) || (st==='modified' && n.overridden);
    const hitSrc=src==='all' || n.tag===src;
    const hitCtry=ctry==='all' || (ctry==='NONE' ? !n.region : n.region===ctry);
    const hit=hitKw && hitSt && hitSrc && hitCtry;
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('upEmpty').style.display = shown ? 'none' : 'block';
  updateUpBulkBar();
}
function toggleUpSelect(id, checked){
  if(checked) selectedUpIds.add(id); else selectedUpIds.delete(id);
  updateUpBulkBar();
}
function toggleSelectAllVisibleUp(checked){
  document.querySelectorAll('#upBody tr.up-row').forEach(tr=>{
    if(tr.style.display === 'none') return;
    const cb = tr.querySelector('.up-chk');
    if(!cb) return;
    cb.checked = checked;
    if(checked) selectedUpIds.add(cb.value); else selectedUpIds.delete(cb.value);
  });
  updateUpBulkBar();
}
function selectAllFilteredUp(){
  toggleSelectAllVisibleUp(true);
}
function clearUpSelection(){
  selectedUpIds.clear();
  document.querySelectorAll('.up-chk').forEach(cb=>{ cb.checked = false; });
  const allCb = document.getElementById('upCheckAll');
  if(allCb) allCb.checked = false;
  updateUpBulkBar();
}
function updateUpBulkBar(){
  const bar = document.getElementById('upBulkBar');
  const cntEl = document.getElementById('upBulkCount');
  const allCb = document.getElementById('upCheckAll');
  if(!bar) return;
  const n = selectedUpIds.size;
  bar.classList.toggle('active', n > 0);
  if(cntEl) cntEl.textContent = PANEL_LANG === 'en' ? `${n} selected` : `已选 ${n} 个`;
  if(allCb){
    const visCbs = [...document.querySelectorAll('#upBody tr.up-row')].filter(tr=>tr.style.display!=='none').map(tr=>tr.querySelector('.up-chk')).filter(Boolean);
    allCb.checked = visCbs.length > 0 && visCbs.every(cb=>cb.checked);
  }
}
async function batchUpAction(action){
  const ids = [...selectedUpIds];
  if(!ids.length) return;
  const doRun = async ()=>{
    const r = await api('/api/upstream_nodes/batch', {ids, action});
    if(r && r.ok){ toast(`已更新 ${r.updated} 个节点`); await loadUpnodes(); load(); }
    else toast(r?.error||'操作失败', true);
  };
  if(action === 'reset'){
    confirmModal(`确定将选中的 ${ids.length} 个节点恢复为默认状态与策略组？`, doRun);
  } else {
    await doRun();
  }
}
function openBatchUpGroupModal(){
  const ids = [...selectedUpIds];
  if(!ids.length) return;
  openModal(`批量分配策略组（已选 ${ids.length} 个机场节点）`,
    `<div class="small text-secondary mb-3">修改后保存在节点覆盖规则中，需点击「立即构建并发布订阅」写入最终订阅。</div>
     <div class="mb-3"><label class="form-label">操作方式</label><select class="form-select" id="m_bup_mode">
       <option value="set_pgroups">覆盖为所选策略组</option>
       <option value="add_pgroups">追加所选策略组</option>
       <option value="remove_pgroups">从所选策略组移除</option>
     </select></div>
     <div class="mb-2"><label class="form-label">目标策略组</label>${pgCheckboxes('m-bup-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const action = document.getElementById('m_bup_mode').value;
      const pgroups = checkedValues('m-bup-pg');
      const r = await api('/api/upstream_nodes/batch', {ids, action, pgroups});
      if(r && r.ok){ toast(`已更新 ${r.updated} 个节点`); await loadUpnodes(); load(); }
      else { toast(r?.error||'更新失败', true); return false; }
    });
}
async function toggleUpnode(id, enabled){
  const r = await api('/api/upstream_nodes/set', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); await loadUpnodes(); load(); } else toast(r?.error||'操作失败', true);
}
function openEditUpModal(id){
  const n = upnodes.find(x=>x.id===id);
  if(!n) return;
  const info = [`名称：${n.name}`, `协议：${n.type}`, `服务器：${n.server}`, `端口：${n.port}`, `来源：${n.tag}`].join('\n');
  openModal('编辑节点 — ' + n.name,
    `<div class="small text-secondary mb-2">影响链路：机场来源（${esc(n.tag)}）→ 当前节点 → 策略组 → 订阅发布</div>
     <div class="mb-3"><label class="form-label">节点信息</label><pre class="logbox border rounded p-2 mb-0">${esc(info)}</pre></div>
     <div class="mb-3"><label class="form-label">加入的策略组（清空 = 不加入任何组）</label>${pgCheckboxes('m-up-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-up-pg');
      const r = await api('/api/upstream_nodes/set', {id, pgroups});
      if(r && r.ok){ toast(pgroups.length?'策略组已更新':'已移出全部策略组'); await loadUpnodes(); load(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
function ruleFormHTML(r){
  r = r || {};
  const curType = r.type || RULE_TYPES[0] || '';
  const curTgt = r.target || TARGETS[0] || '';
  return `<div class="mb-3"><label class="form-label">类型</label><select class="form-select" id="m_r_type">${RULE_TYPES.map(x=>`<option value="${esc(x)}"${x===curType?' selected':''}>${esc(x)}</option>`).join('')}</select></div>
     <div class="mb-3"><label class="form-label">匹配内容</label><input type="text" class="form-control" id="m_r_val" value="${esc(r.value||'')}" placeholder="域名/关键词/IP-CIDR (如 example.com)"></div>
     <div class="mb-3"><label class="form-label">目标策略</label><select class="form-select" id="m_r_tgt">${TARGETS.map(x=>`<option value="${esc(x)}"${x===curTgt?' selected':''}>${esc(x)}</option>`).join('')}</select></div>
     <div class="mb-3"><label class="form-label">备注（可选）</label><input type="text" class="form-control" id="m_r_cmt" value="${esc(r.comment||'')}"></div>
     <div class="mb-1"><div class="form-check"><input class="form-check-input" type="checkbox" id="m_r_enabled" ${r.enabled!==false?'checked':''}><label class="form-check-label" for="m_r_enabled">启用该规则</label></div></div>`;
}
function readRuleForm(){
  return {
    type: document.getElementById('m_r_type').value,
    value: document.getElementById('m_r_val').value.trim(),
    target: document.getElementById('m_r_tgt').value,
    comment: document.getElementById('m_r_cmt').value.trim(),
    enabled: document.getElementById('m_r_enabled').checked,
  };
}
function openAddRuleModal(){
  openModal('添加个人规则', ruleFormHTML(null), async ()=>{
    const f = readRuleForm();
    if(!f.value){ toast('请填写匹配内容', true); return false; }
    state.rules.push(f);
    const ok = await saveRules();
    if(!ok){ state.rules.pop(); return false; }
  }, '添加');
}
function openEditRuleModal(i){
  const cur = state.rules[i];
  if(!cur) return;
  openModal('编辑个人规则', ruleFormHTML(cur), async ()=>{
    const f = readRuleForm();
    if(!f.value){ toast('请填写匹配内容', true); return false; }
    const prev = {...cur};
    Object.assign(cur, f);
    const ok = await saveRules();
    if(!ok){ Object.assign(cur, prev); return false; }
  });
}
function toggleRule(i){ state.rules[i].enabled = !state.rules[i].enabled; saveRules(); }
function moveRule(i, d){
  const j=i+d; if(j<0||j>=state.rules.length) return;
  [state.rules[i], state.rules[j]] = [state.rules[j], state.rules[i]]; saveRules();
}
function delRule(i){ state.rules.splice(i,1); saveRules(); }

let buildRecords = [];
const BUILD_PAGE_SIZE = 10;
let buildPage = 1;
function updateBuildElapsed(){
  const el = document.getElementById('buildProgressElapsed');
  if(!el) return;
  const sec = Math.max(0, Math.floor((Date.now() - _buildStartTs) / 1000));
  el.textContent = PANEL_LANG === 'en' ? `Elapsed ${sec}s` : `已用时 ${sec} 秒`;
}
function setBuildingUI(active){
  const banner = document.getElementById('buildProgressBanner');
  const logLink = document.getElementById('buildProgressLogLink');
  if(logLink) logLink.style.display = (ACTIVE_TAB === 'log') ? 'none' : '';
  const btns = ['btnRebuild', 'btnLogRebuild'].map(id => document.getElementById(id)).filter(Boolean);
  if(active){
    if(banner) banner.classList.add('active');
    const lbl = '<span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span> ' + (PANEL_LANG === 'en' ? 'Building…' : '正在构建中…');
    btns.forEach(b => { b.disabled = true; b.innerHTML = lbl; });
    if(!_buildingUiActive){
      _buildingUiActive = true;
      _buildStartTs = Date.now();
      updateBuildElapsed();
      _buildTimer = setInterval(updateBuildElapsed, 1000);
    }
    return;
  }
  if(!_buildingUiActive) return;
  _buildingUiActive = false;
  if(_buildTimer){ clearInterval(_buildTimer); _buildTimer = null; }
  if(banner) banner.classList.remove('active');
  const idleLbl = '<i class="bi bi-arrow-clockwise"></i> ' + (PANEL_LANG === 'en' ? 'Build & Publish Now' : '立即构建并发布订阅');
  btns.forEach(b => { b.disabled = false; b.innerHTML = idleLbl; });
  if(state) renderSubsExtras();
}
function syncServerBuilding(building){
  const wasBuilding = _serverBuilding;
  _serverBuilding = !!building;
  if(_serverBuilding){
    setBuildingUI(true);
    if(!_buildPollTimer){
      _buildPollTimer = setTimeout(async ()=>{
        _buildPollTimer = null;
        if(isRebuilding) return;
        if(ACTIVE_TAB === 'log'){
          await loadBuildLog(false);
        } else {
          const r = await api('/api/build_log');
          if(r && !isRebuilding) syncServerBuilding(!!r.building);
        }
      }, 3000);
    }
  } else {
    if(_buildPollTimer){ clearTimeout(_buildPollTimer); _buildPollTimer = null; }
    if(!isRebuilding) setBuildingUI(false);
    if(wasBuilding){
      toast('构建已完成');
      load();
    }
  }
}
async function loadBuildLog(skipLog = false){
  const r = await api('/api/build_log');
  if(!r) return;
  buildRecords = r.records || [];
  buildPage = 1;
  renderBuildRecords();
  if(!skipLog && !isRebuilding) selectBuildRecord(0);
  if(!isRebuilding && r.building !== undefined) syncServerBuilding(!!r.building);
}
function gotoBuildPage(n){
  const pages = Math.max(1, Math.ceil(buildRecords.length / BUILD_PAGE_SIZE));
  buildPage = Math.min(pages, Math.max(1, n));
  renderBuildRecords();
  selectBuildRecord((buildPage - 1) * BUILD_PAGE_SIZE);
}
function renderBuildRecords(){
  const tb = document.getElementById('buildRecordsBody');
  const empty = document.getElementById('buildRecordsEmpty');
  const pager = document.getElementById('buildPager');
  if(!tb) return;
  const pages = Math.max(1, Math.ceil(buildRecords.length / BUILD_PAGE_SIZE));
  if(buildPage > pages) buildPage = pages;
  const start = (buildPage - 1) * BUILD_PAGE_SIZE;
  const pageRecs = buildRecords.slice(start, start + BUILD_PAGE_SIZE);
  tb.innerHTML = pageRecs.map((rec, j)=>{
    const i = start + j;
    const badge = rec.trigger === 'manual' ? '<span class="badge text-bg-primary">手动构建</span>'
      : rec.trigger === 'auto' ? '<span class="badge text-bg-secondary">自动构建</span>'
      : '<span class="badge text-bg-light text-secondary">—</span>';
    return `<tr data-i="${i}" onclick="selectBuildRecord(${i})" style="cursor:pointer"><td>${i + 1}</td><td>${esc(rec.time)}</td><td>${badge}</td><td>${esc(rec.summary||'')}</td></tr>`;
  }).join('');
  if(empty) empty.style.display = buildRecords.length ? 'none' : '';
  if(pager){
    if(!buildRecords.length){ pager.innerHTML = ''; }
    else {
      const nums = [];
      for(let n = 1; n <= pages; n++){
        if(n === 1 || n === pages || Math.abs(n - buildPage) <= 1) nums.push(n);
        else if(nums[nums.length - 1] !== '…') nums.push('…');
      }
      const items = nums.map(n => n === '…'
        ? '<li class="page-item disabled"><span class="page-link">…</span></li>'
        : `<li class="page-item${n === buildPage ? ' active' : ''}"><button class="page-link" onclick="gotoBuildPage(${n})">${n}</button></li>`).join('');
      pager.innerHTML = `<span class="text-secondary small">共 ${buildRecords.length} 条 · 第 ${buildPage} / ${pages} 页</span>
        <nav><ul class="pagination mb-0">
          <li class="page-item${buildPage <= 1 ? ' disabled' : ''}"><button class="page-link" onclick="gotoBuildPage(${buildPage - 1})">上一页</button></li>
          ${items}
          <li class="page-item${buildPage >= pages ? ' disabled' : ''}"><button class="page-link" onclick="gotoBuildPage(${buildPage + 1})">下一页</button></li>
        </ul></nav>`;
    }
  }
}
function selectBuildRecord(i){
  const el = document.getElementById('buildLog');
  if(!el) return;
  document.querySelectorAll('#buildRecordsBody tr').forEach(tr=>tr.classList.toggle('table-active', +tr.dataset.i === i));
  const rec = buildRecords[i];
  el.textContent = rec ? rec.text : '（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）';
  el.scrollTop = 0;
}
function resetSubToken(){
  confirmModal('确定重置订阅链接？旧链接将立即失效，所有客户端需要重新导入新链接。怀疑链接泄露时使用。', async ()=>{
    const r = await api('/api/sub/reset_token', {});
    if(r && r.ok){ toast('订阅链接已重置'); setTimeout(()=>location.reload(), 600); }
    else toast(r?.error || '重置失败', true);
  });
}
async function rebuild(){
  if(isRebuilding || _serverBuilding){
    toast('当前已有构建正在进行中，请稍候');
    return;
  }
  const _btn = document.getElementById('btnRebuild');
  if(_btn && _btn.disabled){ toast('请先添加订阅链接或个人节点', true); return; }
  if(ACTIVE_TAB !== 'log'){
    setBuildingUI(true);
    toast('正在拉取并构建订阅，请稍候...');
    location.href = P + '/log?rebuild=1';
    return;
  }
  isRebuilding = true;
  setBuildingUI(true);
  toast('正在拉取并构建订阅，请稍候...');
  const logEl = document.getElementById('buildLog');
  if(logEl) logEl.textContent = PANEL_LANG === 'en' ? 'Running publish.py --force ...' : '正在执行 publish.py --force ...';
  let r = null;
  try{
    r = await api('/api/rebuild', {});
  } catch(e){
    toast('构建请求失败或超时，请稍后刷新查看构建日志', true);
    if(logEl) logEl.textContent = (PANEL_LANG === 'en' ? 'Build request failed or timed out: ' : '构建请求失败或超时：') + (e && e.message ? e.message : String(e));
    return;
  } finally {
    isRebuilding = false;
    setBuildingUI(false);
  }
  if(r){
    toast(r.ok ? '构建发布成功' : (r.error || '构建出错'), !r.ok);
    if(r.ok){
      await loadBuildLog(false);
      load();
    } else {
      if(logEl) logEl.textContent = (r.output||r.error||'') + (r.code ? '\n[失败] 退出码: '+r.code : '');
      if(r.building) syncServerBuilding(true);
    }
  }
}

applyThemeMode(); setInterval(applyThemeMode, 60000);
{
  const mu=document.getElementById('menuUsername');
  if(mu) mu.innerHTML = IS_ANON ? `匿名访客 <span class="small text-secondary">(${esc(ME)})</span>` : esc(ME);
}
if(IS_ANON){
  const ab = document.getElementById('anonBanner'); if(ab) ab.classList.add('active');
  const lb = document.getElementById('logoutBtn'); if(lb) lb.innerHTML = '<i class="bi bi-power"></i> 结束匿名服务';
  ['menuAdminUsers','menuAdminRegCodes','menuAdminSettings','menuAdminAudit','menuSsoCenter','menuAccount','menuChangePw','menuBindEmail','btnRefreshRules'].forEach(id=>{
    const el=document.getElementById(id); if(el) el.style.display='none';
  });
  (function(){
    const pid = (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : (Date.now() + '-' + Math.random().toString(36).slice(2));
    let _anonLeft = false;
    async function anonHeartbeat(){
      try{
        const r = await fetch(P + '/api/anon/heartbeat', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({page_id: pid}),
          keepalive: true
        });
        if(r.status === 401){ location.href = P + (SSO_AUTH_URL ? '/anon' : '/'); }
      }catch(e){}
    }
    function anonLeave(){
      if(_anonLeft) return;
      _anonLeft = true;
      try{
        if(navigator.sendBeacon){
          navigator.sendBeacon(P + '/api/anon/leave', new Blob([JSON.stringify({page_id: pid})], {type: 'text/plain'}));
        } else {
          fetch(P + '/api/anon/leave', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({page_id: pid}),
            keepalive: true
          });
        }
      }catch(e){}
    }
    anonHeartbeat();
    setInterval(anonHeartbeat, 15000);
    document.addEventListener('visibilitychange', ()=>{ if(document.visibilityState === 'visible') anonHeartbeat(); });
    window.addEventListener('pageshow', e=>{ _anonLeft = false; if(e.persisted) anonHeartbeat(); });
    window.addEventListener('pagehide', anonLeave);
    window.addEventListener('beforeunload', anonLeave);
  })();
} else {
  if(!IS_ADMIN){ ['menuAdminUsers','menuAdminRegCodes','menuAdminSettings','menuAdminAudit','btnRefreshRules'].forEach(id=>{ const el=document.getElementById(id); if(el) el.style.display='none'; }); }
  if(SSO_AUTH_URL){
    const li = document.getElementById('menuSsoCenter');
    const lnk = document.getElementById('menuSsoCenterLink');
    if(li && lnk){ lnk.href = SSO_AUTH_URL + '/#/'; li.style.display = ''; }
    const ua = document.querySelector('#menuAdminUsers a');
    if(ua){ ua.href = SSO_AUTH_URL + '/#/admin?tab=users'; }
    ['menuAdminRegCodes','menuAccount','menuChangePw','menuBindEmail'].forEach(id=>{
      const el=document.getElementById(id); if(el) el.style.display='none';
    });
  }
}
initSelects(); showTab(ACTIVE_TAB); load();
if(ACTIVE_TAB === 'regcodes') loadRegCodes();
if(ACTIVE_TAB === 'audit') loadAudit();
if(ACTIVE_TAB === 'log'){
  if(new URLSearchParams(location.search).get('rebuild') === '1'){
    history.replaceState(null, '', P + '/log');
    rebuild();
    loadBuildLog(true);
  } else {
    loadBuildLog(false);
  }
}
</script></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def _trusted_proxies(self) -> set[str]:
        trusted = {x.strip() for x in str(CFG.get('trusted_proxies') or '').split(',') if x.strip()}
        trusted |= {x.strip() for x in os.environ.get('TRUSTED_PROXIES', '').split(',') if x.strip()}
        return trusted

    def client_ip(self):
        peer = self.client_address[0]
        trusted = self._trusted_proxies()
        if peer in trusted:
            xff = self.headers.get('X-Forwarded-For')
            if xff:
                for hop in reversed([h.strip() for h in xff.split(',') if h.strip()]):
                    if hop in trusted:
                        continue
                    try:
                        return str(ipaddress.ip_address(hop))
                    except ValueError:
                        break
            xri = (self.headers.get('X-Real-IP') or '').strip()
            if xri:
                try:
                    return str(ipaddress.ip_address(xri))
                except ValueError:
                    pass
        return peer

    def current_session(self):
        c = http.cookies.SimpleCookie(self.headers.get('Cookie'))
        if 'adm_sess' not in c:
            return None
        return parse_session(c['adm_sess'].value)

    def _verify_sso_cookie(self):
        if getattr(self, '_sso_checked', False):
            return self._sso_user
        self._sso_checked = True
        self._sso_user = None
        if not sso_enabled():
            return None
        cookie = self.headers.get('Cookie') or ''
        if not cookie:
            return None
        try:
            req = urllib.request.Request(
                AUTH_VERIFY_URL,
                headers={'Cookie': cookie, 'User-Agent': 'sub-manager/1.0'},
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode('utf-8'))
                    if data.get('authenticated') and isinstance(data.get('user'), dict):
                        self._sso_user = data['user']
        except Exception:
            pass
        return self._sso_user

    def _request_public_host(self) -> str | None:
        peer = self.client_address[0] if getattr(self, 'client_address', None) else ''
        if peer and peer in self._trusted_proxies():
            xfh = _parse_public_host(self.headers.get('X-Forwarded-Host'))
            if xfh:
                return xfh
        return _parse_public_host(self.headers.get('Host'))

    def _public_origin(self) -> str:
        if SSO_RETURN_ORIGIN:
            return SSO_RETURN_ORIGIN
        req_host = self._request_public_host()
        if req_host:
            return f'https://{req_host}'
        domain = str(CFG.get('domain') or '').strip()
        if domain:
            return f'https://{domain}'
        return 'https://sub.1x2y.uk' if sso_enabled() else 'https://example.com'

    def _sso_redirect(self, route: str = '/login', return_path: str | None = None):
        if route == '/reset':
            dest = f'{AUTH_PUBLIC_URL}/#/reset'
        else:
            rp = return_path if return_path is not None else (self.path or (PREFIX or '/'))
            if not rp.startswith('/'):
                rp = '/' + rp
            ret_url = self._public_origin() + rp
            dest = f'{AUTH_PUBLIC_URL}/#{route}?return_to={urllib.parse.quote(ret_url, safe="")}'
        self.send_response(302)
        self._security_headers()
        c = http.cookies.SimpleCookie(self.headers.get('Cookie'))
        if SSO_COOKIE_NAME in c and c[SSO_COOKIE_NAME].value:
            self.send_header(
                'Set-Cookie',
                f"{SSO_COOKIE_NAME}=; Path=/; Domain={SSO_COOKIE_DOMAIN}; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
            )
        self.send_header('Location', dest)
        self.end_headers()

    def current_user(self):
        if sso_enabled():
            sso_u = self._verify_sso_cookie()
            if sso_u:
                return resolve_sso_local_user(sso_u)
            info = self.current_session()
            if not info or not is_anon_user(info['username']):
                return None
            if getattr(self, '_refreshed_cookie', None) is None:
                now = int(time.time())
                if info['idle_exp'] - now < SESSION_IDLE_TTL - SESSION_REFRESH_INTERVAL and now < info['abs_exp']:
                    self._refreshed_cookie = build_session_cookie(info['username'], remember=False, abs_exp=info['abs_exp'])
            return info['username']
        info = self.current_session()
        if not info:
            return None
        if not info['remember'] and getattr(self, '_refreshed_cookie', None) is None:
            now = int(time.time())
            if info['idle_exp'] - now < SESSION_IDLE_TTL - SESSION_REFRESH_INTERVAL and now < info['abs_exp']:
                self._refreshed_cookie = build_session_cookie(info['username'], remember=False, abs_exp=info['abs_exp'])
        return info['username']

    def is_authed(self):
        return self.current_user() is not None

    def _security_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
                         "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data:; "
                         "media-src 'self'; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'; "
                         "frame-ancestors 'none'")

    def send_html(self, code, html, cookies=None):
        data = html.encode('utf-8')
        self.send_response(code)
        self._security_headers()
        self.send_header('Cache-Control', 'no-store, private')
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        ck_list = list(cookies) if cookies else []
        ref = getattr(self, '_refreshed_cookie', None)
        if ref and not any(c.startswith('adm_sess=') for c in ck_list):
            ck_list.append(ref)
        for ck in ck_list:
            self.send_header('Set-Cookie', ck)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, obj, cookies=None):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self._security_headers()
        self.send_header('Cache-Control', 'no-store, private')
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        ck_list = list(cookies) if cookies else []
        ref = getattr(self, '_refreshed_cookie', None)
        if ref and not any(c.startswith('adm_sess=') for c in ck_list):
            ck_list.append(ref)
        for ck in ck_list:
            self.send_header('Set-Cookie', ck)
        self.end_headers()
        self.wfile.write(data)

    def send_app(self, tab):
        me = self.current_user() or admin_username()
        is_anon = is_anon_user(me)
        if is_anon:
            touch_anon_session(me, cancel_close=True, ip=self.client_ip())
            if tab in ('users', 'regcodes', 'account', 'settings', 'audit'):
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/subs')
                self.end_headers()
                return
        is_admin = (not is_anon) and (is_admin_user(me) or (sso_enabled() and (self._verify_sso_cookie() or {}).get('role') == 'admin'))
        sub_origin = self._public_origin().rstrip('/')
        subs = []
        token = panel_db.get_user_token(BASE, me) if tab == 'subs' else None
        if token:
            q_name = urllib.parse.quote(me, safe='')
            clash_url = f"{sub_origin}/sub/{token}/clash"
            q_clash = urllib.parse.quote(clash_url, safe='')
            clash_scheme = f"clash://install-config?url={q_clash}&name={q_name}"
            v2ray_url = f"{sub_origin}/sub/{token}/v2ray"
            q_v2ray = urllib.parse.quote(v2ray_url, safe='')
            v2ray_b64 = base64.urlsafe_b64encode(v2ray_url.encode('utf-8')).decode('ascii').rstrip('=')
            v2ray_scheme = f"sub://{v2ray_b64}?remark={q_name}"
            sr_url = f"{sub_origin}/sub/{token}/sr/rules"
            sr_scheme = f"shadowrocket://config/add/{urllib.parse.quote(sr_url, safe='')}"
            subs += [
                {
                    "label": "我的 Clash 订阅",
                    "url": clash_url,
                    "qr": qr_png.make_qr_data_uri(clash_url),
                    "scheme_label": "Clash 一键导入 (clash://)",
                    "scheme_url": clash_scheme,
                    "scheme_qr": qr_png.make_qr_data_uri(clash_scheme),
                    "split_import": True,
                    "imports": [
                        {"name": "Clash 一键导入", "url": clash_scheme},
                        {"name": "Clash Party (mihomo://)", "url": f"mihomo://install-config?url={q_clash}&name={q_name}"},
                        {"name": "Karing", "url": f"karing://install-config?url={q_clash}&name={q_name}"},
                        {"name": "Hiddify", "url": f"hiddify://import/{clash_url}#{q_name}"},
                    ],
                },
                {
                    "label": "我的 V2Ray/Shadowrocket 订阅",
                    "url": v2ray_url,
                    "qr": qr_png.make_qr_data_uri(v2ray_url),
                    "scheme_label": "小火箭扫码 (sub://)",
                    "scheme_url": v2ray_scheme,
                    "scheme_qr": qr_png.make_qr_data_uri(v2ray_scheme),
                    "imports": [
                        {"name": "Shadowrocket (iOS / macOS)", "url": f"shadowrocket://add/sub://{v2ray_b64}?remark={q_name}"},
                        {"name": "v2rayNG (Android)", "url": f"v2rayng://install-config?url={q_v2ray}&name={q_name}"},
                        {"name": "Hiddify", "url": f"hiddify://import/{v2ray_url}#{q_name}"},
                        {"name": "Karing", "url": f"karing://install-config?url={q_v2ray}&name={q_name}"},
                        {"name": "V2Box", "url": f"v2box://install-sub?url={q_v2ray}&name={q_name}"},
                    ],
                    "import_note": "桌面端 v2rayN 暂不支持协议唤起，请点击「复制」后粘贴导入",
                },
                {
                    "label": "我的 Shadowrocket 原生规则 (.conf)",
                    "url": sr_url,
                    "qr": qr_png.make_qr_data_uri(sr_url),
                    "scheme_label": "小火箭配置 (shadowrocket://)",
                    "scheme_url": sr_scheme,
                    "scheme_qr": qr_png.make_qr_data_uri(sr_scheme),
                    "imports": [
                        {"name": "一键导入", "url": sr_scheme},
                    ],
                },
            ]
        # 只展示按用户生成的订阅链接；旧链接/自建链接不再展示（服务端仍可用，避免现有客户端断订）
        html = (APP_HTML.replace('__PREFIX__', PREFIX)
                .replace('__ACTIVE_TAB__', tab)
                .replace('__TAB_TITLE__', TAB_TITLES.get(tab, '运营总览'))
                .replace('__ME__', js_json(me))
                .replace('__IS_ADMIN__', 'true' if is_admin else 'false')
                .replace('__IS_ANON__', 'true' if is_anon else 'false')
                .replace('__SSO_AUTH_URL__', js_json(AUTH_PUBLIC_URL if sso_enabled() else ''))
                .replace('__RULE_TYPES__', js_json(VALID_RULE_TYPES))
                .replace('__TARGETS__', js_json(valid_targets_list(me)))
                .replace('__SUBS__', js_json(subs))
                .replace('__PGROUPS__', js_json(valid_pgroups_list(me)))
                .replace('__PUBLIC_PGROUPS__', js_json(public_pgroups_list(me)))
                .replace('__COUNTRY_GROUPS__', js_json([g['name'] for g in load_custom_groups(BASE, me) if (g.get('region') or '') in COUNTRY_GROUP_CODES or g.get('region') == 'OTHER'])))
        return self.send_html(200, html)

    def send_user_sub(self, token, kind):
        """按用户 token 提供订阅文件（公开，无需登录；token 即凭证）。"""
        user = panel_db.get_user_by_token(BASE, token)
        if user and panel_db.is_disabled(BASE, user):
            return self.send_error(404)
        files = {'clash': ('merged.yaml', 'text/yaml; charset=utf-8'),
                 'v2ray': ('v2ray.txt', 'text/plain; charset=utf-8'),
                 'sr/rules': ('shadowrocket_rules.conf', 'text/plain; charset=utf-8')}
        if not user or kind not in files:
            return self.send_error(404)
        fname, ctype = files[kind]
        ext = {'clash': 'yaml', 'v2ray': 'txt', 'sr/rules': 'conf'}[kind]
        for cand in (USERS_PUB / user / fname,
                     BASE / 'users_out' / user / fname):
            if cand.exists():
                if is_anon_user(user):
                    log_anon_event(user, 'anon_sub_fetch', ip=self.client_ip(), detail=f'kind={kind}')
                data = cand.read_bytes()
                self.send_response(200)
                self._security_headers()
                self.send_header('Cache-Control', 'no-store, private')
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Disposition', f'attachment; filename="{user}.{ext}"')
                self.send_header('profile-update-interval', '6')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        return self.send_error(404)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if PREFIX and path == PREFIX:
            path = PREFIX + '/'
        sub_path = path[len(PREFIX):] if PREFIX and path.startswith(PREFIX + '/') else path
        path = sub_path
        if sub_path.startswith('/sub/'):
            parts = sub_path.split('/')
            if len(parts) >= 4:
                return self.send_user_sub(parts[2], '/'.join(parts[3:]))
            return self.send_error(404)
        if sub_path.startswith('/static/'):
            name = sub_path[len('/static/'):]
            if not name or '/' in name or '\\' in name or name.startswith('.'):
                return self.send_error(404)
            f = BASE / 'static' / name
            if not f.is_file():
                return self.send_error(404)
            ctype = {'.mp4': 'video/mp4', '.webp': 'image/webp', '.png': 'image/png',
                     '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.css': 'text/css',
                     '.js': 'text/javascript'}.get(f.suffix.lower(), 'application/octet-stream')
            data = f.read_bytes()
            self.send_response(200)
            self._security_headers()
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'public, max-age=86400')
            self.end_headers()
            self.wfile.write(data)
            return
        if path == '/anon':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            return self.send_html(200, render_anon_html())
        if path == '/login':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if sso_enabled():
                return self._sso_redirect('/login', return_path=(PREFIX or '/'))
            return self.send_html(200, render_login_html())
        if path == '/resend-verify':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if sso_enabled():
                return self._sso_redirect('/login', return_path=(PREFIX or '/'))
            return self.send_html(200, RESEND_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
        if path == '/forgot':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if sso_enabled():
                return self._sso_redirect('/reset')
            return self.send_html(200, FORGOT_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
        if path == '/reset':
            if sso_enabled():
                return self._sso_redirect('/reset')
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            token = (qs.get('token') or [''])[0]
            if not panel_db.peek_mail_token(BASE, 'reset', token):
                return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', '<div class="alert alert-danger py-2">链接无效或已过期，请重新申请</div>'))
            return self.send_html(200, RESET_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '').replace('__TOKEN__', html.escape(token, quote=True)))
        if path == '/verify-email':
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            token = (qs.get('token') or [''])[0]
            if not panel_db.peek_mail_token(BASE, 'verify', token):
                return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', '<div class="alert alert-danger py-2">验证链接无效或已过期，请登录后重新绑定邮箱</div>'))
            confirm = (f'<p class="mb-3">点击下方按钮确认验证邮箱。</p>'
                       f'<form method="POST" action="{PREFIX}/verify-email">'
                       f'<input type="hidden" name="token" value="{html.escape(token, quote=True)}">'
                       f'<button type="submit" class="btn btn-primary w-100">确认验证</button></form>')
            return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', confirm))
        if path == '/guide':
            return self.send_html(200, GUIDE_HTML.replace('__PREFIX__', PREFIX))
        if path == '/captcha':
            code, cap = make_captcha()
            data = captcha_svg(code)
            self.send_response(200)
            self._security_headers()
            self.send_header('Content-Type', 'image/svg+xml')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Set-Cookie', f"cap={cap}; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict; Max-Age=300")
            self.end_headers()
            self.wfile.write(data)
            return
        if path in ('', '/'):
            if not self.is_authed():
                if sso_enabled():
                    return self._sso_redirect('/login', return_path=(PREFIX or '/'))
                return self.send_html(200, render_login_html())
            return self.send_app('subs')
        tab = path.lstrip('/')
        if tab == 'rules':
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            dest = '/rules-personal' if (qs.get('sub') or [''])[0] == 'personal' else '/rules-builtin'
            self.send_response(302)
            self._security_headers()
            self.send_header('Location', PREFIX + dest)
            self.end_headers()
            return
        if sso_enabled() and tab in ('users', 'account', 'regcodes'):
            if is_anon_user(self.current_user()):
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/subs')
                self.end_headers()
                return
            dest_map = {
                'users': f'{AUTH_PUBLIC_URL}/#/admin?tab=users',
                'regcodes': f'{AUTH_PUBLIC_URL}/#/admin?tab=invites',
                'account': f'{AUTH_PUBLIC_URL}/#/',
            }
            self.send_response(302)
            self._security_headers()
            self.send_header('Location', dest_map[tab])
            self.end_headers()
            return
        if tab in TAB_TITLES:
            if not self.is_authed():
                if sso_enabled():
                    return self._sso_redirect('/login')
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if tab in ('users', 'regcodes', 'settings', 'audit') and not is_admin_user(self.current_user()):
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/subs')
                self.end_headers()
                return
            return self.send_app(tab)
        if path == '/register':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if sso_enabled():
                return self._sso_redirect('/register', return_path=(PREFIX or '/'))
            return self.send_html(200, REGISTER_HTML.replace('__FORM__', register_form_html()).replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
        if path == '/logout':
            if not self.is_authed():
                if sso_enabled():
                    return self._sso_redirect('/login', return_path=(PREFIX or '/'))
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            confirm = (f'<p class="mb-3">确认退出当前账号？</p>'
                       f'<form method="POST" action="{PREFIX}/logout">'
                       f'<button type="submit" class="btn btn-primary w-100">退出登录</button></form>')
            return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', confirm))
        if path == '/airport':
            if not self.is_authed():
                if sso_enabled():
                    return self._sso_redirect('/login')
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            me = self.current_user()
            if is_anon_user(me):
                touch_anon_session(me, cancel_close=True, ip=self.client_ip())
            return self.send_html(200, airport_page_html((qs.get('id') or [''])[0], me))
        if path == '/api/build_log':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            logf = BASE / 'users_out' / me / 'build.log'
            text = ''
            records = []
            if logf.is_file():
                text = logf.read_text(encoding='utf-8', errors='replace')
                pat = re.compile(r'^===== (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) 构建（用户 (.+?)）=====$', re.M)
                parts = pat.split(text)
                for i in range(1, len(parts) - 2, 3):
                    t, who, body = parts[i], parts[i + 1], parts[i + 2]
                    trigger = ''
                    if who.endswith(' · 手动'):
                        trigger = 'manual'
                    elif who.endswith(' · 自动'):
                        trigger = 'auto'
                    summary = ''
                    m = re.search(r'merged\.yaml: 节点 (\d+)', body)
                    if m:
                        summary = f"节点 {m.group(1)}"
                    if '[无变化]' in body:
                        summary = '无变化'
                    fails = body.count('[拉取失败]')
                    if fails:
                        summary = (summary + ' · ' if summary else '') + f"{fails} 个源拉取失败"
                    records.append({'time': t, 'trigger': trigger, 'summary': summary,
                                    'text': body.strip('\n')})
                records.reverse()
                cutoff = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
                records = [r for r in records if r['time'] >= cutoff][:300]
            with _RATE_LOCK:
                is_building = me in _BUILDING_USERS
            return self.send_json(200, {'ok': True, 'log': text[-65536:], 'records': records, 'building': is_building})
        if path == '/api/state':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            is_admin = is_admin_user(me)
            scope = me  # 管理员也只看自己的订阅数据；对其他用户仅可见账号信息（users 列表）
            sources = panel_db.load_sources_list(BASE, scope)
            rules = panel_db.load_custom_rules_list(BASE, scope)
            nodes = [public_node(it) for it in load_nodes(scope)]
            builtin = builtin_rules(me)
            fetch_meta = fetch_meta_all(sources)
            overview = _build_overview(me, sources, nodes, fetch_meta, builtin)
            with _RATE_LOCK:
                is_building = me in _BUILDING_USERS
            return self.send_json(200, {'sources': sources, 'rules': rules, 'nodes': nodes,
                                        'overrides': load_overrides(scope), 'builtin': builtin,
                                        'fetch_meta': fetch_meta, 'overview': overview,
                                        'building': is_building,
                                        'is_anon': is_anon_user(me),
                                        'users': panel_db.load_users_list(BASE) if is_admin else [],
                                        'me': me, 'is_admin': is_admin,
                                        'my_email': panel_db.get_user_email(BASE, me)[0] or '',
                                        'my_email_verified': panel_db.get_user_email(BASE, me)[1],
                                        'my_created': panel_db.get_user_created(BASE, me),
                                        'mail_configured': mail_configured(),
                                        'anon_settings': {'enabled': anon_enabled(), 'max_per_ip': anon_max_per_ip(),
                                                          'max_total': anon_max_total()} if is_admin else None,
                                        'smtp': {'host': CFG.get('smtp_host', ''), 'port': CFG.get('smtp_port', '587'),
                                                 'user': CFG.get('smtp_user', ''), 'from': CFG.get('smtp_from', ''),
                                                 'from_name': CFG.get('mail_from_name', ''), 'tls': CFG.get('smtp_tls', 'starttls'),
                                                 'has_pass': bool(CFG.get('smtp_pass'))} if is_admin else None})
        if path == '/api/upstream_nodes':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            nodes, stats = load_upstream_nodes(BASE, me)
            return self.send_json(200, {'nodes': [public_upstream(n) for n in nodes], 'stats': stats})
        if path == '/api/groups':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            return self.send_json(200, {'groups': load_groups(me)})
        if path == '/api/reg_codes':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以管理注册码'})
            return self.send_json(200, {'codes': panel_db.load_reg_codes_list(BASE)})
        if path == '/api/admin/audit':
            me = self.current_user()
            if not me:
                return self.send_json(401, {'error': 'unauthorized'})
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以查看后台日志'})
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            cat = (qs.get('category') or ['all'])[0]
            if cat not in ('all', 'anon', 'account'):
                cat = 'all'
            q = (qs.get('q') or [''])[0][:100]
            try:
                lim = max(1, min(500, int((qs.get('limit') or ['200'])[0])))
            except ValueError:
                lim = 200
            now = time.time()
            with _ANON_LOCK:
                active = []
                for uname, sess in ANON_SESSIONS.items():
                    with _RATE_LOCK:
                        is_bld = uname in _BUILDING_USERS
                    active.append({
                        'username': uname,
                        'ip': sess.get('ip', ''),
                        'ua': sess.get('ua', ''),
                        'created_ts': int(sess.get('created_ts', 0)),
                        'age_sec': int(max(0, now - sess.get('created_ts', now))),
                        'idle_sec': int(max(0, now - sess.get('last_seen', now))),
                        'pages': len(sess.get('pages') or {}),
                        'ops': int(sess.get('ops', 0)),
                        'closing': sess.get('close_at') is not None,
                        'building': is_bld,
                    })
            active.sort(key=lambda x: x['created_ts'], reverse=True)
            logs = panel_db.list_op_log(BASE, limit=lim, category=cat, query=q)
            return self.send_json(200, {'ok': True, 'active_anon': active, 'logs': logs})
        self.send_error(404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if PREFIX and path == PREFIX:
            path = PREFIX + '/'
        if PREFIX and path.startswith(PREFIX + '/'):
            path = path[len(PREFIX):]
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return self.send_json(400, {'error': 'invalid content-length'})
        if length < 0:
            return self.send_json(400, {'error': 'invalid content-length'})
        if length > 1048576:
            return self.send_json(413, {'error': 'payload too large'})
        raw = self.rfile.read(length).decode('utf-8', errors='replace') if length else ''

        if path == '/logout':
            me = self.current_user()
            if me and is_anon_user(me):
                end_anon_session(me, reason='logout', force_now=True)
                self.send_response(302)
                self._security_headers()
                self.send_header('Set-Cookie', f"adm_sess=; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
                self.send_header('Location', PREFIX + ('/anon' if sso_enabled() else '/'))
                self.end_headers()
                return
            if me:
                panel_db.bump_session_ver(BASE, me)
            if sso_enabled():
                cookie = self.headers.get('Cookie') or ''
                if cookie:
                    try:
                        logout_url = AUTH_VERIFY_URL.replace('/api/internal/verify', '/api/logout')
                        req = urllib.request.Request(
                            logout_url,
                            data=b'{}',
                            method='POST',
                            headers={'Cookie': cookie, 'User-Agent': 'sub-manager/1.0'},
                        )
                        urllib.request.urlopen(req, timeout=2.0).close()
                    except Exception:
                        pass
                ret_url = self._public_origin() + (PREFIX or '/')
                dest = f'{AUTH_PUBLIC_URL}/#/login?return_to={urllib.parse.quote(ret_url, safe="")}'
                self.send_response(302)
                self._security_headers()
                self.send_header('Set-Cookie', f"adm_sess=; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
                self.send_header('Set-Cookie', f"{SSO_COOKIE_NAME}=; Path=/; Domain={SSO_COOKIE_DOMAIN}; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
                self.send_header('Location', dest)
                self.end_headers()
                return
            self.send_response(302)
            self._security_headers()
            self.send_header('Set-Cookie', f"adm_sess=; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
            self.send_header('Location', PREFIX + '/')
            self.end_headers()
            return

        if path in ('/anon/start', '/anon'):
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            uname, err = create_anon_session(self.client_ip(), self.headers.get('User-Agent') or '')
            if not uname:
                err_html = f'<div class="alert alert-danger py-2">{html.escape(err or "匿名访问不可用")}</div>'
                code = 429 if '频繁' in (err or '') or '上限' in (err or '') or '较多' in (err or '') else 403
                ref = self.headers.get('Referer') or ''
                if not sso_enabled() and '/anon' not in ref:
                    return self.send_html(code, render_login_html(err_html))
                return self.send_html(code, render_anon_html(err_html))
            ck = build_session_cookie(uname, remember=False)
            self.send_response(302)
            self._security_headers()
            self.send_header('Set-Cookie', ck)
            self.send_header('Location', PREFIX + '/subs')
            self.end_headers()
            return

        if sso_enabled() and path in ('/login', '/register', '/forgot', '/reset', '/resend-verify'):
            route = '/register' if path == '/register' else ('/reset' if path in ('/forgot', '/reset') else '/login')
            return self._sso_redirect(route, return_path=(PREFIX or '/'))

        if path == '/login':
            ip = self.client_ip()
            form = urllib.parse.parse_qs(raw)
            _uname = (form.get('username') or [''])[0].strip()
            if '@' in _uname:
                _by_email = panel_db.get_username_by_email(BASE, _uname)
                if _by_email:
                    _uname = _by_email
            rkey = f'login:{ip}|{_uname.lower()}'
            _cnt, _lock = panel_db.rate_get(BASE, rkey)
            if _lock > time.time():
                return self.send_html(429, render_login_html('<div class="alert alert-danger py-2">尝试次数过多，请 15 分钟后再试</div>'))
            cap_cookie = ''
            for _part in (self.headers.get('Cookie') or '').split(';'):
                _part = _part.strip()
                if _part.startswith('cap='):
                    cap_cookie = _part[4:]
            if not verify_captcha(cap_cookie, (form.get('captcha') or [''])[0]):
                panel_db.rate_fail(BASE, rkey)
                return self.send_html(200, render_login_html('<div class="alert alert-danger py-2">验证码不正确</div>'))
            pw = (form.get('password') or [''])[0]
            username = _uname  # 已把邮箱解析为用户名（见上）
            ok = verify_user_password(username, pw) if username else verify_password(pw)
            if ok:
                sess_user = canonical_username(username) if username else admin_username()
                if panel_db.is_disabled(BASE, sess_user or username):
                    panel_db.rate_fail(BASE, rkey)
                    return self.send_html(200, render_login_html('<div class="alert alert-danger py-2">用户名或密码错误</div>'))
                _em, _ev = panel_db.get_user_email(BASE, sess_user or username)
                if _em and not _ev:
                    panel_db.rate_fail(BASE, rkey)
                    return self.send_html(200, render_login_html('<div class="alert alert-danger py-2">用户名或密码错误</div>'))
                panel_db.rate_clear(BASE, rkey)
                remember = (form.get('remember') or [''])[0] in ('1', 'on', 'true')
                ck = build_session_cookie(sess_user or username, remember=remember)
                self.send_response(302)
                self._security_headers()
                self.send_header('Set-Cookie', ck)
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            panel_db.rate_fail(BASE, rkey)
            return self.send_html(200, render_login_html('<div class="alert alert-danger py-2">用户名或密码错误</div>'))

        if path == '/resend-verify':
            def resend_page(err, code=200):
                return self.send_html(code, RESEND_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', err))
            form = urllib.parse.parse_qs(raw)
            cap_cookie = ''
            for _part in (self.headers.get('Cookie') or '').split(';'):
                _part = _part.strip()
                if _part.startswith('cap='):
                    cap_cookie = _part[4:]
            if not verify_captcha(cap_cookie, (form.get('captcha') or [''])[0]):
                return resend_page('<div class="alert alert-danger py-2">验证码不正确</div>')
            account = (form.get('account') or [''])[0].strip()
            ip = self.client_ip()
            if not mail_rate_ok(f'resend-ip:{ip}', f'resend-acct:{account.lower()}'):
                return resend_page('<div class="alert alert-danger py-2">请求太频繁，请稍后再试</div>', 429)
            username = panel_db.get_user_by_email(BASE, account) if '@' in account else canonical_username(account)
            if username:
                email, verified = panel_db.get_user_email(BASE, username)
                if email and not verified and mail_configured():
                    send_verify_email(username, email)
            return resend_page('<div class="alert alert-success py-2">如果该账号存在且邮箱未验证，验证邮件已发送，请查收</div>')
        if path == '/forgot':
            def forgot_page(err, code=200):
                return self.send_html(code, FORGOT_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', err))
            form = urllib.parse.parse_qs(raw)
            cap_cookie = ''
            for _part in (self.headers.get('Cookie') or '').split(';'):
                _part = _part.strip()
                if _part.startswith('cap='):
                    cap_cookie = _part[4:]
            if not verify_captcha(cap_cookie, (form.get('captcha') or [''])[0]):
                return forgot_page('<div class="alert alert-danger py-2">验证码不正确</div>')
            account = (form.get('account') or [''])[0].strip()
            ip = self.client_ip()
            if not mail_rate_ok(f'forgot-ip:{ip}', f'forgot-acct:{account.lower()}'):
                return forgot_page('<div class="alert alert-danger py-2">请求太频繁，请稍后再试</div>', 429)
            username = panel_db.get_user_by_email(BASE, account) if '@' in account else canonical_username(account)
            if username:
                email, verified = panel_db.get_user_email(BASE, username)
                if email and verified and mail_configured():
                    send_reset_email(username, email)
            return forgot_page('<div class="alert alert-success py-2">如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）</div>')
        if path == '/verify-email':
            form = urllib.parse.parse_qs(raw)
            token = (form.get('token') or [''])[0]
            got = panel_db.consume_mail_token(BASE, 'verify', token)
            if got:
                panel_db.set_user_email(BASE, got[0], got[1], True)
                msg = '<div class="alert alert-success py-2">邮箱验证成功，现在可以用邮箱找回密码了</div>'
            else:
                msg = '<div class="alert alert-danger py-2">验证链接无效或已过期，请登录后重新绑定邮箱</div>'
            return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', msg))

        if path == '/reset':
            form = urllib.parse.parse_qs(raw)
            token = (form.get('token') or [''])[0]
            pw = (form.get('password') or [''])[0]
            pw2 = (form.get('password2') or [''])[0]
            def reset_page(err):
                return self.send_html(200, RESET_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', err).replace('__TOKEN__', html.escape(token, quote=True)))
            if not panel_db.peek_mail_token(BASE, 'reset', token):
                return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', '<div class="alert alert-danger py-2">链接无效或已过期，请重新申请</div>'))
            if len(pw) < 8:
                return reset_page('<div class="alert alert-danger py-2">新密码至少 8 位</div>')
            if pw != pw2:
                return reset_page('<div class="alert alert-danger py-2">两次输入的新密码不一致</div>')
            got = panel_db.consume_mail_token(BASE, 'reset', token)
            if not got:
                return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', '<div class="alert alert-danger py-2">链接无效或已过期，请重新申请</div>'))
            username = got[0]
            if not panel_db.get_user_hash(BASE, username):
                return self.send_html(200, MSG_HTML.replace('__PREFIX__', PREFIX).replace('__MSG__', '<div class="alert alert-danger py-2">链接无效或已过期，请重新申请</div>'))
            new_hash, _salt = make_password_hash(pw)
            panel_db.set_user_password(BASE, username, new_hash, _salt)
            if is_admin_user(username) and 'pass_hash' in CFG:
                CFG.pop('pass_hash', None)
                panel_db.save_config(BASE, CFG)
            panel_db.bump_session_ver(BASE, username)
            return self.send_html(200, render_login_html('<div class="alert alert-success py-2">密码已重置，请登录</div>'))
        if path == '/register':
            ip = self.client_ip()
            rkey = f'reg:{ip}'
            _cnt, _lock = panel_db.rate_get(BASE, rkey)
            def reg_page(err, code=200):
                return self.send_html(code, REGISTER_HTML.replace('__FORM__', register_form_html()).replace('__PREFIX__', PREFIX).replace('__ERR__', err))
            if _lock > time.time():
                return reg_page('<div class="alert alert-danger py-2">尝试次数过多，请 15 分钟后再试</div>', 429)
            today = time.strftime('%Y-%m-%d')
            with _RATE_LOCK:
                if len(REG_DAILY) >= _RATE_MAX_KEYS:
                    for _k in [k for k, v in REG_DAILY.items() if v[0] != today]:
                        del REG_DAILY[_k]
                day_rec = list(REG_DAILY.get(ip) or [today, 0])
                if day_rec[0] != today:
                    day_rec = [today, 0]
                daily_full = day_rec[1] >= REG_DAILY_LIMIT
            if daily_full:
                return reg_page('<div class="alert alert-danger py-2">该 IP 今日注册次数已达上限，请明天再试</div>', 429)
            def reg_fail(msg):
                panel_db.rate_fail(BASE, rkey)
                return reg_page(f'<div class="alert alert-danger py-2">{msg}</div>')
            form = urllib.parse.parse_qs(raw)
            cap_cookie = ''
            for _part in (self.headers.get('Cookie') or '').split(';'):
                _part = _part.strip()
                if _part.startswith('cap='):
                    cap_cookie = _part[4:]
            if not verify_captcha(cap_cookie, (form.get('captcha') or [''])[0]):
                return reg_fail('验证码不正确')
            # 注册码：无效 / 已用完 / 已停用 一律同一句文案，不透露注册码状态以外的账号信息
            reg_code = re.sub(r'\s', '', str((form.get('reg_code') or [''])[0]))[:64]
            if not panel_db.check_reg_code(BASE, reg_code):
                return reg_fail('注册码无效或已用完')
            username = (form.get('username') or [''])[0].strip()
            pw = (form.get('password') or [''])[0]
            pw2 = (form.get('password2') or [''])[0]
            email = (form.get('email') or [''])[0].strip()
            if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username) or username.lower() == 'admin' or username.lower().startswith('anon_'):
                return reg_fail('用户名需为 3-32 位字母、数字或 ._-，且不能为 admin')
            if len(pw) < 8:
                return reg_fail('密码至少 8 位')
            if pw != pw2:
                return reg_fail('两次输入的密码不一致')
            if not valid_email(email):
                return reg_fail('邮箱格式不正确')
            if panel_db.get_user_by_email(BASE, email):
                return reg_fail('用户名或邮箱已被注册')
            created = datetime.now(timezone.utc).isoformat()
            new_hash, _salt = make_password_hash(pw)
            if not panel_db.create_user(BASE, username, new_hash, created, salt=_salt):
                return reg_fail('用户名或邮箱已被注册')
            # 账号建好后再原子扣减注册码；并发下注册码可能刚好被用完，此时回滚账号，不留无码账号
            if not panel_db.use_reg_code(BASE, reg_code):
                panel_db.delete_user(BASE, username)
                return reg_fail('注册码无效或已用完')
            with _RATE_LOCK:
                cur_day = list(REG_DAILY.get(ip) or [today, 0])
                if cur_day[0] != today:
                    cur_day = [today, 0]
                cur_day[1] += 1
                REG_DAILY[ip] = cur_day
                _cap_dict(REG_DAILY)
            panel_db.copy_public_groups(BASE, username)
            panel_db.rate_clear(BASE, rkey)
            if mail_configured():
                panel_db.set_user_email(BASE, username, email, False)
                send_verify_email(username, email)
                ok_msg = '注册成功，验证邮件已发送，请查收并点击链接完成验证'
            else:
                panel_db.set_user_email(BASE, username, email, True)
                ok_msg = '注册成功，请登录'
            return self.send_html(200, render_login_html(f'<div class="alert alert-success py-2">{ok_msg}</div>'))

        if path == '/api/anon/leave':
            me = self.current_user()
            try:
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {}
            if me and is_anon_user(me):
                leave_anon_page(me, str(data.get('page_id') or ''))
            return self.send_json(200, {'ok': True})

        me = self.current_user()
        if not me:
            return self.send_json(401, {'error': 'unauthorized'})

        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            return self.send_json(400, {'error': 'invalid json'})

        is_anon = is_anon_user(me)

        if path == '/api/anon/heartbeat':
            if is_anon:
                touch_anon_session(me, page_id=str(data.get('page_id') or ''), cancel_close=True, ip=self.client_ip())
            return self.send_json(200, {'ok': True})

        if path == '/api/admin/anon/end':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以结束匿名会话'})
            target = str(data.get('username') or '').strip()
            if not target or not is_anon_user(target):
                return self.send_json(404, {'ok': False, 'error': '匿名会话不存在'})
            end_anon_session(target, reason='admin_kick', force_now=True)
            log_anon_event(me, 'anon_admin_kick', ip=self.client_ip(), detail=f'target={target}')
            return self.send_json(200, {'ok': True})

        if path == '/api/anon/settings':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以修改匿名访问设置'})
            enabled = bool(data.get('enabled', True))
            try:
                max_ip = max(1, min(50, int(data.get('max_per_ip') or 3)))
                max_tot = max(1, min(500, int(data.get('max_total') or 30)))
            except (TypeError, ValueError):
                return self.send_json(400, {'error': '数量限制必须是数字'})
            CFG['anon_enabled'] = '1' if enabled else '0'
            CFG['anon_max_per_ip'] = str(max_ip)
            CFG['anon_max_total'] = str(max_tot)
            panel_db.save_config(BASE, CFG)
            log_anon_event(me, 'anon_settings_save', ip=self.client_ip(),
                           detail=f'enabled={enabled} max_per_ip={max_ip} max_total={max_tot}')
            return self.send_json(200, {'ok': True})

        if path == '/api/sub/reset_token':
            panel_db.reset_user_token(BASE, me)
            if is_anon:
                log_anon_event(me, 'anon_sub_reset_token', ip=self.client_ip())
            return self.send_json(200, {'ok': True})

        if path == '/api/change_password':
            if is_anon:
                return self.send_json(403, {'error': '匿名模式不支持此操作'})
            old_pw = str(data.get('old_password') or '')
            new_pw = str(data.get('new_password') or '')
            new_pw2 = str(data.get('new_password2') or '')
            if len(new_pw) < 8:
                return self.send_json(400, {'error': '新密码至少 8 位'})
            if new_pw != new_pw2:
                return self.send_json(400, {'error': '两次输入的新密码不一致'})
            ok = verify_user_password(me, old_pw)
            if not ok and is_admin_user(me):
                ok = verify_password(old_pw)
            if not ok:
                return self.send_json(400, {'error': '原密码不正确'})
            new_hash, _salt = make_password_hash(new_pw)
            if panel_db.get_user_hash(BASE, me):
                panel_db.set_user_password(BASE, me, new_hash, _salt)
            else:
                panel_db.create_user(BASE, me, new_hash, time.strftime('%Y-%m-%d %H:%M:%S'), salt=_salt)
            if is_admin_user(me) and 'pass_hash' in CFG:
                CFG.pop('pass_hash', None)
                panel_db.save_config(BASE, CFG)
            cur_sess = self.current_session()
            panel_db.bump_session_ver(BASE, me)
            ck = build_session_cookie(me, remember=bool(cur_sess and cur_sess['remember']))
            return self.send_json(200, {'ok': True}, cookies=[ck])
        if path == '/api/email/bind':
            if is_anon:
                return self.send_json(403, {'error': '匿名模式不支持此操作'})
            email = str(data.get('email') or '').strip()
            if not valid_email(email):
                return self.send_json(400, {'error': '邮箱格式不正确'})
            other = panel_db.get_user_by_email(BASE, email)
            if other and other.lower() != me.lower():
                return self.send_json(400, {'error': '邮箱已被使用'})
            if not mail_rate_ok(f'bind:{me}'):
                return self.send_json(429, {'error': '请求太频繁，请稍后再试'})
            if mail_configured():
                panel_db.set_user_email(BASE, me, email, False)
                ok, err = send_verify_email(me, email)
                if not ok:
                    return self.send_json(200, {'ok': False, 'error': f'验证邮件发送失败：{err}'})
                return self.send_json(200, {'ok': True, 'verified': False})
            panel_db.set_user_email(BASE, me, email, True)
            return self.send_json(200, {'ok': True, 'verified': True})
        if path == '/api/smtp/save':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以修改邮件设置'})
            CFG['smtp_host'] = str(data.get('host') or '').strip()[:200]
            CFG['smtp_from'] = str(data.get('from') or '').strip()[:200]
            CFG['smtp_user'] = str(data.get('user') or '').strip()[:200]
            CFG['mail_from_name'] = str(data.get('from_name') or '').strip()[:100] or '多订阅分组分流系统'
            tls = str(data.get('tls') or 'starttls').lower()
            CFG['smtp_tls'] = tls if tls in ('starttls', 'ssl', 'none') else 'starttls'
            try:
                CFG['smtp_port'] = str(int(data.get('port') or 587))
            except (TypeError, ValueError):
                return self.send_json(400, {'error': '端口必须是数字'})
            if str(data.get('pass') or ''):
                CFG['smtp_pass'] = str(data.get('pass'))
            panel_db.save_config(BASE, CFG)
            return self.send_json(200, {'ok': True})
        if path == '/api/smtp/test':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以修改邮件设置'})
            to_addr = str(data.get('to') or '').strip()
            if not to_addr:
                to_addr = panel_db.get_user_email(BASE, me)[0] or ''
            if not valid_email(to_addr):
                return self.send_json(400, {'error': '收件邮箱格式不正确'})
            ok, err = send_mail(to_addr, '测试邮件 - 多订阅分组分流系统',
                                '这是一封来自多订阅分组分流系统的测试邮件，说明邮件发送设置正常。')
            if not ok:
                return self.send_json(200, {'ok': False, 'error': err})
            return self.send_json(200, {'ok': True})
        if path == '/api/users/delete':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以删除账号'})
            name = str(data.get('username') or '').strip()
            if panel_db.is_admin(BASE, name):
                return self.send_json(200, {'ok': False, 'error': '管理员账号不能删除'})
            if not name or not panel_db.delete_user(BASE, name):
                return self.send_json(200, {'ok': False, 'error': '账号不存在'})
            panel_db.log_op(BASE, me, 'delete_account_admin', name)
            purge_user_files(name)
            return self.send_json(200, {'ok': True})

        if path == '/api/users/toggle_disabled':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以禁用账号'})
            name = str(data.get('username') or '').strip()
            if panel_db.is_admin(BASE, name):
                return self.send_json(200, {'ok': False, 'error': '管理员账号不能禁用'})
            disabled = bool(data.get('disabled'))
            if not name or not panel_db.set_disabled(BASE, name, disabled):
                return self.send_json(200, {'ok': False, 'error': '账号不存在'})
            if disabled:
                panel_db.bump_session_ver(BASE, name)
            panel_db.log_op(BASE, me, 'disable_account' if disabled else 'enable_account', name)
            return self.send_json(200, {'ok': True})

        # ---- 注册码管理（仅管理员；注册码即注册凭证，明文存取） ----
        if path in ('/api/reg_codes/add', '/api/reg_codes/update', '/api/reg_codes/toggle',
                    '/api/reg_codes/delete'):
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以管理注册码'})
            code = re.sub(r'\s', '', str(data.get('code') or ''))[:64]
            if path == '/api/reg_codes/add':
                code = code or secrets.token_urlsafe(12)
                try:
                    max_uses = max(0, min(100000, int(data.get('max_uses') or 0)))
                except (TypeError, ValueError):
                    return self.send_json(400, {'error': '可用次数必须是数字'})
                note = re.sub(r'[\r\n]', '', str(data.get('note') or '')).strip()[:100]
                if not panel_db.add_reg_code(BASE, code, max_uses, note,
                                             datetime.now(timezone.utc).isoformat()):
                    return self.send_json(400, {'error': '注册码已存在'})
                panel_db.log_op(BASE, me, 'reg_code_add', code)
                return self.send_json(200, {'ok': True, 'code': code})
            if path == '/api/reg_codes/update':
                try:
                    max_uses = max(0, min(100000, int(data.get('max_uses') or 0)))
                except (TypeError, ValueError):
                    return self.send_json(400, {'error': '可用次数必须是数字'})
                note = re.sub(r'[\r\n]', '', str(data.get('note') or '')).strip()[:100]
                if not code or not panel_db.update_reg_code(BASE, code, max_uses, note):
                    return self.send_json(404, {'error': '注册码不存在'})
                panel_db.log_op(BASE, me, 'reg_code_update', code)
                return self.send_json(200, {'ok': True})
            if not code:
                return self.send_json(400, {'error': '缺少注册码'})
            if path == '/api/reg_codes/toggle':
                enabled = bool(data.get('enabled'))
                if not panel_db.set_reg_code_enabled(BASE, code, enabled):
                    return self.send_json(404, {'error': '注册码不存在'})
                panel_db.log_op(BASE, me, 'reg_code_enable' if enabled else 'reg_code_disable', code)
                return self.send_json(200, {'ok': True})
            if not panel_db.delete_reg_code(BASE, code):
                return self.send_json(404, {'error': '注册码不存在'})
            panel_db.log_op(BASE, me, 'reg_code_delete', code)
            return self.send_json(200, {'ok': True})

        if path == '/api/account/delete':
            if is_anon:
                return self.send_json(403, {'error': '匿名模式不支持此操作'})
            if is_admin_user(me):
                return self.send_json(200, {'ok': False, 'error': '管理员账号不能删除'})
            if str(data.get('confirm') or '') != f'我确定要删除账号{me}':
                return self.send_json(200, {'ok': False, 'error': '确认文字不正确'})
            panel_db.log_op(BASE, me, 'delete_account_self', me)
            if not panel_db.delete_user(BASE, me):
                return self.send_json(200, {'ok': False, 'error': '账号不存在'})
            purge_user_files(me)
            ck = f"adm_sess=; Path={PREFIX or '/'}; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
            return self.send_json(200, {'ok': True}, cookies=[ck])

        if path == '/api/sources/fetch':
            if not is_admin_user(me):
                now_ts = time.time()
                with _RATE_LOCK:
                    last = LAST_FETCH.get(me, 0)
                    wait = FETCH_INTERVAL - (now_ts - last)
                    if wait <= 0:
                        LAST_FETCH[me] = now_ts
                        _cap_dict(LAST_FETCH)
                if wait > 0:
                    return self.send_json(200, {'ok': False, 'error': f'拉取太频繁，请 {int(wait) + 1} 秒后再试'})
            ok, res = fetch_one_source(data.get('id', ''), me)
            if is_anon:
                log_anon_event(me, 'anon_source_fetch', ip=self.client_ip(),
                               detail=f"sid={data.get('id', '')} ok={ok} res={str(res)[:80]}")
            if ok:
                return self.send_json(200, {'ok': True, 'count': res})
            return self.send_json(200, {'ok': False, 'error': res})

        if path == '/api/sources':
            cleaned = []
            for s in data.get('sources', []):
                if s.get('owner') not in (None, me):
                    continue  # 管理员视图里别人的源只读，不写入

                name = re.sub(r'[\r\n]', '', str(s.get('name', ''))).strip()
                sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', ''))) or f"sub_{len(cleaned)+1}"
                url = re.sub(r'[\r\n\s]', '', str(s.get('url', ''))).strip()
                if not name or not (url.startswith('http://') or url.startswith('https://')):
                    return self.send_json(400, {'error': f'无效的订阅项: {name}'})
                rec = {'id': sid, 'name': name, 'url': url, 'ai': bool(s.get('ai')), 'insecure': bool(s.get('insecure')) and is_admin_user(me), 'enabled': bool(s.get('enabled', True))}
                # pgroups：该源节点默认加入的策略组。恰为全部内置组时省略（=缺省全部），
                # 其余（含空列表=不加入任何组、含自定义组）原样保存。
                pg = s.get('pgroups')
                if isinstance(pg, list):
                    valid = set(valid_pgroups_list(me))
                    pg = [g for g in pg if g in valid]
                    if set(pg) != set(public_pgroups_list(me)):
                        rec['pgroups'] = pg
                cleaned.append(rec)
            panel_db.save_sources_list(BASE, cleaned, me)
            if is_anon:
                log_anon_event(me, 'anon_sources_save', ip=self.client_ip(), detail=_anon_sources_summary(cleaned))
            return self.send_json(200, {'ok': True})

        if path == '/api/sources/batch_add':
            raw_text = str(data.get('text') or '')
            if len(raw_text) > 200000:
                return self.send_json(413, {'error': '输入内容过长'})
            items, invalid_count, dup_in_batch = parse_batch_source_links(raw_text)
            if not items:
                return self.send_json(400, {
                    'ok': False,
                    'error': '未识别到有效的 http:// 或 https:// 订阅链接',
                    'added_count': 0, 'skipped_dup': 0, 'invalid_count': invalid_count,
                })
            existing = panel_db.load_sources_list(BASE, me)
            existing_urls = {str(s.get('url') or '').strip() for s in existing}
            used_names = {str(s.get('name') or '').strip() for s in existing}
            used_ids = {str(s.get('id') or '').strip() for s in existing}
            all_pgs = valid_pgroups_list(me)
            pub_pgs = public_pgroups_list(me)
            need_pgroups = set(all_pgs) != set(pub_pgs)
            base_ms = int(time.time() * 1000)
            added = []
            skipped_dup = 0
            for idx, item in enumerate(items, 1):
                url = item['url']
                if url in existing_urls:
                    skipped_dup += 1
                    continue
                base_name = item['name']
                if not base_name:
                    host = (urllib.parse.urlparse(url).hostname or '机场').lower()
                    if host.startswith('www.') and len(host) > 4:
                        host = host[4:]
                    base_name = host[:40]
                name = base_name
                n_suffix = 2
                while name in used_names:
                    suf = f' {n_suffix}'
                    name = base_name[:max(1, 40 - len(suf))] + suf
                    n_suffix += 1
                sid = f'sub_{base_ms}_{idx}'
                while sid in used_ids:
                    idx += 1
                    sid = f'sub_{base_ms}_{idx}'
                rec = {'id': sid, 'name': name, 'url': url, 'ai': False, 'insecure': False, 'enabled': True}
                if need_pgroups:
                    rec['pgroups'] = list(all_pgs)
                existing.append(rec)
                existing_urls.add(url)
                used_names.add(name)
                used_ids.add(sid)
                added.append(rec)
            if not added:
                return self.send_json(200, {
                    'ok': False,
                    'error': f'识别到的 {skipped_dup} 个订阅链接均已存在，未重复添加',
                    'added_count': 0, 'skipped_dup': skipped_dup, 'invalid_count': invalid_count,
                })
            panel_db.save_sources_list(BASE, existing, me)
            if is_anon:
                log_anon_event(me, 'anon_sources_batch_add', ip=self.client_ip(),
                               detail=f'added={len(added)} skipped_dup={skipped_dup} {_anon_sources_summary(added)}')
            return self.send_json(200, {
                'ok': True, 'added': added, 'added_count': len(added),
                'skipped_dup': skipped_dup + dup_in_batch, 'invalid_count': invalid_count,
            })

        if path == '/api/rules':
            cleaned = []
            for r in data.get('rules', []):
                if r.get('owner') not in (None, me):
                    continue  # 管理员视图里别人的规则只读，不写入
                rt = str(r.get('type', '')).strip()
                val = re.sub(r'[\r\n,\s]', '', str(r.get('value', ''))).strip()
                tgt = str(r.get('target', '')).strip()
                cmt = re.sub(r'[\r\n]', '', str(r.get('comment', ''))).strip()
                if rt not in VALID_RULE_TYPES or tgt not in valid_targets_list(me) or not val:
                    return self.send_json(400, {'error': f'无效的规则: {rt},{val},{tgt}'})
                cleaned.append({'type': rt, 'value': val, 'target': tgt, 'comment': cmt, 'enabled': bool(r.get('enabled', True))})
            panel_db.save_custom_rules_list(BASE, cleaned, me)
            if is_anon:
                log_anon_event(me, 'anon_rules_save', ip=self.client_ip(), detail=f'count={len(cleaned)}')
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/add':
            link = str(data.get('link', '')).strip()
            if not link or len(link) > 4096:
                return self.send_json(400, {'error': '链接为空或过长'})
            groups = clean_groups(data.get('groups') or VALID_NODE_GROUPS)
            try:
                clash, pname = parse_link(link)
            except ValueError as e:
                return self.send_json(400, {'error': f'链接解析失败: {e}'})
            name = re.sub(r'[\r\n]', '', str(data.get('name', '') or pname)).strip()[:100] or pname
            clash['name'] = name
            items = load_nodes(me)
            sig = node_signature(clash)
            for it in items:
                if node_signature(it.get('clash') or {}) == sig:
                    return self.send_json(400, {'error': f'该节点已存在: {it.get("name")}'})
            rec = {'id': f"node_{int(time.time() * 1000)}", 'name': name, 'link': link,
                   'clash': clash, 'groups': groups, 'region': region_for_groups(groups),
                   'pgroups': clean_pgroups(data.get('pgroups'), me), 'enabled': True,
                   'created': time.strftime('%Y-%m-%d %H:%M:%S')}
            items.append(rec)
            save_nodes(items, me)
            if is_anon:
                log_anon_event(me, 'anon_node_add', ip=self.client_ip(), detail=f"name={name} type={clash.get('type', '')}")
            preview = yaml.safe_dump([clash], allow_unicode=True, sort_keys=False)
            return self.send_json(200, {'ok': True, 'node': public_node(rec), 'yaml': preview})

        if path == '/api/nodes/groups':
            nid = str(data.get('id', ''))
            groups = [g for g in (data.get('groups') or []) if g in VALID_NODE_GROUPS]
            if not groups:
                return self.send_json(400, {'error': '至少要加入一个分组'})
            items = load_nodes(me)
            for it in items:
                if it.get('id') == nid:
                    it['groups'] = groups
                    it['region'] = region_for_groups(groups)
                    save_nodes(items, me)
                    if is_anon:
                        log_anon_event(me, 'anon_node_groups', ip=self.client_ip(), detail=f'id={nid} groups={",".join(groups)}')
                    return self.send_json(200, {'ok': True, 'node': public_node(it)})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/nodes/pgroups':
            nid = str(data.get('id', ''))
            valid = set(valid_pgroups_list(me))
            pgroups = [g for g in (data.get('pgroups') or []) if g in valid]
            if not pgroups:
                return self.send_json(400, {'error': '至少要加入一个策略组'})
            items = load_nodes(me)
            for it in items:
                if it.get('id') == nid:
                    it['pgroups'] = pgroups
                    save_nodes(items, me)
                    if is_anon:
                        log_anon_event(me, 'anon_node_pgroups', ip=self.client_ip(), detail=f'id={nid} count={len(pgroups)}')
                    return self.send_json(200, {'ok': True, 'node': public_node(it)})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/overrides/set':
            key = str(data.get('key', ''))
            target = str(data.get('target', '')).strip()
            if key not in OVERRIDABLE_KEYS or target not in valid_targets_list(me):
                return self.send_json(400, {'error': '规则或目标无效'})
            _raw = panel_db.load_builtin_defaults(BASE).get(
                key, next((e['default'] for e in panel_db.load_builtin_rules(BASE) if e['key'] == key), ''))
            default = resolve_target_name(set(valid_targets_list(me)), _raw)
            items = [o for o in load_overrides(me) if o.get('key') != key]
            if target != default:
                items.append({'key': key, 'target': target, 'enabled': True})
            save_overrides(items, me)
            if is_anon:
                log_anon_event(me, 'anon_override_set', ip=self.client_ip(), detail=f'key={key} target={target}')
            return self.send_json(200, {'ok': True})

        if path == '/api/overrides/default':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '仅管理员可改默认分组'})
            key = str(data.get('key', ''))
            target = str(data.get('target', '')).strip()
            if key not in OVERRIDABLE_KEYS or (target and target not in valid_targets_list(me)):
                return self.send_json(400, {'error': '规则或目标无效'})
            panel_db.save_builtin_default(BASE, key, target)
            return self.send_json(200, {'ok': True})

        if path == '/api/overrides/reset':
            if data.get('all'):
                save_overrides([], me)
                if is_anon:
                    log_anon_event(me, 'anon_override_reset', ip=self.client_ip(), detail='all=True')
                return self.send_json(200, {'ok': True})
            key = str(data.get('key', ''))
            save_overrides([o for o in load_overrides(me) if o.get('key') != key], me)
            if is_anon:
                log_anon_event(me, 'anon_override_reset', ip=self.client_ip(), detail=f'key={key}')
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/toggle':
            nid = str(data.get('id', ''))
            items = load_nodes(me)
            for it in items:
                if it.get('id') == nid:
                    it['enabled'] = bool(data.get('enabled', True))
                    save_nodes(items, me)
                    if is_anon:
                        log_anon_event(me, 'anon_node_toggle', ip=self.client_ip(), detail=f'id={nid} enabled={it["enabled"]}')
                    return self.send_json(200, {'ok': True})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/nodes/delete':
            nid = str(data.get('id', ''))
            items = [it for it in load_nodes(me) if it.get('id') != nid]
            save_nodes(items, me)
            if is_anon:
                log_anon_event(me, 'anon_node_delete', ip=self.client_ip(), detail=f'id={nid}')
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/batch':
            raw_ids = data.get('ids') or []
            ids = {str(x) for x in raw_ids if str(x)}
            action = str(data.get('action', ''))
            if not ids or action not in ('enable', 'disable', 'set_pgroups', 'add_pgroups', 'remove_pgroups'):
                return self.send_json(400, {'error': '无效的批量操作'})
            valid = set(valid_pgroups_list(me))
            req_pgs = [g for g in (data.get('pgroups') or []) if g in valid]
            items = load_nodes(me)
            updated = 0
            for it in items:
                if it.get('id') not in ids:
                    continue
                if action in ('enable', 'disable'):
                    it['enabled'] = (action == 'enable')
                else:
                    cur = list(it.get('pgroups') or public_pgroups_list(me))
                    if action == 'set_pgroups':
                        nxt = list(dict.fromkeys(req_pgs))
                    elif action == 'add_pgroups':
                        nxt = list(dict.fromkeys(cur + req_pgs))
                    else:
                        rem = set(req_pgs)
                        nxt = [g for g in cur if g not in rem]
                    it['pgroups'] = nxt
                updated += 1
            if updated:
                save_nodes(items, me)
            if is_anon:
                log_anon_event(me, 'anon_node_batch', ip=self.client_ip(), detail=f'action={action} updated={updated}')
            return self.send_json(200, {'ok': True, 'updated': updated})

        if path == '/api/upstream_nodes/set':
            nid = str(data.get('id', ''))
            nodes, _stats = load_upstream_nodes(BASE, me)
            target = next((n for n in nodes if n.get('id') == nid), None)
            if target is None:
                return self.send_json(404, {'error': '节点不存在'})
            ov = dict(load_node_overrides(BASE, me).get(nid) or {})
            changed = False
            if 'enabled' in data:
                ov['enabled'] = bool(data.get('enabled', True))
                changed = True
            if 'groups' in data:
                groups = [g for g in (data.get('groups') or []) if g in VALID_NODE_GROUPS]
                if groups == auto_groups(target.get('auto_region')):
                    ov.pop('groups', None)
                else:
                    # An empty list is an explicit "in no pack" override and stays stored.
                    ov['groups'] = groups
                changed = True
            if 'pgroups' in data:
                valid = set(valid_pgroups_list(me))
                pgs = [g for g in (data.get('pgroups') or []) if g in valid]
                if set(pgs) == set(public_pgroups_list(me)):
                    ov.pop('pgroups', None)
                else:
                    # An empty list is an explicit "in no policy group" override.
                    ov['pgroups'] = pgs
                changed = True
            if not changed:
                return self.send_json(400, {'error': '没有可更新的内容'})
            items = load_node_overrides(BASE, me)
            if ov.get('enabled', True) is True and ov.get('groups') is None and ov.get('pgroups') is None:
                items.pop(nid, None)
            else:
                items[nid] = {'enabled': bool(ov.get('enabled', True))}
                if ov.get('groups') is not None:
                    items[nid]['groups'] = ov['groups']
                if ov.get('pgroups') is not None:
                    items[nid]['pgroups'] = ov['pgroups']
            save_node_overrides(BASE, items, me)
            if is_anon:
                log_anon_event(me, 'anon_upnode_set', ip=self.client_ip(), detail=f'id={nid}')
            nodes, _stats = load_upstream_nodes(BASE, me)
            target = next((n for n in nodes if n.get('id') == nid), None)
            return self.send_json(200, {'ok': True, 'node': public_upstream(target)})

        if path == '/api/upstream_nodes/reset':
            if data.get('all'):
                save_node_overrides(BASE, {}, me)
                if is_anon:
                    log_anon_event(me, 'anon_upnode_reset', ip=self.client_ip(), detail='all=True')
                return self.send_json(200, {'ok': True})
            nid = str(data.get('id', ''))
            items = load_node_overrides(BASE, me)
            if nid in items:
                del items[nid]
                save_node_overrides(BASE, items, me)
            if is_anon:
                log_anon_event(me, 'anon_upnode_reset', ip=self.client_ip(), detail=f'id={nid}')
            return self.send_json(200, {'ok': True})

        if path == '/api/upstream_nodes/batch':
            raw_ids = data.get('ids') or []
            ids = [str(x) for x in raw_ids if str(x)]
            action = str(data.get('action', ''))
            if not ids or action not in ('enable', 'disable', 'set_pgroups', 'add_pgroups', 'remove_pgroups', 'reset'):
                return self.send_json(400, {'error': '无效的批量操作'})
            up_nodes, _stats = load_upstream_nodes(BASE, me)
            by_id = {n.get('id'): n for n in up_nodes}
            valid = set(valid_pgroups_list(me))
            pub_pgs = public_pgroups_list(me)
            pub_set = set(pub_pgs)
            req_pgs = [g for g in (data.get('pgroups') or []) if g in valid]
            items = load_node_overrides(BASE, me)
            updated = 0
            for nid in dict.fromkeys(ids):
                target = by_id.get(nid)
                if target is None:
                    continue
                if action == 'reset':
                    if nid in items:
                        del items[nid]
                        updated += 1
                    continue
                ov = dict(items.get(nid) or {})
                if action in ('enable', 'disable'):
                    ov['enabled'] = (action == 'enable')
                else:
                    cur_pgs = list(target.get('pgroups')) if isinstance(target.get('pgroups'), list) else list(pub_pgs)
                    if action == 'set_pgroups':
                        nxt = list(dict.fromkeys(req_pgs))
                    elif action == 'add_pgroups':
                        nxt = list(dict.fromkeys(cur_pgs + req_pgs))
                    else:
                        rem = set(req_pgs)
                        nxt = [g for g in cur_pgs if g not in rem]
                    if set(nxt) == pub_set:
                        ov.pop('pgroups', None)
                    else:
                        ov['pgroups'] = nxt
                if ov.get('enabled', True) is True and ov.get('groups') is None and ov.get('pgroups') is None:
                    items.pop(nid, None)
                else:
                    entry = {'enabled': bool(ov.get('enabled', True))}
                    if ov.get('groups') is not None:
                        entry['groups'] = ov['groups']
                    if ov.get('pgroups') is not None:
                        entry['pgroups'] = ov['pgroups']
                    items[nid] = entry
                updated += 1
            save_node_overrides(BASE, items, me)
            if is_anon:
                log_anon_event(me, 'anon_upnode_batch', ip=self.client_ip(), detail=f'action={action} updated={updated}')
            return self.send_json(200, {'ok': True, 'updated': updated})

        if path in ('/api/groups/add', '/api/groups/update'):
            def _clean_refs(raw):
                if isinstance(raw, str):
                    raw = raw.split(',')
                out = []
                for x in (raw or []):
                    x = re.sub(r'[\r\n,]', '', str(x)).strip()[:40]
                    if x and x not in out:
                        out.append(x)
                return out[:10]
            name = re.sub(r'[\r\n,]', '', str(data.get('name', ''))).strip()[:40]
            gtype = str(data.get('type', 'select')).strip()
            if not name:
                return self.send_json(400, {'error': '组名不能为空'})
            if any(ord(c) < 32 or c in '<>' for c in name):
                return self.send_json(400, {'error': '组名不能包含 < > 或控制字符'})
            if gtype not in ('select', 'url-test', 'fallback'):
                return self.send_json(400, {'error': '组类型无效'})
            region = str(data.get('region', '')).strip()
            if region not in ('', 'US', 'JP', 'SG', 'TW', 'KR', 'HK', 'GB', 'IN', 'DE', 'OTHER', 'ASIA', 'NOT_HK', 'NONE'):
                return self.send_json(400, {'error': '地区过滤无效'})
            inc_country = str(data.get('include_country', '')).strip()
            if inc_country not in ('', 'all', 'no_hk', 'asian', 'none'):
                return self.send_json(400, {'error': '国家组引用无效'})
            rec = {'name': name, 'type': gtype, 'region': region, 'include_country': inc_country,
                   'prefix': _clean_refs(data.get('prefix')), 'suffix': _clean_refs(data.get('suffix')),
                   'wide': bool(data.get('wide')),
                   'visibility': 'public' if (is_admin_user(me) and str(data.get('visibility', '')) == 'public') else 'private'}
            _so = data.get('sort_order')
            if _so not in (None, ''):
                try:
                    rec['sort_order'] = max(1, min(9999, int(_so)))
                except (TypeError, ValueError):
                    return self.send_json(400, {'error': '序号必须是数字'})
            if gtype in ('url-test', 'fallback'):
                for k, lo, hi in (('interval', 30, 3600), ('tolerance', 0, 1000)):
                    v = data.get(k)
                    if v not in (None, ''):
                        try:
                            rec[k] = max(lo, min(hi, int(v)))
                        except (TypeError, ValueError):
                            return self.send_json(400, {'error': f'{k} 必须是数字'})
            items = load_groups(me)
            names = [g['name'] for g in items]
            if path == '/api/groups/add':
                if name in names:
                    return self.send_json(400, {'error': f'组名已存在: {name}'})
                items.append(rec)
                save_groups(items, me)
                if is_anon:
                    log_anon_event(me, 'anon_group_add', ip=self.client_ip(), detail=f'name={name} type={gtype}')
                return self.send_json(200, {'ok': True, 'group': rec})
            old_name = str(data.get('old_name', '')).strip()
            if old_name not in names:
                return self.send_json(404, {'error': '分组不存在'})
            if name != old_name and name in names:
                return self.send_json(400, {'error': f'组名已存在: {name}'})
            if 'sort_order' not in rec:
                _old_g = next((g for g in items if g['name'] == old_name), None)
                if _old_g is not None and isinstance(_old_g.get('sort_order'), int):
                    rec['sort_order'] = _old_g['sort_order']
            items = [rec if g['name'] == old_name else g for g in items]
            if name != old_name:  # 改名同步：其他组的前缀/后缀引用
                for g in items:
                    for k in ('prefix', 'suffix'):
                        if g.get(k):
                            g[k] = [name if x == old_name else x for x in g[k]]
            save_groups(items, me)
            if name != old_name:  # 改名同步：源/个人节点/节点覆盖的 pgroups + 规则目标
                try:
                    srcs = panel_db.load_sources_list(BASE, me)
                    ch = False
                    for x in srcs:
                        if isinstance(x.get('pgroups'), list) and old_name in x['pgroups']:
                            x['pgroups'] = [name if g == old_name else g for g in x['pgroups']]
                            ch = True
                    if ch:
                        panel_db.save_sources_list(BASE, srcs, me)
                    singles = panel_db.load_single_nodes_list(BASE, me)
                    ch = False
                    for x in singles:
                        if isinstance(x.get('pgroups'), list) and old_name in x['pgroups']:
                            x['pgroups'] = [name if g == old_name else g for g in x['pgroups']]
                            ch = True
                    if ch:
                        panel_db.save_single_nodes_list(BASE, singles, me)
                    ovs = load_node_overrides(BASE, me)
                    ch = False
                    for x in ovs.values():
                        if isinstance(x.get('pgroups'), list) and old_name in x['pgroups']:
                            x['pgroups'] = [name if g == old_name else g for g in x['pgroups']]
                            ch = True
                    if ch:
                        save_node_overrides(BASE, ovs, me)
                    crs = panel_db.load_custom_rules_list(BASE, me)
                    ch = False
                    for x in crs:
                        if x.get('target') == old_name:
                            x['target'] = name
                            ch = True
                    if ch:
                        panel_db.save_custom_rules_list(BASE, crs, me)
                    ros = panel_db.load_rule_overrides_list(BASE, me)
                    ch = False
                    for x in ros:
                        if x.get('target') == old_name:
                            x['target'] = name
                            ch = True
                    if ch:
                        panel_db.save_rule_overrides_list(BASE, ros, me)
                except Exception:
                    pass
            if is_anon:
                log_anon_event(me, 'anon_group_update', ip=self.client_ip(), detail=f'old={old_name} name={name}')
            return self.send_json(200, {'ok': True, 'group': rec})

        if path == '/api/groups/delete':
            name = str(data.get('name', '')).strip()
            items = load_groups(me)
            if name not in [g['name'] for g in items]:
                return self.send_json(404, {'error': '自定义组不存在'})
            save_groups([g for g in items if g['name'] != name], me)
            # 清理引用：订阅源与个人节点的 pgroups 里去掉该组名
            try:
                srcs = panel_db.load_sources_list(BASE, me)
                changed = False
                for s in srcs:
                    if isinstance(s.get('pgroups'), list) and name in s['pgroups']:
                        s['pgroups'] = [g for g in s['pgroups'] if g != name]
                        changed = True
                if changed:
                    panel_db.save_sources_list(BASE, srcs, me)
            except Exception:
                pass
            try:
                nodes = load_nodes(me)
                changed = False
                for it in nodes:
                    if name in (it.get('pgroups') or []):
                        it['pgroups'] = [g for g in it['pgroups'] if g != name] or public_pgroups_list(me)
                        changed = True
                if changed:
                    save_nodes(nodes, me)
            except Exception:
                pass
            if is_anon:
                log_anon_event(me, 'anon_group_delete', ip=self.client_ip(), detail=f'name={name}')
            return self.send_json(200, {'ok': True})

        if path == '/api/rules/refresh':
            if not is_admin_user(me):
                return self.send_json(403, {'error': '只有管理员可以更新规则集'})
            if not _BUILD_SEM.acquire(timeout=5):
                return self.send_json(429, {'error': '当前构建任务繁忙，请稍后再试'})
            try:
                import build_configs as _bc
                files = _bc.fetch_external_rules()
                links = _bc.check_rule_links()
                env = dict(os.environ, BUILD_TRIGGER='manual')
                p = subprocess.run([sys.executable, str(BASE / 'publish.py'), '--force'], cwd=str(BASE), capture_output=True, text=True, timeout=300, env=env)
                return self.send_json(200, {'ok': p.returncode == 0, 'files': files, 'links': links, 'output': (p.stdout + p.stderr)[-2000:]})
            finally:
                _BUILD_SEM.release()

        if path == '/api/rebuild':
            cmd = [sys.executable, str(BASE / 'publish.py'), '--force']
            is_adm = is_admin_user(me)
            if not is_adm and not panel_db.load_sources_list(BASE, me) and not panel_db.load_single_nodes_list(BASE, me):
                msg = '还没有订阅链接或个人节点，请先添加后再构建'
                return self.send_json(200, {'ok': False, 'code': 400, 'error': msg, 'output': msg})
            now_ts = time.time()
            with _RATE_LOCK:
                if me in _BUILDING_USERS:
                    msg = '当前已有构建正在进行中，请稍候'
                    return self.send_json(200, {'ok': False, 'code': 429, 'error': msg, 'output': msg, 'building': True})
                if not is_adm:
                    last = LAST_BUILD.get(me, 0)
                    wait = BUILD_INTERVAL - (now_ts - last)
                    if wait > 0:
                        msg = f'构建太频繁，请 {int(wait // 60) + 1} 分钟后再试（系统每 6 小时自动构建）'
                        return self.send_json(200, {'ok': False, 'code': 429, 'error': msg, 'output': msg})
                    LAST_BUILD[me] = now_ts
                    _cap_dict(LAST_BUILD)
                    cmd += ['--only-user', me]
                _BUILDING_USERS.add(me)
            try:
                if not _BUILD_SEM.acquire(timeout=5):
                    msg = '当前构建任务繁忙，请稍后再试'
                    return self.send_json(200, {'ok': False, 'code': 429, 'error': msg, 'output': msg})
                try:
                    env = dict(os.environ, BUILD_TRIGGER='manual')
                    p = subprocess.run(cmd, cwd=str(BASE), capture_output=True, text=True, timeout=180, env=env)
                finally:
                    _BUILD_SEM.release()
            finally:
                pending_end = None
                with _RATE_LOCK:
                    _BUILDING_USERS.discard(me)
                if is_anon:
                    with _ANON_LOCK:
                        pending_end = (ANON_SESSIONS.get(me) or {}).get('pending_end_reason')
            if is_anon:
                log_anon_event(me, 'anon_rebuild', ip=self.client_ip(), detail=f'ok={p.returncode == 0} code={p.returncode}')
            out = ''
            try:
                out = (BASE / 'users_out' / me / 'build.log').read_text(encoding='utf-8', errors='ignore')[-8000:]
            except Exception:
                pass
            if is_anon and pending_end:
                end_anon_session(me, reason=pending_end, force_now=True)
            return self.send_json(200, {'ok': p.returncode == 0, 'code': p.returncode, 'output': out})

        self.send_error(404)

    def send_error(self, code, message=None, explain=None):
        try:
            shortmsg, longmsg = self.responses.get(code, ('???', '???'))
        except AttributeError:
            shortmsg, longmsg = '???', '???'
        if message is None:
            message = shortmsg
        if explain is None:
            explain = longmsg
        safe_msg = html.escape(str(message))
        safe_exp = html.escape(str(explain))
        body = (f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>{code} {safe_msg}</title></head>'
                f'<body><h1>{code} {safe_msg}</h1><p>{safe_exp}</p></body></html>').encode('utf-8', 'replace')
        self.send_response(code, message)
        self._security_headers()
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == '__main__':
    start_anon_reaper()
    _bind = os.environ.get('PANEL_BIND', '127.0.0.1')
    _port = int(os.environ.get('PANEL_PORT', '8088'))
    ThreadedHTTPServer((_bind, _port), Handler).serve_forever()
