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
from ui_pages import (APP_HTML, FORGOT_HTML, GUIDE_HTML, LOGIN_HTML, MSG_HTML, REGISTER_FORM, REGISTER_HTML, RESEND_HTML, RESET_HTML, render_airport_page)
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
              'groups': '策略组管理', 'rules-builtin': '内置分流规则', 'rules-personal': '个人分流规则', 'subs': '运营总览', 'users': '账号管理', 'regcodes': '注册码管理', 'account': '账户信息', 'settings': '设置', 'log': '发布记录'}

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

    snap = BASE / '_subs' / f'{snap_owner}__{sid}.yaml'
    if not snap.exists():
        return render_airport_page(prefix=PREFIX, name=name, no_snapshot=True)
    try:
        data = yaml.safe_load(snap.read_text(encoding='utf-8')) or {}
    except Exception as e:
        return render_airport_page(prefix=PREFIX, name=name, status_error=str(e))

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
            f'<i class="bi {icon}" aria-hidden="true"></i><span class="node-name">{esc(ms)}</span></span>'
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
            f'<span><i class="bi bi-chevron-down me-2 grp-chev" aria-hidden="true"></i>{esc(str(gname))}</span>'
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

    return render_airport_page(
        prefix=PREFIX,
        name=name,
        proxies_count=len(proxies),
        groups_count=len(groups),
        ungrouped_count=len(ungrouped),
        sorted_protos=sorted_protos,
        sorted_regs=sorted_regs,
        reg_only_count=len(reg_only),
        proto_top=proto_top,
        reg_top=reg_top,
        mtime_str=mtime.strftime("%Y-%m-%d %H:%M"),
        fetch_ok=fm.get('ok'),
        cards_html=''.join(cards),
        node_meta=node_meta,
        flat_nodes=flat_nodes,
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


def register_form_html():
    """注册页主体：只有存在可用注册码时才给出表单，否则提示未开放注册。

    注意：调用方必须先替换 __FORM__ 再替换 __PREFIX__，否则表单里的
    __PREFIX__（action / 验证码图片地址）会原样残留。
    """
    if panel_db.any_reg_code_open(BASE):
        return REGISTER_FORM
    return ('<div class="alert alert-warning py-2" role="alert">当前未开放注册：'
            '需要管理员提供有效注册码才能注册。</div>')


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
            return resolve_sso_local_user(sso_u) if sso_u else None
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
        is_admin = is_admin_user(me) or (sso_enabled() and (self._verify_sso_cookie() or {}).get('role') == 'admin')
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
        if path == '/login':
            if self.is_authed():
                self.send_response(302)
                self._security_headers()
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            if sso_enabled():
                return self._sso_redirect('/login', return_path=(PREFIX or '/'))
            return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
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
                return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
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
                                        'users': panel_db.load_users_list(BASE) if is_admin else [],
                                        'me': me, 'is_admin': is_admin,
                                        'my_email': panel_db.get_user_email(BASE, me)[0] or '',
                                        'my_email_verified': panel_db.get_user_email(BASE, me)[1],
                                        'my_created': panel_db.get_user_created(BASE, me),
                                        'mail_configured': mail_configured(),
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
                return self.send_html(429, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">尝试次数过多，请 15 分钟后再试</div>'))
            cap_cookie = ''
            for _part in (self.headers.get('Cookie') or '').split(';'):
                _part = _part.strip()
                if _part.startswith('cap='):
                    cap_cookie = _part[4:]
            if not verify_captcha(cap_cookie, (form.get('captcha') or [''])[0]):
                panel_db.rate_fail(BASE, rkey)
                return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">验证码不正确</div>'))
            pw = (form.get('password') or [''])[0]
            username = _uname  # 已把邮箱解析为用户名（见上）
            ok = verify_user_password(username, pw) if username else verify_password(pw)
            if ok:
                sess_user = canonical_username(username) if username else admin_username()
                if panel_db.is_disabled(BASE, sess_user or username):
                    panel_db.rate_fail(BASE, rkey)
                    return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">用户名或密码错误</div>'))
                _em, _ev = panel_db.get_user_email(BASE, sess_user or username)
                if _em and not _ev:
                    panel_db.rate_fail(BASE, rkey)
                    return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">用户名或密码错误</div>'))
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
            return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">用户名或密码错误</div>'))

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
            return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-success py-2">密码已重置，请登录</div>'))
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
            if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username) or username.lower() == 'admin':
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
            return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', f'<div class="alert alert-success py-2">{ok_msg}</div>'))

        me = self.current_user()
        if not me:
            return self.send_json(401, {'error': 'unauthorized'})

        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            return self.send_json(400, {'error': 'invalid json'})

        if path == '/api/sub/reset_token':
            panel_db.reset_user_token(BASE, me)
            return self.send_json(200, {'ok': True})

        if path == '/api/change_password':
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
                return self.send_json(200, {'ok': True})
            key = str(data.get('key', ''))
            save_overrides([o for o in load_overrides(me) if o.get('key') != key], me)
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/toggle':
            nid = str(data.get('id', ''))
            items = load_nodes(me)
            for it in items:
                if it.get('id') == nid:
                    it['enabled'] = bool(data.get('enabled', True))
                    save_nodes(items, me)
                    return self.send_json(200, {'ok': True})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/nodes/delete':
            nid = str(data.get('id', ''))
            items = [it for it in load_nodes(me) if it.get('id') != nid]
            save_nodes(items, me)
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
            nodes, _stats = load_upstream_nodes(BASE, me)
            target = next((n for n in nodes if n.get('id') == nid), None)
            return self.send_json(200, {'ok': True, 'node': public_upstream(target)})

        if path == '/api/upstream_nodes/reset':
            if data.get('all'):
                save_node_overrides(BASE, {}, me)
                return self.send_json(200, {'ok': True})
            nid = str(data.get('id', ''))
            items = load_node_overrides(BASE, me)
            if nid in items:
                del items[nid]
                save_node_overrides(BASE, items, me)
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
                with _RATE_LOCK:
                    _BUILDING_USERS.discard(me)
            out = ''
            try:
                out = (BASE / 'users_out' / me / 'build.log').read_text(encoding='utf-8', errors='ignore')[-8000:]
            except Exception:
                pass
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
    _bind = os.environ.get('PANEL_BIND', '127.0.0.1')
    _port = int(os.environ.get('PANEL_PORT', '8088'))
    ThreadedHTTPServer((_bind, _port), Handler).serve_forever()
