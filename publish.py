#!/usr/bin/env python3
"""构建订阅并发布到 PUB 目录；可选同步到另一台服务器（环境变量控制）。

环境变量：
  AIRPORT_ROOT       面板目录（默认：本脚本所在目录）
  AIRPORT_PUB        发布目录（默认：<ROOT>/published）
  AIRPORT_USERS_PUB  按用户订阅发布目录（默认：<AIRPORT_PUB>/users）
  SYNC_HOST          同步目标主机（留空 = 不同步）
  SYNC_PORT          同步 SSH 端口（默认 22）
  SYNC_KEY           同步 SSH 私钥路径（默认 ~/.ssh/id_ed25519）
  SYNC_DEST          同步目标目录（默认 /opt/sub-server/airport/）
"""
import base64
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(os.environ.get('AIRPORT_ROOT', pathlib.Path(__file__).parent))


def _lock_down(*paths):
    """订阅产物含节点凭据：目录 750、文件 640，仅本机 root/面板可读。"""
    for base_p in paths:
        if not base_p.exists():
            continue
        for p in [base_p, *base_p.rglob('*')]:
            try:
                p.chmod(0o750 if p.is_dir() else 0o640)
            except Exception:
                pass

PUB = pathlib.Path(os.environ.get('AIRPORT_PUB', ROOT / 'published'))
USERS_PUB = pathlib.Path(os.environ.get('AIRPORT_USERS_PUB', PUB / 'users'))
PUB.mkdir(parents=True, exist_ok=True)

_only_user = None
if '--only-user' in sys.argv:
    _i = sys.argv.index('--only-user')
    if _i + 1 < len(sys.argv):
        _only_user = sys.argv[_i + 1]
_is_auto = ('--force' not in sys.argv) and (os.environ.get('BUILD_TRIGGER') != 'manual')
_admin_user = None
_active_users = None
if _is_auto:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import node_loader
    import panel_db
    _admin_user = panel_db.get_admin_user(ROOT)
    _targets = [_only_user] if _only_user else ([_admin_user] + [u for u in panel_db.list_usernames(ROOT) if u != _admin_user])
    _active_users = {u for u in _targets if node_loader.load_sources(ROOT, u)}
    if not _active_users:
        print('[跳过自动构建] 暂无已启用的订阅地址，跳过本次 6 小时自动构建')
        sys.exit(0)
_build_args = ['--force'] if '--force' in sys.argv else []
if _only_user:
    _build_args += ['--user', _only_user]
args = [sys.executable, str(ROOT / 'build_configs.py')] + _build_args
res = subprocess.run(args, cwd=str(ROOT))
if res.returncode != 0:
    sys.exit(res.returncode)

for pat in ('merged_*.yaml', 'shadowrocket_*.txt', 'shadowrocket_*.conf', 'v2ray*.txt'):
    for f in ROOT.glob(pat):
        try:
            f.chmod(0o640)
        except Exception:
            pass

if not _only_user and (_active_users is None or _admin_user in _active_users):
    for key in ('full',):
        ym = sorted(ROOT.glob(f'merged_{key}_*.yaml'))
        if ym:
            shutil.copy2(ym[-1], PUB / 'merged.yaml')
        sr = sorted(ROOT.glob(f'shadowrocket_nodes_{key}_*.txt'))
        if sr:
            raw = sr[-1].read_text(encoding='utf-8')
            shutil.copy2(sr[-1], PUB / 'shadowrocket_nodes.txt')
            b64 = base64.b64encode(raw.encode('utf-8')).decode('ascii')
            (PUB / 'v2ray.txt').write_text(b64, encoding='utf-8')

    rules = sorted(ROOT.glob('shadowrocket_rules_*.conf'))
    if rules:
        shutil.copy2(rules[-1], PUB / 'shadowrocket_rules.conf')

    _lock_down(PUB)
    print('Published latest files to', PUB)

# ---- 按用户发布订阅文件（面板按用户 token 从 USERS_PUB/<用户>/ 提供） ----
users_out = ROOT / 'users_out'
if users_out.is_dir():
    for udir in sorted(users_out.iterdir()):
        if not udir.is_dir():
            continue
        if not _only_user and udir.name.startswith('anon_'):
            continue
        if _only_user and udir.name != _only_user:
            continue
        if _active_users is not None and udir.name not in _active_users:
            continue
        dest = USERS_PUB / udir.name
        dest.mkdir(parents=True, exist_ok=True)
        for name in ('merged.yaml', 'shadowrocket_nodes.txt', 'shadowrocket_rules.conf'):
            src = udir / name
            if src.exists():
                shutil.copy2(src, dest / name)
        sr = udir / 'shadowrocket_nodes.txt'
        if sr.exists():
            raw = sr.read_text(encoding='utf-8')
            (dest / 'v2ray.txt').write_text(
                base64.b64encode(raw.encode('utf-8')).decode('ascii'), encoding='utf-8')
        _lock_down(udir, dest)
        print(f'[用户订阅] {udir.name} -> {dest}')

# ---- 可选：同步订阅文件到另一台服务器 ----
# 尽力而为：同步失败只警告，不影响本地发布。
SYNC_HOST = os.environ.get('SYNC_HOST', '')
if SYNC_HOST and not _only_user and (_active_users is None or _admin_user in _active_users):
    SYNC_PORT = os.environ.get('SYNC_PORT', '22')
    SYNC_KEY = os.environ.get('SYNC_KEY', str(pathlib.Path.home() / '.ssh' / 'id_ed25519'))
    SYNC_DEST = os.environ.get('SYNC_DEST', '/opt/sub-server/airport/')
    srcs = [PUB / 'merged.yaml', PUB / 'shadowrocket_nodes.txt',
            PUB / 'v2ray.txt', PUB / 'shadowrocket_rules.conf']
    srcs = [s for s in srcs if s.exists()]
    try:
        r = subprocess.run(
            ['scp', '-q', '-p', '-i', SYNC_KEY, '-o', 'BatchMode=yes',
             '-o', 'ConnectTimeout=10', '-P', str(SYNC_PORT)]
            + [str(s) for s in srcs]
            + [f'root@{SYNC_HOST}:{SYNC_DEST}'],
            timeout=120)
        if r.returncode != 0:
            print(f'[同步] 失败: {SYNC_DEST} (rc={r.returncode})')
        else:
            print(f'Synced subscription files to {SYNC_HOST}:{SYNC_DEST}')
    except Exception as e:
        print(f'[同步] 异常: {e}（本地发布不受影响）')
