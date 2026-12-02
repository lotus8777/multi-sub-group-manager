#!/usr/bin/env python3
"""构建订阅并发布到 PUB 目录；可选同步到另一台服务器（环境变量控制）。

环境变量：
  AIRPORT_ROOT   面板目录（默认：本脚本所在目录）
  AIRPORT_PUB    发布目录（默认：<ROOT>/published）
  SYNC_HOST      同步目标主机（留空 = 不同步）
  SYNC_PORT      同步 SSH 端口（默认 22）
  SYNC_KEY       同步 SSH 私钥路径（默认 ~/.ssh/id_ed25519）
  SYNC_DEST      同步目标目录（默认 /opt/sub-server/airport/）
"""
import base64
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(os.environ.get('AIRPORT_ROOT', pathlib.Path(__file__).parent))
PUB = pathlib.Path(os.environ.get('AIRPORT_PUB', ROOT / 'published'))
PUB.mkdir(parents=True, exist_ok=True)

args = [sys.executable, str(ROOT / 'build_configs.py')] + sys.argv[1:]
res = subprocess.run(args, cwd=str(ROOT))
if res.returncode != 0:
    sys.exit(res.returncode)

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

# 只保留全量包：删除旧的分包发布文件（订阅端不再提供 us/jp/sg）
for key in ('jp', 'sg', 'us'):
    for name in (f'merged_{key}.yaml', f'shadowrocket_nodes_{key}.txt', f'v2ray_{key}.txt'):
        stale = PUB / name
        if stale.exists():
            stale.unlink()
            print(f'已删除旧分包: {name}')

# 订阅链接去掉 full 标识：删除旧的 _full 文件名
for name in ('merged_full.yaml', 'shadowrocket_nodes_full.txt', 'v2ray_full.txt'):
    stale = PUB / name
    if stale.exists():
        stale.unlink()
        print(f'已删除旧文件: {name}')

rules = sorted(ROOT.glob('shadowrocket_rules_*.conf'))
if rules:
    shutil.copy2(rules[-1], PUB / 'shadowrocket_rules.conf')

print('Published latest files to', PUB)

# ---- 可选：同步订阅文件到另一台服务器 ----
# 尽力而为：同步失败只警告，不影响本地发布。
SYNC_HOST = os.environ.get('SYNC_HOST', '')
if SYNC_HOST:
    SYNC_PORT = os.environ.get('SYNC_PORT', '22')
    SYNC_KEY = os.environ.get('SYNC_KEY', str(pathlib.Path.home() / '.ssh' / 'id_ed25519'))
    SYNC_DEST = os.environ.get('SYNC_DEST', '/opt/sub-server/airport/')
    srcs = [PUB / 'merged.yaml', PUB / 'shadowrocket_nodes.txt',
            PUB / 'v2ray.txt', PUB / 'shadowrocket_rules.conf']
    srcs = [s for s in srcs if s.exists()]
    try:
        r = subprocess.run(
            ['scp', '-q', '-i', SYNC_KEY, '-o', 'BatchMode=yes',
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
