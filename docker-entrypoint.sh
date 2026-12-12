#!/bin/sh
# 数据目录（/data，挂载卷）保存 panel.db 与构建产物；代码目录（/app）通过软链接使用它们。
set -e
APP_DIR="${APP_DIR:-/app}"
DATA_DIR="${DATA_DIR:-/data}"

mkdir -p "$DATA_DIR/users_out" "$DATA_DIR/published" "$DATA_DIR/_rules" "$DATA_DIR/_subs" "$DATA_DIR/static" "$DATA_DIR/logs"
for d in users_out published _rules _subs static logs; do
  if [ ! -e "$APP_DIR/$d" ]; then
    ln -s "$DATA_DIR/$d" "$APP_DIR/$d"
  fi
done
if [ ! -e "$APP_DIR/panel.db" ]; then
  ln -s "$DATA_DIR/panel.db" "$APP_DIR/panel.db"
fi

if [ ! -f "$DATA_DIR/panel.db" ]; then
  if [ -z "$PANEL_PASSWORD" ]; then
    echo "首次启动需要设置环境变量 PANEL_PASSWORD（管理员密码），可选 PANEL_ADMIN_USER（默认 admin）" >&2
    exit 1
  fi
  python3 "$APP_DIR/init_panel.py" "$APP_DIR"
fi

# 数据目录归 app 用户（-P 不跟随符号链接；panel.db 拒绝符号链接再设 0600）
chown -RP app:app "$DATA_DIR"
if [ -f "$DATA_DIR/panel.db" ] && [ ! -L "$DATA_DIR/panel.db" ]; then
  chmod 600 "$DATA_DIR/panel.db"
fi

# 降权到非 root 用户运行面板
exec python3 -c 'import os, sys; os.setgroups([]); os.setgid(10001); os.setuid(10001); os.execvp("python3", ["python3", sys.argv[1]])' "$APP_DIR/admin.py"
