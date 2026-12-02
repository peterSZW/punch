#!/usr/bin/env bash
# 把本机编好的 punch 装到 /usr/local/bin，安装/更新 punch-client.service，开机自启。
# secret 放在 /etc/punch-client.env（PUNCH_CLIENT_SECRET=...），不要写进 unit 或仓库。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/release/punch"
UNIT_SRC="$ROOT/deploy/punch-client.service"
UNIT_DST=/etc/systemd/system/punch-client.service
ENV_DST=/etc/punch-client.env
ENV_EXAMPLE="$ROOT/deploy/punch-client.env.example"

if [[ ! -x "$BIN" ]]; then
  echo "先在仓库里: cargo build --release --locked" >&2
  exit 1
fi
if [[ ! -f "$UNIT_SRC" ]]; then
  echo "缺少 $UNIT_SRC" >&2
  exit 1
fi

if [[ ! -f "$ENV_DST" ]]; then
  if [[ -n "${PUNCH_CLIENT_SECRET:-}" ]]; then
    printf 'PUNCH_CLIENT_SECRET=%s\n' "$PUNCH_CLIENT_SECRET" | sudo tee "$ENV_DST" >/dev/null
  else
    echo "缺少 $ENV_DST。先复制示例并填入 secret：" >&2
    echo "  sudo cp $ENV_EXAMPLE $ENV_DST" >&2
    echo "  sudo chmod 600 $ENV_DST" >&2
    echo "  sudo \$EDITOR $ENV_DST" >&2
    echo "或: PUNCH_CLIENT_SECRET='...' $0" >&2
    exit 1
  fi
fi
sudo chmod 600 "$ENV_DST"

# 停掉手工拉起的客户端，避免同一 secret 冲突
pkill -f '/usr/local/bin/punch client' 2>/dev/null || true
pkill -f "$ROOT/target/release/punch client" 2>/dev/null || true
sleep 1

sudo install -m 0755 "$BIN" /usr/local/bin/punch
sudo install -m 0644 "$UNIT_SRC" "$UNIT_DST"
sudo systemctl daemon-reload
sudo systemctl enable punch-client
sudo systemctl restart punch-client
sleep 1
systemctl --no-pager --full status punch-client | head -25
echo "---"
/usr/local/bin/punch map list || true
