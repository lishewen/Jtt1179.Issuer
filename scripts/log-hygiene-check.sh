#!/usr/bin/env bash
# WP6.1 日志卫生检查（M6a）：
#   a) 源码级：grep Host/Tools 的 Console.Write* / ILogger.Log* 调用行，
#      命中 PrivateKey|qrBase64|qrHex|Password|MasterKey|SigningKey|token 计入违规 → 要求 0；
#   b) 运行级：临时 SQLite 库（/tmp）起 Host，走 login → 管理链装档案/证书 → apply online 得到
#      qrBase64，然后在 Host stdout/stderr 日志中 grep 码值 hex、口令明文、私钥 hex、token 等
#      本次会话的真实敏感值 → 要求 0 命中。
# 输出 "log-hygiene OK (0 hits)"（退出码 0）或 "violations: N"（退出码 1）。
# 临时目录在 /tmp，脚本结束（含失败）即删。在仓库根目录运行。
set -u
cd "$(dirname "$0")/.."

WORK="$(mktemp -d /tmp/jtt1179-loghygiene.XXXXXX)"
HOST_LOG="$WORK/host.log"
NEEDLES="$WORK/needles.txt"
trap 'rm -rf "$WORK"' EXIT

SENSITIVE_RE='PrivateKey|qrBase64|qrHex|Password|MasterKey|SigningKey|token'
violations=0

# ── a) 源码级 ──
# 注：先剥掉 grep -rn 的 "路径:行号:" 前缀再匹配关键字（文件名如 MasterKeyResolver.cs 不算日志内容），
# 违规输出保留原始行（含路径）。
while IFS= read -r line; do
  if printf '%s\n' "$line" | sed -E 's/^[^:]*:[0-9]+://' | grep -Eq "$SENSITIVE_RE"; then
    violations=$((violations + 1))
    echo "source violation: $line" >&2
  fi
done < <(grep -rnE 'Console\.Write|\.Log(Trace|Debug|Information|Warning|Error|Critical)\(' \
  src/Jtt1179.Host src/Jtt1179.Tools --include='*.cs')

# ── b) 运行级 ──
MASTER_B64=$(openssl rand -base64 16)
JWT_B64=$(openssl rand -base64 48)
PASSWORD=$(openssl rand -hex 12)
PHONE="13900009977"
PORT=$((RANDOM % 20000 + 20000))
BASE_URL="http://127.0.0.1:${PORT}"

dotnet build -c Debug src/Jtt1179.Host src/Jtt1179.Tools -v q --nologo > /dev/null 2>&1

# Host 不自动建表（部署流程为 dotnet ef database update）：先对临时库应用迁移
dotnet tool restore --nologo > /dev/null 2>&1
export Database__Provider=Sqlite
export Database__ConnectionString="Data Source=$WORK/host.db"
if ! dotnet ef database update --project src/Jtt1179.Host --no-build > "$WORK/ef.log" 2>&1; then
  echo "迁移失败；ef.log 尾部：" >&2
  tail -5 "$WORK/ef.log" >&2
  exit 1
fi

export ASPNETCORE_ENVIRONMENT=Production
export ASPNETCORE_URLS="$BASE_URL"
export JTT1179_MASTER_KEY="$MASTER_B64"
export Jwt__SigningKey="$JWT_B64"
export Jwt__Issuer="https://log-hygiene.test"
export Jwt__Audience="log-hygiene-client"
export Jwt__LifetimeMinutes=120
export Seed__AdminPhone="$PHONE"
export Seed__AdminPassword="$PASSWORD"

dotnet run --no-build -c Debug --project src/Jtt1179.Host > "$HOST_LOG" 2>&1 &
HOST_PID=$!
kill_host() { kill "$HOST_PID" 2>/dev/null; wait "$HOST_PID" 2>/dev/null; }

ready=0
for _ in $(seq 1 120); do
  if curl -fsS "$BASE_URL/" > /dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$HOST_PID" 2>/dev/null; then break; fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "host failed to start；日志尾部：" >&2
  tail -5 "$HOST_LOG" >&2
  kill_host
  exit 1
fi

# login → 装档案 → 证书请求 → CLI 签发证书 → 装证书 → apply online；敏感值写入 needles.txt
if ! BASE_URL="$BASE_URL" PHONE="$PHONE" PASSWORD="$PASSWORD" WORK="$WORK" \
     MASTER_B64="$MASTER_B64" JWT_B64="$JWT_B64" \
     python3 scripts/log-hygiene-flow.py > "$WORK/flow.out" 2> "$WORK/flow.err"; then
  echo "HTTP 流程失败；flow.err：" >&2
  cat "$WORK/flow.err" >&2
  kill_host
  exit 1
fi

kill_host

# 运行级判定：host.log 逐个 grep 本次会话真实敏感值
while IFS= read -r needle; do
  [ -z "$needle" ] && continue
  if grep -qF -- "$needle" "$HOST_LOG"; then
    violations=$((violations + 1))
    echo "runtime violation: leaked value $(printf %.12s "$needle")…" >&2
  fi
done < "$NEEDLES"

if [ "$violations" -eq 0 ]; then
  echo "log-hygiene OK (0 hits)"
  exit 0
fi
echo "violations: $violations"
exit 1
