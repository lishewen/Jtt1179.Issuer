#!/usr/bin/env python3

"""WP6.1 日志卫生检查的 HTTP 流程（由 log-hygiene-check.sh 调用）：
login → 管理链装档案/证书（CLI cert issue 中心签发）→ apply online 得到 qrBase64，
把本次会话的真实敏感值写入 $WORK/needles.txt 供 grep 判定。仅用标准库。"""

import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

BASE = os.environ["BASE_URL"]
PHONE = os.environ["PHONE"]
PASSWORD = os.environ["PASSWORD"]
WORK = os.environ["WORK"]
MASTER_B64 = os.environ["MASTER_B64"]
JWT_B64 = os.environ["JWT_B64"]

def request(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        detail = err.read().decode(errors="replace")
        raise SystemExit(f"{method} {path} -> HTTP {err.code}: {detail}")

def cli(*args):
    result = subprocess.run(
        ["dotnet", "run", "--no-build", "-c", "Debug", "--project", "src/Jtt1179.Tools", "--", *args],
        capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise SystemExit(f"CLI {args[0]} {args[1]} 失败: {result.stderr.strip()}")
    return json.loads(result.stdout)

# 中心 CA：临时生成（dev/test 密钥，写入 /tmp 临时目录）
ca_path = os.path.join(WORK, "ca.json")
cli("ca", "init", "--out", ca_path)
with open(ca_path, encoding="utf-8") as handle:
    ca = json.load(handle)
center_priv_hex = ca["centerPrivateKeyHex"]
center_pub_hex = ca["centerPublicKeyHex"]

# 登录（seed admin）
login = request("POST", "/api/v1/auth/login", {"phone": PHONE, "password": PASSWORD, "deviceId": "log-hygiene-probe"})
token = login["token"]

# 管理链：档案 → 表 17 请求 → 中心签发表 18 → 安装
request("POST", "/api/v1/admin/issuer-profile", {
    "issuerCodeHex": "11010800",
    "platformNoHex": "21222324",
    "expiryMMYYHex": "1299",
    "recordNoHex": "000001",
}, token=token)
cert_req = request("POST", "/api/v1/admin/certificate-request", {"expiryMMYYHex": "1299", "recordNoHex": "000001"}, token=token)
issued = cli("cert", "issue", "--center-key", center_priv_hex, "--request", cert_req["requestHex"])
request("PUT", "/api/v1/admin/certificate", {
    "certificateHex": issued["certificateHex"],
    "centerCaPublicKeyHex": center_pub_hex,
}, token=token)

# 联机生码
apply = request("POST", "/api/v1/qrcode/apply", {"mode": "online"}, token=token)
qr_b64 = apply["qrBase64"]
qr_hex = base64.b64decode(qr_b64).hex()

# 敏感值清单：口令明文 / token / 主密钥 / JWT 签名密钥 / 中心私钥 hex / 码值 base64 / 码值 hex
with open(os.path.join(WORK, "needles.txt"), "w", encoding="utf-8") as handle:
    handle.write("\n".join([PASSWORD, token, MASTER_B64, JWT_B64, center_priv_hex, qr_b64, qr_hex]) + "\n")
print(f"flow ok: qr_bytes={len(qr_b64)} b64 chars")

