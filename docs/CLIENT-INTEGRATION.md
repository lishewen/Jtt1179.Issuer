# Jtt1179.Issuer 客户端接入指南

日期：2027-01-01（Asia/Shanghai）。对应任务链 M6b WP6.6c。客户端 App 不在本仓库范围（PLAN §1.3 只定义接口契约），本文给出接口契约与调用示例；所有路径/字段/错误串与 src/Jtt1179.Host 核对一致（docs/REVIEW.md M6b 小结）。

通用约定：

- 基础路径 /api/v1；请求/响应 JSON；认证端点带 `Authorization: Bearer <token>`。
- 请求体字段名与响应字段大小写不敏感（ASP.NET Core Web 默认）；示例与实际响应一致（小写驼峰）。
- **生产必须经 HTTPS**（服务端不自带 TLS，见 docs/DEPLOYMENT.md §2）；/qrcode/key 明文私钥使 HTTPS 成为硬前提（Q17）。

## 1. 联机流程

### 1.1 登录

~~~http
POST /api/v1/auth/login
Content-Type: application/json

{"phone": "13000000001", "password": "<口令>", "deviceId": "device-1"}
~~~

200 响应：

~~~json
{"token": "<JWT>", "expiresAt": "2027-01-01T14:00:00+00:00", "userId": "0d5b2f38-7b6e-4c1a-9d2e-3f4a5b6c7d8e", "accountNo16": "1234567890123456"}
~~~

- deviceId 必填、≤64 字符；**单终端约束（9.5 b)）**：新设备登录成功即撤销该用户全部旧会话，旧设备下一个请求即 401 session-invalid。
- 失败：401 invalid-credentials（口令错）/ 403 account-frozen、account-closed / 400 invalid-request。
- token 有效期 = Jwt:LifetimeMinutes（默认 120 分钟）；到期前重新登录换取。

### 1.2 生码（apply）

~~~http
POST /api/v1/qrcode/apply
Authorization: Bearer <token>
Content-Type: application/json

{"mode": "online"}
~~~

200 响应：

~~~json
{"mode": "online", "qrBase64": "<332–364 字节码值的 base64>", "createdAtUtc": 1798776009, "expiresAt": "2027-01-01T12:01:00+00:00"}
~~~

- qrBase64 = 二维码原始字节（不是图片文件）的 base64；createdAtUtc = 生成时刻 Unix 秒（UTC）；expiresAt = ISO 8601 UTC。
- 失败：429 {"error":"identity-verification-required"}（见 1.4）；403 {"error":"account-frozen"}（另见 account-closed、risk-level，结构相同）；401 session-invalid/未认证。
- 展示：base64 解码得 332–364B 原始字节 → 按字节模式编码二维码（**不压缩、不截断**）；纠错等级 L 即满足规范 ≥7%（默认可用 M）。expiresAt 前应停止展示。

### 1.3 刷新（refresh，9.5 e) 每分钟更新）

~~~http
POST /api/v1/qrcode/refresh
Authorization: Bearer <token>
~~~

（无请求体）成功响应结构同 apply online。节流：同一会话距上次成功发码（apply 或 refresh）不足 Issuer:RefreshMinIntervalSeconds（默认 55s）时：

~~~json
{"error": "refresh-too-fast", "retryAfterSeconds": 37}
~~~

HTTP 429。客户端轮询建议周期 ≥60s（例如每分钟整点刷新一次，55s 节流 + 5s 余量）。

### 1.4 身份复核（429 后恢复生码）

窗口内连续生码达 Issuer:MaxConsecutiveIssues（默认 10）→ 429 identity-verification-required（M6c 起 30 分钟豁免已停用，恢复生码需身份复核）。两种复核方式：

~~~http
POST /api/v1/auth/otp
Authorization: Bearer <token>
~~~

200：{"expiresIn": 300}（动态码 6 位、CSPRNG 随机生成、5 分钟有效、一次消费；每次请求都生成新码并作废旧码；同一码累计错误 5 次即作废，需重新请求——M6c H-4；经短信等渠道送达用户——发送通道在业务系统）。测试环境 Otp:ExposeInResponse=true 时响应含 "code" 字段，生产禁止开启。

~~~http
POST /api/v1/auth/reverify
Authorization: Bearer <token>
Content-Type: application/json

{"method": "otp", "value": "123456"}
~~~

- method = "otp"（动态码）或 "password"（登录口令）；成功 204，IdentityVerifiedAt 刷新。**M6c 起（H-3）仅 otp 复核重置连续生码计数**——password 复核只刷新验证时刻，不解除生码限额；恢复生码请走 otp 复核。另：/qrcode/key 私钥下发要求最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内的身份复核。
- 失败：401 {"error":"reverify-failed"}；连续失败 5 次锁 15 分钟 → 429 {"error":"reverify-locked","retryAfterSeconds":N}，期间复核请求一律 429（含正确口令）。

### 1.5 辅助端点

| 端点 | 方法 | 成功 | 说明 |
|---|---|---|---|
| /api/v1/me | GET | 字段 userId、accountNo16、status、identityVerifiedAt、consecutiveIssues | status = Active/Frozen/Closed |
| /api/v1/auth/logout | POST | 204 | 撤销当前会话 |

### 1.6 时区与时钟

- 码内时间为 UTC Unix 秒；响应 expiresAt 为 ISO 8601 UTC。客户端一律按 UTC 处理，展示时转本地时区。
- **受理端有防"未来码"检查（NotYetValid）**：客户端时钟超前会导致码被拒。客户端设备必须 NTP 校时。

## 2. 脱机流程

### 2.1 取用户私钥（一次性）

~~~http
POST /api/v1/qrcode/key
Authorization: Bearer <token>
~~~

200：

~~~json
{"publicKeyBase64": "<33B 压缩公钥 base64>", "privateKeyBase64": "<32B 私钥 base64>"}
~~~

**M6c 约束（H-2 缓解）**：要求最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内完成身份复核，否则 403 {"error":"reverify-required"}；每个密钥**仅首次调用交付**（之后 409 {"error":"key-already-delivered"}），客户端必须在首次交付时即把私钥持久化进安全区域——重复调用拿不到私钥。

> **安全警示（OPEN-QUESTIONS Q17）**：当前为明文下发临时方案（Q9）。生产环境必须 HTTPS 传输 + 客户端安全区域（Keystore/Keychain/SE）存储，不得落可读文件或日志；入网前平台侧需按 Q17 评估一次性加密信封/密钥协商方案。密钥由平台按需分配（首个密钥在首次 /qrcode/key 或生码时创建），无需客户端上传。

### 2.2 申请脱机载体

~~~http
POST /api/v1/qrcode/apply
Authorization: Bearer <token>
Content-Type: application/json

{"mode": "offline"}
~~~

200 响应：

~~~json
{"mode": "offline", "payload": {"version": 128, "issuerSignedBytesBase64": "<195–227B 载体 base64>", "issuerSignatureBase64": "<65B 机构签名 base64>"}, "validSeconds": 60, "authorizationExpiryUtc": 1798862409}
~~~

- 载体 = 表 2 第 1、3～15 字段（版本 + 机构签名覆盖的第 3～14 字段 + 机构授权签名）；第 2 字段长度、第 16 字段生成时间、第 17 字段用户签名由客户端补齐。
- authorizationExpiryUtc 为平台授权过期时刻（Unix 秒）；脱机码不能在客户端无限续用，过期需重新联机 apply。

### 2.3 客户端补签（C# 示例）

客户端工程引用本仓库的 Jtt1179.Issuer（与 Jtt1179.Core/Crypto 依赖）：

~~~csharp
using Jtt1179.Issuer;

// offlineBody = 2.2 的响应 JSON；privateKey32 = 2.1 privateKeyBase64 解码（32 字节）
var payload = new OfflinePayload(
    Version: (byte)offlineBody.GetProperty("payload").GetProperty("version").GetInt32(),
    IssuerSignedBytes: Convert.FromBase64String(
        offlineBody.GetProperty("payload").GetProperty("issuerSignedBytesBase64").GetString()),
    IssuerSignature65: Convert.FromBase64String(
        offlineBody.GetProperty("payload").GetProperty("issuerSignatureBase64").GetString()));

// 第 16 字段生成时间 = 客户端当前时钟（Unix 秒）；用户签名覆盖第 1～16 字段
uint createdAtUtc = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
IssuedQrCode completed = OfflineCompleter.Complete(payload, privateKey32, createdAtUtc);

byte[] qrBytes = completed.Bytes;   // 完整码值 332–364B → 按字节模式编码二维码
~~~

- Complete 内部自校验载体长度（195+N，N≤32）与签名长度（65B），不符抛 ArgumentException。
- 平台无 Sm2UserId 配置时无需传 userId 参数（默认 1234567812345678）；若平台配置了 Issuer:Sm2UserId，需传同值作第 4 参数。

### 2.4 展示约束

- 完整码值 332–364 字节，二维码按原始字节编码（字节模式），**不压缩、不截断、不改字段**——任何改动都会导致受理端验签失败（IssuerSignatureInvalid/UserSignatureInvalid）。
- 纠错等级 L 满足规范 ≥7% 要求，默认 M 亦可；参考实现：CLI `jtt1179 qr png --qr <hex|base64> --out <file.png> [--size 512]`（QRCoder，ECC M）。

## 3. 错误处理速查

| HTTP | error | 客户端动作 |
|---|---|---|
| 401 | session-invalid | 会话被顶下线/过期 → 静默重新登录或引导用户登录 |
| 401 | invalid-credentials / reverify-failed | 提示口令/动态码错误（同号/同账号连续失败 5 次会触发 15 分钟锁定） |
| 429 | identity-verification-required | 走 1.4 复核流程（otp 方式）后重试 |
| 429 | refresh-too-fast | 按 retryAfterSeconds 退避 |
| 429 | login-locked / reverify-locked | 按 retryAfterSeconds 退避，锁定期内正确口令/动态码也被拒 |
| 403 | reverify-required | 先走 1.4 复核再调用 /qrcode/key |
| 409 | key-already-delivered | 私钥已交付过，不再重复下发；客户端使用本地已保存私钥 |
| 409 | no-profile / no-certificate | 平台侧机构档案/证书未就绪，联系平台运维 |
| 403 | account-frozen / account-closed / risk-level | 停止生码，提示用户联系客服/业务处理 |
| 400 | invalid-request / invalid-mode | 修正请求（字段缺失/长度/格式；mode 必须为 "online"/"offline" 精确小写） |

## 4. 结果码（受理端视角，客户端排障用）

客户端收到的码在受理端的验码结果码（12 个）与含义见 docs/ACCEPTOR-INTEGRATION.md §3；联机码只要按本文契约生成即可被验 Ok。
