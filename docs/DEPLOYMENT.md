# Jtt1179.Issuer 部署指南

日期：2027-01-01（Asia/Shanghai）。对应任务链 M6b WP6.6a。所有端点、配置键、命令均已与 src/ 核对（见 docs/REVIEW.md M6b 小结）。

## 1. 前置条件

| 项 | 要求 | 说明 |
|---|---|---|
| .NET 运行时 | .NET 11（net11.0） | 宿主为 ASP.NET Core（Microsoft.NET.Sdk.Web）；开发期 SDK 11.0.101（macOS arm64）实测 |
| 数据库 | SQLite（开发/单机）或 PostgreSQL（生产） | Provider = Sqlite（默认）或 Postgres；Postgres 走 Npgsql.EntityFrameworkCore.PostgreSQL |
| TLS 终结 | 必须由反向代理/网关提供 | 本服务不自带 TLS（Kestrel 仅 HTTP，代码无 UseHttpsRedirection/HSTS），见 §2 |
| EF 迁移工具 | dotnet-ef 11.0.1（本地工具清单） | 仓库根 .config/dotnet-tools.json，`dotnet tool restore` 安装 |

## 2. TLS 要求（重要）

JT/T 1179—2018 9.3 a)/b)：系统间安全信道、公网环境二维码不以明文传输。本平台把传输面安全交由部署层：

- **必须在反向代理/网关层配置 HTTPS 终结**，Kestrel 只暴露 HTTP（内网口）。无 TLS 终结的部署属配置错误（docs/SECURITY-COMPLIANCE.md 9.3 a–d、11.10.1 均为"部分满足，缺部署 TLS"）。
- 联机码值（`qrBase64`）与脱机私钥（`/api/v1/qrcode/key` 响应 `privateKeyBase64`，OPEN-QUESTIONS Q17 明文下发临时方案）**不得在公网明文传输**——HTTPS 是这两项的硬前提。
- 服务器身份由 TLS 证书保证（11.1 d)；应用层无双向报文签名，见 SECURITY-COMPLIANCE 9.3 c 缺口）。

## 3. 配置全表

来源：src/Jtt1179.Host/appsettings.json（占位符）+ 环境变量覆盖（ASP.NET Core 惯例：`Database__Provider` 双下划线）。真实密钥/口令一律经环境变量或密钥管理注入，禁止写入仓库。

请求体 JSON 字段名与 C# record 属性大小写不敏感（ASP.NET Core Web 默认）；本文与后续接入文档的示例字段名与端点实际响应输出一致（小写驼峰）。

### Database

| 键 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| Database:Provider | 数据库类型，Sqlite 或 Postgres | 否 | Postgres | Sqlite |
| Database:ConnectionString | 连接串（SQLite 为文件路径） | 是 | `Data Source=jtt1179-issuer.db` / `Host=…;Database=…;Username=…;Password=…` | `Data Source=jtt1179-issuer.db` |

Provider 按 OrdinalIgnoreCase 比较等于 "Postgres" 时走 Npgsql，其余一律 SQLite。

### Jwt

| 键 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| Jwt:SigningKey | JWT HS256 签名密钥，base64 ≥32 字节 | **是**（为空或 <32B 启动抛 InvalidOperationException） | `<openssl rand -base64 48>` | 空 |
| Jwt:Issuer | JWT iss 声明与校验 | 否 | jtt1179-issuer | jtt1179-issuer |
| Jwt:Audience | JWT aud 声明与校验 | 否 | jtt1179-client | jtt1179-client |
| Jwt:LifetimeMinutes | 会话有效期（分钟） | 否 | 120 | 120 |

### Issuer

| 键 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| Issuer:Sm2UserId | SM2 签名用户 ID（Q1 已定：默认 GB/T 32918 值） | 否 | 1234567812345678 | null（= Sm2.DefaultUserId 1234567812345678） |
| Issuer:ValidSeconds | 码有效时间（表 2 第 12 字段，秒） | 否 | 60 | 60 |
| Issuer:AuthorizationLifetimeMinutes | 联机授权有效期（第 11 字段 = 签发时刻 + 该值） | 否 | 1440 | 1440 |
| Issuer:MaxConsecutiveIssues | 窗口内连续生码上限，超限需身份复核（9.5 c)） | 否 | 10 | 10 |
| Issuer:IssueWindowSeconds | 连续生码计数窗口（秒） | 否 | 60 | 60 |
| Issuer:MaxRiskLevel | 风控等级上限，超出 403 risk-level | 否 | 2 | 2 |
| Issuer:RefreshMinIntervalSeconds | 刷新节流最小间隔（秒，9.5 e)） | 否 | 55 | 55 |
| Issuer:KeyDeliveryVerifyMinutes | /qrcode/key 私钥下发要求的身份复核时限（分钟，H-2 缓解，M6c） | 否 | 5 | 5 |
| Issuer:SingleTransactionLimit | 单次消费金额上限（第 9 字段，单位"分"，Q18） | 否 | 500 | 500 |

### Keys（主密钥）

解析顺序（src/Jtt1179.Host/Data/MasterKeyResolver.cs）：**环境变量 JTT1179_MASTER_KEY > Keys:MasterKeyFile > Keys:MasterKey**。

| 键/来源 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| 环境变量 JTT1179_MASTER_KEY | 最高优先级，base64 16 字节 | 三选一 | `<openssl rand -base64 16>` | 未设置 |
| Keys:MasterKeyFile | 密钥文件路径，内容 base64 16 字节 | 三选一 | /etc/jtt1179/master.key | null |
| Keys:MasterKey | appsettings 内联密钥 | 三选一 | `<base64 16B>` | 空 |

- 全部为空、或解码后不是 16 字节、或非合法 base64：启动抛 InvalidOperationException（fail-closed）。
- MasterKeyFile 指定的文件不存在：启动抛异常（不静默回退）。
- MasterKeyFile 权限含组/其他写位：启动打警告日志（只记路径）。建议 0600。

### Seed

| 键 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| Seed:AdminPhone | 库为空时创建的管理员手机号（登录时 Phone 匹配即 role=admin） | 否 | 13000000001 | 空（不种子） |
| Seed:AdminPassword | 管理员初始口令（PBKDF2 存储） | 否 | `<openssl rand -hex 12>` | 空（不种子） |

两者都非空且 users 表为空才种子；已有任何用户时跳过。

### Otp

| 键 | 用途 | 必填 | 示例（占位） | 默认 |
|---|---|---|---|---|
| Otp:ExposeInResponse | /auth/otp 响应回显动态码 | **生产必须 false** | false | false |

仅测试用；开启会把 OTP 直接返回给客户端，使身份复核形同虚设。

### 日志（appsettings.json Logging 节）

默认 Default=Information、Microsoft.AspNetCore=Warning。日志卫生由 scripts/log-hygiene-check.sh 验证（见 docs/OPERATIONS.md）。

## 4. 数据库初始化

宿主**不自动建表**（Program.cs 无 Migrate/EnsureCreated），首次启动前先应用迁移：

~~~bash
cd /Volumes/SSD/Source/Jtt1179.Issuer   # 或部署检出根
dotnet tool restore                     # 安装 dotnet-ef 11.0.1（本地工具清单）
export Database__Provider=Postgres      # 或保持 Sqlite
export Database__ConnectionString='<连接串>'
dotnet ef database update --project src/Jtt1179.Host
~~~

- 迁移：Migrations/20270101031547_Initial（7 表 users/user_keys/issued_codes/login_sessions/issuer_profile/institution_whitelist/ca_keys + __EFMigrationsHistory）、20270101051935_AddKeyDeliveredAt（user_keys.DeliveredAt 一次性交付标记，M6c WP6.9b）。
- EnsureCreated 仅测试基建使用（tests/Jtt1179.Host.IntegrationTests 的 SQLite 内存库），生产不要用。
- **Postgres 注意：本仓库开发/测试/冒烟均跑在 SQLite 上，Postgres 路径（UseNpgsql）未实测**——上线前请在目标 Postgres 版本上先跑 dotnet ef database update 与一次全链冒烟。

## 5. 首次上线流程（按顺序）

1. **配主密钥**：`openssl rand -base64 16` → 环境变量 JTT1179_MASTER_KEY（或写入 0600 权限文件并配 Keys:MasterKeyFile）。**注入方式（渗透 H-1 整改，硬性要求）**：systemd 部署用 EnvironmentFile=<0600 文件> 或 LoadCredential=，unit 文件本身 0600；**禁止 --setenv / Environment= 明文写密钥**（transient unit 与 /proc/<pid>/environ 对本机其他用户可读，等同泄露全部密钥）。已发生泄露的密钥必须立即轮换（docs/OPERATIONS.md §1）。
2. **配 JWT**：`openssl rand -base64 48` → 环境变量 Jwt__SigningKey（注入方式同上）；按需调 Jwt__LifetimeMinutes。
3. **建库**：`dotnet tool restore && dotnet ef database update --project src/Jtt1179.Host`。
4. **起服务**：`dotnet run --project src/Jtt1179.Host`（或发布后运行）；反向代理 TLS 终结指向 Kestrel 口。
5. **Seed 管理员**：启动前设 Seed__AdminPhone / Seed__AdminPassword（库为空时自动建）。
6. **登录**：POST /api/v1/auth/login（phone/password/deviceId）→ 拿 token（该账号 role=admin）。
7. **建机构档案**：POST /api/v1/admin/issuer-profile，体如 {"issuerCodeHex":"E1E2E3E4","platformNoHex":"00AA00BB","expiryMMYYHex":"1299","recordNoHex":"000001"}（均为占位示例）→ 生成机构密钥对（SM4-GCM 密文入库）。
8. **生成证书请求**：POST /api/v1/admin/certificate-request {"expiryMMYYHex":"1299","recordNoHex":"000001"} → 得 requestHex（232 字节）。
9. **中心签发（线下）**：requestHex 交证书管理中心签发 117 字节证书（生产走中心流程；测试环境见 §6 CLI）。
10. **安装证书**：PUT /api/v1/admin/certificate {"certificateHex":"<234 hex>","centerCaPublicKeyHex":"<66 或 130 hex>"}（顺带把该索引中心公钥登记进 ca_keys 与内存注册表）。
11. **装白名单与中心公钥**：PUT /api/v1/admin/whitelist {"items":[{"issuerCodeHex":"…","platformNoHex":"…"}]}；如需补登其他索引中心公钥 PUT /api/v1/admin/ca-keys {"index":1,"publicKeyHex":"…"}。
12. **普通用户建户**：**本仓库没有用户注册 API**——用户由 Seed（仅一个管理员）或直接写 users 表创建，属开户业务系统/后续扩展范畴（如实说明，见 PLAN §1.3 接口契约范围）。装好用户行（Phone、PasswordHash=PBKDF2、AccountNo16、UserAccountNo10、Status=Active）后即可登录生码。

核对状态：GET /api/v1/admin/status 返回 hasProfile/hasCertificate/issuerCodeHex/platformNoHex/certificateExpiryEnd/whitelistCount/caKeyIndexes。

## 6. 与 CLI 的对应（测试环境）

生产流程中的"中心签发"在测试环境可用 jtt1179 CLI（src/Jtt1179.Tools）替代：

~~~bash
dotnet run --project src/Jtt1179.Tools -- ca init --out /tmp/jtt1179-dev-ca.json
#   输出 centerPrivateKeyHex/centerPublicKeyHex/issuerPrivateKeyHex/…/certificateHex（开发常量：机构代码 E1E2E3E4、serial 000001、expiry 1299、ca-index 01；stderr 打 WARNING: development/test keys only）

dotnet run --project src/Jtt1179.Tools -- cert request --issuer-key <hex64> --issuer-code E1E2E3E4 --platform 00AA00BB --expiry 1299 --record 000001
dotnet run --project src/Jtt1179.Tools -- cert issue --center-key <hex64> --request <hex232> [--serial 000001] [--expiry 1299] [--ca-index 01]
~~~

ca init / cert issue 的密钥是运行时随机生成的**开发/测试密钥**，禁止用于生产。CLI 全表见 docs/REVIEW.md M5b 小结与 docs/OPERATIONS.md。

## 7. 已知限制与部署方需补齐的措施

| 限制 | 位置 | 部署方措施 |
|---|---|---|
| 无内置 TLS | 代码无 UseHttpsRedirection/HSTS | 反向代理终结 HTTPS（9.3 a/b、11.10.1 的"外部措施"） |
| /qrcode/key 明文下发用户私钥 | OPEN-QUESTIONS Q17（临时方案） | **M6c 已缓解**：下发要求最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内身份复核 + 一次性交付（user_keys.DeliveredAt，重复 409 key-already-delivered）；生产仍必须 TLS + 客户端安全区域存储；入网前按 Q17 评估端侧生成/一次性加密信封 |
| 防重放/节流/OTP 为单实例内存态 | InMemoryReplayStore、RefreshThrottle、OtpStore、LoginThrottle、ReverifyThrottle | 当前仅支持单实例部署；多实例需共享 IReplayStore 实现（代码扩展，SECURITY-COMPLIANCE 9.4 b 缺口） |
| 技术栈/构建信息暴露 | Server 头、PDB | **M6c 已处理**：Kestrel AddServerHeader=false（响应无 Server 头）；Host Release 构建不生成 PDB（csproj DebugType=none，发布可再显式 -p:DebugType=None）——部署方无需额外配置 |
| 无用户注册 API | PLAN §1.3 | 开户走业务系统/直接写库 |
| 日志卫生 | 脚本验证 0 命中 | 接入集中日志时仍需保证不记请求体/敏感值 |
