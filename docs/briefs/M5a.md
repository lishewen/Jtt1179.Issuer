# 任务链 M5a：平台宿主 I——数据模型、认证会话、发码 API、端到端（Jtt1179.Host）

执行者：GLM-5.3-Flash。仓库根 /Volumes/SSD/Source/Jtt1179.Issuer（git main；本链不要 push）。

先读：docs/PLAN.md 的 §4（结构）、§5 M5 表、§7；docs/SPEC-QRCODE.md 第 2、4 节；spec/JTT1179-2018.txt L246–L265（6.3.1）、L919–L933（9.5、9.6）；docs/REVIEW.md 的 M3/M4 小结；src/Jtt1179.Issuer/*.cs、src/Jtt1179.Verifier/*.cs、src/Jtt1179.Crypto/KeyProtector.cs（实际 API，直接用，不要改）。用 read 工具 offset/limit 分段读。

顺序：WP5.1 → WP5.2 → WP5.3 → WP5.6 → WP5.7。每个 WP 结束：dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（"M5a WP5.x: 摘要"）。

停止条件：本简报未定义的接口契约需要拍板、需要改 Core/Crypto/Issuer/Verifier 的公共 API、验收无法按描述实现 → 停下，追加 docs/OPEN-QUESTIONS.md"新增问题"节（编号从 Q17 起）并在报告里列出。代码约定同前；日志中禁止输出私钥、码值、口令明文。

## 总体决定（不要改）
- 宿主：ASP.NET Core minimal API（WebApplication），控制器不写，用 MapGroup("/api/v1")。
- 配置（appsettings.json + 环境变量覆盖）：
  - "Database:Provider": "Sqlite" | "Postgres"；"Database:ConnectionString"。
  - "Jwt:SigningKey"（base64，≥32 字节）、"Jwt:Issuer"、"Jwt:Audience"、"Jwt:LifetimeMinutes"（默认 120）。
  - "Issuer:Sm2UserId"（可空）、"Issuer:ValidSeconds"（默认 60）、"Issuer:AuthorizationLifetimeMinutes"（默认 1440）、"Issuer:MaxConsecutiveIssues"（默认 10）、"Issuer:IssueWindowSeconds"（默认 60）、"Issuer:MaxRiskLevel"（默认 2）、"Issuer:RefreshMinIntervalSeconds"（默认 55）。
  - "Keys:MasterKey"（base64 16 字节；为空时启动即抛 InvalidOperationException，测试用内存随机）。
  - "Seed:AdminPhone"、"Seed:AdminPassword"（可空；非空且库为空时创建 admin 用户）。
- DI：AddDbContext<IssuerDbContext>（按 Provider 选 UseSqlite/UseNpgsql）；AddAuthentication(JwtBearer).AddJwtBearer（HS256，验证 Issuer/Audience/Lifetime，ClockSkew 10s）；AddAuthorization（策略 "admin"：RequireClaim("role","admin")）；注册 IssuancePolicy、UserKeyService(KeyProtector)、QrCodeVerifier（单例，注册表/白名单从库加载——本链先用内存实现，加载逻辑在 WP5.3 里每次请求从 IServiceProvider 读库的最新白名单：实现一个 DbInteroperableInstitutions(IssuerDbContext) 直接查表；CertificateAuthorityRegistry 单例，admin API 在 M5b 装入，本链测试里通过 DI 直接 Add）。
- 所有时间用 TimeProvider（DI 注册 TimeProvider.System，测试替换）。

## WP5.1 数据模型 + DbContext
- 项目：src/Jtt1179.Host 新建 Data/IssuerDbContext.cs、Data/Entities.cs、Data/KeysOptions.cs。
- 实体（表名小写蛇形）：
  - users：Id (Guid, PK), AccountNo16 (string 16, unique), UserAccountNo10 (byte[10]), AccountType (byte), Phone (string?, unique), PasswordHash (string), Status (int enum AccountStatus，复用 Jtt1179.Issuer.AccountStatus), RiskLevel (int), IdentityVerifiedAt (DateTimeOffset?), ConsecutiveIssues (int), WindowStartedAt (DateTimeOffset?), CreatedAt (DateTimeOffset)。
  - user_keys：Id (Guid PK), UserId (FK), PublicKey33 (byte[33]), ProtectedPrivateKey (string), CreatedAt, RevokedAt (DateTimeOffset?)；"当前密钥" = 最新且未撤销。
  - issued_codes（审计）：Id (long PK), UserId, Mode (string "online"/"offline"), CreatedAtUtc (long，码内第 16 字段), ValidSeconds (int), IssuedAt (DateTimeOffset), CodeHash (byte[32]，SHA-256)。不存码值。
  - login_sessions：Id (Guid PK = JWT jti), UserId, DeviceId (string 64), IssuedAt, ExpiresAt, RevokedAt (DateTimeOffset?)。
  - issuer_profile：单行：Id (int PK = 1), IssuerCode4 (byte[4]), PlatformNo4 (byte[4]), Certificate (byte[117]), ProtectedIssuerPrivateKey (string), Sm2UserId (string?), UpdatedAt。
  - institution_whitelist：IssuerCode4 (byte[4]) + PlatformNo4 (byte[4]) 复合主键。
  - ca_keys：CenterCaPublicKeyIndex (byte PK), PublicKey (byte[])。
- 配置：byte[] 列固定长度（HasMaxLength / IsFixedLength）；SQLite 与 Postgres 都能建表；DateTimeOffset 统一 UTC。
- 密码哈希：PasswordHasher 静态类（格式 "pbkdf2-sha256$100000$saltB64$hashB64"，RandomNumberGenerator.GetBytes(16) 盐，PBKDF2 10 万次，32 字节；Verify 用 CryptographicOperations.FixedTimeEquals）。
- 验收（tests/Jtt1179.Host.IntegrationTests 或新建 tests/Jtt1179.Host.Tests，用 SQLite 内存连接保持打开）：
  1) EnsureCreated 后可增删查每个实体（1 个用例遍历）；
  2) 固定长度列：AccountNo16 长度 17 抛异常；PasswordHash 往返；错误口令 false。
  3) 在 Host 项目执行 dotnet ef migrations add Initial（需要：Host csproj 加 Microsoft.EntityFrameworkCore.Design（PackageVersion 从 NuGet 查最新 11.0.x）+ 本地工具清单 dotnet tool install --local dotnet-ef）；失败（网络等）则记录 REVIEW 并继续，不要卡住。迁移文件提交。

## WP5.2 认证与会话（9.5 b、9.6 a/b)）
- 端点（JSON，驼峰）：
  - POST /api/v1/auth/login {phone, password, deviceId} → 200 {token, expiresAt, userId, accountNo16}；错误 401 {error:"invalid-credentials"}；Status≠Active → 403 {error:"account-frozen"|"account-closed"}。登录成功：撤销该用户所有未撤销会话（9.5 b 单终端），创建新 LoginSession（Id = jti），签发 JWT（claims：sub=userId、jti、device、role 若 admin）。
  - POST /api/v1/auth/logout（需认证）→ 204；撤销当前 jti。
  - POST /api/v1/auth/otp（需认证）→ 生成 6 位 OTP = HMAC-SHA256(服务端密钥=Jwt:SigningKey, userId|jti|counter) 取十进制后 6 位；存内存 OtpStore（Dictionary(userId → (code, expiresAt))，5 分钟），返回 200 {expiresIn:300}；测试模式可配置 "Otp:ExposeInResponse": true 时附带 {code}（仅测试）。
  - POST /api/v1/auth/reverify（需认证）{method:"password"|"otp", value} → 成功 204 并把 IdentityVerifiedAt=now、ConsecutiveIssues=0；失败 401 {error:"reverify-failed"}。
  - 认证中间件：每个已认证请求检查 jti 对应会话存在且未撤销且未过期，否则 401（用 scoped SessionValidator + 一个中间件 AfterUseAuthentication）。
- 验收（集成测试，WebApplicationFactory<Program>，包 Microsoft.AspNetCore.Mvc.Testing 11.0.x 从 NuGet 查）：
  1) 登录成功；第二设备登录后用第一设备 token 调 GET /api/v1/me → 401（9.5 b）；
  2) logout 后 token 401；
  3) password reverify 成功/失败；otp reverify 成功（ExposeInResponse 取码）与过期（FakeTimeProvider 推进 6 分钟）；
  4) 错误口令 401；冻结用户 403。

## WP5.3 发码 API（9.5 a/c/e）
- 端点（需认证）：
  - POST /api/v1/qrcode/apply {mode:"online"|"offline"} → 流程：取用户与当前密钥（无则 UserKeyService.Allocate 并存 user_keys）；IssuancePolicy.Evaluate（state 由 users 行映射：Status、RiskLevel、ConsecutiveIssues、WindowStartedAt 超过 IssueWindowSeconds 则计数清零、IdentityVerifiedRecently = IdentityVerifiedAt 在 30 分钟内）。
    - decision.Allowed=false 且 RequiresIdentityVerification → 429 {error:"identity-verification-required"}；
    - Allowed=false 其他 → 403 {error: reason}；
    - online：QrCodeIssuer.IssueOnline（IssueOptions：Now=clock，ValidSeconds 配置，AuthorizationExpiryUtc = Now + AuthorizationLifetimeMinutes）→ 200 {mode:"online", qrBase64, createdAtUtc, expiresAt}；
    - offline：IssueOffline（request.UserPublicKey33 = 用户当前公钥）→ 200 {mode:"offline", payload:{version, issuerSignedBytesBase64, issuerSignatureBase64}, validSeconds, authorizationExpiryUtc}；
    - 成功后：ConsecutiveIssues+1（WindowStartedAt 为空则设为 now），写 issued_codes 审计（CodeHash）。
  - POST /api/v1/qrcode/refresh → 等同 apply(online)，但同一会话距上次成功发码不足 RefreshMinIntervalSeconds → 429 {error:"refresh-too-fast", retryAfterSeconds}（9.5 e 每分钟自动更新；节流状态存内存 Dictionary<jti, lastOkAt>）。
  - POST /api/v1/qrcode/key → 200 {publicKeyBase64, privateKeyBase64}（脱机密钥下发，Q9 临时方案：TLS 下明文返回；记入 OPEN-QUESTIONS 新条目提醒生产必须走安全通道/客户端安全存储）。
  - GET /api/v1/me → 200 {userId, accountNo16, status, identityVerifiedAt, consecutiveIssues}。
- 验收（集成测试，Verifier 用 DI 里配置的 QrCodeVerifier：测试先通过 services 直接写 issuer_profile、ca_keys、institution_whitelist 并 Add 到 CertificateAuthorityRegistry 单例）：
  1) 登录 → apply online → base64 解码后 VerifyAsync（FakeTimeProvider = createdAt+30s）→ Ok；
  2) apply offline → 用 OfflineCompleter.Complete（私钥来自 /qrcode/key）→ VerifyAsync Ok；
  3) 连续 apply 超过 MaxConsecutiveIssues（测试里配 3）→ 429 identity-verification-required；reverify 后 apply → 200；
  4) refresh 两次间隔 < 55s → 429 refresh-too-fast，推进 56s 后 → 200；
  5) 冻结用户 → 403 account-frozen；
  6) 未登录 → 401；审计表行数 = 成功发码次数。

## WP5.6 端到端
- 一个完整用例：seed admin → （admin API 在 M5b，这里直接写库）安装证书/中心公钥/白名单 → 登录 → key → apply(offline) → Complete → VerifyAsync Ok → 再次 VerifyAsync = Replay（InMemoryReplayStore 单例）→ apply online → 验 Ok → 第二设备登录 → 旧 token 401。

## WP5.7 收尾
- docs/REVIEW.md 追加"M5a 小结"（端点表、配置项、迁移状态、测试数）；OPEN-QUESTIONS 追加（Q9 临时方案的提醒等）；最终报告：改动文件、build/test 摘要、端点清单、偏离项。

## 约束
- 允许修改：src/Jtt1179.Host/**（含 csproj 加包：Microsoft.EntityFrameworkCore.Design、Microsoft.AspNetCore.Mvc.Testing 放测试项目）、tests/Jtt1179.Host.IntegrationTests/** 或 tests/Jtt1179.Host.Tests/**、Directory.Packages.props（仅新增版本）、docs/REVIEW.md、docs/OPEN-QUESTIONS.md。
- 允许命令：dotnet（含 tool install --local、ef migrations）、git add/commit（不 push）、curl（仅 api.nuget.org）。
- 不改 Core/Crypto/Issuer/Verifier 源码；不写任何真实密钥/口令到仓库（appsettings 只有占位符，测试密钥在测试里生成）。
