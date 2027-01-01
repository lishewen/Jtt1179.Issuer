# 任务链 M6b：文档（部署、运维、客户端接入、受理端接入）

执行者：GLM-5.3-Flash。仓库根 /Volumes/SSD/Source/Jtt1179.Issuer（git main；不要 push）。

先读：docs/PLAN.md §5 WP6.6 行、§7；docs/REVIEW.md 的 M5a/M5b/M6a 小节；docs/OPEN-QUESTIONS.md（Q1–Q20 现状，尤其 Q17 明文下发私钥）；docs/SECURITY-COMPLIANCE.md（引用其中 9.3/9.5 部分满足项的缺口，文档里要呼应）；src/Jtt1179.Host/Program.cs、appsettings.json、Data/KeysOptions.cs、Data/MasterKeyResolver.cs、Admin/AdminEndpoints.cs、Auth/AuthEndpoints.cs、QrCode/IssueEndpoints.cs、Jtt1179.Tools/CommandRunner.cs（命令与参数）、Jtt1179.Verifier/QrCodeVerifier.cs（结果码与 Detail 短码）、Jtt1179.Issuer/OfflineCompleter.cs。

顺序：WP6.6a 部署 → WP6.6b 运维 → WP6.6c 客户端接入 → WP6.6d 受理端接入 → WP6.6e 文档自检。每个 WP 结束：git commit（M6b WP6.6x: 摘要），最后 dotnet build 0/0、dotnet test 全绿（文档改动不应影响测试）。

要求：所有端点路径、HTTP 方法、请求/响应字段、错误 error 字符串、配置键、CLI 命令与参数、结果码与 Detail 短码必须与代码一致——每个文档写完后用 grep 在 src/ 里核对一遍引用的标识符真实存在；文档内示例 JSON 要合法（用 python3 -c json.loads 校验）。不得编造不存在的功能（例如不得写有内置 TLS、不得写有管理 UI）。

## WP6.6a docs/DEPLOYMENT.md 部署
- 前置条件：.NET 11 运行时；SQLite（开发/单机）或 PostgreSQL（生产，Npgsql）；反向代理终止 TLS 的要求（9.3 a/b：本服务不自带 TLS，必须在代理层配 HTTPS；qrBase64 不得在公网明文传输）。
- 配置全表：Database(Provider/ConnectionString)、Jwt(SigningKey/Issuer/Audience/LifetimeMinutes)、Issuer(Sm2UserId/ValidSeconds/AuthorizationLifetimeMinutes/MaxConsecutiveIssues/IssueWindowSeconds/MaxRiskLevel/RefreshMinIntervalSeconds/SingleTransactionLimit)、Keys(MasterKey/MasterKeyFile 与 env JTT1179_MASTER_KEY 优先级)、Seed(AdminPhone/AdminPassword)、Otp(ExposeInResponse 仅测试)。每个键写：用途、是否必填、示例占位值（不得放真实密钥）、默认值。
- 数据库初始化：dotnet ef database update（迁移已含 Initial）或 EnsureCreated 的适用范围；Postgres 的注意事项（如未实测要写明未实测）。
- 首次上线流程（按顺序）：配主密钥 → 起服务 → Seed 管理员 → 登录 → admin issuer-profile → certificate-request → 中心签发（线下）→ PUT certificate → PUT whitelist → PUT ca-keys → 普通用户申请建户（说明：本仓库无用户注册 API，用户由 Seed 或直接写库/后续扩展，如实写）。
- 与 CLI 的对应命令（jtt1179 ca init / cert request / cert issue 用于测试环境）。
- 已知限制与准备（引用 SECURITY-COMPLIANCE 的 9.3 缺口：无内置 TLS；Q17 明文下发私钥；单实例内存防重放/节流）。

## WP6.6b docs/OPERATIONS.md 运维
- 主密钥轮换步骤：生成新主密钥 → 停服务（或说明在线轮换未实现）→ jtt1179 keys rotate --provider --connection --old-master --new-master → 更新环境变量 → 起服务 → 抽查 Unprotect。回滚说明（备份库）。
- 备份：SQLite 文件/Postgres 备份；备份里含密文（无主密钥不可解）；主密钥单独保管不随库备份。
- 日志与审计：appsettings 日志级别；审计表 issued_codes 只存 SHA-256 与元数据、不存码值；日志卫生脚本 scripts/log-hygiene-check.sh 的用途与运行。
- 证书/授权到期与更新：证书 MMYY 末月失效、AuthorizationLifetimeMinutes 默认 1440；到期前重跑 certificate-request → 中心重签 → PUT certificate 的流程。
- 常见错误码与处置：401 session-invalid（被另一设备顶下线 9.5 b）、429 identity-verification-required、429 refresh-too-fast、403 account-frozen/closed、400 certificate-invalid/issuer-mismatch/certificate-expired、409 already-exists/no-profile。
- 监控建议：p95 指标（发码 p95 4.8ms 基线，见 REVIEW M6a）、失败率、审计行增长；性能基准复跑命令（dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --job short / --latency）。

## WP6.6c docs/CLIENT-INTEGRATION.md 客户端接入
- 联机流程：POST /api/v1/auth/login → token；POST /api/v1/qrcode/apply {mode:online} → qrBase64/createdAtUtc/expiresAt；POST /api/v1/qrcode/refresh 节流 55s（9.5 e 每分钟更新）；429 处理；POST /api/v1/auth/otp + reverify(otp/password)；结果码表；时区与时钟同步（码内 Unix 秒，验码端允许 clockSkew）。
- 脱机流程：POST /api/v1/qrcode/key（提醒 Q17：生产必须 TLS + 端侧安全存储）→ 存私钥 → POST /api/v1/qrcode/apply {mode:offline} → payload{version, issuerSignedBytesBase64, issuerSignatureBase64} + validSeconds + authorizationExpiryUtc → 端侧用 OfflineCompleter.Complete(payload, userPrivateKey32, createdAtUtc)（C# 示例）→ 显示二维码（二维码按 332–364B 原始字节编码；不压缩、不截断）。
- 提示：客户端代码不在此仓库（PLAN §1.3），本文档给接口契约与调用示例。
- JSON 示例全部合法。

## WP6.6d docs/ACCEPTOR-INTEGRATION.md 受理端接入
- 验码流程 6.3.2 步骤对照（a)–d) 与 QrCodeVerifier.VerifyAsync 的顺序）；C# 用法示例：构造 CertificateAuthorityRegistry + IInteroperableInstitutionSet + IReplayStore（并说明生产需持久化/多实例共享存储，当前仅 InMemoryReplayStore——引用 SECURITY-COMPLIANCE 缺口）+ TimeProvider + clockSkew + sm2UserId；调用 VerifyAsync；结果码表（12 个）与 Detail 短码、处理建议（例如 Replay 拒绝、NotYetValid 提示校时、CertificateInvalid 联系中心）。
- 白名单/中心公钥装载来源（全量下发、变更后重新装载；演示代码用 InMemoryInteroperableInstitutions.Add / registry.Add）。
- 时钟偏差：clockSkew 默认 0，说明建议值与影响（QrExpired/NotYetValid/AuthorizationExpired/CertificateExpired 判定）。
- 离线验码（脱机码在受理端同样只需证书+中心公钥，无需联网）。

## WP6.6e 文档自检
- 写一个一次性 python3 检查（不入库，/tmp）：对四份文档里出现的所有 /api/v1/... 路径与错误字符串，grep src/Jtt1179.Host 确认存在；结果打印缺失项（应为 0）。把自检结论写一行到 REVIEW.md 的 M6b 小结。
- REVIEW.md 追加 M6b 小结（四份文档清单与行数、自检结果、任何如实写明的未实现/未实测项）；最终报告：文件清单、行数、自检结果、偏离项。

## 约束
- 允许修改：docs/DEPLOYMENT.md、docs/OPERATIONS.md、docs/CLIENT-INTEGRATION.md、docs/ACCEPTOR-INTEGRATION.md（新建）、docs/REVIEW.md。
- 允许命令：dotnet、git add/commit（不 push）、python3、grep。
- 不改 src/ 与 tests/；不写真实密钥/口令。
