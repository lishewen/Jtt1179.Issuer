# Jtt1179.Issuer 运维手册

日期：2027-01-01（Asia/Shanghai）。对应任务链 M6b WP6.6b。端点/错误串/命令均与 src/ 核对（docs/REVIEW.md M6b 小结）。

## 1. 主密钥轮换

主密钥保护 user_keys.ProtectedPrivateKey 与 issuer_profile.ProtectedIssuerPrivateKey（SM4-GCM，src/Jtt1179.Crypto/KeyProtector.cs）。轮换 = 旧主密钥解出全部明文私钥、新主密钥重加密回写，事务内完成（src/Jtt1179.Host/Data/KeyRotationService.cs；任一条解密失败即回滚，库中密文不变，见 tests RotationTests）。

**在线轮换未实现**（无管理 API/不停机路径），按以下停机步骤执行：

1. **生成新主密钥**：`openssl rand -base64 16`（妥善保管，勿落日志/仓库）。
2. **备份库**（回滚依据，见 §2）。
3. **停服务**：停止 Jtt1179.Host 进程（避免轮换期间新密文用旧密钥写入）。
4. **执行轮换**：

   ~~~bash
   # SQLite（--connection 为库文件路径）
   dotnet run --project src/Jtt1179.Tools -- keys rotate \
     --provider Sqlite --connection /var/lib/jtt1179/jtt1179-issuer.db \
     --old-master '<旧 base64 或 env:OLD_VAR>' --new-master '<新 base64 或 env:NEW_VAR>'
   # PostgreSQL
   dotnet run --project src/Jtt1179.Tools -- keys rotate \
     --provider Postgres --connection '<连接串>' \
     --old-master env:JTT1179_OLD --new-master env:JTT1179_NEW
   ~~~

   成功输出一个 JSON 对象，例如 {"rotated": 3, "provider": "Sqlite", "connection": "/var/lib/jtt1179/jtt1179-issuer.db"}（rotated = 改写行数）；参数非法（非 base64、解码后非 16 字节、未知 provider、env:VAR 未设置）stderr 一行 + 退出码 1。注意 --connection 会原样回显在输出 JSON 中。
5. **更新环境变量**：JTT1179_MASTER_KEY（或 Keys:MasterKeyFile 文件内容）改为新密钥。**注入方式硬性要求（渗透 H-1 整改）**：systemd 用 EnvironmentFile=<0600 文件> 或 LoadCredential=，unit 文件 0600；禁止 --setenv / Environment= 明文注入（transient unit/进程 environ 本机可读 = 全部密钥泄露）。
6. **起服务**。
7. **抽查 Unprotect**：登录一个存量用户 → POST /api/v1/qrcode/apply（mode online）成功即代表 user_keys 密文可解；GET /api/v1/admin/status → POST /api/v1/admin/certificate-request 成功即代表机构私钥密文可解。

**回滚**：轮换失败或新密钥丢失时，停服务 → 恢复 §2 的备份库 → 环境变量改回旧主密钥 → 起服务。库文件与主密钥必须成对恢复（新库 + 旧密钥或旧库 + 新密钥都解不开）。

## 2. 备份

- **SQLite**：停服务或用在线快照方式复制库文件（jtt1179-issuer.db；建议 sqlite3 .backup 或文件系统快照，避免拷到写一半的文件）。
- **Postgres**：常规 pg_dump/pg_basebackup。
- 备份内容是**密文**：user_keys/issuer_profile 私钥列均为 SM4-GCM 密文，无主密钥不可解（密钥与数据分离，满足 11.2）。
- **主密钥单独保管**（密钥管理服务/离线介质），**不随库备份**、不进仓库；备份丢失主密钥等于数据永久不可恢复。
- 建议备份策略：库（加密存储）每日 + 主密钥独立多副本；每次轮换前强制全量备份。

## 3. 日志与审计

- 日志级别：appsettings.json Logging 节（Default=Information，Microsoft.AspNetCore=Warning）；生产可调高 Microsoft.AspNetCore 以降噪。宿主不输出请求体；口令/私钥/码值/主密钥/token 不进日志。
- 审计表 issued_codes：只存 **CodeHash = SHA-256（联机 = 完整码值；脱机 = 载体 IssuerSignedBytes）** + userId/mode/createdAtUtc/validSeconds/issuedAt 元数据，**不存码值本身**（9.4/11.1 a)）。
- 日志卫生检查脚本（在仓库根运行，临时文件固定 /tmp 跑完即删）：

  ~~~bash
  bash scripts/log-hygiene-check.sh
  # 源码级：grep Host/Tools 全部日志调用行命中 PrivateKey|qrBase64|qrHex|Password|MasterKey|SigningKey|token → 0
  # 运行级（log-hygiene-flow.py 被其调用）：起临时库 + 完整 login→建档→证书→发码流程，对宿主日志 grep 本次真实敏感值 7 类 → 0
  # 通过输出 "log-hygiene OK (0 hits)" 退出码 0；违规输出 "violations: N" 退出码 1
  ~~~

  接入集中日志/改动日志代码后建议复跑。

## 4. 证书与授权到期、更新

- **机构证书**：有效期 MMYY，当月最后一天失效（IssuerCertificate.GetExpiryEnd）。当前值看 GET /api/v1/admin/status 的 certificateExpiryEnd（yyyy-MM-dd，不可解析时为 null）。到期后新装证书会 400 certificate-expired，验码端报 CertificateExpired。
- **更新流程**：到期前 POST /api/v1/admin/certificate-request 重新生成请求 → 证书管理中心重签 → PUT /api/v1/admin/certificate 安装（同时覆盖 ca_keys 对应索引公钥与内存注册表）。无需重启。
- **联机授权**：每张码自带 authorizationExpiryUtc = 签发时刻 + Issuer:AuthorizationLifetimeMinutes（默认 1440 分钟）；客户端每次 apply/refresh 都获得新授权，无需单独续期。改 Issuer:* 配置需重启进程（IOptions 快照，无热更新；9.5 a) "动态调整"以配置变更生效，运行时热调属后续管理接口扩展）。

## 5. 常见错误码与处置

| HTTP | error | 场景 | 处置 |
|---|---|---|---|
| 401 | session-invalid | 会话被另一设备登录顶下线（9.5 b)）/logout/过期；或 OTP/复核端点 claim 缺失 | 客户端重新登录；运维侧确认是否用户换设备 |
| 401 | invalid-credentials | 登录口令错或手机号不存在（两者错误码/耗时一致，M6c M-1） | 用户侧重试；同号连续失败 5 次锁 15 分钟（见 429 login-locked） |
| 401 | reverify-failed | 身份复核口令错或 OTP 错/过期/尝试耗尽（5 分钟有效、一次性、5 次错误即作废，M6c H-4） | 重新 POST /auth/otp 取新码后重试 |
| 429 | identity-verification-required | 窗口内连续生码达 Issuer:MaxConsecutiveIssues（M6c：30 分钟豁免已停用，恢复仅由 OTP 复核重置计数） | 引导用户 /auth/reverify（otp 方式）后重试，计数自动清零 |
| 429 | refresh-too-fast（含 retryAfterSeconds） | /qrcode/refresh 距该用户上次成功发码 < Issuer:RefreshMinIntervalSeconds（默认 55s；M6c M-2：按 userId 计，重登录不重置） | 按 retryAfterSeconds 等待后重试 |
| 429 | login-locked（含 retryAfterSeconds） | 同手机号登录连续失败 5 次锁 15 分钟（M6c M-1）；锁定期内正确口令同样拒绝 | 按 retryAfterSeconds 等待；突增提示口令爆破，建议告警 |
| 429 | reverify-locked（含 retryAfterSeconds） | 身份复核连续失败 5 次锁 15 分钟（M6c H-3/H-4） | 按 retryAfterSeconds 等待后重新请求 OTP；突增提示OTP/口令爆破 |
| 403 | reverify-required | /qrcode/key 下发时无最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内身份复核（M6c H-2 缓解） | 引导用户先 OTP 复核再取 key |
| 409 | key-already-delivered | /qrcode/key 对已交付过的密钥重复调用（user_keys.DeliveredAt 一次性交付，M6c H-2 缓解） | 客户端应自行持久化首次交付的私钥；确需重置走密钥轮换流程 |
| 403 | account-frozen / account-closed | 登录或生码时账户状态 | 走业务流程解冻/告知 |
| 403 | risk-level | 用户 RiskLevel > Issuer:MaxRiskLevel | 业务侧调低风控等级或调高上限 |
| 400 | invalid-request | 参数缺失/长度或格式不符 | 客户端修正请求 |
| 400 | certificate-invalid | PUT /admin/certificate：中心验签失败 | 核对 centerCaPublicKeyHex 与证书来源 |
| 400 | issuer-mismatch | 证书发卡机构标识与档案 issuerCode4 不一致 | 证书与建档机构代码需一致 |
| 400 | certificate-expired | 证书失效日期已过或无法按 MMYY 解析 | 申请未过期证书重装 |
| 409 | already-exists | POST /admin/issuer-profile 已有档案 | 单行档案（Id=1），无需重建 |
| 409 | no-profile | 无机构档案时调生码/certificate-request/certificate（M6c M-3：生码路径不再 500） | 先建 issuer-profile |
| 409 | no-certificate | 机构档案存在但证书未安装时生码（M6c M-3） | 安装证书后恢复 |
| 500 | —（空响应体） | 未处理异常（全局异常中间件兜底，M6c L-2；日志含 traceId） | 按 traceId 查 journal 定位；响应不落堆栈，Release 构建无 PDB（不泄露源码路径），响应无 Server 头 |

## 6. 监控建议

- **时延基线**（REVIEW M6a WP6.2，Apple M4 / .NET 11.0.1 本机实测）：发码 API 端到端 p95 = 4.819ms（阈值 50ms）；微基准 IssueOnline Mean 2.218ms、VerifyOk Mean 3.227ms。线上可用反向代理访问日志统计 /api/v1/qrcode/* p95，显著劣化时复跑基准对比。
- **失败率**：按 §5 错误码分桶统计（429/403 突增提示风控或攻击，401 session-invalid 突增提示多设备并存）。
- **审计增长**：issued_codes 行数/时间窗 ≈ 发码量（每成功发码恰 1 行，测试 IssueTests.Unauthenticated_401_And_AuditRowsCountSuccesses）。
- **证书到期**：GET /api/v1/admin/status 的 certificateExpiryEnd 纳入到期提醒（提前重签，见 §4）。
- **存活探测**：GET / 返回文本 "Jtt1179.Host"（非健康检查端点，仅连通性可用）。
- **基准复跑**（仓库根运行，vectors/ 从 CWD 读取）：

  ~~~bash
  # 微基准（BenchmarkDotNet；入口固定 3 预热 5 迭代 + InProcessEmit 工具链，其余 BDN 参数如 --filter/--job 透传 BenchmarkSwitcher）
  dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --filter '*'
  # 端到端时延：p50/p95/p99/max，p95 ≥ 50ms 退出码 1（可作 CI 门禁）
  dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --latency
  ~~~
