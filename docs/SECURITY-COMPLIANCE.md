# 安全条款对照表（JT/T 1179—2018）

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M6a WP6.4）。

依据：spec/JTT1179-2018.txt 原文——9.3（L906–L912）、9.4（L913–L918）、9.5（L919–L927）、9.6（L928–L932）、第 11 章（L999–L1074）。所有落地路径均经 grep 核实存在（2027-01-01）。

**范围**：本仓库实现发码平台（M5 宿主 + M4 发码核心）与受理端验码库（M3 测试神谕）。客户端 App 与受理终端硬件/固件不在范围（PLAN §1.3"明确不做"）；第 11 章为客户端软件要求，逐条给出平台侧对应支撑或标不适用。

**编号说明**：任务简报写 9.5(a–e)、9.6(a–d)；原文实际 9.5 为 a)–f) 六项、9.6 为 a)–b) 两项。按简报"按 spec 原文子条编号"执行，全条列出。

**结论三档**：满足 / 部分满足（写明缺什么）/ 不适用（超范围或外部措施，写明理由）。

## 统计

| 章节 | 条数 | 满足 | 部分满足 | 不适用 |
|---|---|---|---|---|
| 9.3 通信安全 | 4 | 0 | 4 | 0 |
| 9.4 信息安全 | 4 | 4 | 0 | 0 |
| 9.5 支付安全 | 6 | 4 | 1 | 1 |
| 9.6 用户安全 | 2 | 2 | 0 | 0 |
| 11.x 客户端软件要求 | 23 | 1 | 11 | 11 |
| **合计** | **39** | **11** | **16** | **12** |

## 9.3 通信安全

| 条款摘要 | 结论 | 满足方式 | 备注 |
|---|---|---|---|
| a) 各系统间建立安全通信信道，交易数据数字签名或加密传输，防监听篡改 | 部分满足 | 外部措施：生产部署经 TLS 终结（反向代理/网关，部署文档按计划 WP6.6 产出）；应用层：JWT HS256 签名认证（src/Jtt1179.Host/Program.cs:68–84，ValidAlgorithms 仅 HS256） | 缺：平台↔中心/机构间信道部署落地；应用级报文签名未实现 |
| b) 公网环境下二维码信息不以明文传输 | 部分满足 | 外部措施：HTTPS 承载 qrBase64；运行级日志卫生 scripts/log-hygiene-flow.py 对宿主日志 grep 码值 base64/hex 0 命中 | 码值依赖 TLS 加密传输；无 TLS 终结的部署属配置错误 |
| c) 传输数据鉴别机制，确保系统间传输数据完整性 | 部分满足 | TLS MAC 完整性；JWT 签名（Program.cs:83–84）；码值自带两级 SM2 签名，受理端强制验签（src/Jtt1179.Verifier/QrCodeVerifier.cs） | 缺：平台↔客户端 API 请求级签名 |
| d) 对传输数据进行加密 | 部分满足 | 外部措施：TLS；平台侧敏感数据（私钥）一律 SM4-GCM 密文存储（见 9.4 d） | 同 b) 依赖部署 TLS |

## 9.4 信息安全

| 条款摘要 | 结论 | 满足方式 | 备注 |
|---|---|---|---|
| a) 开通过程中账户及个人信息不应泄露 | 满足 | scripts/log-hygiene-check.sh（源码级：Host/Tools 日志调用行涉私钥/码值/口令/主密钥/token 关键词 0 命中）+ scripts/log-hygiene-flow.py（运行级：登录→建档→发码全流程日志 grep 口令明文/token/主密钥/中心私钥/码值共 7 个真实值 0 命中）；口令 PBKDF2+盐（src/Jtt1179.Host/PasswordHasher.cs:22） | 客户端侧不在范围 |
| b) 二维码数据应防止重放 | 满足 | src/Jtt1179.Verifier/InMemoryReplayStore.cs:24 TryBeginAsync（键 = SHA-256 码值，窗口 = expiresAt+skew）；src/Jtt1179.Verifier/QrCodeVerifier.cs:91–93 → Replay；宿主注册 InMemoryReplayStore（src/Jtt1179.Host/Program.cs:102、110）；tests/Jtt1179.Verifier.Tests：InMemoryReplayStoreTests 4 用例、QrCodeVerifierTests.Replay_SecondVerifyOfSameCode_ReturnsReplay；E2eTests.Seed_Admin_Login_IssueOffline_Verify_Replay_IssueOnline_DeviceKick | 多实例部署需共享存储，接口 IReplayStore 已抽象 |
| c) 验证二维码完整性、真实性和有效性，未通过不使用 | 满足 | src/Jtt1179.Verifier/QrCodeVerifier.cs 编排：版本→证书链→机构签名→用户签名→白名单→证书/授权/码有效期→防重放，12 种结果码；QrCodeVerifierTests.Matrix_AllCases_MatchExpected（vectors/m3-verify-matrix.json 14 用例）+ 字段篡改 Theory 18 行（tests/Jtt1179.Issuer.Tests） | 非 Ok 结果码一律拒绝；openssl 交叉验签 11/11（REVIEW WP6.3） |
| d) 关键、敏感数据安全保护，防泄露篡改 | 满足 | src/Jtt1179.Crypto/KeyProtector.cs:26 SM4-GCM 密文（用户私钥/机构私钥/证书列）；主密钥三来源 fail-closed（src/Jtt1179.Host/Data/MasterKeyResolver.cs:23–31，env > 密钥文件（组/其他可写告警）> 配置，全空拒启）；轮换 src/Jtt1179.Host/Data/KeyRotationService.cs + 事务回滚（tests/Jtt1179.Host.IntegrationTests/RotationTests 2 用例） | appsettings.json 全占位符，真实密钥不入仓 |

## 9.5 支付安全

| 条款摘要 | 结论 | 满足方式 | 备注 |
|---|---|---|---|
| a) 联机授权分钟级时效，时效可动态调整 | 满足 | Issuer:ValidSeconds=60 / AuthorizationLifetimeMinutes=1440 可配（src/Jtt1179.Host/appsettings.json；src/Jtt1179.Host/QrCode/IssueEndpoints.cs:224–225）；进码第 11/12 字段；验码按秒级时间戳判定（QrCodeVerifier AuthorizationExpired/QrExpired） | "动态调整"=改配置生效；运行时热调需管理接口，如需再加 |
| b) 每用户仅单智能终端登录，新终端登录旧终端自动下线 | 满足 | src/Jtt1179.Host/Auth/AuthEndpoints.cs:58 登录撤销该用户全部未撤销会话；src/Jtt1179.Host/Auth/SessionValidator.cs:15 每请求校验 jti（存在/未撤销/未过期）→ 旧 token 即时 401；tests：AuthTests.Login_TwoDevices_OldTokenGets401、Logout_RevokesCurrentToken、E2eTests（DeviceKick） | — |
| c) 按用户信用限制连续生码次数，超限需验证身份 | 满足 | src/Jtt1179.Issuer/IssuancePolicy.cs:51（超 MaxConsecutiveIssues → RequiresIdentityVerification）；src/Jtt1179.Host/QrCode/IssueEndpoints.cs → 429 identity-verification-required；恢复仅由 OTP 身份复核重置连续计数（AuthEndpoints.ReverifyAsync，M6c H-3：口令复核不清零、30 分钟豁免停用）；tests：IssueTests.ConsecutiveLimit_RequiresIdentityVerification_ThenReverifyAllows、PentestRegressionTests.PasswordReverify_DoesNotReset_ConsecutiveLimitStillBlocks、OtpReverify_ResetsConsecutiveLimit_AllowsIssue | 限次 Issuer:MaxConsecutiveIssues=10 可配，由发码平台控制，符合原文；"验证身份合法性"= OTP 动态码强因子（M6c） |
| d) 更换设备登录验证用户身份合法性 | 满足 | 登录本身即身份验证：口令 PBKDF2 校验（src/Jtt1179.Host/Auth/AuthEndpoints.cs:41 PasswordHasher.Verify）；新设备登录成功即撤销旧设备会话（AuthEndpoints.cs:58，9.5 b）；device claim 记录设备（src/Jtt1179.Host/Auth/JwtTokenIssuer.cs:37） | 原文未定义"更换设备"判定粒度；实现语义 = 任何新登录都需口令验证 + 单终端约束，覆盖"换设备必须验证身份" |
| e) 二维码每分钟自动更新 | 部分满足 | 平台侧：ValidSeconds=60（码 60s 失效）+ POST /qrcode/refresh 节流（src/Jtt1179.Host/Auth/RefreshThrottle.cs:5、IssueEndpoints.cs:131–137 refresh-too-fast + retryAfterSeconds，Issuer:RefreshMinIntervalSeconds=55）；tests：IssueTests.Refresh_Throttled_UntilIntervalPassed | 缺：客户端"自动"每分钟拉取逻辑（客户端不在本仓库范围）；接口契约已就绪 |
| f) 保证设备及系统安全 | 不适用 | 客户端智能终端/受理终端设备安全超出发码平台范围（PLAN §1.3 明确不做）；服务器加固属部署运维措施 | — |

## 9.6 用户安全

| 条款摘要 | 结论 | 满足方式 | 备注 |
|---|---|---|---|
| a) 用户提供验证信息（客户端密码或口令） | 满足 | 登录口令验证（src/Jtt1179.Host/Auth/AuthEndpoints.cs:41）；身份复核 /auth/reverify 支持 password 方式（AuthEndpoints.cs:135）；tests：AuthTests.Reverify_Password_Success_And_Failure、Login_Failure_Matrix | — |
| b) 用户提供所持设备的验证信息（动态验证码、令牌） | 满足 | src/Jtt1179.Host/Auth/OtpStore.cs：6 位码 CSPRNG 随机生成（M6c H-4：不再由 HMAC(SigningKey) 派生）、5 分钟有效、一次性消费、累计错误 5 次作废、每次请求覆盖旧码；POST /auth/otp + /auth/reverify（otp 方式）+ ReverifyThrottle 连续失败 5 次锁 15 分钟；tests：AuthTests.Reverify_Otp_Success_Then_Expired、PentestRegressionTests.Otp_FiveWrongAttempts_Invalidates_EvenCorrectCodeRejected | — |

## 11 智能终端客户端软件要求

客户端 App 不在本仓库范围（PLAN §1.3：只定义接口契约）；逐条给出平台侧对应支撑或不适用。

| 条款摘要 | 结论 | 满足方式 | 备注 |
|---|---|---|---|
| 11.1 a) 用户注册唯一身份标识，操作可追溯 | 部分满足 | 平台侧：users.Phone/AccountNo16 唯一索引（src/Jtt1179.Host/Data/IssuerDbContext.cs:36–37）；发码审计 IssuedCode.CodeHash = SHA-256(码值)（src/Jtt1179.Host/QrCode/IssueEndpoints.cs:266–273）；tests：IssueTests.Unauthenticated_401_And_AuditRowsCountSuccesses（审计行数=成功发码数） | 客户端注册标识机制不在范围 |
| 11.1 b) 限制初始密码，复杂度校验 | 部分满足 | 平台侧：口令仅 PBKDF2 存储，seed 口令走配置/环境变量（appsettings.json 占位符） | 缺：口令复杂度校验规则（属客户端/开户策略，服务端未做） |
| 11.1 c) 登录会话、空闲超时自动终止 | 部分满足 | JWT LifetimeMinutes 可配（src/Jtt1179.Host/Auth/JwtTokenIssuer.cs:9、31）+ login_sessions 过期校验（SessionValidator.cs:15 ExpiresAt）+ /auth/logout 撤销（AuthTests.Logout_RevokesCurrentToken） | 缺：滑动过期（空闲续期），以固定有效期实现 |
| 11.1 d) 应用与后台合法性检查、双向认证 | 部分满足 | 服务端验证客户端 JWT（Program.cs:68–84）；服务器身份由 TLS 证书校验保证（部署措施） | 缺：应用级双向报文签名 |
| 11.1 e) 密钥证书失效后联网在线更新用户安全密钥 | 部分满足 | 平台侧：证书有效期判定（src/Jtt1179.Verifier/QrCodeVerifier.cs:66–68 CertificateExpired；AdminTests.Expired_Certificate_Rejected_With_Certificate_Expired）；POST /qrcode/key 分配密钥（M6c：限时复核 + user_keys.DeliveredAt 一次性交付） | 缺：客户端自动检测与联网更新逻辑；/qrcode/key 明文下发为 OPEN-QUESTIONS Q17 临时方案（已缓解：5 分钟复核窗口 + 一次性交付） |
| 11.1 f) 应用程序源代码存储安全 | 不适用 | 开发流程管理要求；仓库为私有 git，PLAN 头部约束禁止公开 | — |
| 11.1 g) 联机二维码敏感数据分散存储 | 不适用 | 客户端存储机制；平台侧对应保障：码值不落日志（scripts/log-hygiene-flow.py 运行级 0 命中） | — |
| 11.1 h) 敏感数据与程序逻辑保护（混淆/加壳/加密） | 不适用 | 客户端发布措施 | — |
| 11.1 i) 木马防范、信息加密、运行环境可信 | 不适用 | 客户端 | — |
| 11.1 j) 用户风险操作提示 | 不适用 | 客户端 UI | — |
| 11.2 敏感数据分段存储；认证结束后不明文存储账户信息 | 部分满足 | 平台侧：用户私钥 SM4-GCM 密文列（src/Jtt1179.Crypto/KeyProtector.cs:26；RotationTests 轮换后旧密文不可解）；主密钥 env/密钥文件，不入库不入仓（src/Jtt1179.Host/Data/MasterKeyResolver.cs）；审计只存码值哈希不存码值 | 客户端"分段存储 + 组合逻辑安全"要求记 OPEN-QUESTIONS Q9/Q17 |
| 11.3 显示（最优大小/防截屏/保管提示） | 不适用 | 客户端 UI | — |
| 11.4 安全提示机制 | 不适用 | 客户端 UI | — |
| 11.5 数据有效性校验，过滤非法参数/特殊字符 | 部分满足 | 服务端入参校验：400 invalid-request（src/Jtt1179.Host/Auth/AuthEndpoints.cs、src/Jtt1179.Host/Admin/AdminEndpoints.cs）；AccountNo16 长度前置校验（src/Jtt1179.Host/Data/Entities.cs:16–21）；码值严格解码（Jtt1179.Core QrCodeCodec 8 种错误码 + 200 组 fuzz）；CLI 坏输入退出码 1（tests/Jtt1179.Tools.Tests） | 客户端输入过滤不在范围 |
| 11.6 清除敏感信息；临时文件不含账户信息 | 部分满足 | 平台侧：/auth/logout 撤销会话（AuthTests.Logout_RevokesCurrentToken）；日志/临时文件 0 敏感命中（log-hygiene 脚本；本仓库脚本临时目录固定 /tmp 跑完即删） | 客户端清除机制不在范围 |
| 11.7 反编译防护 | 不适用 | 客户端 | — |
| 11.8 a) 客户端程序签名；b) 启动/更新完整性校验 | 不适用 | 客户端发布 | — |
| 11.9 运行安全性（木马防范/环境检测上报） | 不适用 | 客户端 | — |
| 11.10.1 安全传输通道（公网经 SSL/TLS） | 部分满足 | 平台为 ASP.NET Core 宿主，生产部署经 TLS 终结（反向代理/网关，部署措施）；JWT Bearer 认证 | 代码内未强制 UseHttpsRedirection/HSTS（Kestrel 前置 TLS 终结场景）；部署配置按计划 WP6.6 文档落地 |
| 11.10.2 报文关键要素数字签名（真实性/抗抵赖） | 部分满足 | 码值自带两级 SM2 签名（交易要素均在签名覆盖范围内）；API 请求以 JWT 认证 | 缺：客户端对 API 请求关键要素的应用级签名（可后续扩展） |
| 11.11 a) 实名认证和支付认证机制 | 部分满足 | 支付认证：登录口令 + 身份复核（reverify，9.6 a/b 两方式；M6c H-3：风控解除仅 OTP 复核）；tests：AuthTests、IssueTests、PentestRegressionTests 全链 | 实名认证（证件核验）属开户业务流程，外部系统 |
| 11.11 b) 完整开发过程管理 | 不适用 | 组织流程要求（本仓库以 git 提交链 + REVIEW 评审流程执行） | — |
| 11.11 c) 软件文档管理 | 满足 | docs/：PLAN.md、SPEC-QRCODE.md、VECTOR-FORMAT.md、REVIEW.md、OPEN-QUESTIONS.md、SECURITY-COMPLIANCE.md、briefs/ | 用户类文档（部署/运维/接入）按计划 WP6.6 产出 |

## 主要缺口汇总（部分满足项的"缺什么"）

1. **传输面**（9.3 全部、11.10.1）：依赖部署 TLS 终结，属外部措施；应用级报文签名（11.10.2、9.3 c）未实现。
2. **客户端侧**（9.5 e、11.1 b/c/d/e、11.2、11.5、11.6）：每分钟自动刷新、口令复杂度、滑动会话、密钥联网更新、分段存储、输入过滤、清除机制——客户端 App 不在仓库范围，接口契约已就绪；私钥下发通道安全问题记 Q17。
3. **部署配套**（9.4 b）：防重放多实例共享存储（IReplayStore 接口已抽象，InMemory 实现仅单实例）。
