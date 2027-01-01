# OPEN-QUESTIONS：待确认问题清单

初始清单来自 docs/PLAN.md §8（Q1–Q11 原样搬入，追加"状态"列）。新问题追加在文末"新增问题"节，编号续接。

| 编号 | 问题 | 当前假设 | 影响 | 状态 |
|---|---|---|---|---|
| Q1 | SM2 签名的用户 ID 值，标准未写 | **已定（用户 2027-01-01）**：默认 GB/T 32918 "1234567812345678"，做成可配置项 | 与中心/受理端互通；入网前向证书管理中心确认 | 已定 |
| Q2 | 多字节整数（长度、上限、时间戳）的字节序 | **已定（用户 2027-01-01）**：大端 | 全部编解码 | 已定 |
| Q3 | 表 3"签名的数据格式 十六进制 '15'"是单字节 0x15 还是 ASCII "15" | 单字节 0x15（65 = 1 + 64） | 签名字段 | 待确认 |
| Q4 | 表 2 "发卡机构代码"（清分结算机构分配）与表 18 "发卡机构标识"（证书管理中心下发）是否同值 | 同值 | 白名单匹配 | 待确认 |
| Q5 | 用户账户类型取值 | **已解决（2027-01-01）**：JT/T 978.2—2015 已停用，按 JT/T 978.2—2023 表 A.1 DF11 第 20 字节实现（取值见 §2）；0x04 在 2015 版为测试卡、2023 版为爱心卡，0x96 为巡检卡 | 字段 8；与中心/受理端互通前确认对方按哪版解释 | 已解决（按 JT/T 978.2—2023） |
| Q6 | 单次消费金额上限的单位 | 分 | 字段 9 | 待确认 |
| Q7 | 纠错等级 | L 已满足 ≥7%，默认 M | QR 图 | 待确认 |
| Q8 | 中心 CA 公钥证书的下发格式与公钥索引对应（6.4 只有流程） | 管理员手工录入中心公钥 + 索引 | 验码注册表 | 待确认 |
| Q9 | 脱机模式下客户端持有用户私钥的安全存储方案 | 平台在登录时下发一次，客户端存安全区域（11.2） | 客户端接入 | 待确认 |
| Q10 | 受理端允许的时钟偏差 | 默认 0，可配 | 验码 | 待确认 |
| Q11 | 官方测试向量 | 入网时索取 | 验收 | 待确认 |

## 新增问题

| 编号 | 问题 | 当前假设 | 影响 | 状态 |
|---|---|---|---|---|
| Q12 | spec/JTT1179-2018.txt 中表 2 第 14 字段（发卡机构自定义域）的说明为"发卡机构自定义，由发卡机构自定义域"，疑似原文分页（L404 后接续表）导致句子截断，语义不完整 | 照抄原文；该域由第 13 字段（自定义域长度，最大 32）定长，说明句不影响实现 | 文档对照；实现以第 13 字段长度为准 | 待确认（不阻塞实现） |
| Q13 | 表 17/表 18 第 2 字段"服务标识"取值未在任务链中固化（字段说明：'01010000' = 交通电子现金应用，PIX 右补十六进制 '0'） | 按十六进制字节 01 01 00 00 实现（CertificateAuthority.CreateRequest 默认填入） | 证书请求/证书第 2 字段；与中心互通前需确认 | 待确认 |
| Q14 | 简报 WP1.1 验收中 SM3("abcd"×16，64B) 期望值 dece3684a7e546b2… 与 GB/T 32905—2016 示例二 debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732 不符；BouncyCastle.Cryptography 2.7.0 与 gmssl（Python）两个独立实现均输出后者，与标准一致 | 主会话确认：简报期望值为笔误，以标准值 debe9ff9… 为准；已删除带错误期望值的 Skip 用例，仅保留标准值用例 | SM3 验收向量 | 已解决（2027-01-01） |
| Q15 | WP1.3d GM/T 0003.2—2012 附录 A 签名向量无法获取：curl guanzhi/GmSSL raw 仓库 tests/sm2signtest.c 返回 404（develop 分支、GmSSL/GmSSL、test/、tests/sm2test.c 变体均 404；web_fetch/exa 亦不可达；同主机 novotnyllc/bc-csharp 镜像 200，说明 raw 主机可达，疑为该仓库被代理层拦截） | 主会话复核：bcgit/bc-csharp 与 guanzhi/GmSSL 的 raw 路径均 404，无可靠在线来源；SM2 语义正确性由 BouncyCastle↔gmssl 双向交叉验证（m1-sm2-crosscheck.json）覆盖，不以记忆拼凑向量 | 附录 A 固定 k 向量回归缺失；拿到标准原文 PDF 后再补 | 暂缓（不阻塞） |
| Q16 | 二维码版本号（表 2 第 1 字段）规范范围 0x80～0xFF，未写取值分配规则；发码端本实现固定 0x80（PLAN §4.1 简报指示），如区分发码平台实现/业务版本需可配置 | 版本固定 0x80（QrCodeIssuer.Version 常量）；0x80～0xFF 均可被受理端验码通过 | 发码端版本演进；入网前与受理端确认是否约定具体版本取值 | 待确认（不阻塞实现） |
| Q17 | /qrcode/key 明文下发用户私钥（WP5.3，Q9 临时方案）：生产环境必须经安全通道下发并要求客户端存入安全区域（11.2）；当前实现仅在 TLS 假设下可用，且平台侧密文（KeyProtector）解出后直接返回 | **M6c 已缓解（2027-01-01）**：下发要求最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内身份复核（403 reverify-required），user_keys.DeliveredAt 一次性交付（重复 409 key-already-delivered）；**长期仍建议端侧生成私钥永不出端**（或一次性加密信封/密钥协商），入网前需确认最终方案；在此之前禁止在非 TLS 环境启用该端点 | 客户端接入安全 | 已缓解（M6c），长期方案待确认 |
| Q18 | 单次消费金额上限（表 2 第 9 字段）取值未在简报配置项中定义，宿主内固定 500 分（IssueEndpoints.SingleTransactionLimit 常量；单位"分"按 Q6 假设） | **已定（2027-01-01，M5b WP5.8）**：Issuer:SingleTransactionLimit 可配置（uint，默认 500 分），IssueEndpoints 改用配置值；如需按用户/风控等级动态授权，再改由 users 行或策略提供 | 联机码第 9 字段语义 | 已定（2027-01-01） |
| Q19 | JWT 生命周期校验时钟基于 IdentityModel.Tokens 8.19.2 库内真实时钟（TokenValidationParameters 无 TimeProvider 注入口，仅实验性 ValidationParameters 有），与简报"所有时间用 TimeProvider"不完全一致 | 签发时刻/会话/OTP/发码窗口/验码时钟均走 DI TimeProvider；仅 JwtBearer 对 token notBefore/expiry 的校验用真实时钟。测试以时钟后移 + 大 Lifetime 规避。如需彻底统一，等 IdentityModel 稳定版暴露 TimeProvider 或自写验证管线 | 测试与未来时钟注入 | 待确认（不阻塞实现） |
| Q20 | QrCodeVerifier 的 DI 生命周期：简报写单例，实际注册为 scoped（DbInteroperableInstitutions(IssuerDbContext) 为 scoped 依赖；单例将捕获长命 DbContext——非线程安全且 Development 环境默认 scope 校验拒启）。CertificateAuthorityRegistry/InMemoryReplayStore 仍单例 | 防重放与注册表语义不变；白名单每次请求查库。如需严格单例，可改 DbInteroperableInstitutions 依赖 IServiceScopeFactory（构造签名与简报不符） | 宿主 DI 结构 | 待确认（不阻塞实现） |
| Q21 | 渗透报告 L-1：种子脚本以小写字符串插入 users.Id（Guid TEXT），与 EF/SQLite 写入的大写 TEXT 大小写敏感比较不匹配，该账户所有 token 永久校验失败（可用性缺陷，非可利用漏洞） | **属部署/种子脚本问题，应用代码不改（M6c 决定）**：建户统一走应用层（Seed/开户系统）；如直接写库，GUID 字符串必须与 EF 写入形态一致（大写 "XXXXXXXX-…"）；渗透环境的种子账户由部署方重建 | 部署/数据初始化；绕过 EF 的任何直接写库路径 | 待确认（不阻塞实现；部署方整改） |
