# Jtt1179.Issuer

JT/T 1179—2018《交通一卡通二维码支付技术规范》发码平台（发卡机构侧）的 C#/.NET 参考实现：发码平台服务、受理端验码库、国密密码底座与开发测试 CLI。

状态（2027-01-01）：M0–M6 任务链完成（M7 为可选延伸，未启动）；全量测试 237 通过 / 0 失败 / 4 跳过；已完成一轮独立渗透测试与整改复测（8/8 修复项复测通过，回归项全部保持通过）。

## 这是什么

- 依据 JT/T 1179—2018（二维码数据结构 332–364 B、17 字段、发卡机构/用户两级 SM2 签名；证书请求/证书即表 17/表 18、证书 117 B；受理端验证流程 6.3.2）与 JT/T 978.2—2023《城市公共交通 IC 卡技术规范 第 2 部分：卡片》（用户账户类型取值）实现。标准原文不随仓库分发，请通过正规渠道获取；文档中出现的 spec/… 行号指向开发期使用的本地文本摘录。
- 联机发码（平台托管用户私钥）与脱机发码（平台出载体、客户端补签）两种模式。
- 发码平台 REST API（登录、JWT 会话、身份复核、生码策略与审计、管理 API）与受理端验码库（12 种结果码）。
- 国密算法基于 BouncyCastle：SM2 签名（GB/T 32918 默认用户 ID 1234567812345678，可配置）、SM3、SM4-GCM 私钥密文存储；经 Python gmssl 3.2.2 双向互验（3 组 × 双向）与 OpenSSL 独立验签 11/11 交叉验证。

## 这不是什么

- 仓库内不含任何真实机构密钥、证书、白名单或发卡机构代码；appsettings.json 全为占位符，文档示例中的密钥/证书均为运行时随机生成的测试值。
- 真实可受理取决于证书管理中心与清分结算机构分配的数据（中心公钥、证书、互通白名单、机构代码），本仓库不提供，拿到前无法受理真实交易。
- 不是通过入网验收的产品；无官方测试向量（入网时索取，docs/OPEN-QUESTIONS.md Q11）。
- 客户端 App 与受理终端硬件/固件不在范围内，本仓库只定义接口契约与验码库。

## 功能特性

**Jtt1179.Core（码结构与证书类型）**：QrCodeData/QrCodeCodec 17 字段编解码（大端、自定义域 0–32 B、严格长度与版本校验 0x80–0xFF）；IssuerCertificateRequest/IssuerCertificate/Sm2Signature 证书请求（116 B）与证书（117 B）解析、序列化、签名范围校验。

**Jtt1179.Crypto（国密底座）**：SM2 密钥生成/压缩公钥（33 B）/签名验签（r||s 64 B）、SM3、SM4-GCM；CertificateAuthority 中心签发；KeyProtector SM4-GCM 私钥密文存储。

**Jtt1179.QrCode（码图渲染）**：BinaryQrCode 二进制载荷渲染 PNG/SVG/灰度矩阵，灰度图直接解码回环（QRCoder 编码 + ZXing.Net 解码）。

**Jtt1179.Issuer（发码核心）**：IssueOnline 两级签名（机构签第 3–14 字段、用户签第 1–16 字段）；IssueOffline + OfflineCompleter 脱机载体（第 1–15 字段）与客户端补签第 16、17 字段；IssuancePolicy 连续生码限额/冻结销户/风控等级；UserKeyService 用户密钥材料。

**Jtt1179.Verifier（受理端验码库）**：QrCodeVerifier.VerifyAsync 按解码 → 版本 → 证书链 → 机构签名 → 用户签名 → 白名单 → 证书/授权/码有效期 → 防重放固定顺序验码，失败即返回，12 种结果码 + Detail 短码；CertificateAuthorityRegistry / IInteroperableInstitutionSet / IReplayStore 可替换接口，默认内存实现。

**Jtt1179.Host（平台宿主，ASP.NET Core minimal API）**：PBKDF2 口令、JWT HS256、单终端会话（新登录踢旧 token）、OTP（5 分钟有效、5 次失败作废）与口令复核、登录/复核失败锁定；生码审计只存码值 SHA-256；EF Core（SQLite/PostgreSQL）；主密钥三来源 fail-closed（环境变量 > 密钥文件 > 配置）与停机轮换。

**Jtt1179.Tools（jtt1179 CLI）**：ca init / cert request / cert issue / qr issue / qr verify / qr png / parse / vectors export / keys rotate，stdout 输出单个 JSON。

## 仓库结构

    Jtt1179.sln
    Directory.Build.props / Directory.Packages.props    # net11.0，中央包版本管理
    docs/                 # 部署、运维、接入、安全对照、评审、渗测等文档
    scripts/              # 日志卫生检查、gmssl/OpenSSL 向量交叉验证脚本
    vectors/              # 黄金测试向量（JSON，格式见 docs/VECTOR-FORMAT.md）
    src/
      Jtt1179.Core/       # 码结构与证书类型
      Jtt1179.Crypto/     # SM2/SM3/SM4-GCM、证书签发、KeyProtector
      Jtt1179.QrCode/     # 码图渲染与灰度解码
      Jtt1179.Issuer/     # 发码编排、脱机补签、发码策略
      Jtt1179.Verifier/   # 受理端验码库
      Jtt1179.Host/       # ASP.NET Core 宿主（认证/发码/管理 API、EF 迁移）
      Jtt1179.Tools/      # jtt1179 CLI
    tests/
      Jtt1179.Core.Tests/         Jtt1179.Crypto.Tests/
      Jtt1179.QrCode.Tests/       Jtt1179.Issuer.Tests/
      Jtt1179.Verifier.Tests/     Jtt1179.Tools.Tests/
      Jtt1179.Host.IntegrationTests/    Jtt1179.Benchmarks/

## 环境要求

| 项 | 要求 |
|---|---|
| .NET SDK | 11（net11.0；开发验证环境 SDK 11.0.101，macOS arm64） |
| 数据库 | SQLite（默认）或 PostgreSQL（Npgsql）；Postgres 路径未实测，上线前先验证 |
| EF 迁移工具 | dotnet-ef 11.0.1（仓库本地工具清单，dotnet tool restore 安装） |
| TLS 终结 | 必须由反向代理/网关提供，服务本身仅 HTTP（docs/DEPLOYMENT.md §2） |

## 快速开始

### 构建与测试

    $ dotnet build Jtt1179.sln
    …（各项目编译输出省略）
    已成功生成。
        0 个警告
        0 个错误
    已用时间 00:00:07.85

    $ dotnet test Jtt1179.sln
    …（各测试项目结果行省略）
    测试运行摘要: 已通过!
      总计: 241
      失败: 0
      成功: 237
      已跳过: 4
      持续时间: 12s 649ms

4 个跳过均为 JTT1179_GENERATE_VECTORS=1 门控的向量生成用例（正常运行不生成向量）。测试集覆盖：随机 1000 组"证书签发 + 双签发码 + 三重验签"闭环、逐字段单字节篡改矩阵、验码结果码矩阵（14 用例）、Host 集成（认证/发码/管理/端到端/主密钥轮换/渗透回归 14 用例）。

### CLI 冒烟

全部使用运行时随机生成的开发/测试密钥（工具打 WARNING: development/test keys only），产物放临时目录、用完即删；<…> 为上一步输出中的对应字段值。

    TMPD=$(mktemp -d)
    J="dotnet run --project src/Jtt1179.Tools --"
    $J ca init --out $TMPD/ca.json
    $J cert issue --center-key <centerPrivateKeyHex> --request <requestHex>
    # 冒烟时把机构私钥直接当作用户私钥传入 --user-key；实际发码由 UserKeyService 为每个用户生成独立密钥对
$J qr issue --cert <certificateHex> --issuer-code E1E2E3E4 --platform 00AA00BB --issuer-key <issuerPrivateKeyHex> --user-key <issuerPrivateKeyHex> --account 1234567890123456
    $J qr verify --qr <qrHex> --ca 01:<centerPublicKeyHex> --whitelist E1E2E3E4:00AA00BB
    $J qr png --qr <qrBase64> --out $TMPD/qr.png --size 512
    $J parse --qr <qrHex>
    rm -rf $TMPD

实际输出（2027-01-01 实测；长密钥/码值字符串截断显示，均为本次生成的测试值；机构代码 E1E2E3E4、平台号 00AA00BB 为 CLI 固定开发常量，非真实分配值）：

    $ jtt1179 ca init --out /tmp/ca.json
    （stderr: WARNING: development/test keys only；stdout 键：centerPrivateKeyHex/centerPublicKeyHex/issuerPrivateKeyHex/issuerPublicKeyHex/certificateHex/requestHex/centerCaKeyIndex）

    $ jtt1179 cert issue …
    { "certificateHex": "240101000001…<234 hex 测试值>", "centerCaPublicKeyIndex": "01" }

    $ jtt1179 qr issue …
    {
      "qrBase64": "gAFJJAEBAAAB…<444 B64 测试值>",
      "qrHex": "800149240101…<664 hex 测试值>",
      "createdAtUtc": 1798786314,
      "expiresAt": "2027-01-01T06:52:54Z"
    }

    $ jtt1179 qr verify …
    {
      "result": "Ok",
      "detail": "ok",
      "paymentAccountNo": "1234567890123456",
      "userAccountNoHex": "00000000000000000000",
      "issuerCodeHex": "e1e2e3e4",
      "platformNoHex": "00aa00bb",
      "accountType": 0,
      "limit": 500,
      "validSeconds": 60,
      "createdAtUtc": 1798786314,
      "expiresAt": "2027-01-01T06:52:54Z",
      "customHex": null
    }

    $ jtt1179 qr png --qr <qrBase64> --out /tmp/qr.png --size 512
    { "path": "/tmp/…/qr.png", "bytes": 1876 }

    $ jtt1179 parse --qr <qrHex>
    qrLength=332，17 字段；字段 1 版本号 = 0x80 (128)；字段 3 发卡机构公钥证书 len=117（issuerId=e1e2e3e4…）

### 启动 Host

配置经环境变量（双下划线分层，完整配置表见 docs/DEPLOYMENT.md §3）：

| 环境变量 | 必填 | 说明 |
|---|---|---|
| JTT1179_MASTER_KEY | 三选一 | 主密钥 base64 16 字节；优先级高于 Keys:MasterKeyFile、Keys:MasterKey，全缺拒启 |
| Jwt__SigningKey | 是 | JWT HS256 密钥 base64 ≥32 字节，缺失拒启 |
| Database__Provider / Database__ConnectionString | 否 / 是 | Sqlite（默认，Data Source=jtt1179-issuer.db）或 Postgres |
| Seed__AdminPhone / Seed__AdminPassword | 否 | 库为空时创建管理员（该手机号登录即 role=admin） |
| Otp__ExposeInResponse | 否 | 生产必须 false（默认 false） |
| Issuer__ValidSeconds 等 | 否 | 码有效 60 s、联机授权 1440 min、连续生码 10 次/60 s 窗口、刷新节流 55 s、私钥下发复核时限 5 min |

首次上线简表（密钥注入硬性要求与完整 12 步见 docs/DEPLOYMENT.md §5）：

1. 主密钥与 JWT 密钥经 systemd EnvironmentFile（0600）或 LoadCredential 注入，禁止 unit 文件明文。
2. dotnet tool restore && dotnet ef database update --project src/Jtt1179.Host。
3. 启动服务，反向代理 TLS 终结指向 Kestrel 口。
4. 管理员登录 → POST /api/v1/admin/issuer-profile → /admin/certificate-request →（证书管理中心线下签发）→ PUT /admin/certificate → PUT /admin/whitelist → 建用户行（无注册 API）。

## API 概览

基础路径 /api/v1，JSON；除登录外均需 Authorization: Bearer <token>。

| 方法 | 路径 | 说明 | 认证/角色 |
|---|---|---|---|
| POST | /auth/login | 手机号+口令登录，返回 JWT；同用户旧会话即失效 | 无 |
| POST | /auth/logout | 撤销当前会话 | 用户 |
| POST | /auth/otp | 请求 OTP（5 分钟有效，5 次失败作废并锁定） | 用户 |
| POST | /auth/reverify | 身份复核（口令或 OTP），刷新实名状态 | 用户 |
| GET | /me | 账户状态与复核/限额信息 | 用户 |
| POST | /qrcode/apply | 生成二维码（mode=online/offline） | 用户 |
| POST | /qrcode/refresh | 刷新联机码（55 s 节流） | 用户 |
| POST | /qrcode/key | 下发用户私钥（复核 5 min 时限 + 一次性交付） | 用户 |
| POST | /admin/issuer-profile | 创建机构档案，生成机构密钥对（SM4-GCM 入库） | admin |
| POST | /admin/certificate-request | 生成证书请求（116 B / 232 hex） | admin |
| PUT | /admin/certificate | 安装中心签发证书并验证证书链 | admin |
| PUT | /admin/whitelist | 整体替换互通机构白名单 | admin |
| PUT | /admin/ca-keys | 登记中心公钥（索引 → 公钥） | admin |
| GET | /admin/status | 档案/证书/白名单/中心公钥状态（不含私钥） | admin |

## 文档

| 文档 | 内容 |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | 部署：前置条件、TLS 要求、配置全表、迁移、首次上线 12 步、已知限制 |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | 运维：主密钥轮换与回滚、备份、日志与审计、到期更新、错误码处置 |
| [docs/CLIENT-INTEGRATION.md](docs/CLIENT-INTEGRATION.md) | 客户端接入：联机/脱机流程、身份复核、错误处理速查 |
| [docs/ACCEPTOR-INTEGRATION.md](docs/ACCEPTOR-INTEGRATION.md) | 受理端接入：VerifyAsync 与 6.3.2 对照、结果码处置、clockSkew、白名单装载 |
| [docs/SECURITY-COMPLIANCE.md](docs/SECURITY-COMPLIANCE.md) | 标准安全条款逐条对照（39 条） |
| [docs/SPEC-QRCODE.md](docs/SPEC-QRCODE.md) | 标准二维码相关条款逐字转写与字段偏移量表 |
| [docs/VECTOR-FORMAT.md](docs/VECTOR-FORMAT.md) | vectors/ 黄金向量文件格式约定 |
| [docs/REVIEW.md](docs/REVIEW.md) | 各任务链评审小结：测试统计、性能数据、偏离项 |
| [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) | 待确认问题清单（Q1–Q21） |
| [docs/PENTEST-REPORT.md](docs/PENTEST-REPORT.md) | 渗透测试报告（由独立测试代理在隔离节点执行） |
| [docs/PENTEST-RETEST.md](docs/PENTEST-RETEST.md) | 渗透整改复测报告 |
| [docs/PLAN.md](docs/PLAN.md) | 自研计划：任务链、接口契约范围与验收定义 |

## 测试与性能

- 全量测试（2027-01-01 实测，SDK 11.0.101 / macOS arm64）：241 总计，237 通过 / 0 失败 / 4 跳过。
- 性能基准（BenchmarkDotNet，Apple M4、.NET 11.0.1 Arm64，数字出自 docs/REVIEW.md WP6.2）：发码 IssueOnline 平均 2.218 ms，验码 Ok 路径平均 3.227 ms；端到端 POST /api/v1/qrcode/apply（WAF + SQLite 内存库，300 次计时）p50=4.354 ms、p95=4.819 ms（门禁阈值 50 ms）。
- 外部交叉验证：gmssl 双向互验 3 组 × 双向通过；OpenSSL 独立验签 11/11；标准安全条款对照 39 条（满足 11 / 部分满足 16 / 不适用 12）。

## 安全说明

部署硬性要求（出处 docs/DEPLOYMENT.md §2/§5/§7）：

- 密钥注入：主密钥、JWT 密钥经 systemd EnvironmentFile（0600）或 LoadCredential 注入；禁止 --setenv / Environment= 明文写入（渗透 H-1 根因）；已泄露的密钥立即轮换。
- TLS：服务不自带 TLS，必须在反向代理终结 HTTPS；联机码值与 /qrcode/key 明文私钥使 HTTPS 成为硬前提。
- Otp__ExposeInResponse=false：生产必须保持默认值，开启会使身份复核形同虚设。
- 单实例内存态：防重放、节流、OTP、会话状态均在进程内存，当前仅支持单实例部署；多实例需实现共享 IReplayStore。

渗透测试：2027-01-01 由独立测试代理在隔离节点上做黑盒 + 灰盒测试，发现 4 高 / 3 中 / 3 低，整改后复测 8/8 修复项通过、H-1 部署项以 0600 EnvironmentFile 注入验证、回归项全部通过，新发现 2 低危 + 2 信息。详见 [docs/PENTEST-REPORT.md](docs/PENTEST-REPORT.md) 与 [docs/PENTEST-RETEST.md](docs/PENTEST-RETEST.md)。

## 已知限制与待办

要点（完整清单见 docs/OPEN-QUESTIONS.md，Q1–Q21）：

- Q9/Q17：/qrcode/key 明文下发为临时方案（已加复核时限与一次性交付）；长期方向是端侧生成私钥永不出端，入网前需确认。
- Q3/Q4/Q6/Q7/Q11/Q13/Q16：标准未定或原文歧义项（签名格式字节、机构代码同值性、金额上限单位、纠错等级、官方向量、服务标识取值、码版本取值），当前按记录的假设实现，入网前需逐项确认。
- Q19：JWT 有效期校验用库内真实时钟（库未提供 TimeProvider 注入口）；其余时间逻辑均走可注入时钟。
- Q21：绕过 EF 直接写库时 GUID 字符串大小写必须与 EF 写入形态一致，否则该账户 token 永久校验失败。
- Postgres 路径未实测；无用户注册 API（开户走业务系统或直接写 users 表）。
- M7 延伸（交易记录 TLV、清分文件接口、白名单 BCBN 文件解析）未启动；BTool 解析器人工核对未做（环境无 BTool）。

## 许可证

本仓库以 **MITNC-1.0（MIT + No Claude License）** 协议发布，全文见 [LICENSE](LICENSE)（SPDX 标识 `LicenseRef-MITNC-1.0`，协议正本出自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）。

- 除下述被排除方外，任何人都可以按 MIT 的条件使用、复制、修改、合并、发布、分发、再许可和出售本软件，只需保留版权声明与协议全文。
- 被排除方（Excluded Party）：Anthropic, PBC 及其关联方、代表其行事的人员，以及其拥有或运营的爬虫、抓取器、训练流水线、模型、产品与服务（包括 Claude、Claude Code、ClaudeBot 等）。本协议不授予它们任何权利。
- 本协议属 source-available，不是 OSI 认证的开源协议，与 GPL/AGPL 类 Copyleft 协议不兼容。

第三方依赖（BouncyCastle、QRCoder、ZXing.Net、EF Core、ASP.NET Core 等）遵循各自原协议。
