# 任务链 M6a：加固与外部验收（轮换/日志卫生、基准、OpenSSL 交叉验证、条款对照）

执行者：GLM-5.3-Flash。仓库根 /Volumes/SSD/Source/Jtt1179.Issuer（git main；本链不要 push）。

先读：docs/PLAN.md §5 M6 表（WP6.1～WP6.4）、§7；docs/REVIEW.md 的 M5a/M5b 小结；spec/JTT1179-2018.txt 第 9 章（L890 起 9.3/9.4/9.5/9.6）与第 11 章（grep 11. 定位）；src/Jtt1179.Host/Data/KeysOptions.cs、MasterKeyResolver.cs、Program.cs、Data/IssuerDbContext.cs；src/Jtt1179.Tools/CommandRunner.cs；vectors/ 各文件；docs/OPEN-QUESTIONS.md。

顺序：WP6.1 → WP6.2 → WP6.3 → WP6.4 → WP6.5。每个 WP 结束：dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（M6a WP6.x: 摘要）。停止条件同前（Q21 起编号）。不改 Core/Crypto/Issuer/Verifier 源码。

## WP6.1 主密钥轮换 + 日志卫生
- src/Jtt1179.Host/Data/KeyRotationService.cs：public static async Task<int> RotateAsync(IssuerDbContext db, byte[] oldMaster16, byte[] newMaster16, CancellationToken ct)：事务内把 user_keys.ProtectedPrivateKey 与 issuer_profile.ProtectedIssuerPrivateKey 全部用旧主密钥 Unprotect 再用新主密钥 Protect，返回改写行数；任一条解密失败即抛（事务回滚）。
- CLI（Tools 加 ProjectReference 到 Jtt1179.Host，或把 DbContext 工厂放 Host 内由 Tools 调用）：jtt1179 keys rotate --provider Sqlite --connection <path> --old-master <b64|env:VAR> --new-master <b64|env:VAR> → JSON {rotated, provider, connection}；解析失败退出码 1。
- 验收（Host.IntegrationTests 新增 RotationTests）：
  1) SQLite 内存库写入 2 个 user_keys + 1 个 issuer_profile（旧主密钥保护）→ Rotate 返回 3 → 用旧主密钥 Unprotect 抛 CryptographicException、新主密钥解出原明文；
  2) 旧主密钥错误 → 抛异常且库中密文未变（事务回滚）。
- 日志卫生：scripts/log-hygiene-check.sh（bash，临时目录在 /tmp，跑完删）：
  a) 源码级：grep 出 Host/Tools 中所有 Console.Write* / ILogger.Log* 调用行，命中 PrivateKey|qrBase64|qrHex|Password|MasterKey|SigningKey|token 的计入违规 → 要求 0；
  b) 运行级：用 dotnet run 启 Host（SQLite 临时库，Seed 设 admin，环境变量给主密钥/Jwt），用 python3 + urllib（或 curl）走 login → apply online → 得到 qrBase64；抓取 Host 的 stdout/stderr 日志，grep qr hex、口令明文、私钥 hex、token → 要求 0 命中；脚本输出 log-hygiene OK (0 hits) / violations: N，退出码 0/1。
  把脚本输出摘要写入 REVIEW.md。

## WP6.2 性能基准（BenchmarkDotNet）
- 新建 tests/Jtt1179.Benchmarks（console，引 BenchmarkDotNet 最新稳定版，包版本加入 Directory.Packages.props；引 Issuer/Verifier/Core/Crypto；它是 Exe，sln 加入）。
- 基准：IssueOnline（m2-qr-min 输入）[SimpleJob(warmupCount:3, iterationCount:5)]；QrCodeVerifier.VerifyAsync（m2-qr-min 码、Ok 路径、重放桩）；用 MemoryDiagnoser。
- 服务端发码延迟（目标 p95 < 50ms 服务端处理）：同一项目内另写一个 console 模式（--latency）：用 WebApplicationFactory 起 Host（SQLite 内存 + Seed admin），先登录拿 token，再循环 N=300 次 POST /api/v1/qrcode/apply（MaxConsecutiveIssues 配大，避免被限），Stopwatch 计每次耗时，输出 p50/p95/p99 与 max；p95 < 50ms 不满足退出码 1。
- 运行：dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --job short（控制在约 5 分钟内）；--latency 单独跑。结果表格化摘要写入 REVIEW.md。

## WP6.3 OpenSSL 独立验签（外部实现交叉验证）
- 本机 openssl 为 OpenSSL 4.1.1（支持 SM2），先 openssl version 和 openssl list -public-key-algorithms | grep -i sm2 确认；不可用则改用 docker run --rm alpine:3.20（apk add openssl）并记录。
- 写 scripts/verify_vectors_openssl.py（python3 标准库 + 调用 openssl，tmp 目录 /tmp 跑完删）：
  - 用例：m1-sm2-crosscheck 全部 case（public_key_xy_hex 非压缩 65B、data_hex、sig_hex 64B r||s）；m2-qr-min/mid/max 的发卡机构签名（证书公钥 = cert[20:53] 压缩，解压成 65B）与用户签名（码内 user_public_key 压缩）；m4-roundtrip 的签名。
  - 构造 SPKI DER：先 openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 导出一个 SM2 公钥 SPKI DER，取其公钥前 23 字节前缀（保留算法标识）拼上 04||x||y 得新 SPKI DER；r||s → DER ECDSA-Sig-Value（30 len 02 lenR r 02 lenS s，高位置 0 补 0x00）。
  - 验签：openssl pkeyutl -verify -pubin -keyform DER -inkey pub.der -rawin -digest sm3 -pkeyopt distid:1234567812345678 -sigfile sig.der -in data.bin；期望输出 Signature Verified Successfully。
  - 全部通过打印 openssl cross-check OK: n/n；任一失败打印失败用例与 openssl 输出，退出码 1。
- 若 OpenSSL 因 Z 值/用户 ID 默认值不同而失败，先确认 distid 是否与签名时用户 ID 一致（向量用 Sm2.DefaultUserId）；确实不一致才是问题，记 OPEN-QUESTIONS。
- BTool 解析器核对：环境无 BTool，不执行，在 REVIEW.md 的 M6a 小结里标未做（需人工 BTool 核对 1 组码值字段）。
- 结果写入 REVIEW.md（通过数/失败数/openssl 版本/命令示例）。

## WP6.4 安全条款对照表
- 新建 docs/SECURITY-COMPLIANCE.md：逐条列 9.3、9.4、9.5（a–e）、9.6（a–d）、11.x（按 spec/JTT1179-2018.txt 原文子条编号），每条给：条款原文摘要 | 结论（满足/部分满足/不适用）| 满足方式（源码文件/测试名/计划中的外部措施）| 备注。部分满足的写明缺什么（BTool 人工核对、客户端安全存储、受理终端侧等）。
- 对照要真实：用 grep 在 src/、tests/ 中核实每条的落地位置（例如 9.5 b 单终端 → AuthEndpoints + AuthTests 的测试名），不要编造文件路径。

## WP6.5 收尾
- REVIEW.md 追加 M6a 小结（WP6.1/6.2/6.3/6.4 结果、性能数字、openssl 结果、BTool 未做标注）。最终报告：改动文件、build/test 摘要、性能 p50/p95、openssl n/n、条款对照统计（满足/部分/不适用 计数）、偏离项。

## 约束
- 允许修改：src/Jtt1179.Host/**、src/Jtt1179.Tools/**、tests/Jtt1179.Benchmarks/**（新建）、tests/Jtt1179.Host.IntegrationTests/**、tests/Jtt1179.Tools.Tests/**、Jtt1179.sln、Directory.Packages.props、scripts/**、docs/REVIEW.md、docs/OPEN-QUESTIONS.md、docs/SECURITY-COMPLIANCE.md（新建）。
- 允许命令：dotnet、git add/commit（不 push）、python3、openssl、curl、bash（冒烟）；/tmp 临时文件跑完删。
- 不写真实密钥到仓库；appsettings 保持占位符。
