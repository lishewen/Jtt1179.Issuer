# 任务链 M5b：平台宿主 II——管理 API、CLI、主密钥来源（Jtt1179.Host、Jtt1179.Tools）

执行者：GLM-5.3-Flash。仓库根 /Volumes/SSD/Source/Jtt1179.Issuer（git main；本链不要 push）。

先读：docs/briefs/M5a.md（§"总体决定"与端点风格，沿用）、docs/PLAN.md 的 §5 M5 表（WP5.4/5.5）与 WP6.1 行、§7；docs/SPEC-QRCODE.md 第 2 节表 17、表 18；src/Jtt1179.Crypto/CertificateAuthority.cs（CreateRequest / SignRequest / Issue / VerifyCertificate 的实际签名，直接复用，不要改）；src/Jtt1179.Core/IssuerCertificateRequest.cs、IssuerCertificate.cs 的公开成员；src/Jtt1179.Host/Program.cs、QrCode/IssueEndpoints.cs、Auth/AuthEndpoints.cs（风格）；tests/Jtt1179.Host.IntegrationTests/TestHost.cs（基建复用方式）；docs/REVIEW.md M5a 小结（Q17–Q20）；docs/OPEN-QUESTIONS.md。

顺序：WP5.4 → WP5.5 → WP5.8 → WP5.9。每个 WP 结束：dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（"M5b WP5.x: 摘要"）。

停止条件同前（Q21 起编号）。

## WP5.4 管理 API（全部要求已认证 + 策略 "admin"，非 admin → 403）
- POST /api/v1/admin/issuer-profile {issuerCodeHex(8), platformNoHex(8), expiryMMYYHex(4), recordNoHex(6)} → 200 {issuerCodeHex, platformNoHex, publicKeyCompressedHex}。行为：若 issuer_profile 已有行 → 409 {error:"already-exists"}；否则 Sm2.GenerateKeyPair()，KeyProtector.Protect(私钥) 存 ProtectedIssuerPrivateKey，存 IssuerCode4/PlatformNo4（证书列先空：Certificate 列为空数组）。
- POST /api/v1/admin/certificate-request {expiryMMYYHex(4), recordNoHex(6)} → 200 {requestHex(232 字符), publicKeyCompressedHex}。行为：读 issuer_profile → Unprotect 私钥 → CertificateAuthority.CreateRequest(...) → SignRequest(...) → request.ToBytes()；无 profile → 409 {error:"no-profile"}；hex 长度错误 → 400 {error:"invalid-request"}。
- PUT /api/v1/admin/certificate {certificateHex(234), centerCaPublicKeyHex(66 或 130)} → 200 {centerCaPublicKeyIndex, issuerIdHex, expiryEnd}。行为：IssuerCertificate.Parse；VerifyCertificate(cert, centerPub) 为假 → 400 {error:"certificate-invalid"}；cert.IssuerId != profile.IssuerCode4 → 400 {error:"issuer-mismatch"}；cert.PublicKey != 当前 issuer 公钥（由 issuer_profile 私钥推导，或存下发卡机构公钥于 profile？profile 无公钥列：用 Cert 公钥与 CreateRequest 时确定的不一致也无从比对——改为：只做前三项校验，不比对公钥）；cert.GetExpiryEnd() < 今日(TimeProvider) → 400 {error:"certificate-expired"}；通过则存 Certificate 与 UpdatedAt，并写 ca_keys[cert.CenterCaPublicKeyIndex] = centerPub（同时 registry.Add(index, centerPub) 让单例注册表生效）。无 profile → 409 no-profile。
- PUT /api/v1/admin/whitelist {items:[{issuerCodeHex(8), platformNoHex(8)}]} → 200 {count}；整体替换 institution_whitelist（先删后插，同事务）；items 为空 → 200 {count:0}；格式错 → 400 invalid-request。
- PUT /api/v1/admin/ca-keys {index(0-255), publicKeyHex(66 或 130)} → 200 {index}；upsert ca_keys 并 registry.Add(index, pub)。
- GET /api/v1/admin/status → 200 {hasProfile, hasCertificate, issuerCodeHex, platformNoHex, certificateExpiryEnd, whitelistCount, caKeyIndexes}（不含任何私钥）。
- 验收（Host.IntegrationTests 新增 AdminTests，≥6 用例）：
  1) 非 admin（普通用户 token）调任一管理端点 → 403；未认证 → 401。
  2) 完整管理链：登录 admin → issuer-profile → certificate-request（解析 116B：Parse 成功，Sm2.Verify(issuerPub, req.SignedBytes(), req.Signature)) 为真）→ 用测试中心私钥 CertificateAuthority.Issue 出证书 → PUT certificate → 200 → GET status hasCertificate true；篡改证书首字节后 PUT → 400 certificate-invalid。
  3) PUT whitelist 两次（第一次 2 条、第二次 1 条）→ 库/查询结果只剩 1 条；GET /api/v1/me 正常。
  4) PUT ca-keys 后 registry 生效（再走一次 M5a 的发码→验码链路仍 Ok）。
  5) PUT certificate 用过期证书（expiryMMYY "0001"）→ 400 certificate-expired。
  6) 无 profile 时 certificate-request → 409。

## WP5.5 CLI（新建 src/Jtt1179.Tools，console，references Core/Crypto/Issuer/Verifier；QRCoder 用于 PNG：PngByteQRCode，别引 SkiaSharp）
- 手动解析参数（不新增包）：每个子命令形如 jtt1179 <command> --opt value ...；stdout 只输出一个 JSON 对象（缩进 2 空格）；错误 → stderr 一行 + 退出码 1（JSON 输出 {"error":"..."} 到 stdout 亦可，二选一并在 REVIEW 记明）。
- 命令：
  - ca init --out <file.json>：开发/测试用。生成中心密钥对与发卡机构密钥对 → CreateRequest + SignRequest → Issue 出证书（centerCaKeyIndex 0x01，serial 0x000001，证书到期 "1299"）→ 写 JSON {centerPrivateKeyHex, centerPublicKeyHex(33 压缩), issuerPrivateKeyHex, issuerPublicKeyHex, certificateHex, requestHex, centerCaKeyIndex}；stderr 打一行 "WARNING: development/test keys only"。
  - cert request --issuer-key <hex64> --issuer-code <hex8> --platform <hex8> --expiry <MMYY> --record <hex6> [--issuer-public-key <hex66>] → JSON {requestHex, publicKeyCompressedHex}（未给公钥时从私钥推导）。
  - cert issue --center-key <hex64> --request <hex> [--serial <hex6>] [--expiry <MMYY>] [--ca-index <hex2>] → JSON {certificateHex, centerCaPublicKeyIndex}。
  - qr issue --cert <hex> --issuer-code <hex8> --platform <hex8> --issuer-key <hex64> --user-key <hex64> --account <16字符> [--user-account-no <hex20>] [--type <hex2>] [--limit <uint>] [--valid <ushort>] [--auth-expiry <unix秒>] [--custom <hex>] → JSON {qrBase64, qrHex, createdAtUtc, expiresAt}。
  - qr verify --qr <hex|base64> --ca <index:pubHex>（可重复多次） --whitelist <issuerCode:platform>（可重复） [--now <unix秒>] → JSON {result: "Ok"|...，detail, paymentAccountNo, userAccountNoHex, issuerCodeHex, platformNoHex, accountType, limit, validSeconds, createdAtUtc, expiresAt, customHex}；result 非 Ok 时退出码 0（验证结论不是错误），输入非法（hex 坏）退出码 1。
  - qr png --qr <hex|base64> --out <file.png> [--size 512] → 写 PNG（QRCoder PngByteQRCode，ECCLevel.M），JSON {path, bytes}。
  - parse --qr <hex|base64> → JSON：17 字段逐项（名称、长度、hex、可读值），含 IssuerCertificate 字段与 IssuerCertificateRequest? 不含；只 17 个码字段。
  - vectors export --out <dir> → 把仓库 vectors/ 下的 *.json 复制到 dir，JSON {count, dir}。
  - 无参 → 输出 usage 到 stderr，退出码 1。
- 代码结构：CommandRunner 静态类（string[] args → int 退出码，TextWriter stdout/stderr）便于进程内测试；Program.cs 调它。
- 验收：
  - tests/Jtt1179.Tools.Tests（xunit，新建含在 sln）：5 个用例用 CommandRunner 进程内跑：ca init → cert issue → qr issue → qr verify 结果 Ok（json 解析断言 result=="Ok"）；parse 输出 17 个字段名；qr png 文件头 89 50 4E 47 且长度 > 100；无参退出码 1；错误 hex 退出码 1。
  - 一次真实 shell 冒烟（dotnet run --project src/Jtt1179.Tools -- ca init ... 全链），把输出摘要写入 REVIEW.md。

## WP5.8 主密钥来源与单次消费上限可配（WP6.1 的配置部分）
- 主密钥解析顺序：环境变量 JTT1179_MASTER_KEY（base64）> 配置 Keys:MasterKeyFile（文件内容 base64，文件权限含组/其他写时打警告日志）> Keys:MasterKey（appsettings）；全部为空 → 启动抛 InvalidOperationException（现状保留）。启动校验同步更新。
- IssuerOptions 增加 SingleTransactionLimit（默认 500），IssueEndpoints 使用之（取代硬编码）。Q18 关闭说明写入 REVIEW。
- 验收：2 个用例（env 优先于配置；SingleTransactionLimit 配 100 时 qr 上限 = 100）。

## WP5.9 收尾
- docs/REVIEW.md 追加"M5b 小结"（CLI 命令表、管理端点表、冒烟输出摘要、Q18 处理）；OPEN-QUESTIONS 状态列更新（Q18 已定）。最终报告：改动文件、build/test 摘要、命令/端点清单、偏离项。

## 约束
- 允许修改：src/Jtt1179.Host/**、src/Jtt1179.Tools/**（新建）、tests/Jtt1179.Host.IntegrationTests/**、tests/Jtt1179.Tools.Tests/**（新建）、Jtt1179.sln、Directory.Packages.props（仅新增）、docs/REVIEW.md、docs/OPEN-QUESTIONS.md。
- 允许命令：dotnet、git add/commit（不 push）、python3、一行式 shell 冒烟。
- 不改 Core/Crypto/Issuer/Verifier 源码；不写真实密钥到仓库（冒烟用的临时文件放 /tmp，跑完删）。
