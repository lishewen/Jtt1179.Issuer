# M1 SM2 独立交叉验证

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M1）。

## c) gmssl（Python）独立交叉验签（必做，已完成）

环境：/tmp/jtt1179-venv，`/tmp/jtt1179-venv/bin/pip install gmssl` 安装 gmssl 3.2.2。
gmssl 3.2.2 的 `CryptSM2.verify_with_sm3 / sign_with_sm3` 内部固定使用默认用户 ID
`1234567812345678`（`_sm3_z` 硬编码 `31323334353637383132333435363738`），与本实现
`Sm2.DefaultUserId` 一致，双方可直接互验。

### ① C# 生成向量

```
$ JTT1179_GENERATE_VECTORS=1 dotnet test tests/Jtt1179.Crypto.Tests --filter GenerateCrossCheckVectors
通过: 1  失败: 0  （测试 GenerateCrossCheckVectors_WhenEnvSet）
```

生成 `vectors/m1-sm2-crosscheck.json`：3 组 private_key_hex、public_key_xy_hex（128 字符，
不含 04 前缀）、data_hex、sig_hex（C# BouncyCastle SM2Signer + PlainDsaEncoding 签名）。

### ② python gmssl 验证 C# 签名 + 生成 python 签名

命令与输出原文（脚本 /tmp/sm2cross.py，关键行如下）：

```python
from gmssl import sm2
crypt = sm2.CryptSM2(public_key=c['public_key_xy_hex'], private_key=c['private_key_hex'])
ok = crypt.verify_with_sm3(c['sig_hex'], bytes.fromhex(c['data_hex']))
py_sig = crypt.sign_with_sm3(data)
```

```
$ /tmp/jtt1179-venv/bin/python3 /tmp/sm2cross.py
case1: gmssl.verify_with_sm3(csharp_sig) = True
case2: gmssl.verify_with_sm3(csharp_sig) = True
case3: gmssl.verify_with_sm3(csharp_sig) = True
written: vectors/m1-sm2-crosscheck.json
```

python 侧签名（sign_with_sm3，随机 k）已写入 `vectors/m1-sm2-crosscheck.json`
的 `expected.cases[*].python_sig_hex`：

| case | python_sig_hex |
|---|---|
| 1 | cfc6330a1c0152f65c05ec6ef8bdc212439938d2178564e6ec2e012b18a566c0d8c90a15a4b386b7bdfdefb9f5b484c447685618dbc0c0094abc95b076079c56 |
| 2 | bef1bdee9db6ef3dea2e3ef71316f9e4b7bcd0865923b2472f929dcb7c81e7ad17ed028bacf6fdcbcc1127f1c9be66ffa76b4eb54b80351f4a6fe426d175c43b |
| 3 | fe5a46772e2d93fa3b9f76e4a39e3143f2240e148453b53bb8cb7c20e12d84a2ac02a60404c157314892d5578053bebfde6802a345212c5395e381deaff28f74 |

### ③ C# 验证 python 签名（正常模式测试）

```
$ dotnet test tests/Jtt1179.Crypto.Tests --filter "FullyQualifiedName~Sm2SignTests"
已通过! （含 CrossCheck_CSharpSignatures_Verify、CrossCheck_PythonSignatures_VerifyWithCSharp）
```

结论：BouncyCastle SM2Signer(PlainDsaEncoding) 与 gmssl 3.2.2 双向互验通过（3 组 × 双向）。

## d) GM/T 0003.2—2012 附录 A 向量（未完成，记 OPEN-QUESTIONS Q15）

尝试方式（2027-01-01）：

```
$ curl https://raw.githubusercontent.com/guanzhi/GmSSL/master/tests/sm2signtest.c
→ 404；develop 分支、GmSSL/GmSSL、test/、tests/sm2test.c 等路径变体均 404；
  web_fetch（Firecrawl）与 exa 抓取亦不可达；同主机 novotnyllc/bc-csharp 镜像返回 200，
  说明 raw.githubusercontent.com 主机可达，疑为该仓库/路径在代理层被拦截。
```

按简报"一次尝试不成功即记入 OPEN-QUESTIONS（写明尝试方式）并跳过，不要反复调试"：
未实现 FixedKSecureRandom 复现，也未凭记忆拼凑附录 A 期望值。
SM2 语义正确性由 c) 双向交叉验证覆盖。

## 附：BouncyCastle 实际 API 与简报描述的差异（已按实际 API 实现同等语义）

- BouncyCastle.Cryptography 2.7.0 的 `SM2Signer` **没有** `WithId(byte[])` 方法；用户 ID 通过
  `new ParametersWithID(ICipherParameters parameters, byte[] id)` 包裹参数传入（bc-csharp 源码确认：
  `Init` 中 `parameters is ParametersWithID` 取出 ID，否则使用内置默认 ID "1234567812345678"，
  与 GB/T 32918 默认一致）。本实现 `Sm2.Sign/Verify` 均显式传 `ParametersWithID`。
- 平铺 r||s 编码类的实际类型名为 `Org.BouncyCastle.Crypto.Signers.PlainDsaEncoding`
  （非简报所写 `PlainDSAEncoding`），用法不变：`new SM2Signer(PlainDsaEncoding.Instance)`。
- `Org.BouncyCastle.Security.SecureRandom` 继承自 `System.Random`（非
  `System.Security.Cryptography.RandomNumberGenerator`），存在可重写的
  `NextBytes(byte[])` 与 `NextBytes(byte[], int, int)`。

## M1 收尾备注（2027-01-01）

- 提交链：WP2.1 → WP1.1 → WP1.2 → WP1.3 → WP1.4 → WP1.5 → WP1.6，每 WP 均 dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。
- 最终全量：dotnet test 成功 86、失败 0、跳过 3（Q14 简报向量用例 + 两个 JTT1179_GENERATE_VECTORS=1 门控的向量生成用例）。
- 偏离与问题：Q13（服务标识 01 01 00 00 待中心确认）、Q14（简报 SM3 64B 期望值与 GB/T 32905 示例二不符，测试保留简报值 Skip、另以标准值用例全绿）、Q15（GmSSL 附录 A 向量文件不可达，未做固定 k 复现）。
- BouncyCastle API 差异见上文"附"节：SM2Signer 无 WithId（用 ParametersWithID）；PlainDsaEncoding 命名大小写。


# M2 码结构与编解码小结

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M2）。

提交链：WP2.2 → WP2.3 → WP2.4a → WP2.4b → WP2.5 → WP2.6，每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。

## 改动范围

- src/Jtt1179.Core：QrCodeData.cs、QrCodeCodec.cs（Encode/Decode/TryDecode + internal WriteFields 单一偏移来源）。
- src/Jtt1179.QrCode：BinaryQrCode.cs（PNG/SVG/灰度渲染 + 灰度解码）。
- tests：Core.Tests（QrCodeDataTests、QrCodeCodecTests、VectorJson）、QrCode.Tests（BinaryQrCodeTests、PngRoundtripTests、PngToLuminance、QrVectorLuminanceTests、TestQr）、Crypto.Tests（M2QrVectorTests、VectorJson.GetHex）。
- Directory.Packages.props 仅新增 2 个包版本（见下）。

## 向量清单（vectors/）

| 文件 | 内容 | 断言方式 |
|---|---|---|
| m2-qr-decode-332b.json | python3 按 SPEC §2 偏移量表手工拼装 332B（签名为固定测试字节，首字节 0x15） | Decode 后 17 字段逐一等于记录；签名字段只断言长度 65 + 首字节 0x15；Encode(Decode(bytes)) 逐字节还原 |
| m2-qr-min.json | 版本 0x80、无自定义域、332B；密钥复用 m1-sm2-crosscheck case1（用户）+ m1-cert-issue（证书/发卡机构） | 非签名字节逐一相等（跳过 [198+N,263+N) 与 [267+N,332+N)）；两段签名 Sm2.Verify（证书公钥验第 3～14，码内用户公钥验第 1～16）；issuer_signed_bytes 逐字节相等 |
| m2-qr-mid.json | 版本 0x9A、自定义域 5B（0102030405）、337B | 同上 |
| m2-qr-max.json | 版本 0xFF、自定义域 32B（00..1F）、364B | 同上 |

生成命令：'JTT1179_GENERATE_VECTORS=1 dotnet test --filter GenerateQrVectors_WhenEnvSet'（Crypto.Tests 门控用例）；两级签名顺序 = 先对第 3～14 字段签发卡机构签名，再对含该签名的第 1～16 字段签用户签名。固定业务字段：支付账户号 1234567890123456、用户账户号 01..0A、发卡机构代码 = 证书 11010800、平台编号 21 22 23 24、账户类型 0x01、单次上限 500、授权过期 = 1735693200、有效时间 60、生成时间 1735689600。

## QRCoder/ZXing 实际 API 与简报描述的差异（按实际 API 实现同等语义）

- **QRCoder 1.10.0 没有 PayloadGenerator.Bytes**（XML 文档与程序集均无该类型，也无 BinaryEncoding/forceBinaryEncoding）：改用 'QRCodeGenerator.CreateQrCode(byte[], ECCLevel)' 字节重载——byte 模式、无 UTF-8 转换，与简报语义等同。
- **ZXing.Net 0.16.11 没有 ByteLuminanceSource**：改用 'new RGBLuminanceSource(gray8, width, height, RGBLuminanceSource.BitmapFormat.Gray8)'——逐字节灰度，语义等同。
- **ZXing.Net 0.16.11 decode(image) 无 hints 时对部分版本/掩码组合检测失败**（实测 332B 载荷 ECC L/v12 返回 null，Q/H/M 及其他 L 载荷均正常）；传含 PURE_BARCODE=false 键的 hints（语义与默认假设一致）后全部通过；TRY_HARDER=true 反而失败。TryDecodeLuminance 固定传该 hints，代码内有注释。
- **QRCoder 1.10.0 的 QRCodeData.ModuleMatrix 为 List<BitArray>，且自带每侧 4 模块静区**：RenderLuminance 尺寸 = (ModuleMatrix.Count + 2×MarginModules) × PixelsPerModule，QRCoder 静区 + MarginModules 叠加只会扩大静区，不影响解码（实测）。
- **C# 数组 range 切片在 Span 参数位上是复制语义**（'arr[i..]' 为 GetSubArray 拷贝，写穿失败）：Encode 追加用户签名一律用 'bytes.AsSpan(offset)'；Span 上的 [i..] 才是视图。

## PNG 解码方式（WP2.4b）

tests/Jtt1179.QrCode.Tests 的 PngToLuminance：SkiaSharp SKBitmap.Decode(PNG) → 逐像素 BT.601 (77R+150G+29B)>>8 → BinaryQrCode.TryDecodeLuminance(gray8, width, height)。三组载荷（332B/364B/340B 随机）PNG → 灰度 → 解码字节全部相等。

## 新增包及版本（Directory.Packages.props，仅测试项目引用）

- ZXing.Net.Bindings.SkiaSharp 0.16.25（依赖 ZXing.Net 0.16.11 —— 与现有核心版本完全一致，无降级）
- SkiaSharp 4.159.0（绑定要求 ≥ 4.154.0；取最新稳定版；macOS arm64 nativeassets 随包还原）

## M2 收尾备注

- 全量：dotnet test 成功 137、失败 0、跳过 3（M1 Q14 Skip 用例 + 两个 JTT1179_GENERATE_VECTORS=1 门控生成用例：m1-cert 与 m2-qr）。
- 每个错误码（TooShort/TooLong/BadVersion/BadDataLength/BadSignatureFormat/BadCertificateLength/BadCustomDataLength/BadFieldLength）至少一个负例；TryDecode 另有 200 组任意字节 fuzz（不抛异常）。
- UserSignedBytes/Encode 要求 IssuerSignature 65B、Encode 额外要求 UserSignature 65B，IssuerSignedBytes 不要求签名已填——为 M4 脱机补签流程（先 3～14 后 1～16）保留。
- 无新增 OPEN-QUESTIONS（未遇标准歧义/停止条件；库 API 差异如上，均为实现细节）。

## M2 主会话评审（GLM-5.4，2027-01-01）

- 全量重编：build 0 警告 0 错误；test 137 通过 / 0 失败 / 3 跳过（3 个均为环境变量门控的向量生成器）。红检查：改 332→333 后 Core.Tests 2 失败，git checkout 还原并 --no-incremental 重编后全绿。
- 独立交叉验证（scripts/verify_vectors.py，python gmssl，不依赖 C# 代码）：m2-qr-min/mid/max 三组按 SPEC 偏移解析全部字段与 inputs 一致；发卡机构签名（证书公钥）、用户签名（码内公钥）、证书链（中心私钥推导的中心公钥验证书第 4～12 字段）四级验签全部为真。
- SkiaSharp / ZXing.Net.Bindings.SkiaSharp 只出现在 tests/Jtt1179.QrCode.Tests；生产项目仅 QRCoder + ZXing.Net 核心。
- 备注：TryDecode 的兜底 catch 返回 false 且 error=None，调用方只看 bool 时无影响，M3 验码器按"非 True 即 Malformed"处理。


# M3 验码器小结

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M3）。

提交链：WP3.1 → WP3.2 → WP3.3 → WP3.4，每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。

## 改动范围

- src/Jtt1179.Verifier：CertificateAuthorityRegistry、IInteroperableInstitutionSet + InMemoryInteroperableInstitutions、VerifyResult/VerificationReport、IReplayStore、QrCodeVerifier、InMemoryReplayStore。
- tests/Jtt1179.Verifier.Tests：FakeTimeProvider（自写 : TimeProvider，不新增包）、TestCodeFactory、TestReplayStores（SingleUse/PassThrough 两桩）、CertificateAuthorityRegistryTests、InMemoryInteroperableInstitutionsTests、QrCodeVerifierTests、InMemoryReplayStoreTests、PerformanceSmokeTests。
- vectors/m3-verify-matrix.json（新增）。

## 结果码矩阵（结果码 → 用例）

| 结果码 | 用例 | 机制 |
|---|---|---|
| Ok | ok-min / ok-mid / ok-max | m2 三组向量 @ clock = created+30s；Data.PaymentAccountNo == "1234567890123456" |
| Ok | skew-ok | clock = created+90s，skew = 60s |
| Malformed | malformed-random-332b | 固定 332B 常量（byte[0]=0x80，byte[i]=(i*7+11)&0xFF）→ detail "decode:BadDataLength" |
| BadVersion | bad-version | 码内偏移 0 ^0xFF（0x80→0x7F）→ "decode:BadVersion" |
| CertificateInvalid | cert-ca-index-missing | 码内偏移 8 ^0x03（中心 CA 公钥索引 0x01→0x02 未注册）；另有空注册表桩级用例（简报"不注册中心索引"） |
| CertificateInvalid | cert-ca-signature-invalid | 码内偏移 10 ^0x01（证书第 5 字段，落在被签的第 4～12 字段内） |
| IssuerSignatureInvalid | issuer-signature-invalid | 码内偏移 120 ^0x01（支付账户号首字节，发卡机构签名覆盖 3～14） |
| UserSignatureInvalid | user-signature-invalid | 码内偏移 263 ^0x01（生成时间首字节，仅用户签名覆盖 1～16） |
| InstitutionNotListed | 白名单为空（桩级） | 第 6/7 字段在发卡机构签名覆盖范围内，码值补丁必先命中 IssuerSignatureInvalid，无法用补丁表达 |
| CertificateExpired | certificate-expired | clock = 2100-01-01T00:00:00Z（证书失效 1299 → 2099-12-31） |
| AuthorizationExpired | authorization-expired | clock = created+3601s（授权过期 created+3600；步骤 6 内先于 QrExpired 判定） |
| QrExpired | qr-expired | clock = created+61s，skew 0（expiresAt = created+60，严格大于才判过期） |
| NotYetValid | not-yet-valid | clock = created−1s，skew 0 |
| Replay | 同码两次 VerifyAsync（桩级） | 第一次 Ok、第二次 "replay" |

## skew 行为

- 证书过期按 UTC 日期比较（DateOnly 对当月最后一天）；授权过期按 Unix 秒、码有效期按秒级时间戳比较，均加 skew 秒放宽：now.ToUnixTimeSeconds() > AuthorizationExpiryUtc + skew、now > expiresAt + skew、created > now + skew（边界为闭区间，严格大于才失败）。
- 防重放登记窗口 = expiresAt + skew − now，登记过期时刻 = now + window = expiresAt + skew，与码值失效时刻一致。
- 验证：clock = created + 90s、skew = 60s → Ok（矩阵 skew-ok 用例）。

## 防重放（WP3.3）

- InMemoryReplayStore：键 = SHA-256(qrBytes) 小写 hex；TryBeginAsync 先清理已过期项（expiresAt <= now 移除），键存在且未过期 → false，否则登记 → true；Count 读取前先清理。
- 用例：同码第二次 false；clock 推进超过 window 后同码 true；Count 2 → 清理后 1；验码器级"推进一个完整窗口（30s）后同码再次 Ok"——推进到 now == expiresAt 时登记恰好过期（<= 清理）且码值尚未过期（> 才判过期），两个边界条件在同一时刻翻转，行为确定。

## 性能实测（WP3.3 冒烟，m2-qr-min 332B，PassThrough 桩，预热 50 次 + 计时 1000 次）

| 轮次 | p50 | p95 | max |
|---|---|---|---|
| 1 | 3.345ms | 3.448ms | 3.749ms |
| 2 | 3.348ms | 3.448ms | 4.481ms |

- 断言 p95 < 100ms 通过（每次 VerifyAsync 含 3 次 SM2 验签）；PLAN §5 目标 p95 < 30ms 同样满足，距标准"读取到验证成功 ≤ 300ms"（L977）余量约 87 倍。正式基准（BenchmarkDotNet）按计划放 M6 WP6.2。

## 向量清单（本链新增）

- vectors/m3-verify-matrix.json：14 用例 = Ok×4（ok-min/mid/max + skew-ok）、Malformed×1、BadVersion×1、CertificateInvalid×2、IssuerSignatureInvalid×1、UserSignatureInvalid×1、CertificateExpired×1、AuthorizationExpired×1、QrExpired×1、NotYetValid×1；random 用例内嵌固定 332B 常量 hex 以便回归。

## 与简报描述的差异（按实际 API 实现同等语义）

1. 简报步骤 2 写"cert.Signature.Raw[1..]"：IssuerCertificate.Signature 实为 byte[] 64B r||s（表 18 第 13 字段，无 0x15 格式字节、无 Raw 属性），直接传 Sm2.Verify；两段码签名按 Sm2Signature.Raw[1..] 去 0x15。
2. m1-cert-issue.json 的 inputs 无完整 certificate_hex：CenterCaPublicKeyIndex 改读 expected.center_ca_public_key_index_hex（即证书第 3 字段记录值，语义不变）。
3. 矩阵中 ca-index-missing 以"偏移 8 异或"补丁表达注册表查找失败路径（与"不注册"命中同一分支）；简报"不注册中心索引"另以空注册表桩级用例覆盖。
4. InstitutionNotListed 无法用码值补丁表达（第 6/7 字段被发卡机构签名覆盖），以"白名单为空"桩级用例覆盖（简报验收原文即此机制）。
5. xunit.v3 分析器约束：XUnit1051 要求异步调用显式传 TestContext.Current.CancellationToken、XUnit1031 禁止 .Result 阻塞——VerifyAsync 调用均显式传 token，存储用例改 async/await。

## OPEN-QUESTIONS

无新增（未遇标准歧义/停止条件；公共 API 未改动）。

## 测试统计

- Jtt1179.Verifier.Tests：15 用例全绿（注册表 4 + 白名单 1 + 验码矩阵与桩级负例 4 + 防重放 4 + 性能冒烟 1 + 占位 1）。
- 全量 dotnet test：146 通过 / 0 失败 / 3 跳过（M1 Q14 Skip + 两个 JTT1179_GENERATE_VECTORS=1 门控生成用例，与前两链一致）。

# M4 发码核心小结

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M4）。

提交链：WP4.1 → WP4.2 → WP4.3 → WP4.4 → WP4.5，每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。

## 改动范围

- src/Jtt1179.Issuer（新项目文件）：IssuerModels.cs（IssuerProfile / IssueRequest / IssueOptions / IssuedQrCode）、QrCodeIssuer.cs（IssueOnline / IssueOffline）、OfflineCompleter.cs（OfflinePayload / Complete）、UserKeyService.cs（UserKeyMaterial）、IssuancePolicy.cs（AccountStatus / UserRiskState / PolicyDecision / IssuancePolicyOptions）。
- tests/Jtt1179.Issuer.Tests：csproj 新增对 Jtt1179.Verifier 的 ProjectReference；VectorJson、TestIssuer、CodeBytes、FakeTimeProvider、ClosedLoop（测试辅助），QrCodeIssuerTests、OfflineCompleterTests、IssuancePolicyTests、UserKeyServiceTests、ClosedLoopTests。
- vectors/m4-roundtrip.json（新增，JTT1179_GENERATE_VECTORS=1 门控生成）。

## 发码编排（PLAN §4.1 / 6.3.1、6.6.1）

- IssueOnline：① Sm2.FromPrivateKey 推导 33B 压缩公钥（request.UserPublicKey33 非空且不一致 → ArgumentException，防公钥错绑）→ ② 构造 QrCodeData（两段签名先占位 0x15 + 64 个 0）→ ③ Sm2.Sign(机构私钥, IssuerSignedBytes) 签第 3～14 字段 → ④ Sm2.Sign(用户私钥, UserSignedBytes) 签第 1～16 字段（含真实机构签名与生成时间）→ ⑤ QrCodeCodec.Encode + ExpiresAt = Now + ValidSeconds。偏移逻辑零复制（复用 IssuerSignedBytes()/UserSignedBytes()/Encode）。
- IssueOffline：公钥必须由请求提供（平台不持用户私钥），返回 OfflinePayload(0x80, IssuerSignedBytes(195+N), IssuerSignature65)；第 2 字段（数据长度）由客户端编码自算。
- OfflineCompleter.Complete：按 docs/SPEC-QRCODE.md §2 表 2 偏移手工解析第 3～14 字段（本仓库唯一手写偏移解析处，常量注释标明来源；N 以 payload 长度为准，第 13 字段长度字节被篡改时仍可编码、验签必败），补第 16 字段生成时间与第 17 字段用户签名后 Encode。
- 版本固定 0x80：PLAN 版本范围 0x80～0xFF，本实现取下界常量 QrCodeIssuer.Version = 0x80，不随机构/业务变化；m2-qr-mid/max 向量版本 0x9A/0xFF 的差异仅影响第 1 字节（两者均在验码器合法区间内，闭环不受影响）。可配置性记 OPEN-QUESTIONS Q16。

## 闭环统计（WP4.4，Issuer.Tests 引用 Jtt1179.Verifier）

- 随机 1000 组（种子 20270101，每次全新中心/机构/用户密钥 + 证书签发；CreatedAt = 1735689600 ± 86400s 随机、自定义域 0～32B 随机、ValidSeconds 60）：IssueOnline → VerifyAsync（clock = CreatedAt+30s）全部 Ok，Data.PaymentAccountNo 一致。测试项目总时长约 10.4s（含该组 ~1000 次完整"证书签发 + 双签发码 + 三重验签"闭环）。
- 脱机闭环：IssueOffline → Complete → VerifyAsync Ok；篡改载体第 120 字节（支付账户号，码内绝对偏移 123 所在字段）后 Complete 正常编码 → VerifyAsync == IssuerSignatureInvalid。
- m4-roundtrip 固定向量：非签名区间逐字节相等 + VerifyAsync Ok（签名随机化只记录不断言）。

## 字段篡改 → 结果码表（Theory，首字节 ^0x01，载体 m2-qr-mid 输入、自定义域 5B）

| 字段 | 码内绝对偏移 | 结果码 | 机制 |
|---|---|---|---|
| 1 版本 | 0 | UserSignatureInvalid | 0x80^0x01=0x81 仍在 0x80～0xFF，仅用户签名（覆盖 1～16）失效 |
| 2 数据长度 | 1 | Malformed | 331≠总长-3，decode:BadDataLength |
| 3 证书（记录头） | 3 | IssuerSignatureInvalid | Parse 不校验记录头；头不在 CA 签名范围（4～12）内，机构签名覆盖 3～14 |
| 3 证书（偏移 7） | 10 | CertificateInvalid | CA 签名覆盖证书第 4～12 字段（简报"证书内偏移 7"附加行） |
| 4 支付账户号 | 120 | IssuerSignatureInvalid | 签名覆盖 3～14 |
| 5 用户账户号 | 136 | IssuerSignatureInvalid | 同上 |
| 6 发卡机构代码 | 146 | IssuerSignatureInvalid | 同上 |
| 7 发码平台编号 | 150 | IssuerSignatureInvalid | 同上 |
| 8 用户账户类型 | 154 | IssuerSignatureInvalid | 0x01→0x00 非保留值，解码仍通过 |
| 9 单次消费上限 | 155 | IssuerSignatureInvalid | 0x0001F4 仍在 3B 范围 |
| 10 用户公钥 | 158 | IssuerSignatureInvalid | 0x03→0x02 前缀仍合法 |
| 11 授权过期时间 | 191 | IssuerSignatureInvalid | 签名覆盖 |
| 12 有效时间 | 195 | IssuerSignatureInvalid | 60→61 |
| 13 自定义域长度 | 197 | Malformed | 5→4 与总长不符，decode:BadCustomDataLength |
| 14 自定义域 | 198 | IssuerSignatureInvalid | 签名覆盖 |
| 15 机构签名（格式字节） | 203 | Malformed | 0x15→0x14，decode:BadSignatureFormat |
| 15 机构签名（r 首字节） | 204 | IssuerSignatureInvalid | 格式字节之后的签名本体（简报预期行） |
| 16 生成时间 | 268 | UserSignatureInvalid | 仅用户签名覆盖 |

## 与简报描述的差异（按实际语义记录）

1. 第 1 字段首字节 ^0x01 后 0x81 仍在版本区间，实际 UserSignatureInvalid；简报预期"Malformed 或 BadVersion"仅在翻转越界（如 ^0xFF）时成立（M3 矩阵 bad-version 已覆盖该路径）。
2. 第 13 字段（长度字节）与第 15 字段（0x15 格式字节）首字节被解码前置校验拦截，实际 Malformed；简报预期的 IssuerSignatureInvalid 另以偏移 204（r 首字节）行覆盖。
3. 脱机/联机对比：第 15 字段为 SM2 随机签名，两次独立发码不可能逐字节重合；改为断言"载体第 3～14 字段与联机码逐字节相等 + 补签后除两段签名区间外逐字节相等 + 双签名各自验签通过"，语义等价且更强。
4. m2-qr-mid/max 版本 0x9A/0xFF：断言第 1 字节为 0x80 后自第 1 字节之后比对（简报即此设计）。
5. InMemoryReplayStore 构造函数带 TimeProvider（M3 实现），测试内与时钟共用同一 FakeTimeProvider。

## OPEN-QUESTIONS

新增 Q16（版本固定 0x80 的可配置性）；其余无。

## 测试统计

- Jtt1179.Issuer.Tests：43 用例全绿（WP4.1 发码 7 + WP4.2 脱机 4 + WP4.3 策略/密钥 10 + WP4.4 闭环 20（随机 1000 组 1 + 篡改理论 18 + 脱机闭环 2 + 向量回归 1，其中生成用例按门控跳过）+ 门控生成 1）。
- 全量 dotnet test：193 通过 / 0 失败 / 4 跳过（M1 Q14 Skip + 三个 JTT1179_GENERATE_VECTORS=1 门控生成用例）。
