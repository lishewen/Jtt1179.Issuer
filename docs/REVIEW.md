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

# M5a 平台宿主小结

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M5a）。

提交链：WP5.1 → WP5.2 → WP5.3 → WP5.6 → WP5.7，每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。

## 改动范围

- src/Jtt1179.Host：Data/（Entities、IssuerDbContext、KeysOptions 等配置类）、PasswordHasher、Auth/（JwtTokenIssuer、OtpStore、SessionValidator、RefreshThrottle、AuthEndpoints）、QrCode/IssueEndpoints、DbInteroperableInstitutions、Program.cs（DI/中间件/种子/路由）、appsettings.json（占位符）、Migrations/（EF Initial）、csproj（EF Sqlite/Npgsql/Design/JwtBearer 包引用）。
- tests/Jtt1179.Host.IntegrationTests：HostTestDb（SQLite 内存）、TestHost + FakeTimeProvider（WAF 基建）、DataModelTests、AuthTests、IssueTests、E2eTests；csproj 加 Mvc.Testing/EF Sqlite 与显式 ProjectReference。
- Directory.Packages.props：新增 Design/Mvc.Testing/Bcl.Cryptography 版本 + CentralPackageTransitivePinningEnabled（见偏离 1）。
- .config/dotnet-tools.json：dotnet-ef 11.0.1 本地工具清单。

## 端点表（MapGroup("/api/v1")）

| 端点 | 方法 | 认证 | 成功 | 失败 |
|---|---|---|---|---|
| /auth/login | POST | 无 | 200 {token, expiresAt, userId, accountNo16} | 401 invalid-credentials；400 invalid-request；403 account-frozen/account-closed |
| /auth/logout | POST | Bearer | 204 | 401 |
| /auth/otp | POST | Bearer | 200 {expiresIn:300}(+code 仅 ExposeInResponse) | 401 |
| /auth/reverify | POST | Bearer | 204（IdentityVerifiedAt=now、ConsecutiveIssues=0） | 401 reverify-failed |
| /me | GET | Bearer | 200 {userId, accountNo16, status, identityVerifiedAt, consecutiveIssues} | 401 session-invalid |
| /qrcode/apply | POST | Bearer | 200 online {qrBase64, createdAtUtc, expiresAt} / offline {payload{version, issuerSignedBytesBase64, issuerSignatureBase64}, validSeconds, authorizationExpiryUtc} | 429 identity-verification-required；403 {reason}；401 |
| /qrcode/refresh | POST | Bearer | 200（同 apply online） | 429 refresh-too-fast + retryAfterSeconds |
| /qrcode/key | POST | Bearer | 200 {publicKeyBase64, privateKeyBase64}（Q9 临时方案） | 401 |

- 认证中间件：UseAuthentication 后的自定义中间件，每个已认证请求经 scoped SessionValidator 校验 jti 会话（存在/未撤销/未过期，9.5 b) 即时下线）。
- JWT：HS256，MapInboundClaims=false（claim 名保持 sub/jti/device/role），ClockSkew 10s，ValidAlgorithms 限 HS256；role=admin 由登录时 Phone == Seed:AdminPhone 赋予。

## 配置项（appsettings.json 占位符 + 环境变量覆盖）

| 键 | 默认 | 说明 |
|---|---|---|
| Database:Provider / ConnectionString | Sqlite / 文件库 | Sqlite 或 Postgres（UseNpgsql） |
| Jwt:SigningKey / Issuer / Audience / LifetimeMinutes | 空 / jtt1179-issuer / jtt1179-client / 120 | SigningKey base64 ≥32B；为空启动抛 InvalidOperationException |
| Issuer:Sm2UserId / ValidSeconds / AuthorizationLifetimeMinutes / MaxConsecutiveIssues / IssueWindowSeconds / MaxRiskLevel / RefreshMinIntervalSeconds | null / 60 / 1440 / 10 / 60 / 2 / 55 | 发码策略与联机授权 |
| Keys:MasterKey | 空 | base64 16B；为空启动抛 InvalidOperationException；KeyProtector SM4-GCM |
| Seed:AdminPhone / AdminPassword | 空 | 库为空时创建 admin（role 按 Phone 比对） |
| Otp:ExposeInResponse | false | 仅测试回显 OTP |

- 启动校验放在 builder.Build() 之后（EF 设计期工具在 Build 处截获，不受影响）。

## 迁移状态（WP5.1 验收 3)

- dotnet new tool-manifest + dotnet tool install --local dotnet-ef（11.0.1）；dotnet ef migrations add Initial 成功；dotnet ef database update 于 SQLite 建齐 7 表（users/user_keys/issued_codes/login_sessions/issuer_profile/institution_whitelist/ca_keys）+ __EFMigrationsHistory。迁移文件随 WP5.1 提交。
- 表名小写蛇形；byte[] 列 HasMaxLength+IsFixedLength；DateTimeOffset 统一 UTC（SQLite 内存测试要求 OFFSET 列不做 ORDER BY，见偏离 6）。

## 测试统计

- Jtt1179.Host.IntegrationTests：16 用例全绿（WP5.1 数据模型 3 + 占位 1 + WP5.2 认证 5 + WP5.3 发码 6 + WP5.6 端到端 1）。
- 全量 dotnet test：212 通过 / 0 失败 / 4 跳过（M1 Q14 Skip + 三个 JTT1179_GENERATE_VECTORS=1 门控生成用例，与前链一致）。
- 每链验收均已跑：登录/双端下线/logout/复核成功失败/OTP 过期、apply online→Verifier Ok、offline→Complete→Ok、连续 3 次超限 429→reverify→200、refresh 节流 55s、冻结 403、未登录 401、审计行数=成功发码数、端到端（seed admin→验 Ok→Replay→联机 Ok→旧 token 401）。

## 与简报描述的差异（偏离项）

1. **Directory.Packages.props 开启 CentralPackageTransitivePinningEnabled + 固定 Microsoft.Bcl.Cryptography 11.0.1**：简报允许"仅新增版本"；还原期 NU1903 报传递依赖 10.0.2 有高危漏洞（GHSA-jhxf-6qff-p2jg / CVE-2026-128145，修复版 10.0.16/11.0.1），且 Tools csproj 不在本链可改范围。传递固定是唯一不动其他 csproj 的全仓库修复路径（CMP 对传递依赖无 PackageVersion 条目不生效）。属"仅新增版本"之外的最小必要属性新增。
2. **QrCodeVerifier 注册为 scoped（简报写单例）**：DbInteroperableInstitutions 按简报签名持 IssuerDbContext（scoped）；单例验码器将捕获长命 DbContext（非线程安全，且 Development 环境默认 scope 校验会拒启）。CertificateAuthorityRegistry 与 InMemoryReplayStore 仍为单例——防重放与注册表语义与简报一致；白名单保持"每次请求查库最新"。
3. **JWT 生命周期校验时钟为库内真实时钟**：IdentityModel.Tokens 8.19.2 的 TokenValidationParameters 无 TimeProvider 注入口（仅实验性 ValidationParameters 有），与"所有时间用 TimeProvider"存在偏差；测试用 FakeTimeProvider 起始后移 1 小时 + LifetimeMinutes=1440 规避（notBefore 恒在过去）。生产运行全部为真实时钟，无实际影响；已记 OPEN-QUESTIONS Q19。
4. **AccountNo16 定长校验在实体 setter 前置**：SQLite/Postgres 不强制 VARCHAR 长度，EF 层 IsFixedLength 不产生客户端校验；长度≠16 抛 ArgumentException（简报验收"长度 17 抛异常"的实现路径）。
5. **offline 审计 CodeHash = SHA-256(IssuerSignedBytes)**：脱机完整码值由客户端补签后才存在，平台侧可哈希的最稳定对象是载体（联机 = 完整码值哈希）。
6. **refresh 节流对 apply 成功同样登记**：9.5 e) "距上次成功发码"按任意成功发码计；refresh 请求检查、apply/refresh 成功都更新 lastOkAt。
7. **单次消费金额上限（表 2 第 9 字段）宿主内固定 500 分**：简报未定义该值配置项（Q6 单位另见）；已记 OPEN-QUESTIONS Q18。
8. **TestHost 构建顺序**：WAF 下 Program.Main 在 host 构建期执行到种子逻辑，TestHost 先用独立 DbContext EnsureCreated 建表再触发 host 构建，否则 Seed 查询缺表。

## 安全红线自查

- 日志/响应无私钥、码值、口令明文：登录口令仅进 PasswordHasher；私钥仅在 Unprotect 后内存中出现；日志配置未输出请求体。
- /qrcode/key 明文下发为简报 Q9 临时方案，生产要求记 OPEN-QUESTIONS Q17。

# M5b 平台宿主小结（管理 API / CLI / 主密钥来源）

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M5b）。

提交链：WP5.4 → WP5.5 → WP5.8 → WP5.9，每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。

## 改动范围

- src/Jtt1179.Host/Admin/AdminEndpoints.cs（新建，管理 API 六端点，RequireAuthorization("admin")）；Program.cs 接线 MapAdminEndpoints。
- src/Jtt1179.Tools：CommandRunner.cs（新建，进程内可测命令执行器）、Program.cs（入口转调）、csproj（引用收窄为 Core/Crypto/Issuer/Verifier + 新增 QRCoder 包引用；移除 Host/QrCode 引用，简报未要求）。
- tests/Jtt1179.Tools.Tests（新建，加入 sln）：CommandRunnerTests 5 用例；tests/Jtt1179.Host.IntegrationTests：AdminTests（6 用例类）、ConfigTests（WP5.8，2 用例）。
- src/Jtt1179.Host/Data/MasterKeyResolver.cs（新建）、KeysOptions（MasterKeyFile）、IssuerOptions（SingleTransactionLimit）、appsettings.json（MasterKeyFile 占位）、QrCode/IssueEndpoints（改用配置上限）。
- docs/REVIEW.md、docs/OPEN-QUESTIONS.md（Q18 状态更新）。

## 管理 API 端点表（/api/v1/admin，全部 RequireAuthorization("admin")；非 admin 403、未认证 401）

| 端点 | 方法 | 成功 | 失败 |
|---|---|---|---|
| /admin/issuer-profile | POST | 200 {issuerCodeHex, platformNoHex, publicKeyCompressedHex}；Sm2.GenerateKeyPair + KeyProtector.Protect 存 ProtectedIssuerPrivateKey；证书列空数组 | 409 already-exists；400 invalid-request |
| /admin/certificate-request | POST | 200 {requestHex(232), publicKeyCompressedHex}；Unprotect → CreateRequest → SignRequest → ToBytes | 409 no-profile；400 invalid-request |
| /admin/certificate | PUT | 200 {centerCaPublicKeyIndex, issuerIdHex, expiryEnd}；存 Certificate/UpdatedAt + upsert ca_keys + registry.Add | 400 certificate-invalid / issuer-mismatch / certificate-expired / invalid-request；409 no-profile |
| /admin/whitelist | PUT | 200 {count}；整体替换（先删后插，单次 SaveChanges 同一事务） | 400 invalid-request |
| /admin/ca-keys | PUT | 200 {index}；upsert ca_keys + registry.Add(index, pub) | 400 invalid-request |
| /admin/status | GET | 200 {hasProfile, hasCertificate, issuerCodeHex, platformNoHex, certificateExpiryEnd, whitelistCount, caKeyIndexes}（不含任何私钥） | — |

## CLI 命令表（jtt1179；stdout 仅一个 JSON 对象缩进 2 空格；错误 stderr 一行 + 退出码 1）

| 命令 | 输出 JSON | 说明 |
|---|---|---|
| ca init --out <file.json> | {centerPrivateKeyHex, centerPublicKeyHex, issuerPrivateKeyHex, issuerPublicKeyHex, certificateHex, requestHex, centerCaKeyIndex}（同时写文件与 stdout） | 固定开发常量：机构代码 E1E2E3E4、serial 000001、expiry 1299、ca-index 01；stderr 一行 WARNING: development/test keys only |
| cert request --issuer-key --issuer-code --platform --expiry --record [--issuer-public-key] | {requestHex, publicKeyCompressedHex} | platform 仅校验格式（表 17 无平台字段）；显式公钥与私钥推导不一致 → 退出码 1 |
| cert issue --center-key --request [--serial 000001] [--expiry 1299] [--ca-index 01] | {certificateHex, centerCaPublicKeyIndex(hex 字符串)} | 缺省值与 ca init 一致 |
| qr issue --cert --issuer-code --platform --issuer-key --user-key --account [--user-account-no(20 个 0)] [--type 00] [--limit 500] [--valid 60] [--auth-expiry now+1440min] [--custom] | {qrBase64, qrHex, createdAtUtc, expiresAt} | 缺省值与宿主默认一致 |
| qr verify --qr --ca(可重复) --whitelist(可重复) [--now] | {result, detail, paymentAccountNo, userAccountNoHex, issuerCodeHex, platformNoHex, accountType, limit, validSeconds, createdAtUtc, expiresAt, customHex} | result 非 Ok 退出码仍 0；输入非法退出码 1；--now 注入固定时钟 |
| qr png --qr --out [--size 512] | {path, bytes} | QRCoder PngByteQRCode，ECC M；pixelsPerModule = max(1, size/模块数) |
| parse --qr | {qrLength, fields:[{no,name,length,hex,value}×17]} | 17 个码字段逐项（名称、长度、hex、可读值），不含证书内部字段 |
| vectors export --out | {count, dir} | 从 CWD 下 vectors/ 复制 *.json（需在仓库根运行） |
| （无参/未知命令） | — | usage 到 stderr，退出码 1 |

## 冒烟输出摘要（真实 shell，仓库根，2027-01-01）

ca init（exit 0，stderr WARNING）→ cert issue（117B 证书：240101000001 12 e1e2e3e4 1299 000001…，234 hex）→ qr issue（332B / 664 hex，createdAtUtc=1798776009）→ qr verify（result=Ok，detail=ok，limit=500，validSeconds=60）→ qr png（1902 字节）→ parse（qrLength=332，fields=17，版本 0x80）→ vectors export（count=10）→ 无参（exit=1，usage）。临时文件在 /tmp 冒烟后已删除，无密钥落仓库。

## WP5.8 主密钥来源与单次消费上限

- 解析顺序：环境变量 JTT1179_MASTER_KEY（base64）> Keys:MasterKeyFile（文件内容 base64；Unix 权限含组/其他写位打警告日志，只记路径不记内容；文件不存在 fail-closed 抛 InvalidOperationException）> Keys:MasterKey（appsettings）；全部为空启动抛 InvalidOperationException（现状保留，消息更新为三来源）。启动校验同步校验 base64 解码后恰 16 字节。
- Issuer:SingleTransactionLimit（uint，默认 500 分）替代 IssueEndpoints 硬编码常量；验收：配 100 → 联机码第 9 字段 = 100（QrCodeCodec.Decode 断言）。

## 测试统计

- 新增 13 用例：AdminTests 6（非 admin 403/未认证 401 全端点遍历、完整管理链含篡改证书 400 与重复建档 409、白名单两次整体替换+空+格式错+/me、ca-keys→发码验码 Ok、失效日期 "0001" → certificate-expired、无档案 409+status）+ Tools.Tests 5（全链 Ok、parse 17 字段、PNG 头 89 50 4E 47 且 >100B、无参退出 1、坏 hex 退出 1）+ ConfigTests 2（env 优先于配置、limit=100 进第 9 字段）。
- 全量 dotnet test：225 通过 / 0 失败 / 4 跳过（M1 Q14 Skip + 三个 JTT1179_GENERATE_VECTORS=1 门控，与前链一致）。

## 与简报描述的差异（偏离项）

1. **"篡改证书首字节"改为篡改被签范围首字节（偏移 6）**：表 18 数字签名只覆盖第 4～12 字段（偏移 6～53），记录头 0x24（偏移 0）不在签名范围，篡改偏移 0 不影响 VerifyCertificate；验收意图是"证书被改必拒"，用例改为篡改证书格式字节 0x12（偏移 6）→ 400 certificate-invalid。
2. **失效日期 "0001"（MM=00）按 certificate-expired 返回**：GetExpiryEnd 对非法 BCD 月份抛 FormatException；简报验收 5) 明确期望 400 certificate-expired，端点把"失效日期无法按 BCD MMYY 解析"归入 expired 分支。
3. **JSON 表示细目（简报未逐项定义）**：PUT /certificate 的 expiryEnd 与 GET /status 的 certificateExpiryEnd 用 "yyyy-MM-dd"；caKeyIndexes 为 int 数组（升序）；PUT /certificate 的 centerCaPublicKeyIndex 与 PUT /ca-keys 的 index 为 int（0～255，与请求 index(0-255) 一致）；响应 hex 一律小写。
4. **CLI JSON 细目**：ca init / cert issue 的中心公钥索引用 hex 字符串（"01"，与 --ca-index <hex2>、--ca index:pubHex 一致）；expiresAt 为 ISO 8601 UTC；qr verify 非 Ok 时数据字段为 null；错误统一 stderr 一行 + 退出码 1（二选一中选 stderr 方案，stdout 保持只有成功 JSON）。
5. **CLI 缺省值**：cert issue --serial 000001 / --expiry 1299 / --ca-index 01；qr issue --user-account-no 全 0（20 hex）、--type 00、--limit 500、--valid 60、--auth-expiry now+1440 分钟——与宿主默认一致。
6. **Tools csproj 引用收窄**：简报列 Core/Crypto/Issuer/Verifier + QRCoder，移除脚手架期的 Host/QrCode 引用（PNG 直接用 QRCoder PngByteQRCode 以支持 --size 目标尺寸换算 pixelsPerModule）。
7. **MasterKeyFile 缺文件 fail-closed**：配置了 Keys:MasterKeyFile 但文件不存在时抛 InvalidOperationException（而非静默回退到 Keys:MasterKey），避免误用弱来源；简报未定义该分支。
8. **issuer-profile 落库 Sm2UserId 取 IssuerOptions.Sm2UserId**：保持 QrCodeIssuer（用 profile 行）与验码器（用 options）的签名 userId 一致；简报请求体无该字段。
9. **vectors export 源目录取 CWD/vectors**：简报写"仓库 vectors/"，CLI 无法定位仓库根，约定在仓库根运行；冒烟与 REVIEW 已注明。

## 安全红线自查

- 日志/响应/CLI 输出无私钥、码值、口令明文；ca init 密钥仅写 --out 指定文件并打 dev/test 告警；MasterKeyFile 告警只记路径。
- 管理 API 全部 admin 策略；/admin/status 不含任何私钥；证书不可解析时 certificateExpiryEnd 为 null。
- 冒烟用密钥由运行时生成，/tmp 临时文件跑完即删；仓库内无任何真实密钥。


## M6a 加固与外部验收

### WP6.1 主密钥轮换 + 日志卫生

- KeyRotationService（Host/Data）：事务内 user_keys.ProtectedPrivateKey 与 issuer_profile.ProtectedIssuerPrivateKey 全部旧主密钥 Unprotect → 新主密钥 Protect，返回改写行数；任一条解密失败（CryptographicException）事务回滚，库中密文不变。KeyProtector 构造前置校验 16 字节长度。
- CLI：jtt1179 keys rotate --provider Sqlite|Postgres --connection <...> --old-master/--new-master <base64|env:VAR>，输出 {rotated, provider, connection}；解析失败（非 base64、非 16 字节、未知 provider、env 未设置）stderr 一行 + 退出码 1（冒烟验证）。Tools csproj 加 Jtt1179.Host 引用（简报允许的两种方式取前者）。
- 集成测试 RotationTests 2 例：轮换后旧密钥 Unprotect 抛 CryptographicException、新密钥解出原明文、行数=3；错旧密钥抛 CryptographicException 且密文逐字节未变（事务回滚）。
- 日志卫生（scripts/log-hygiene-check.sh + log-hygiene-flow.py，/tmp 临时库与临时文件跑完即删）：
  - 源码级：grep Host/Tools 全部 Console.Write*/ILogger.Log* 调用行剥掉 "路径:行号:" 前缀后匹配 PrivateKey|qrBase64|qrHex|Password|MasterKey|SigningKey|token → 0 命中。偏离项：MasterKeyResolver 警告占位符 {MasterKeyFile} 改名 {KeyFilePath}（文件名本身含 MasterKey 会误命中，结构化日志占位符名不进日志输出，语义不变）。
  - 运行级：临时 SQLite 库先 dotnet ef database update（Host 不自动建表），JTT1179_MASTER_KEY/Jwt:SigningKey 走环境变量，seed admin 登录 → 管理 API 建档 → certificate-request → CLI cert issue（中心密钥临时生成）→ PUT certificate → apply online 得到 qrBase64；对 host.log grep 口令明文、token、主密钥/JWT 密钥、中心私钥 hex、码值 base64/hex 共 7 个真实敏感值 → 0 命中。
  - 脚本输出："log-hygiene OK (0 hits)"，退出码 0。
- 全量门禁：dotnet build 0 警告 0 错误；dotnet test 223 通过 / 0 失败 / 4 跳过（与前链一致的向量生成门控）。

### WP6.2 性能基准（BenchmarkDotNet + 端到端时延）

- 工程tests/Jtt1179.Benchmarks（Exe，中央包管理版本统一 0.15.8，已入 sln；BenchmarkDotNet.Artifacts/ 进 .gitignore）。两种模式：
  - 微基准：`dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --filter '*'`（仓库根运行，vectors/ 相对 CWD 读取，与既有向量约定一致）。
    - IssueOnlineBenchmark：m2-qr-min 向量输入 → QrCodeIssuer.IssueOnline（两级 SM2 签名、332B 码值）。
    - VerifierOkBenchmark：m2 码值 + m4-roundtrip 中心密钥 → QrCodeVerifier.VerifyAsync Ok 路径（证书链 + 两级验签 + 白名单 + 有效期；PassThroughReplayStore 排除防重放开销；固定时钟 = 建码 +5s；GlobalSetup 内断言 Ok，不匹配直接失败）。
  - 端到端时延：`dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --latency` → WAF + SQLite 内存库（保持连接）+ 真实时钟；种子 admin 登录 → 管理链建档 → certificate-request → 进程内中心签发 → PUT certificate；预热 30 次、计时 300 次 POST /api/v1/qrcode/apply(online)；输出 p50/p95/p99/max，p95 ≥ 50ms 退出码 1（CI 可门禁）。
- 结果（Apple M4, .NET 11.0.1 Arm64, 3 预热 5 迭代, MemoryDiagnoser，2027-01-01）：
  - IssueOnline：Mean 2.218 ms，Allocated 8.16 MB/op；VerifyOk：Mean 3.227 ms，Allocated 12.95 MB/op。
  - --latency：p50=4.354ms，p95=4.819ms，p99=4.964ms，max=5.189ms → 4.819 < 50ms 阈值，退出码 0。
- 观察（基线记录，非本工作包修复项）：验码单次托管分配 ~13MB、Gen0 回收 ~1.6 次/操作，发码 ~8MB；疑与 SM2 引擎临时分配有关，列为后续优化候选。
- 与简报描述的差异（偏离项）：
  1. BDN 0.15.8 未识别 net11.0 运行时：CsProj 工具链 SDK 校验抛 NotImplementedException；[InProcess] 属性在该路径不生效 → 代码级 ManualConfig + Job.Default.WithToolchain(InProcessEmitToolchain.Instance)（进程内运行，无子项目生成）。
  2. 自定义 exe 入口时 WAF 无法自动定位被测应用内容根（xunit.v3 运行器场景才能自动解析）→ 入口程序集声明 [WebApplicationFactoryContentRoot("Jtt1179.Host", "../../../../../src/Jtt1179.Host", "Jtt1179.Host.csproj", "1")]。
  3. --latency 复用 Host 构建期种子 admin（配置 Seed:AdminPhone/AdminPassword），不再手动插用户（同手机号唯一约束冲突）。
  4. ManageCertificateAsync 链中中心密钥临时生成（非向量密钥），与 M5b AdminTests 同链同语义。

### WP6.3 OpenSSL 独立验签（外部实现交叉验证）

- 环境：`openssl version` → OpenSSL 4.1.1 1 Dec 2026（Library: OpenSSL 4.1.1 1 Dec 2026）；`openssl list -public-key-algorithms | grep -i sm2` 含 OpenSSL SM2 implementation / curveSM2，本机直接可用（无需 docker alpine 备选）。
- 脚本：scripts/verify_vectors_openssl.py（python3 仅标准库 + 调 openssl；临时目录固定 /tmp，跑完 shutil.rmtree 删除，复跑确认无残留）。
- 覆盖 11 组用例：m1-sm2-crosscheck 全部 3 组（65B 非压缩公钥 + data + 64B r||s）；m2-qr-min/mid/max 各 2 组 = 发卡机构签名（证书公钥 = cert[20:53] 压缩解压 65B，验第 3～14 字段）+ 用户签名（码第 10 字段压缩公钥解压，验第 1～16 字段）；m4-roundtrip 2 组（公钥按 inputs 私钥以纯 Python 曲线数量乘推导，与证书/记录公钥比对自检）。
- 构造方法：SPKI 前缀取自 openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 导出公钥的 BIT STRING 内容（unused-bits 字节）之前（本机实测 26 字节 = SPKI 头 + ecPublicKey OID + SM2 曲线 OID 参数 + BIT STRING 头，简报预估"约 23 字节"实际为 26，方法一致）；r||s → DER ECDSA-Sig-Value（INTEGER 高位补 0x00）。
- 命令示例：`openssl pkeyutl -verify -pubin -keyform DER -inkey pub.der -rawin -digest sm3 -pkeyopt distid:1234567812345678 -sigfile sig.der -in data.bin`；distid 与向量签名用户 ID 一致（Sm2.DefaultUserId = 1234567812345678），全部一次通过，无 distid 分歧，无需记 OPEN-QUESTIONS。
- 结果：**openssl cross-check OK: 11/11**（退出码 0）。失败路径另以篡改副本验证：FAIL 行 + openssl 输出细节 + `openssl cross-check FAILED: 10/11` + 退出码 1。
- BTool 解析器核对：环境无 BTool，**未做**（需人工 BTool 核对 1 组码值字段，见 WP6.5 收尾标注）。

### WP6.4 安全条款对照表

- 新建 docs/SECURITY-COMPLIANCE.md：逐条对照 9.3（a–d）、9.4（a–d）、9.5（a–f）、9.6（a–b）、11.x（11.1 a–j、11.2、11.3、11.4、11.5、11.6、11.7、11.8、11.9、11.10.1、11.10.2、11.11 a–c），共 **39 条**。
- 编号依据原文：简报写 9.5(a–e)/9.6(a–d)，spec 原文实际 9.5 为 a)–f) 六项、9.6 为 a)–b) 两项，按简报"按原文子条编号"执行全条列出（文档编号说明中注明）。
- 统计：**满足 11 / 部分满足 16 / 不适用 12**（9.3：0/4/0；9.4：4/0/0；9.5：4/1/1；9.6：2/0/0；11.x：1/11/11）。
- 每条给出条款摘要、结论、满足方式（源码文件:行 / 测试名 / 计划中的外部措施）、备注；部分满足写明缺什么；文末汇总三类缺口（部署 TLS 传输面、客户端侧、防重放多实例共享存储）。
- 落地路径全部经 grep 核实（AuthEndpoints/SessionValidator/IssuancePolicy/IssueEndpoints/KeyProtector/MasterKeyResolver/InMemoryReplayStore/OtpStore/PasswordHasher/Entities/IssuerDbContext 等文件:行，AuthTests/IssueTests/QrCodeVerifierTests/InMemoryReplayStoreTests/RotationTests/AdminTests/E2eTests 等测试名），无编造。

### WP6.5 M6a 收尾小结

- 提交链：WP6.1（9a20b5d）→ WP6.2（2f70a52）→ WP6.3（9c3eeea）→ WP6.4（4a9e39b），每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。
- 全量门禁（本链复跑两次）：build 0 警告 0 错误；test **223 通过 / 0 失败 / 4 跳过**（4 个均为 JTT1179_GENERATE_VECTORS=1 门控的向量生成用例，与前链一致）。
- 性能（WP6.2，Apple M4，.NET 11.0.1）：IssueOnline Mean 2.218ms / VerifyOk Mean 3.227ms；端到端时延 p50=4.354ms、p95=4.819ms（< 50ms 阈值，退出码 0）。
- OpenSSL 交叉验签（WP6.3）：**11/11 通过**（m1×3、m2×6、m4×2），distid = Sm2.DefaultUserId 一次通过，无分歧；失败路径以篡改副本验证退出码 1。
- **BTool 解析器核对：未做**——环境无 BTool（简报预设），需人工用 BTool（https://www.btool.cn/parse-transport-qrcode）核对 1 组码值字段（建议用 vectors/m2-qr-min.json 的 qr_bytes_hex，不得上传生产密钥/码值）；结果请人工补充到本节。
- OPEN-QUESTIONS：本链（WP6.3/6.4/6.5）无新增（未遇标准歧义或停止条件，Q 编号未推进到 Q21）。既有相关项：Q9/Q17（客户端私钥安全存储与下发通道）、Q16（版本取值）、Q19（JWT 时钟）——均已在条款对照表备注引用。
- 偏离项（WP6.3/6.4/6.5）：① SPKI 算法前缀实测 26 字节（简报预估"约 23 字节"），方法一致（BIT STRING 内容前缀拼 04||x||y）；② m4 公钥推导以纯 Python 曲线数量乘实现并与证书/记录公钥比对自检；③ 验签脚本临时目录显式固定 /tmp（tempfile 默认 TMPDIR 指向仓库 .openclaw/tmp，不符合简报要求，已改）；④ 负例路径补充验证（简报仅要求成功路径）。


# M6b 文档（部署/运维/客户端接入/受理端接入）

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M6b）。

提交链：WP6.6a（6ffe6f3）→ WP6.6b（728d805）→ WP6.6c（0910b87）→ WP6.6d（64a96e1）→ WP6.6e（本节），每 WP git commit（未 push）。纯文档链，不改 src/ 与 tests/。

## 文档清单与行数

| 文档 | 行数 | 内容 |
|---|---|---|
| docs/DEPLOYMENT.md | 149 | 前置条件（.NET 11/SQLite/Postgres/TLS 终结要求）、六节配置全表（Database/Jwt/Issuer/Keys/Seed/Otp 含必填/示例占位/默认）、EF 迁移初始化、12 步首次上线流程、测试环境 CLI 对应、已知限制（无内置 TLS/Q17/单实例内存态/无用户注册 API） |
| docs/OPERATIONS.md | 96 | 主密钥停机轮换与回滚（keys rotate 全参数与输出）、备份（密文 + 主密钥分离保管）、日志与审计（issued_codes 只存 SHA-256；log-hygiene 脚本）、证书/授权到期与更新、错误码处置表、监控建议与基准复跑 |
| docs/CLIENT-INTEGRATION.md | 180 | 联机（login/apply/refresh 节流/otp+reverify/429 处理/时钟）、脱机（key→载体→OfflineCompleter.Complete C# 示例→展示约束）、错误处理速查 |
| docs/ACCEPTOR-INTEGRATION.md | 101 | 6.3.2 a)–d) 与 VerifyAsync 8 步对照、C# 用法示例（registry/白名单/replayStore/clockSkew/sm2UserId）、12 结果码 + Detail 短码处置表、clockSkew 影响面与建议值、白名单/中心公钥装载、离线验码 |

## 自检结果（WP6.6e）

- 一次性 python3 检查（/tmp/jtt1179-doccheck.py，不入库）：四份文档中 **15 个 /api/v1/... 路径**逐一 grep src/Jtt1179.Host（MapGroup/MapPost/MapPut/MapGet 字面量）全部存在；**13 个错误字符串**（session-invalid/invalid-credentials/reverify-failed/identity-verification-required/refresh-too-fast/account-frozen/account-closed/risk-level/invalid-request/certificate-invalid/issuer-mismatch/certificate-expired/already-exists/no-profile）字面量全部存在于 Host 或其发码策略来源 Jtt1179.Issuer（risk-level 经 PolicyDecision.Reason 透传为 error 字段）；DEPLOYMENT 的 Section:Property 配置键逐一核对 GetSection 与 Options 属性。**缺失项 = 0**（self-check OK: 0 missing）。
- JSON 示例合法性：四份文档全部 JSON 示例经 python3 json.loads 校验通过（CLIENT-INTEGRATION 两处伪 JSON 速记在提交前已改为表格文字）。
- 标识符核对方式：每个文档写完后 grep src/（-e 处理 -- 前缀参数）确认命令行参数（keys rotate/provider/connection/old-master/new-master、qr png/filter/latency）、响应字段（qrBase64/createdAtUtc/expiresAt/publicKeyBase64/privateKeyBase64/issuerSignedBytesBase64/issuerSignatureBase64/validSeconds/authorizationExpiryUtc/expiresIn/retryAfterSeconds）、结果码与 Detail 短码（12 个结果码、decode:* 8 种、ok/replay 等）真实存在；无编造功能（未写内置 TLS、未写管理 UI、未写用户注册 API）。

## 如实写明的未实现/未实测项

- **Postgres 未实测**：DEPLOYMENT §4 明确开发/测试/冒烟均在 SQLite 上，Postgres（UseNpgsql）上线前需在目标版本演练。
- **在线主密钥轮换未实现**：OPERATIONS §1 按停机步骤写，无管理 API 路径。
- **防重放/节流/OTP 单实例内存态**：ACCEPTOR §2 明确生产/多实例需自实现 IReplayStore 共享存储（SECURITY-COMPLIANCE 9.4 b 缺口）；OPERATIONS/DEPLOYMENT 同步标注。
- **Q17 明文下发私钥**：CLIENT §2.1 与 DEPLOYMENT §7 均写明临时方案性质与生产要求（TLS + 端侧安全存储）。
- **无用户注册 API**：DEPLOYMENT §5 第 12 步如实写"用户由 Seed 或直接写库/后续扩展"。
- **配置热更新未启用**：OPERATIONS §4 注明 Issuer:* 改动需重启（IOptions 快照），呼应 9.5 a) "动态调整"= 配置变更生效。

## 偏离项

1. **性能基准复跑命令**：简报写 `--job short`；代码入口（tests/Jtt1179.Benchmarks/Program.cs）仅拦截 `--latency`，其余参数经 BenchmarkSwitcher 透传，固定配置为代码级 3 预热 5 迭代 + InProcessEmit。OPERATIONS 按 REVIEW M6a 记录的实际命令写 `--filter '*'` 与 `--latency`，并注明 BDN 参数（如 --job）透传语义。
2. **脱机响应无 createdAtUtc 字段**：apply(offline) 响应只含 payload/validSeconds/authorizationExpiryUtc；CLIENT 示例按实际代码与 E2eTests 语义写"第 16 字段生成时间 = 客户端当前时钟"，未虚构平台下发字段。
3. **keys rotate 输出示例**：OPERATIONS 用具体数值 {"rotated":3,...}（简报要求 JSON 合法）；rotated=3 与 RotationTests 行数一致，connection 原样回显已作安全提示。


# M6c 渗透测试修复小结（WP6.5 整改）

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M6c）。

提交链：WP6.9a（2bae8b6）→ WP6.9b（1c76b88）→ WP6.9c（ab3a71d）→ WP6.9d（33d9ae6）→ WP6.9e（本节），每 WP dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。依据 docs/PENTEST-REPORT.md（kali 节点黑盒+灰盒渗透测试，2027-01-01）逐项整改。

## 发现 → 处理 → 对应测试

| 编号 | 处理 | 落地 | 对应测试 |
|---|---|---|---|
| H-1（部署泄露全部密钥） | **部署整改（不改代码）**：密钥注入方式写入 docs/DEPLOYMENT.md §5/§7 与 docs/OPERATIONS.md——systemd 用 EnvironmentFile=（0600）或 LoadCredential=，禁止 --setenv/ Environment= 明文；泄露事件需立即轮换 SigningKey/MASTER_KEY/管理员口令（OPERATIONS §1 keys rotate） | docs/DEPLOYMENT.md、docs/OPERATIONS.md | —（部署面，无代码测试） |
| H-2（/qrcode/key 明文返回支付私钥，可重复读取） | **缓解**：要求 IdentityVerifiedAt 在最近 Issuer:KeyDeliveryVerifyMinutes（默认 5 分钟）内，否则 403 reverify-required；user_keys 加 DeliveredAt 列（迁移 AddKeyDeliveredAt）一次性交付，重复调用 409 key-already-delivered；响应字段不变；长期建议（端侧生成、永不出端）维持 OPEN-QUESTIONS Q17 | src/Jtt1179.Host/QrCode/IssueEndpoints.cs KeyAsync、Data/Entities.cs、Migrations/20270101051935_AddKeyDeliveredAt、appsettings.json | PentestRegressionTests.KeyDelivery_RequiresRecentReverify_AndDeliversOnce、KeyDelivery_VerifyWindowExpiry_Reblocks |
| H-3（口令复核重置实名状态与连续生码计数） | **修复**：reverify method=password 成功只置 IdentityVerifiedAt=now，不再清零 ConsecutiveIssues；method=otp 成功置 IdentityVerifiedAt=now 且清零（9.5 c) "验证身份后放行"仅由 OTP 强因子满足）；新增 ReverifyThrottle（按 userId，连续失败 5 次锁 15 分钟 → 429 reverify-locked，成功清零，过期清理）；同时停用 IssuancePolicy 的 30 分钟 IdentityVerifiedRecently 豁免（见偏离 2） | src/Jtt1179.Host/Auth/AuthEndpoints.cs ReverifyAsync、Auth/ReverifyThrottle.cs、QrCode/IssueEndpoints.cs PrepareAsync | PentestRegressionTests.PasswordReverify_DoesNotReset_ConsecutiveLimitStillBlocks、OtpReverify_ResetsConsecutiveLimit_AllowsIssue、Reverify_FiveConsecutiveFailures_LocksThenUnlocks；AuthTests.Reverify_Password_Success_And_Failure（更新断言计数不变） |
| H-4（OTP 无尝试限制且可离线推算） | **修复**：OtpStore 重写——6 位码由 RandomNumberGenerator 生成（100000–999999），与 JWT SigningKey 彻底解耦；记录 {code, expiresAt, attemptsLeft=5}，每次 POST /auth/otp 重新生成覆盖旧码；Verify 错误递减尝试次数、耗尽立即作废（需重新请求）；正确一次性消费；每次生成/校验顺带清理过期条目（L-3） | src/Jtt1179.Host/Auth/OtpStore.cs | PentestRegressionTests.Otp_FiveWrongAttempts_Invalidates_EvenCorrectCodeRejected（含重发码值不同断言）、Otp_HappyPath_RequestExposeReverify、OtpReverify_ResetsConsecutiveLimit_AllowsIssue；AuthTests.Reverify_Otp_Success_Then_Expired |
| M-1（登录无锁定 + 时序枚举手机号） | **修复**：新增 LoginThrottle（按 phone，连续失败 5 次锁 15 分钟 → 429 login-locked，成功清零，过期清理；不存在的手机号同样计数）；手机号不存在时对固定哑哈希（PasswordHasher.DummyHash，pbkdf2-sha256$100000$16B$32B）执行一次等价 PBKDF2 再返回 401 invalid-credentials；冻结/关闭检查保持在密码校验之后 | src/Jtt1179.Host/Auth/LoginThrottle.cs、AuthEndpoints.cs LoginAsync、PasswordHasher.cs | PentestRegressionTests.Login_FiveFailures_Locks_CorrectPasswordAlsoBlocked、Login_UnknownPhone_SameError_WithEqualizedTiming；AuthTests.Login_Failure_Matrix |
| M-2（refresh 节流按 jti，重登录绕过） | **修复**：RefreshThrottle 改按 userId（string）键控（重登录换 jti 不再绕过）；窗口 = Issuer:RefreshMinIntervalSeconds；超过窗口的条目随访问顺带清理 | src/Jtt1179.Host/Auth/RefreshThrottle.cs、Program.cs、QrCode/IssueEndpoints.cs | PentestRegressionTests.Refresh_ThrottlePersists_AcrossRelogin；IssueTests.Refresh_Throttled_UntilIntervalPassed |
| M-3（非法输入/业务未就绪致 qrcode 端点 500） | **修复**：mode 必须精确为 "online"/"offline"（区分大小写），否则 400 invalid-mode（校验先于档案查询）；issuer_profile 缺失 → 409 no-profile；Certificate 空 → 409 no-certificate；发码路径可预期异常（QrCodeException/FormatException/CryptographicException）→ 400 invalid-request；其余异常由全局处理器兜底（L-2） | src/Jtt1179.Host/QrCode/IssueEndpoints.cs ApplyAsync/PrepareAsync | PentestRegressionTests.Apply_InvalidMode_Returns400、Apply_MissingProfileOrCertificate_Returns409 |
| L-1（种子 GUID 大小写致账户 token 永久失效） | **接受（部署/种子脚本问题，代码不改）**：记 OPEN-QUESTIONS Q21；建户统一走应用层（Seed/后续开户系统）；如直接写库须用与 EF 一致的大写 GUID TEXT | docs/OPEN-QUESTIONS.md Q21 | — |
| L-2（journal 堆栈泄露开发机路径） | **修复**：全局异常中间件捕获未处理异常 → 记日志（含 traceId）→ 返回 500 空体（不返回堆栈）；Host csproj Release DebugType=none + DebugSymbols=false（发布物无 PDB，命令可再显式 -p:DebugType=None）；Xunit 项目不受影响 | src/Jtt1179.Host/Program.cs、Jtt1179.Host.csproj | PentestRegressionTests.UnhandledException_Returns500_WithEmptyBody |
| L-3（内存无界增长 + Server 头暴露技术栈） | **修复**：OtpStore/RefreshThrottle/LoginThrottle/ReverifyThrottle 均带过期清理（各自 WP 内实现）；Kestrel AddServerHeader=false | src/Jtt1179.Host/Auth/*.cs、Program.cs | PentestRegressionTests.Response_NoServerHeader；节流清理行为由各锁定/窗口用例间接覆盖 |

## 测试统计

- 新增 tests/Jtt1179.Host.IntegrationTests/PentestRegressionTests.cs 14 用例（简报 1)–12) 逐条对应，另补 OTP 重发覆盖旧码、key 复核窗口到期重锁两项）；更新 AuthTests.Reverify_Password_Success_And_Failure（口令复核不清零）、IssueTests.ConsecutiveLimit_RequiresIdentityVerification_ThenReverifyAllows（改 OTP 复核）、IssueTests.ApplyOffline_CompletesAndVerifies 与 E2eTests（/qrcode/key 前先 OTP 复核）、E2eFixture（ExposeInResponse=true）。
- 全量 dotnet test：**237 通过 / 0 失败 / 4 跳过**（4 个为 JTT1179_GENERATE_VECTORS=1 门控向量生成用例，与前链一致）；其中 Jtt1179.Host.IntegrationTests 40 用例全绿。
- dotnet build（Debug 与 Release）均 0 警告 0 错误；Release 构建产物确认无 Jtt1179.Host.pdb。

## 与简报描述的差异（偏离项）

1. **简报测试 1)"第 6 次即使给正确码也 401"与复核节流（5 次失败即锁）冲突**：按简报 WP6.9a.2 的锁语义，5 次错误后第 6 次 reverify 落在锁内返回 429 reverify-locked；测试在推进 16 分钟越过锁后验证"正确码也 401"（OTP 已在尝试耗尽时作废），"重新请求的 OTP 与上次不同"照测。
2. **IssuancePolicy 30 分钟 IdentityVerifiedRecently 豁免停用**（Host 侧恒传 false）：IdentityVerifiedAt 为口令/OTP 复核共用时刻，无法区分复核方式且简报未要求加列；保留豁免将使口令复核继续绕过限额（H-3 未真正修复）。限额恢复 = OTP 复核重置 ConsecutiveIssues（9.5 c) "超过限制需要验证用户身份合法性"由 OTP 动态码强因子满足）；窗口自然过期照旧清零。UserRiskState/IssuancePolicy 公共 API 未改。
3. **OtpStore.Generate 保留 (userId, jti, hmacKey) 签名**（简报"接口签名不变"）：jti/hmacKey 不再参与 OTP 推导（H-4 解耦 SigningKey），注释已标注参数仅为兼容保留。
4. **/qrcode/key 复核检查按 IdentityVerifiedAt 字面语义**：口令复核同样刷新 IdentityVerifiedAt（简报 WP6.9a.2 决定），故口令复核后 5 分钟内也可取 key；如需强因子-only 需新增"OTP 复核时刻"列，超出本链范围（未扩大范围）。
5. **简报测试 12) "500 空体"触发方式**：大 body/坏 JSON 在 Kestrel 默认限制/模型绑定下本就不落 500，无法触发未处理异常；改用预置一条 ProtectedPrivateKey 密文损坏的 user_keys 行 → /qrcode/key Unprotect 抛 CryptographicException → 全局兜底 500 空体（同一断言目标：未处理异常路径 500 + 空响应体）。
6. **既有测试联动更新**（上列），属修复行为变更的必要同步；未改 Core/Crypto/Issuer/Verifier 公共 API。

## 安全红线自查

- 新增哑哈希常量为不含任何真实口令的固定串（16B 盐 + 32B 串，仅耗时用途）；日志新增仅记录异常 + traceId + method/path，无敏感值。
- OTP/复核/登录节流均为进程内内存计数（与既有单实例内存态约束一致，DEPLOYMENT §7 已注明多实例限制）。
- /qrcode/key 仍为 Q9/Q17 临时方案（TLS 假设 + 端侧安全存储）；本链交付的限时复核 + 一次性交付为缓解措施，长期方案维持 Q17 待确认。
- 仓库内无真实密钥；测试密钥均随机生成。


