# Jtt1179.Issuer 受理端接入指南

日期：2027-01-01（Asia/Shanghai）。对应任务链 M6b WP6.6d。受理端集成使用本仓库的 Jtt1179.Verifier 验码库（NuGet/项目引用）；所有结果码、Detail 短码、构造签名均与 src/Jtt1179.Verifier/QrCodeVerifier.cs 核对一致（docs/REVIEW.md M6b 小结）。

## 1. 验码流程与 6.3.2 对照

`QrCodeVerifier.VerifyAsync(ReadOnlyMemory<byte> qrBytes)` 内部步骤固定、每步失败即返回。与 JT/T 1179—2018 6.3.2 a)–d)（及 6.6.2）对照：

| 步骤 | 原文 | 实现（QrCodeVerifier.cs） | 失败结果码 |
|---|---|---|---|
| 1 | a) 结构解码（版本 0x80～0xFF） | QrCodeCodec.TryDecode | Malformed / BadVersion |
| 2 | b)1) 中心公钥验证发卡机构公钥证书 | registry 按证书第 3 字段索引取钥 → SM2 验证书签名 | CertificateInvalid（ca-index-missing / ca-signature-invalid） |
| 3 | b)2) 证书公钥验证发卡机构授权签名 | 验第 3～14 字段（含签名） | IssuerSignatureInvalid |
| 4 | b)3) 用户公钥验证用户私钥签名 | 验第 1～16 字段（含机构签名与生成时间） | UserSignatureInvalid |
| 5 | c) 发卡机构代码 + 发码平台编号白名单 | IInteroperableInstitutionSet.Contains（4B+4B 精确匹配） | InstitutionNotListed |
| 6 | d) 有效期 | 证书 MMYY 末日 → 授权过期 → 码有效期（生成时间+有效时间）→ 生成时间不在未来 | CertificateExpired / AuthorizationExpired / QrExpired / NotYetValid |
| 7 | 9.4 b) 防重放 | IReplayStore.TryBeginAsync（键 = 码值哈希，窗口 = 过期时刻+skew−now） | Replay |
| 8 | — | 全部通过 | Ok |

SM2 签名用户 ID 默认 GB/T 32918 的 1234567812345678（OPEN-QUESTIONS Q1 已定）；发码平台配置了 Issuer:Sm2UserId 时，受理端必须传同值。

## 2. C# 用法示例

~~~csharp
using Jtt1179.Verifier;

// 1) 中心 CA 公钥注册表：索引 → 公钥（33B 压缩或 65B 非压缩，同索引重复 Add 覆盖）
var registry = new CertificateAuthorityRegistry();
registry.Add(0x01, centerCaPublicKeyBytes);

// 2) 互联互通白名单：(发卡机构代码4B, 发码平台编号4B)，Add 幂等
var institutions = new InMemoryInteroperableInstitutions();
institutions.Add(issuerCode4, platformNo4);

// 3) 防重放存储 + 时钟
TimeProvider clock = TimeProvider.System;
var replayStore = new InMemoryReplayStore(clock);   // 见下方"生产注意"

// 4) 验码器：clockSkew 与 sm2UserId 见 §4/§1
var verifier = new QrCodeVerifier(
    registry, institutions, replayStore, clock,
    clockSkew: TimeSpan.FromSeconds(30),
    sm2UserId: null);                                // null = 默认 1234567812345678

VerificationReport report = await verifier.VerifyAsync(qrBytes);
if (report.Result == VerifyResult.Ok)
{
    // report.Data 非空：PaymentAccountNo、UserAccountNo、IssuerCode、PlatformNo、
    // UserAccountType、SingleTransactionLimit、CreatedAtUtc、ValidSeconds、IssuerCustomData
    // → 记录交易并受理
}
else
{
    // report.Data == null；按 report.Result / report.Detail 处理（§3）
}
~~~

**生产注意（防重放存储）**：示例的 InMemoryReplayStore 是进程内存实现——仅单实例可用，重启后重放记忆清空，多实例部署会漏判重放。生产/多实例部署必须实现 `IReplayStore`（持久化或共享存储，如 Redis/数据库，键 = 码值 SHA-256，登记窗口 = 过期时刻 + skew − 当前时间）；此为本仓库当前缺口之一（docs/SECURITY-COMPLIANCE.md 9.4 b "多实例部署需共享存储"）。同样，白名单与中心公钥来源在生产应从下发通道持久化装载（宿主内的参考实现是 DbInteroperableInstitutions 每请求查库 + ca_keys 表）。

**线程安全**：CertificateAuthorityRegistry 与 InMemoryInteroperableInstitutions 装载完成后只读并发验码安全；运行中热更新注册表/白名单需自行加锁或替换实例。

## 3. 结果码表（12 个）与处理建议

Detail 为英文短码；失败时 Data 为 null。结果码枚举顺序 = 验证顺序。

| 结果码 | Detail | 含义 | 处理建议 |
|---|---|---|---|
| Ok | ok | 验证通过 | 记录交易、受理 |
| Malformed | decode:TooShort / decode:TooLong / decode:BadDataLength / decode:BadSignatureFormat / decode:BadCertificateLength / decode:BadCustomDataLength / decode:BadFieldLength | 结构非法（长度/长度域/签名格式/自定义域/字段） | 拒绝；采集到的码可能是截屏残缺/非本体系码 |
| BadVersion | decode:BadVersion | 版本字节不在 0x80～0xFF | 拒绝；持续出现联系发码平台核对版本约定（Q16） |
| CertificateInvalid | ca-index-missing | 证书的中心公钥索引未在 registry 登记 | 受理端装载对应索引中心公钥后重验（属受理端配置/数据问题） |
| CertificateInvalid | ca-signature-invalid | 证书中心验签不过（证书被篡改或公钥不符） | 拒绝；联系证书管理中心/发码平台 |
| IssuerSignatureInvalid | issuer-signature-invalid | 发卡机构授权签名验签失败 | 拒绝；码第 3～14 字段被篡改 |
| UserSignatureInvalid | user-signature-invalid | 用户私钥签名验签失败 | 拒绝；码被篡改或脱机补签实现有误 |
| InstitutionNotListed | institution-not-listed | （机构代码,平台编号）不在白名单 | 拒绝；若该机构应已入网，更新白名单后重验 |
| CertificateExpired | certificate-expired | 机构证书过 MMYY 当月最后一天 | 提示用户换卡/联系发卡机构；平台重装新证书 |
| AuthorizationExpired | authorization-expired | 支付账户系统授权过期（第 11 字段） | 提示用户重新生码 |
| QrExpired | qr-expired | 超过生成时间 + 有效时间（第 12 字段，默认 60s） | 提示用户刷新二维码 |
| NotYetValid | not-yet-valid | 生成时间在未来（客户端时钟超前） | 提示用户校准设备时间后重试 |
| Replay | replay | 同一码值重复提交（9.4 b) 防重放） | 拒绝；警惕截屏/转发重放攻击 |

## 4. 时钟偏差（clockSkew）

- 构造参数 `clockSkew` 默认 `default`（= TimeSpan.Zero）；本仓库宿主 DI 注册同样为 0（OPEN-QUESTIONS Q10 假设：默认 0、可配）。
- 影响面：
  - AuthorizationExpired：now > 授权过期 + skew 才判过期（skew 放宽）。
  - QrExpired：now > 生成+有效时间 + skew 才判过期（skew 放宽）。
  - NotYetValid：生成时间 > now + skew 才判"未来码"（skew 放宽）。
  - Replay：登记窗口 = 过期时刻 + skew − now，skew 越大重放记忆保持越久。
  - **CertificateExpired 不受 skew 影响**：按日历日（证书 MMYY 末日）直接比较。
- 建议：受理终端已 NTP 校时的前提下可设 30s，吸收轻微时钟漂移并减少"未来码"误拒；代价是重放记忆窗口相应变长（防重放键在窗口内拒绝同码）。终端无校时保障时不宜放大 skew 掩盖问题。

## 5. 白名单与中心公钥装载

- 来源：互联互通白名单（发卡机构代码+发码平台编号对）与中心 CA 公钥（索引+公钥）由中心/清分结算机构**全量下发**；受理端启动时装载，**下发变更后重新装载**（整体覆盖式更新，与宿主 PUT /admin/whitelist 的整体替换语义一致）。
- 演示装载见 §2：`InMemoryInteroperableInstitutions.Add`（幂等）/ `registry.Add(index, publicKey)`（同索引覆盖）。生产按 §2"生产注意"持久化。
- 中心公钥多索引：证书第 3 字段决定用哪个索引验；建议把中心公布的全部索引都登记（本平台演示常量用索引 0x01）。

## 6. 离线验码

脱机码（发码平台签载体、客户端补生成时间与用户签名，见 docs/CLIENT-INTEGRATION.md §2）与联机码**结构完全相同**（17 字段）。受理端验证流程无需任何区分：仍只需机构证书 + 中心公钥 + 白名单 + 本地时钟 + 防重放存储，**无需联网**——第 16/17 字段由用户私钥签名覆盖，验签通过即证明码在客户端生成时未变。
