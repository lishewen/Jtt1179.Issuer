# JT/T 1179—2018 交通一卡通二维码发码平台 自研计划

版本：v1.2（2027-01-01）　目标运行时：C# / .NET 11（本机 SDK 11.0.101）　仓库根：/Volumes/SSD/Source/Jtt1179.Issuer（git 管理；GitHub 私有仓库，禁止公开）

## 0. 阅读指南

- 本计划面向执行者 GLM-5.3-Flash：**所有设计决策已定**，公共 API、文件名、测试名都写死；Flash 只按"任务链"逐个 WP 实现，遇到标准歧义或任何设计选择立即停下，记录到 docs/OPEN-QUESTIONS.md 并报告，不得自行决定。
- 设计与评审由 GLM-5.4（主会话）负责：每条任务链结束后读真实 diff、复跑验收命令。
- 标准原文逐字抽取在 spec/JTT1179-2018.txt（全角字符，36 页，带 `## Page N` 标记）。本计划用"原文 Lx–Ly"引用行号；Flash 读原文时用 `read` 工具的 offset/limit，不要整文件读。
- 标准页码 ≈ PDF 页码 − 4。

### 0.1 原文行号索引（已核对）

| 内容 | 行号 |
|---|---|
| 术语和定义（3.3 发码平台、3.5 发卡机构、受理终端） | L115–L170 |
| 5 应用场景（被扫模式） | L188–L189 |
| 6.1 体系架构 + 表 1 各系统功能 | L190–L216 |
| 6.2 工作流程 a)–h) | L219–L243 |
| 6.3.1 申请二维码（联机/脱机发码） | L246–L264 |
| 6.3.2 受理终端验证二维码（验签 3 步 + 有效性） | L266–L288 |
| 6.4 中心公钥证书下发流程 | L309–L315 |
| 6.5 发卡机构公钥证书申请流程 | L316–L331 |
| 6.6.1 数据加密流程（两级签名、用户密钥存储） | L332–L345 |
| 6.6.2 受理终端验签流程 | L346–L358 |
| 7.1 二维码数据结构 + 表 2（17 字段） | L360–L408 |
| 7.2 数据签名 表 3（0x15 + r||s，65B） | L409–L414 |
| 7.3 编码格式（二进制，GB/T 18284） | L415–L417 |
| 8.2.9 白名单下发文件 BCBN | L828–L838 |
| 9.1 密钥与算法（GB/T 32918） | L846–L851 |
| 9.2.1 表 17 发卡机构公钥证书请求文件（116B） | L853–L879 |
| 9.2.2 表 18 发卡机构公钥证书（117B） | L880–L905 |
| 9.3 通信安全 | L906–L912 |
| 9.4 信息安全（防重放、完整性） | L913–L918 |
| 9.5 支付安全（分钟级时效、单设备、连续生码限次、每分钟更新） | L919–L927 |
| 9.6 用户安全（身份验证方式） | L928–L932 |
| 10.1 受理终端通用要求（白名单、签名验证） | L933–L947 |
| 10.7 二维码读取器（300ms、1–10cm、纠错 ≥7%） | L970–L990 |
| 11.1–11.11 客户端软件要求（存储、显示、通信、安全机制） | L999–L1074 |
| 附录 A 符号定义（a/n/cn8/ans/B 等） | L1077–L1112 |
| 附录 B TLV 与扫码信息示例 | L1113–L1139 |
| 8.2 清分结算文件接口（后期里程碑） | L418–L845 |

另一份原文 spec/JT978.2—2023.txt（JT/T 978.2—2023 城市公共交通 IC 卡技术规范 第 2 部分，155 页；本项目只用于用户账户类型取值）：

| 内容 | 行号 |
|---|---|
| 表 A.1 发卡机构特殊数据元 DF11（第 20 字节卡种类型） | L1715–L1750 |
| 前言：2015 版 → 2023 版卡种类型改动 | L58–L66 |

## 1. 目标与范围

### 1.1 要做什么
按 JT/T 1179—2018 实现一个**发码平台**（标准 3.3：生成互联互通二维码、认证用户身份、控制发码与交易风险），并附带一个**受理端验码库**作为测试神谕和对接工具。

### 1.2 范围
| 层 | 内容 | 里程碑 |
|---|---|---|
| 核心 | 码数据结构编解码、SM2 两级签名、中心 CA → 发卡机构证书链、联机/脱机发码、验码、防重放 | M1–M4 |
| 平台 | 用户认证与单设备会话、用户密钥分配与密文存储、发码策略（时效/限次/身份复核）、管理 API、CLI | M5 |
| 加固 | 密钥管理、审计、性能基准、安全条款对照、外部交叉验证、文档 | M6 |
| 延伸（可选） | 交易记录 TLV/文件接口（第 8 章）、白名单文件 BCBN 解析、受理终端摄像头模拟 | M7 |

### 1.3 明确不做
收单机构系统、清分结算系统、受理终端硬件/固件、客户端 App UI（只定义接口契约和一个最小示例）。

## 2. 关键事实（实现前必须知道）

- 码结构 17 字段（表 2，原文 L376–L408）：版本 1B（0x80–0xFF）、长度 2B（= 第 3～17 字段总长）、发卡机构公钥证书 117B、支付账户号 16 ans、用户账户号 10B、发卡机构代码 4B、发码平台编号 4B、用户账户类型 1B、单次上限 3B、用户公钥 33B（压缩）、授权过期 4B（UTC 秒）、有效时间 2B（秒）、自定义域长 1B（≤32）、自定义域 0..32B、发卡机构授权签名 65B、生成时间 4B、用户私钥签名 65B。固定部分 329B，总长 332–364B。
- 签名格式（表 3，L411–L414）：1B 格式 + 64B r||s。发卡机构授权签名覆盖第 3～14 字段；用户私钥签名覆盖第 1～16 字段（L403–L408，6.6.1 图 6 说明 L338–L344）。
- 证书（表 18，L882–L905）117B，中心私钥对第 4～12 字段签名（47B）；证书请求（表 17，L855–L879）116B，发卡机构私钥对第 1～11 字段签名。两者都是 SM2、r||s、公钥 33B 压缩。
- 验证流程（6.3.2 L266–L288，6.6.2 L346–L358）：版本 → 中心公钥验证书 → 发卡机构公钥验授权签名 → 用户公钥验用户签名 → 机构白名单 → 有效期（证书 MMYY 末日、授权过期、生成时间+有效时间）→ 记录交易。读取到验证成功 ≤ 300ms（L977）。
- 发码模式（6.3.1 L246–L264）：联机=平台下发完整码；脱机=平台下发发卡机构签名后的数据，客户端补生成时间与用户签名。
- 支付安全（9.5 L919–L927）：联机授权分钟级时效可调、单设备登录、连续生码限次超出需验证身份、换设备验证身份、二维码每分钟自动更新。
- 用户密钥（6.6.1 L336–L344）：由支付账户系统分配独立公私钥对；存放平台必须密文存储；存放客户端必须保证客户端与存储安全。
- 纠错能力 ≥ 7%（L989）→ 纠错等级 L 即满足，默认用 M。
- 用户账户类型（字段 8）取值来自 JT/T 978.2 表 A.1 发卡机构特殊数据元 DF11 第 20 字节。1179 引用的 2015 版已停用，按 2023 版实现（spec/JT978.2-2023.txt L1726–L1735）：0x01 普通卡、0x02 学生卡、0x03 老人卡、0x04 爱心卡（2015 版为测试卡）、0x05 军人卡、0x96 巡检卡、0x97–0xC8 规范保留、其他为发卡机构自定义（自定义时互通卡种应为 0x0000）。

## 3. 复用 vs 自研

| 能力 | 决定 | 包 / 说明 | 许可证 |
|---|---|---|---|
| SM2 / SM3 / SM4 | 复用 | BouncyCastle.Cryptography 2.7.0（SM2Signer + PlainDSAEncoding 得 64B r||s；ECPoint.GetEncoded(true) 得 33B 压缩公钥；SM3Digest；GcmBlockCipher(SM4Engine)） | MIT |
| QR 二进制编码 | 复用 | QRCoder 1.10.0（PayloadGenerator.Bytes，输出 PNG/SVG） | MIT |
| QR 解码（测试） | 复用 | ZXing.Net 0.16.11（Result.ResultMetadata[BYTE_SEGMENTS] 取原始字节） | Apache-2.0 |
| 宿主 / ORM / 认证 | 复用 | ASP.NET Core 11 最小 API、EF Core 11.0.1（开发 SQLite，生产 PostgreSQL）、JwtBearer | MIT |
| 测试 / 基准 | 复用 | xunit.v3 4.0.4、BenchmarkDotNet | Apache-2.0 / MIT |
| 表 17/18 证书编解码与中心签发 | **自研** | 没有开源实现 | — |
| 码结构 17 字段编解码 | **自研** | 同上 | — |
| 两级签名编排、脱机补签 | **自研** | 同上 | — |
| 验码编排、防重放 | **自研** | 同上 | — |
| 发码策略、单设备会话、密钥分配 | **自研** | 业务逻辑 | — |

不引入：FluentAssertions（v8 起非商业许可）、AutoMapper、MediatR 等非必要包。

## 4. 解决方案结构（已定）

~~~
jtt1179-issuer/
├── Jtt1179.sln
├── Directory.Build.props          net11.0, nullable enable, TreatWarningsAsErrors, ImplicitUsings, LangVersion latest
├── Directory.Packages.props       中央包版本管理（仅 §3 列出的包）
├── spec/JTT1179-2018.txt          标准原文（只读）
├── docs/  PLAN.md SPEC-QRCODE.md VECTOR-FORMAT.md OPEN-QUESTIONS.md REVIEW.md
├── vectors/ *.json 黄金向量
├── src/
│   ├── Jtt1179.Core/        码数据结构、证书结构（纯数据，无第三方依赖）
│   ├── Jtt1179.Crypto/      BouncyCastle 封装：SM2/SM3/SM4、证书签发与验证、密钥保护
│   ├── Jtt1179.QrCode/      二进制码值 ↔ QR 图
│   ├── Jtt1179.Verifier/    受理端验码（测试神谕）
│   ├── Jtt1179.Issuer/      发码核心：联机/脱机发码、密钥分配、发码策略
│   ├── Jtt1179.Host/        ASP.NET Core 宿主：API、认证、EF Core
│   └── Jtt1179.Tools/       CLI：jtt1179 ca/issue/verify/png/parse/vectors
└── tests/
    ├── Jtt1179.Core.Tests/  Jtt1179.Crypto.Tests/  Jtt1179.QrCode.Tests/
    ├── Jtt1179.Verifier.Tests/  Jtt1179.Issuer.Tests/  Jtt1179.Host.IntegrationTests/
~~~

依赖方向：Core ← Crypto ← (Issuer, Verifier) ← Host；QrCode 只依赖 Core（编解码用）；Tools 依赖全部。Issuer 与 Verifier 之间**不**共享签名代码，只共享 Core/Crypto，保证验码器是独立神谕。

### 4.1 公共 API（已定，Flash 不得更改签名）

~~~csharp
// ===== Jtt1179.Core =====
namespace Jtt1179.Core;

public enum QrCodeError { None, TooShort, TooLong, BadVersion, BadDataLength, BadSignatureFormat,
    BadCertificateLength, BadCustomDataLength, BadFieldLength }

public readonly record struct Sm2Signature                     // 表 3：0x15 || r(32) || s(32)
{
    public const byte FormatByte = 0x15;
    public const int Length = 65;
    public Sm2Signature(ReadOnlyMemory<byte> raw65);
    public ReadOnlyMemory<byte> Raw { get; }
    public ReadOnlyMemory<byte> R { get; }
    public ReadOnlyMemory<byte> S { get; }
    public static Sm2Signature FromRS(ReadOnlySpan<byte> r32, ReadOnlySpan<byte> s32);
}

public sealed class IssuerCertificateRequest                      // 表 17，116B
{
    public const int Length = 116;
    public byte RecordHeader { get; init; }          // 0x23
    public byte[] ServiceIndicator { get; init; }    // 4B
    public byte CertificateFormat { get; init; }     // 0x02
    public byte[] IssuerCode { get; init; }          // 4B cn8
    public byte[] ExpiryDate { get; init; }          // 2B MMYY BCD
    public byte[] RecordNo { get; init; }            // 3B
    public byte SignAlgId { get; init; }             // 0x04
    public byte EncAlgId { get; init; }              // 0x04
    public byte KeyParamsId { get; init; }           // 0x00
    public byte PublicKeyLength { get; init; }       // 33
    public byte[] PublicKey { get; init; }           // 33B 压缩
    public byte[] Signature { get; init; }           // 64B r||s，覆盖第 1～11 字段
    public static IssuerCertificateRequest Parse(ReadOnlySpan<byte> bytes);
    public byte[] ToBytes();
    public ReadOnlyMemory<byte> SignedBytes();       // 第 1～11 字段（52B）
}

public sealed class IssuerCertificate                             // 表 18，117B
{
    public const int Length = 117;
    public byte RecordHeader { get; init; }          // 0x24
    public byte[] ServiceIndicator { get; init; }    // 4B
    public byte CenterCaPublicKeyIndex { get; init; }
    public byte CertificateFormat { get; init; }     // 0x12
    public byte[] IssuerId { get; init; }            // 4B cn8
    public byte[] ExpiryDate { get; init; }          // 2B MMYY BCD
    public byte[] SerialNumber { get; init; }        // 3B
    public byte SignAlgId { get; init; }             // 0x04
    public byte EncAlgId { get; init; }              // 0x04
    public byte KeyParamsId { get; init; }           // 0x00
    public byte PublicKeyLength { get; init; }       // 33
    public byte[] PublicKey { get; init; }           // 33B 压缩
    public byte[] Signature { get; init; }           // 64B r||s，中心私钥对第 4～12 字段签名
    public static IssuerCertificate Parse(ReadOnlySpan<byte> bytes);
    public byte[] ToBytes();
    public ReadOnlyMemory<byte> SignedBytes();       // 第 4～12 字段（47B）
    public DateOnly GetExpiryEnd();                  // MMYY 当月最后一天
}

public sealed class QrCodeData                                     // 表 2，17 字段
{
    public byte Version { get; init; }                       // 1B，0x80–0xFF
    public IssuerCertificate Certificate { get; init; }      // 3：117B
    public string PaymentAccountNo { get; init; }            // 4：16 ans
    public byte[] UserAccountNo { get; init; }               // 5：10B
    public byte[] IssuerCode { get; init; }                  // 6：4B
    public byte[] PlatformNo { get; init; }                  // 7：4B
    public byte UserAccountType { get; init; }               // 8：1B，取值见 UserAccountTypes
    public uint SingleTransactionLimit { get; init; }        // 9：3B，大端
    public byte[] UserPublicKey { get; init; }               // 10：33B 压缩
    public uint AuthorizationExpiryUtc { get; init; }        // 11：4B，UTC 秒
    public ushort ValidSeconds { get; init; }                // 12：2B
    public byte[] IssuerCustomData { get; init; }            // 14：0..32B
    public Sm2Signature IssuerSignature { get; init; }       // 15：覆盖第 3～14 字段
    public uint CreatedAtUtc { get; init; }                  // 16：4B
    public Sm2Signature UserSignature { get; init; }         // 17：覆盖第 1～16 字段
    public ushort DataLength { get; }                        // 第 3～17 字段总长
    public ReadOnlyMemory<byte> IssuerSignedBytes();         // 第 3～14 字段原始字节
    public ReadOnlyMemory<byte> UserSignedBytes();           // 第 1～16 字段原始字节（含 IssuerSignature）
}

public static class QrCodeCodec
{
    public const byte VersionMin = 0x80, VersionMax = 0xFF;
    public const int MinLength = 332, MaxLength = 364;
    public static byte[] Encode(QrCodeData data);                                  // 无效抛 QrCodeException
    public static QrCodeData Decode(ReadOnlySpan<byte> bytes);                     // 无效抛 QrCodeException
    public static bool TryDecode(ReadOnlySpan<byte> bytes, out QrCodeData data, out QrCodeError error);
}
public sealed class QrCodeException : Exception { public QrCodeError Error { get; } }

public static class UserAccountTypes                          // JT/T 978.2—2023 表 A.1 DF11 第 20 字节
{
    public const byte Ordinary = 0x01, Student = 0x02, Elderly = 0x03, Love = 0x04, Soldier = 0x05, Inspection = 0x96;
    public static bool IsReserved(byte value);                // 0x97–0xC8 规范保留，发码时不应使用
    public static string Describe(byte value);                // 中文名；自定义返回 "Custom(0xNN)"
}

// ===== Jtt1179.Crypto =====
namespace Jtt1179.Crypto;

public readonly record struct Sm2KeyPair(byte[] PrivateKey32, byte[] PublicKeyCompressed33);

public static class Sm3 { public static byte[] Hash(ReadOnlySpan<byte> data); }          // 32B

public static class Sm2
{
    public const string DefaultUserId = "1234567812345678";   // GB/T 32918 默认 ID，见 OPEN-QUESTIONS Q1
    public static Sm2KeyPair GenerateKeyPair();
    public static Sm2KeyPair FromPrivateKey(ReadOnlySpan<byte> privateKey32);
    public static byte[] CompressPublicKey(ReadOnlySpan<byte> uncompressed65);           // 65B → 33B
    public static byte[] DecompressPublicKey(ReadOnlySpan<byte> compressed33);           // 33B → 65B
    public static byte[] Sign(ReadOnlySpan<byte> privateKey32, ReadOnlySpan<byte> data, string? userId = null);   // 64B r||s
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature64, string? userId = null); // 公钥 33B 或 65B
}

public static class Sm4
{
    public static byte[] EncryptGcm(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData);
    public static byte[] DecryptGcm(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> ciphertextWithTag, ReadOnlySpan<byte> associatedData);
}

public sealed class KeyProtector                                       // 6.6.1 b) 密钥密文存储
{
    public KeyProtector(ReadOnlySpan<byte> masterKey16);              // SM4 主密钥，来自环境/密钥库，不得写死
    public string Protect(ReadOnlySpan<byte> privateKey32);           // 返回 base64(nonce12 || ct || tag16)
    public byte[] Unprotect(string protectedValue);
}

public static class CertificateAuthority                               // 中心 CA 侧（测试与运维工具用）
{
    public static IssuerCertificateRequest CreateRequest(byte[] issuerCode4, byte[] expiryMMYY, byte[] recordNo3, Sm2KeyPair issuerKeys);
    public static IssuerCertificateRequest SignRequest(IssuerCertificateRequest req, ReadOnlySpan<byte> issuerPrivateKey32);
    public static IssuerCertificate Issue(IssuerCertificateRequest req, byte centerCaKeyIndex, byte[] serial3, byte[] expiryMMYY, ReadOnlySpan<byte> centerPrivateKey32);
    public static bool VerifyCertificate(IssuerCertificate cert, ReadOnlySpan<byte> centerPublicKey, string? userId = null);
}

// ===== Jtt1179.QrCode =====
namespace Jtt1179.QrCode;
public enum QrErrorCorrection { L = 7, M = 15, Q = 25, H = 30 }
public sealed record QrImageOptions(QrErrorCorrection ErrorCorrection = QrErrorCorrection.M, int PixelsPerModule = 8, int MarginModules = 4);
public static class BinaryQrCode
{
    public static byte[] EncodePng(ReadOnlySpan<byte> payload, QrImageOptions? options = null);        // QRCoder PngByteQRCode
    public static string EncodeSvg(ReadOnlySpan<byte> payload, QrImageOptions? options = null);        // QRCoder SvgQRCode
    public static byte[] RenderLuminance(ReadOnlySpan<byte> payload, QrImageOptions? options = null);  // 8bit 灰度：模块×PixelsPerModule + 边距
    public static bool TryDecodeLuminance(ReadOnlySpan<byte> gray8, int width, int height, out byte[] payload); // ZXing 核心，无图像绑定
}
// PNG 像素读取不进生产库：测试项目用 ZXing.Net.Bindings.SkiaSharp（MIT）把 PNG 转灰度后调用 TryDecodeLuminance；M5 的 CLI 同样在 Tools 里引用绑定。

// ===== Jtt1179.Verifier =====
namespace Jtt1179.Verifier;
public enum VerifyResult { Ok, Malformed, BadVersion, CertificateInvalid, IssuerSignatureInvalid,
    UserSignatureInvalid, InstitutionNotListed, CertificateExpired, AuthorizationExpired, QrExpired, NotYetValid, Replay }
public sealed record VerificationReport(VerifyResult Result, QrCodeData? Data, string Detail);
public interface IReplayStore
{
    ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct); // 已见过返回 false
}
public interface IInteroperableInstitutionSet
{
    bool Contains(ReadOnlySpan<byte> issuerCode4, ReadOnlySpan<byte> platformNo4);
}
public sealed class CertificateAuthorityRegistry
{
    public void Add(byte centerCaPublicKeyIndex, ReadOnlySpan<byte> centerPublicKey);
    public bool TryGet(byte centerCaPublicKeyIndex, out byte[] centerPublicKey);
}
public sealed class QrCodeVerifier(CertificateAuthorityRegistry registry, IInteroperableInstitutionSet institutions,
    IReplayStore replayStore, TimeProvider clock, TimeSpan clockSkew = default, string? sm2UserId = null)
{
    public ValueTask<VerificationReport> VerifyAsync(ReadOnlyMemory<byte> qrBytes, CancellationToken ct = default);   // sm2UserId 为空用 Sm2.DefaultUserId（Q1 可配置）
}

// ===== Jtt1179.Issuer =====
namespace Jtt1179.Issuer;
public sealed record IssuerProfile(byte[] IssuerCode4, byte[] PlatformNo4, IssuerCertificate Certificate,
    byte[] IssuerPrivateKey32, string? Sm2UserId = null);
public sealed record IssueRequest(string PaymentAccountNo, byte[] UserAccountNo10, byte UserAccountType,
    uint SingleTransactionLimit, byte[]? UserPublicKey33 = null, byte[]? IssuerCustomData = null);   // 公钥为空时由用户私钥推导；非空则必须与私钥推导结果一致
public sealed record IssueOptions(DateTimeOffset Now, ushort ValidSeconds, uint AuthorizationExpiryUtc);
public sealed record IssuedQrCode(byte[] Bytes, QrCodeData Data, DateTimeOffset ExpiresAt);
public sealed record OfflinePayload(byte Version, byte[] IssuerSignedBytes, byte[] IssuerSignature65);   // 第 1、3～15 字段；客户端自算第 2 字段
public sealed class QrCodeIssuer(IssuerProfile profile)
{
    public IssuedQrCode IssueOnline(IssueRequest request, byte[] userPrivateKey32, IssueOptions options);
    public OfflinePayload IssueOffline(IssueRequest request, IssueOptions options);
}
public static class OfflineCompleter                                   // 客户端侧：补生成时间（第 16）与用户签名（第 17）
{
    public static IssuedQrCode Complete(OfflinePayload payload, ReadOnlySpan<byte> userPrivateKey32, uint createdAtUtc, string? userId = null);
}
public sealed record UserKeyMaterial(Sm2KeyPair Keys, string ProtectedPrivateKey);
public sealed class UserKeyService(KeyProtector protector)
{
    public UserKeyMaterial Allocate();                                 // 表 1：为用户分配公私钥
    public byte[] Unprotect(string protectedPrivateKey);
}
public enum AccountStatus { Active, Frozen, Closed }
public sealed record UserRiskState(string UserId, AccountStatus Status, int ConsecutiveIssuesInWindow,
    DateTimeOffset? LastIssueAt, bool IdentityVerifiedRecently, int RiskLevel);
public sealed record PolicyDecision(bool Allowed, bool RequiresIdentityVerification, string Reason);
public sealed record IssuancePolicyOptions(int MaxConsecutiveIssues = 10, TimeSpan Window = default, ushort DefaultValidSeconds = 60, int MaxRiskLevel = 2);
public sealed class IssuancePolicy(IssuancePolicyOptions options)
{
    public PolicyDecision Evaluate(UserRiskState state, DateTimeOffset now);   // 9.5 a)c)
}
~~~

## 5. 里程碑与任务链（每条链 = 一次 Flash 简报）

每条链的 Flash 简报模板见 §7；每个 WP 的验收由主会话复跑。顺序：M0 → M1 → M2 → M3 → M4 → M5 → M6 → M7。M4 依赖 M2+M3（闭环测试需要验码器）。

### M0 基线与规格固化
| WP | 目标 | 产出 / 验收 |
|---|---|---|
| WP0.1 脚手架 | 按 §4 建 sln、7 个 src 项目、6 个测试项目、Directory.Build.props、Directory.Packages.props（§3 的包，中央版本） | `dotnet build` 0 警告；`dotnet test` 绿（空测试）；每个项目有一个占位类 |
| WP0.2 规格固化 | docs/SPEC-QRCODE.md：把表 2、表 3、表 17、表 18、6.3.2、9.5 逐字转成 Markdown（全角→半角，不改语义），附偏移量表（字段序号→起始偏移→长度）；另附 JT/T 978.2—2023 DF11 第 20 字节卡种类型表（spec/JT978.2-2023.txt L1715–L1750） | 每个字段一行；偏移量合计与 §2 一致（329B 固定 + N）；主会话逐行对照原文 L376–L414、L855–L905、978.2 L1726–L1735 |
| WP0.3 向量约定 | docs/VECTOR-FORMAT.md + vectors/README.md：JSON 结构（name、keys、input、output hex、source、date）；命名 `vectors/{milestone}-{case}.json` | 模板文件 1 个；格式说明含 hex/base64 规则（hex 小写无分隔，字节序大端） |
| WP0.4 问题清单初稿 | docs/OPEN-QUESTIONS.md 写入 §8 全部条目 | 文件存在，编号 Q1…Q11 |

### M1 密码底座（Jtt1179.Crypto；先做 WP2.1，因证书签发依赖 Core 的证书/签名类型）
| WP | 目标 | 要点 | 验收 |
|---|---|---|---|
| WP2.1 签名与证书类型 | Sm2Signature、IssuerCertificateRequest、IssuerCertificate（Parse/ToBytes/SignedBytes/GetExpiryEnd） | 偏移量用常量数组，单一来源；Parse 严格长度 | 每类往返字节相等；SignedBytes 长度 52/47；长度差 1 字节抛 QrCodeException |
| WP1.1 SM3 | Sm3.Hash | SM3Digest | 向量：SM3("abc")=66c7f0f4…ba8e0（GB/T 32905 标准向量）；空输入 32B |
| WP1.2 SM2 密钥 | GenerateKeyPair / FromPrivateKey / Compress / Decompress | GMNamedCurves.sm2p256v1；GetEncoded(true)/(false)；DecodePoint | 固定私钥 → 压缩公钥 33B、解压回环；非法点抛异常 |
| WP1.3 SM2 签名 | Sign / Verify | SM2Signer(PlainDSAEncoding.Instance)，默认 ID via withId；签名 64B；验证接受 33B/65B 公钥 | GM/T 0003.2—2012 附录 A 向量（ID 1234567812345678，消息 "message digest"，固定 d、k、期望 r/s）：向量值从 BouncyCastle 测试套件 SM2SignerTest 抄录，并在向量文件 source 字段写明 URL；篡改 1 字节验签失败 |
| WP1.4 SM4-GCM + KeyProtector | Sm4.EncryptGcm/DecryptGcm、KeyProtector | GcmBlockCipher(new SM4Engine())，128 位 tag，随机 12B nonce | 回环；篡改密文失败；Protect 输出为 base64；两次 Protect 同一私钥结果不同 |
| WP1.5 证书签发与验证 | CertificateAuthority 全部方法 | 签名范围严格按表 17 第 1～11 字段、表 18 第 4～12 字段；MMYY 用 BCD | 固定中心密钥与机构密钥 → 请求 116B、证书 117B 字节级断言（向量 M1-cert-*）；VerifyCertificate 真；改证书任一字节假；过期日期解析正确（含 12 月、闰年 2 月） |

### M2 码结构与编解码（Jtt1179.Core、Jtt1179.QrCode）
| WP | 目标 | 要点 | 验收 |
|---|---|---|---|
| WP2.2 QrCodeData 模型 | 属性 + DataLength + 两个 SignedBytes | ans 字段左靠右补空格（附录 A L1084）；构造时校验长度 | 非法长度/版本/自定义域>32 全部抛 QrCodeException 并带正确 QrCodeError |
| WP2.3 QrCodeCodec | Encode / Decode / TryDecode | 多字节整数大端（Q2）；字段 2 = 第 3～17 字段总长 | 向量：手工拼 364B 码值 → Decode 字段逐一断言 → Encode 字节相等；每个 QrCodeError 至少 1 个负例 |
| WP2.4 QR 图 | BinaryQrCode | QRCoder PayloadGenerator.Bytes(Byte)；ECC 默认 M；ZXing 解码取 BYTE_SEGMENTS | 364B 载荷 PNG 编码→解码字节相等；SVG 输出含 `<svg`；L/M 两档均可解 |
| WP2.5 黄金向量 | vectors/M2-qrcode-*.json | 固定密钥（在向量里以 hex 给出）+ 固定时间戳 | 至少 3 组：无自定义域、自定义域 32B、版本 0xFF；Decode 结果字段逐项等于向量记录 |

### M3 验码器（Jtt1179.Verifier，测试神谕）
| WP | 目标 | 要点 | 验收 |
|---|---|---|---|
| WP3.1 注册表与白名单 | CertificateAuthorityRegistry、IInteroperableInstitutionSet + 内存实现 | — | 单测 4 个 |
| WP3.2 验码编排 | QrCodeVerifier.Verify：Malformed→BadVersion→CertificateInvalid→IssuerSignatureInvalid→UserSignatureInvalid→InstitutionNotListed→CertificateExpired→AuthorizationExpired→QrExpired/NotYetValid→Replay→Ok | 顺序与 6.3.2 一致；每步失败即返回；Detail 用英文短码 | 负例矩阵：每个 VerifyResult 至少 1 个用例（篡改证书/签名/公钥/时间/机构码）；正例 1 个 |
| WP3.3 防重放与性能 | IReplayStore 内存实现（过期清理）；Stopwatch 性能冒烟（BenchmarkDotNet 正式基准放 M6 WP6.2） | 窗口 = ValidSeconds + clockSkew | 同一码第二次 VerifyAsync 返回 Replay；1000 次 VerifyAsync（含 SM2 验签 3 次）单线程 p95 < 100ms 断言，实测值记入 REVIEW.md（目标 30ms，远低于 300ms） |

### M4 发码核心（Jtt1179.Issuer）
| WP | 目标 | 要点 | 验收 |
|---|---|---|---|
| WP4.1 联机发码 | QrCodeIssuer.IssueOnline | 先发卡机构签名（3～14），再生成时间，再用户签名（1～16）；平台托管用户私钥 | 用 M3 验码器验证 Ok；码字节长度 332–364 |
| WP4.2 脱机发码 | IssueOffline + OfflineCompleter | IssueOffline 产出第 1～15 字段（含发卡机构签名）；Complete 补 16、17 | 补签后验码 Ok；客户端改任意字段后 Complete 仍失败于 IssuerSignatureInvalid |
| WP4.3 密钥分配与策略 | UserKeyService、IssuancePolicy | 9.5 a) 时效可配；c) 连续生码超限→RequiresIdentityVerification；Frozen/Closed→拒绝 | 策略单测 6 个：正常、超限、已验证可放行、冻结、关闭、风控等级高拒绝 |
| WP4.4 闭环测试 | Issuer.Tests 引用 Verifier | 随机 1000 组密钥/时间；逐字段单字节篡改 | 全部 Ok；每个篡改都不 Ok；记录 1 组到 vectors/M4-roundtrip.json |

### M5 平台宿主与工具（Jtt1179.Host、Jtt1179.Tools）——拆为 M5a（WP5.1/5.2/5.3/5.6）与 M5b（WP5.4/5.5）两条链；接口契约见 docs/briefs/M5a.md
| WP | 目标 | 要点 | 验收 |
|---|---|---|---|
| WP5.1 数据模型 | EF Core 实体：User、UserKey、IssuedCode（审计）、LoginSession、IssuerProfileEntity、InstitutionWhitelist；开发 SQLite / 生产 PostgreSQL（Npgsql） | 主密钥、机构私钥只用 KeyProtector 密文列 | 迁移可生成；仓储单测（SQLite 内存） |
| WP5.2 认证与会话 | JWT；登录即撤销同用户其他会话（9.5 b）；身份复核接口（9.6 a 密码 / b 动态码） | 密码用 PBKDF2（.NET 内置）；OTP 用 HMAC-SHA256 6 位、5 分钟有效 | 第二设备登录后旧 token 401；复核接口成功/失败用例 |
| WP5.3 发码 API | POST /api/v1/qrcode/apply（mode online/offline）、POST /api/v1/qrcode/refresh；限流按用户连续生码计数；审计写 IssuedCode | 返回 qrBase64、expiresAt、mode | 集成：登录→apply→用 Verifier 验证 Ok；超限返回 429 + requiresIdentityVerification；refresh 每分钟节流 |
| WP5.4 管理 API | POST /admin/certificate-request（生成表 17）、PUT /admin/certificate（安装表 18 并验证链）、PUT /admin/whitelist、PUT /admin/ca-keys（中心公钥索引） | 仅 admin 角色可用 | 集成测试 4 个 |
| WP5.5 CLI | jtt1179：ca init / cert request / cert issue / qr issue / qr verify / qr png / parse / vectors export | 每条命令输出 JSON | 冒烟：ca init → cert issue → qr issue → qr verify 输出 Ok；parse 输出 17 字段表 |
| WP5.6 端到端 | WebApplicationFactory 全链路 | — | 登录→apply→验码→重放被拒 |

### M6 加固与验收
| WP | 目标 | 验收 |
|---|---|---|
| WP6.1 密钥管理 | 主密钥/机构私钥来源可配（env、文件、DPAPI）；轮换工具；日志中禁止出现私钥/码值明文 | grep 日志 0 命中；轮换后旧密文可解 |
| WP6.2 性能 | 发码 API 基准（目标 p95 < 50ms 服务端，不含网络）；Verify 基准复测 | 基准报告 docs/REVIEW.md |
| WP6.3 外部交叉验证 | 用 OpenSSL 3 容器对 vectors 中的 SM2 签名独立验签；用 BTool 解析器（人工）核对 1 组码值字段 | 两项都记录到 REVIEW.md；差异进 OPEN-QUESTIONS |
| WP6.4 安全条款对照 | 9.3/9.4/9.5/9.6/11.x 逐条对照表 | 每条标注满足方式或不适用理由 |
| WP6.5 渗透测试 | 交 kali agent（用户规则：所有渗透测试在 kali 节点执行） | 报告 + 修复项 |
| WP6.6 文档 | 部署、运维、客户端接入（联机/脱机）、受理端接入 | docs/ 下 4 份 |

### M7 延伸（可选，按需启动）
交易记录 TLV（表 9–14、附录 B）、清分文件接口（8.2，需 JT/T 978.4）、白名单文件 BCBN 解析（L828–L838）、受理终端摄像头模拟。

## 6. 测试与神谕策略（没有开源参考实现）

**签名类向量规则**：SM2 签名带随机数，向量的 expected 只对非签名字段做字节相等断言；签名字段一律用 Verify 断言为真，参考值只记录不回归。SM2 另用独立实现（Python 包 gmssl，装在临时 venv /tmp/jtt1179-venv）做交叉验签，结果记入 docs/REVIEW.md。

1. **标准向量**：SM3、SM2、SM4 用国标/GM/T 向量；SM2 向量从 BouncyCastle 测试套件抄录并注明来源。
2. **自洽向量**：固定密钥 + 固定时间 → 码值 hex 存入 vectors/，作为回归基线。
3. **独立验签**：Verifier 不复用 Issuer 的编排代码；M6 再用 OpenSSL 3 做第三方验签。
4. **外部解析器**：BTool（https://www.btool.cn/parse-transport-qrcode）可逐字段解析交通部码值，用于人工核对结构；**不得上传生产密钥或生产码值**。
5. **官方向量**：入网时向证书管理中心 / 清分结算机构索取官方测试向量，拿到后加入 vectors/official/ 并回归。

## 7. Flash 简报模板（每条任务链一份）

~~~
任务链：M{n}（{名称}）。严格按 PLAN.md §5 M{n} 表格逐个 WP 完成，顺序不得调换。
已定设计：PLAN.md §3 §4 §4.1（公共 API 不得改动；需要改就是设计问题，停下报告）。
输入：spec/JTT1179-2018.txt 指定行段（用 read 工具 offset/limit 读取；全角字符；只读）；WP0.2 另需 spec/JT978.2-2023.txt L1715–L1750。所有路径相对仓库根 /Volumes/SSD/Source/Jtt1179.Issuer。
允许修改：src/Jtt1179.{X}/**、tests/Jtt1179.{X}.Tests/**、vectors/**、docs/OPEN-QUESTIONS.md（只追加）。
允许命令：dotnet build、dotnet test、git status/diff/add/commit（不 push）。
禁止：新增 NuGet 包；修改 Directory.*.props；修改其他项目；改动 spec/；写死任何密钥到 src/。
停止条件：标准条文有歧义、需要新 API、测试无法按验收写成 → 停下，把问题写进 docs/OPEN-QUESTIONS.md（编号续接）并在报告里列出。
报告格式：改动文件列表；diff 摘要；dotnet test 输出（通过/失败数）；未决问题。
lightContext: true（简报自包含）。
~~~

主会话评审（每条链后）：红检查改断言后必须重新编译运行；还原用 git checkout -- <file> 并 dotnet build --no-incremental 再跑全量（mv 还原 .bak 会保留旧时间戳导致增量编译不重编，2027-01-01 M1 评审踩过）。`git diff --stat` → 读公共 API 文件的 diff → `dotnet build` + `dotnet test` → 抽查向量与原文行段逐字段对照 → grep 日志/源码无私钥明文 → 抽 1 个 Flash 自报通过的测试删掉断言确认会红。

## 8. 待确认问题（初始清单，写入 docs/OPEN-QUESTIONS.md）

| 编号 | 问题 | 当前假设 | 影响 |
|---|---|---|---|
| Q1 | SM2 签名的用户 ID 值，标准未写 | **已定（用户 2027-01-01）**：默认 GB/T 32918 "1234567812345678"，做成可配置项 | 与中心/受理端互通；入网前向证书管理中心确认 |
| Q2 | 多字节整数（长度、上限、时间戳）的字节序 | **已定（用户 2027-01-01）**：大端 | 全部编解码 |
| Q3 | 表 3"签名的数据格式 十六进制 '15'"是单字节 0x15 还是 ASCII "15" | 单字节 0x15（65 = 1 + 64） | 签名字段 |
| Q4 | 表 2 "发卡机构代码"（清分结算机构分配）与表 18 "发卡机构标识"（证书管理中心下发）是否同值 | 同值 | 白名单匹配 |
| Q5 | 用户账户类型取值 | **已解决（2027-01-01）**：JT/T 978.2—2015 已停用，按 JT/T 978.2—2023 表 A.1 DF11 第 20 字节实现（取值见 §2）；0x04 在 2015 版为测试卡、2023 版为爱心卡，0x96 为巡检卡 | 字段 8；与中心/受理端互通前确认对方按哪版解释 |
| Q6 | 单次消费金额上限的单位 | 分 | 字段 9 |
| Q7 | 纠错等级 | L 已满足 ≥7%，默认 M | QR 图 |
| Q8 | 中心 CA 公钥证书的下发格式与公钥索引对应（6.4 只有流程） | 管理员手工录入中心公钥 + 索引 | 验码注册表 |
| Q9 | 脱机模式下客户端持有用户私钥的安全存储方案 | 平台在登录时下发一次，客户端存安全区域（11.2） | 客户端接入 |
| Q10 | 受理端允许的时钟偏差 | 默认 0，可配 | 验码 |
| Q11 | 官方测试向量 | 入网时索取 | 验收 |

## 9. 规模估算

7 条任务链、约 33 个 WP；Flash 单 WP 预计 1–3 小时墙钟；M0–M4（核心闭环）约 15 个 WP，是第一阶段交付：能用 CLI 生成可通过验码器的码。
