using System.Buffers.Binary;
using System.Text;
using Jtt1179.Core;
using Jtt1179.Crypto;

namespace Jtt1179.Issuer;

/// <summary>
/// 脱机发码载体（6.3.1 b)3)）：第 1、3～15 字段——版本、发卡机构签名覆盖的第 3～14 字段（195+N）
/// 与发卡机构授权签名（65B）；第 2 字段（数据长度）由客户端编码时自算，第 16/17 字段由客户端补齐。
/// </summary>
public sealed record OfflinePayload(byte Version, byte[] IssuerSignedBytes, byte[] IssuerSignature65);

/// <summary>
/// 客户端侧脱机补签（6.3.1 b)3)）：补二维码生成时间（第 16 字段）与用户私钥签名（第 17 字段）后编码完整码值。
/// IssuerSignedBytes 不是完整码值、无法用 QrCodeCodec.Decode 解析，此处按 docs/SPEC-QRCODE.md §2 表 2 偏移量表
/// 手工解析第 3～14 字段（本仓库唯一手写偏移解析处；多字节整数大端，OPEN-QUESTIONS Q2）。
/// </summary>
public static class OfflineCompleter
{
    // 表 2 偏移量（docs/SPEC-QRCODE.md §2 偏移量表；IssuerSignedBytes 自第 3 字段起，相对偏移 = 绝对偏移 − 3）
    private const int RelCertificate = 0;            // 第 3 字段，117B（绝对偏移 3）
    private const int RelPaymentAccountNo = 117;     // 第 4 字段，16B ans（绝对偏移 120）
    private const int RelUserAccountNo = 133;        // 第 5 字段，10B（绝对偏移 136）
    private const int RelIssuerCode = 143;           // 第 6 字段，4B（绝对偏移 146）
    private const int RelPlatformNo = 147;           // 第 7 字段，4B（绝对偏移 150）
    private const int RelUserAccountType = 151;      // 第 8 字段，1B（绝对偏移 154）
    private const int RelSingleTransactionLimit = 152; // 第 9 字段，3B 大端（绝对偏移 155）
    private const int RelUserPublicKey = 155;        // 第 10 字段，33B 压缩（绝对偏移 158）
    private const int RelAuthorizationExpiryUtc = 188; // 第 11 字段，4B 大端（绝对偏移 191）
    private const int RelValidSeconds = 192;         // 第 12 字段，2B 大端（绝对偏移 195）
    private const int RelCustomLength = 194;         // 第 13 字段，1B（绝对偏移 197）
    private const int RelCustomData = 195;           // 第 14 字段，N..32B（绝对偏移 198）

    private const int PaymentAccountNoLength = 16;   // 第 4 字段长度 16B ans（docs/SPEC-QRCODE.md §2）

    /// <summary>补生成时间与用户签名，产出完整码值（332～364B）。</summary>
    public static IssuedQrCode Complete(
        OfflinePayload payload, ReadOnlySpan<byte> userPrivateKey32, uint createdAtUtc, string? userId = null)
    {
        ArgumentNullException.ThrowIfNull(payload);

        int minLength = QrCodeData.IssuerSignedFixedLength;                              // 195（N=0）
        const int maxCustomLength = 32; // 第 14 字段上限 32B（docs/SPEC-QRCODE.md §2）
        int maxLength = QrCodeData.IssuerSignedFixedLength + maxCustomLength;             // 227（N=32）
        if (payload.IssuerSignedBytes.Length < minLength || payload.IssuerSignedBytes.Length > maxLength)
        {
            throw new ArgumentException(
                $"IssuerSignedBytes 长度必须为 {minLength}～{maxLength}（195+N，N≤32），实际 {payload.IssuerSignedBytes.Length}",
                nameof(payload));
        }

        if (payload.IssuerSignature65.Length != Sm2Signature.Length)
        {
            throw new ArgumentException(
                $"IssuerSignature65 必须为 {Sm2Signature.Length} 字节，实际 {payload.IssuerSignature65.Length}",
                nameof(payload));
        }

        int n = payload.IssuerSignedBytes.Length - minLength;
        var issuerSignature = new Sm2Signature(payload.IssuerSignature65);

        // 用户签名覆盖第 1～16 字段（含发卡机构签名与生成时间）：先占位再以真实签名重建
        QrCodeData unsigned = Build(payload.IssuerSignedBytes, n, issuerSignature, createdAtUtc, QrCodeIssuer.PlaceholderSignature());
        byte[] rs = Sm2.Sign(userPrivateKey32, unsigned.UserSignedBytes().Span, userId);
        var userSignature = Sm2Signature.FromRS(rs.AsSpan(0, 32), rs.AsSpan(32, 32));
        QrCodeData data = Build(payload.IssuerSignedBytes, n, issuerSignature, createdAtUtc, userSignature);

        byte[] bytes = QrCodeCodec.Encode(data);
        return new IssuedQrCode(bytes, data, DateTimeOffset.FromUnixTimeSeconds(createdAtUtc + data.ValidSeconds));
    }

    /// <summary>按表 2 相对偏移解析第 3～14 字段并组装码数据。</summary>
    private static QrCodeData Build(byte[] signed, int n, Sm2Signature issuerSignature, uint createdAtUtc, Sm2Signature userSignature)
    {
        _ = signed[RelCustomLength]; // 第 13 字段记录值不用于裁剪：N 以 payload 长度为准，长度字节被篡改时仍可编码（验签必然失败）
        return new QrCodeData
        {
            Version = QrCodeIssuer.Version,
            Certificate = IssuerCertificate.Parse(signed.AsSpan(RelCertificate, IssuerCertificate.Length)),
            PaymentAccountNo = DecodeAns(signed.AsSpan(RelPaymentAccountNo, PaymentAccountNoLength)),
            UserAccountNo = signed.AsSpan(RelUserAccountNo, 10).ToArray(),
            IssuerCode = signed.AsSpan(RelIssuerCode, 4).ToArray(),
            PlatformNo = signed.AsSpan(RelPlatformNo, 4).ToArray(),
            UserAccountType = signed[RelUserAccountType],
            SingleTransactionLimit = ReadUInt24BigEndian(signed.AsSpan(RelSingleTransactionLimit, 3)),
            UserPublicKey = signed.AsSpan(RelUserPublicKey, 33).ToArray(),
            AuthorizationExpiryUtc = BinaryPrimitives.ReadUInt32BigEndian(signed.AsSpan(RelAuthorizationExpiryUtc, 4)),
            ValidSeconds = BinaryPrimitives.ReadUInt16BigEndian(signed.AsSpan(RelValidSeconds, 2)),
            IssuerCustomData = signed.AsSpan(RelCustomData, n).ToArray(),
            IssuerSignature = issuerSignature,
            CreatedAtUtc = createdAtUtc,
            UserSignature = userSignature,
        };
    }

    /// <summary>ans 字段解码：去掉尾部 0x20 后按 ASCII 返回（与 QrCodeCodec 解码语义一致）。</summary>
    private static string DecodeAns(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.Length;
        while (end > 0 && bytes[end - 1] == 0x20)
        {
            end--;
        }

        return Encoding.ASCII.GetString(bytes[..end]);
    }

    /// <summary>3 字节大端整数。</summary>
    private static uint ReadUInt24BigEndian(ReadOnlySpan<byte> bytes)
        => (uint)(bytes[0] << 16) | (uint)(bytes[1] << 8) | bytes[2];
}
