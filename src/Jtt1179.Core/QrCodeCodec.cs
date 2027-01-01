using System.Buffers.Binary;

namespace Jtt1179.Core;

/// <summary>
/// 表 2 二维码 17 字段编解码（JT/T 1179—2018 L376–L408；偏移量见 docs/SPEC-QRCODE.md §2）。
/// 多字节整数大端（OPEN-QUESTIONS Q2）。
/// </summary>
public static class QrCodeCodec
{
    /// <summary>版本下界 0x80。</summary>
    public const byte VersionMin = 0x80;

    /// <summary>版本上界 0xFF。</summary>
    public const byte VersionMax = 0xFF;

    /// <summary>码最短 332B（无自定义域）。</summary>
    public const int MinLength = 332;

    /// <summary>码最长 364B（自定义域 32B）。</summary>
    public const int MaxLength = 364;

    // 表 2 偏移量：docs/SPEC-QRCODE.md §2 偏移量表（第 1 字段偏移 0；自定义域 N ≤ 32 时其后字段 +N）。
    internal const int OffsetVersion = 0;
    internal const int OffsetDataLength = 1;
    internal const int OffsetCertificate = 3;
    internal const int OffsetPaymentAccountNo = 120;
    internal const int OffsetUserAccountNo = 136;
    internal const int OffsetIssuerCode = 146;
    internal const int OffsetPlatformNo = 150;
    internal const int OffsetUserAccountType = 154;
    internal const int OffsetSingleTransactionLimit = 155;
    internal const int OffsetUserPublicKey = 158;
    internal const int OffsetAuthorizationExpiryUtc = 191;
    internal const int OffsetValidSeconds = 195;
    internal const int OffsetCustomLength = 197;
    internal const int OffsetCustomData = 198;

    internal const int PaymentAccountNoBytes = 16;
    internal const int MaxCustomLength = 32;

    /// <summary>
    /// 内部写入器：校验第 1～16 字段并写入 destination 前 267+N 字节（字段 1～16）。
    /// Encode 与 QrCodeData 两个 SignedBytes 共用，保证偏移逻辑单一来源。
    /// 签名本身不在此校验（脱机补签流程要求先算 IssuerSignedBytes 再填签名）：
    /// Encode / UserSignedBytes 分别在外层校验所需签名长度。
    /// </summary>
    internal static void WriteFields(QrCodeData data, Span<byte> destination)
    {
        ValidateStructure(data);
        int n = data.CustomLength;
        int fieldsLength = QrCodeData.UserSignedFixedLength + n;
        if (destination.Length != fieldsLength)
        {
            throw new ArgumentException($"destination 必须恰为第 1～16 字段的 {fieldsLength} 字节，实际 {destination.Length}");
        }

        destination[OffsetVersion] = data.Version;
        BinaryPrimitives.WriteUInt16BigEndian(destination[OffsetDataLength..], data.DataLength);
        data.Certificate.ToBytes().AsSpan().CopyTo(destination[OffsetCertificate..]);
        WriteAns(destination.Slice(OffsetPaymentAccountNo, PaymentAccountNoBytes), data.PaymentAccountNo);
        data.UserAccountNo.AsSpan().CopyTo(destination[OffsetUserAccountNo..]);
        data.IssuerCode.AsSpan().CopyTo(destination[OffsetIssuerCode..]);
        data.PlatformNo.AsSpan().CopyTo(destination[OffsetPlatformNo..]);
        destination[OffsetUserAccountType] = data.UserAccountType;
        WriteUInt24BigEndian(destination[OffsetSingleTransactionLimit..], data.SingleTransactionLimit);
        data.UserPublicKey.AsSpan().CopyTo(destination[OffsetUserPublicKey..]);
        BinaryPrimitives.WriteUInt32BigEndian(destination[OffsetAuthorizationExpiryUtc..], data.AuthorizationExpiryUtc);
        BinaryPrimitives.WriteUInt16BigEndian(destination[OffsetValidSeconds..], data.ValidSeconds);
        destination[OffsetCustomLength] = (byte)n;
        (data.IssuerCustomData ?? []).AsSpan().CopyTo(destination[OffsetCustomData..]);
        BinaryPrimitives.WriteUInt32BigEndian(destination[(OffsetCustomData + n + Sm2Signature.Length)..], data.CreatedAtUtc);
        data.IssuerSignature.Raw.Span.CopyTo(destination[(OffsetCustomData + n)..]);
    }

    /// <summary>写入第 1～16 字段并返回 [start, start+count) 切片（IssuerSignedBytes/UserSignedBytes 复用）。</summary>
    internal static ReadOnlyMemory<byte> WriteSignedRange(QrCodeData data, int start, int count)
    {
        var fields = new byte[QrCodeData.UserSignedFixedLength + data.CustomLength];
        WriteFields(data, fields);
        return fields.AsMemory(start, count);
    }

    // ---- 校验：Encode 与内部写入器共用；错误码见 WP2.3 简报 ----

    private static void ValidateStructure(QrCodeData data)
    {
        if (data.Version < VersionMin || data.Version > VersionMax)
        {
            throw new QrCodeException(QrCodeError.BadVersion,
                $"版本必须为 0x{VersionMin:X2}～0x{VersionMax:X2}，实际 0x{data.Version:X2}");
        }

        if (data.Certificate is null)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, "发卡机构公钥证书不能为 null");
        }

        if (data.UserAccountNo.Length != 10)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"用户账户号必须为 10 字节，实际 {data.UserAccountNo.Length}");
        }

        if (data.IssuerCode.Length != 4)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"发卡机构代码必须为 4 字节，实际 {data.IssuerCode.Length}");
        }

        if (data.PlatformNo.Length != 4)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"发码平台编号必须为 4 字节，实际 {data.PlatformNo.Length}");
        }

        if (data.UserPublicKey.Length != 33)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"用户公钥必须为 33 字节压缩格式，实际 {data.UserPublicKey.Length}");
        }

        if (data.UserPublicKey[0] is not (0x02 or 0x03))
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"用户公钥前缀必须为 0x02/0x03，实际 0x{data.UserPublicKey[0]:X2}");
        }

        if (data.SingleTransactionLimit > 0x00FFFFFF)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"单次消费金额上限超出 3 字节（0xFFFFFF），实际 0x{data.SingleTransactionLimit:X8}");
        }

        if (UserAccountTypes.IsReserved(data.UserAccountType))
        {
            throw new QrCodeException(QrCodeError.BadFieldLength, $"用户账户类型 0x{data.UserAccountType:X2} 为规范保留值（0x97～0xC8）");
        }

        if (data.CustomLength > MaxCustomLength)
        {
            throw new QrCodeException(QrCodeError.BadCustomDataLength,
                $"发卡机构自定义域最长 {MaxCustomLength} 字节，实际 {data.CustomLength}");
        }
    }

    /// <summary>ans 字段（附录 A）：ASCII，0～16 字符，左靠右补 0x20；含非 ASCII 或超长抛 BadFieldLength。</summary>
    private static void WriteAns(Span<byte> destination, string value)
    {
        if (value.Length > destination.Length)
        {
            throw new QrCodeException(QrCodeError.BadFieldLength,
                $"支付账户号最长 {destination.Length} 字符，实际 {value.Length}");
        }

        foreach (char c in value)
        {
            if (c > 0x7F)
            {
                throw new QrCodeException(QrCodeError.BadFieldLength, $"支付账户号含非 ASCII 字符：U+{(int)c:X4}");
            }
        }

        destination.Fill(0x20);
        System.Text.Encoding.ASCII.GetBytes(value, destination);
    }

    /// <summary>3 字节大端整数（移位写入）。</summary>
    private static void WriteUInt24BigEndian(Span<byte> destination, uint value)
    {
        destination[0] = (byte)(value >> 16);
        destination[1] = (byte)(value >> 8);
        destination[2] = (byte)value;
    }
}
