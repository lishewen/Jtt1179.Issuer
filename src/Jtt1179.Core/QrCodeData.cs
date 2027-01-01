namespace Jtt1179.Core;

/// <summary>
/// 表 2 交通一卡通二维码数据结构（17 字段，JT/T 1179—2018 L376–L408）。
/// 固定部分合计 329B；加自定义域 N（0..32B）后第 3～17 字段总长 329+N，码总长 332～364B。
/// </summary>
public sealed class QrCodeData
{
    /// <summary>第 3～17 字段固定长度合计（不含自定义域内容，docs/SPEC-QRCODE.md §2）。</summary>
    public const int FixedLength = 329;

    /// <summary>第 3～14 字段固定长度合计（195 + N 为实际长度）。</summary>
    public const int IssuerSignedFixedLength = 195;

    /// <summary>第 1～16 字段固定长度合计（267 + N 为实际长度）。</summary>
    public const int UserSignedFixedLength = 267;

    /// <summary>二维码版本，0x80～0xFF。</summary>
    public byte Version { get; init; }

    /// <summary>字段 3：发卡机构公钥证书（表 18，117B）。</summary>
    public IssuerCertificate Certificate { get; init; } = null!;

    /// <summary>字段 4：支付账户号，ans，0～16 字符，编码右补 0x20 到 16B。</summary>
    public string PaymentAccountNo { get; init; } = string.Empty;

    /// <summary>字段 5：用户账户号，10B。</summary>
    public byte[] UserAccountNo { get; init; } = [];

    /// <summary>字段 6：发卡机构代码，4B。</summary>
    public byte[] IssuerCode { get; init; } = [];

    /// <summary>字段 7：发码平台编号，4B。</summary>
    public byte[] PlatformNo { get; init; } = [];

    /// <summary>字段 8：用户账户类型（取值见 <see cref="UserAccountTypes"/>）。</summary>
    public byte UserAccountType { get; init; }

    /// <summary>字段 9：单次消费金额上限，3B 大端，单位分（0x000000～0xFFFFFF）。</summary>
    public uint SingleTransactionLimit { get; init; }

    /// <summary>字段 10：支付账户用户公钥，33B 压缩（02/03 前缀）。</summary>
    public byte[] UserPublicKey { get; init; } = [];

    /// <summary>字段 11：支付账户系统授权过期时间，UTC 秒。</summary>
    public uint AuthorizationExpiryUtc { get; init; }

    /// <summary>字段 12：二维码有效时间，秒。</summary>
    public ushort ValidSeconds { get; init; }

    /// <summary>字段 13/14：发卡机构自定义域，0～32B；null 按空数组处理。</summary>
    public byte[] IssuerCustomData { get; init; } = [];

    /// <summary>字段 15：发卡机构授权签名，覆盖第 3～14 字段。</summary>
    public Sm2Signature IssuerSignature { get; init; }

    /// <summary>字段 16：二维码生成时间，UTC 秒。</summary>
    public uint CreatedAtUtc { get; init; }

    /// <summary>字段 17：支付账户用户私钥签名，覆盖第 1～16 字段。</summary>
    public Sm2Signature UserSignature { get; init; }

    /// <summary>自定义域长度（null 按空数组）。</summary>
    public int CustomLength => (IssuerCustomData ?? []).Length;

    /// <summary>第 3～17 字段总长 = 329 + N。</summary>
    public ushort DataLength => (ushort)(FixedLength + CustomLength);

    /// <summary>第 3～14 字段原始字节（195 + N），发卡机构授权签名的输入。</summary>
    public ReadOnlyMemory<byte> IssuerSignedBytes()
        => QrCodeCodec.WriteSignedRange(this, 3, IssuerSignedFixedLength + CustomLength);

    /// <summary>第 1～16 字段原始字节（267 + N），用户私钥签名的输入；要求发卡机构签名已填。</summary>
    public ReadOnlyMemory<byte> UserSignedBytes()
    {
        if (IssuerSignature.Raw.Length != Sm2Signature.Length)
        {
            throw new QrCodeException(QrCodeError.BadSignatureFormat,
                "第 1～16 字段包含发卡机构授权签名，其长度必须为 65 字节（先签发卡机构再签用户）");
        }

        return QrCodeCodec.WriteSignedRange(this, 0, UserSignedFixedLength + CustomLength);
    }
}
