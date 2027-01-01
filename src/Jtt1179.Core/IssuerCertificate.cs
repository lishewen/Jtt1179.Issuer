namespace Jtt1179.Core;

/// <summary>表 18 发卡机构公钥证书（117B，JT/T 1179—2018 9.2.2）。</summary>
public sealed class IssuerCertificate
{
    /// <summary>证书总长度（字节）。</summary>
    public const int Length = 117;

    // 序号→偏移→长度：docs/SPEC-QRCODE.md §6 表 18 偏移量表（0 起，大端）。
    private const int FieldRecordHeader = 0;
    private const int FieldServiceIndicator = 1;
    private const int FieldCenterCaPublicKeyIndex = 2;
    private const int FieldCertificateFormat = 3;
    private const int FieldIssuerId = 4;
    private const int FieldExpiryDate = 5;
    private const int FieldSerialNumber = 6;
    private const int FieldSignAlgId = 7;
    private const int FieldEncAlgId = 8;
    private const int FieldKeyParamsId = 9;
    private const int FieldPublicKeyLength = 10;
    private const int FieldPublicKey = 11;
    private const int FieldSignature = 12;

    private static readonly (int Offset, int Length)[] FieldLayout =
    [
        (0, 1),    // 1 记录头
        (1, 4),    // 2 服务标识
        (5, 1),    // 3 中心 CA 公钥索引
        (6, 1),    // 4 证书格式
        (7, 4),    // 5 发卡机构标识
        (11, 2),   // 6 证书失效日期
        (13, 3),   // 7 证书序列号
        (16, 1),   // 8 发卡机构公钥签名算法标识
        (17, 1),   // 9 发卡机构公钥加密算法标识
        (18, 1),   // 10 发卡机构公钥参数标识
        (19, 1),   // 11 发卡机构公钥长度
        (20, 33),  // 12 发卡机构公钥
        (53, 64),  // 13 数字签名
    ];

    // 签名范围：第 4～12 字段（47B）。
    private static readonly int SignedStart = FieldLayout[FieldCertificateFormat].Offset;
    private static readonly int SignedLength = FieldLayout[FieldSignature].Offset - SignedStart;

    /// <summary>记录头，规范值 0x24；Parse 不校验、原样保留。</summary>
    public byte RecordHeader { get; init; }

    /// <summary>服务标识，4B（'01010000' = 交通电子现金应用）。</summary>
    public byte[] ServiceIndicator { get; init; } = [];

    /// <summary>中心 CA 公钥索引。</summary>
    public byte CenterCaPublicKeyIndex { get; init; }

    /// <summary>证书格式，规范值 0x12。</summary>
    public byte CertificateFormat { get; init; }

    /// <summary>发卡机构标识，4B cn8。</summary>
    public byte[] IssuerId { get; init; } = [];

    /// <summary>证书失效日期，2B BCD MMYY。</summary>
    public byte[] ExpiryDate { get; init; } = [];

    /// <summary>证书序列号，3B。</summary>
    public byte[] SerialNumber { get; init; } = [];

    /// <summary>发卡机构公钥签名算法标识，'04' = SM2。</summary>
    public byte SignAlgId { get; init; }

    /// <summary>发卡机构公钥加密算法标识，'04' = SM2（保留项）。</summary>
    public byte EncAlgId { get; init; }

    /// <summary>发卡机构公钥参数标识，默认 '00'。</summary>
    public byte KeyParamsId { get; init; }

    /// <summary>发卡机构公钥长度，33（0x21）。</summary>
    public byte PublicKeyLength { get; init; }

    /// <summary>发卡机构公钥，33B 压缩。</summary>
    public byte[] PublicKey { get; init; } = [];

    /// <summary>数字签名，64B r||s，中心私钥覆盖第 4～12 字段。</summary>
    public byte[] Signature { get; init; } = [];

    /// <summary>从恰好 117B 解析；长度不符抛 QrCodeException(BadCertificateLength)。</summary>
    public static IssuerCertificate Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Length)
        {
            throw new QrCodeException(QrCodeError.BadCertificateLength,
                $"证书长度必须恰好为 {Length} 字节，实际 {bytes.Length}");
        }

        return new IssuerCertificate
        {
            RecordHeader = bytes[FieldLayout[FieldRecordHeader].Offset],
            ServiceIndicator = ReadField(bytes, FieldServiceIndicator),
            CenterCaPublicKeyIndex = bytes[FieldLayout[FieldCenterCaPublicKeyIndex].Offset],
            CertificateFormat = bytes[FieldLayout[FieldCertificateFormat].Offset],
            IssuerId = ReadField(bytes, FieldIssuerId),
            ExpiryDate = ReadField(bytes, FieldExpiryDate),
            SerialNumber = ReadField(bytes, FieldSerialNumber),
            SignAlgId = bytes[FieldLayout[FieldSignAlgId].Offset],
            EncAlgId = bytes[FieldLayout[FieldEncAlgId].Offset],
            KeyParamsId = bytes[FieldLayout[FieldKeyParamsId].Offset],
            PublicKeyLength = bytes[FieldLayout[FieldPublicKeyLength].Offset],
            PublicKey = ReadField(bytes, FieldPublicKey),
            Signature = ReadField(bytes, FieldSignature),
        };
    }

    /// <summary>按偏移量表序列化为 117B；数组字段长度不符抛 ArgumentException。</summary>
    public byte[] ToBytes()
    {
        var bytes = new byte[Length];
        bytes[FieldLayout[FieldRecordHeader].Offset] = RecordHeader;
        WriteField(bytes, FieldServiceIndicator, ServiceIndicator);
        bytes[FieldLayout[FieldCenterCaPublicKeyIndex].Offset] = CenterCaPublicKeyIndex;
        bytes[FieldLayout[FieldCertificateFormat].Offset] = CertificateFormat;
        WriteField(bytes, FieldIssuerId, IssuerId);
        WriteField(bytes, FieldExpiryDate, ExpiryDate);
        WriteField(bytes, FieldSerialNumber, SerialNumber);
        bytes[FieldLayout[FieldSignAlgId].Offset] = SignAlgId;
        bytes[FieldLayout[FieldEncAlgId].Offset] = EncAlgId;
        bytes[FieldLayout[FieldKeyParamsId].Offset] = KeyParamsId;
        bytes[FieldLayout[FieldPublicKeyLength].Offset] = PublicKeyLength;
        WriteField(bytes, FieldPublicKey, PublicKey);
        WriteField(bytes, FieldSignature, Signature);
        return bytes;
    }

    /// <summary>被签名字节：第 4～12 字段（47B）。</summary>
    public ReadOnlyMemory<byte> SignedBytes() => ToBytes().AsMemory(SignedStart, SignedLength);

    /// <summary>证书失效日期（2B BCD MMYY）对应当月最后一天；月份非 1～12 抛 FormatException。</summary>
    public DateOnly GetExpiryEnd()
    {
        if (ExpiryDate.Length != 2)
        {
            throw new FormatException($"证书失效日期必须为 2 字节 BCD MMYY，实际 {ExpiryDate.Length} 字节");
        }

        int month = DecodeBcd(ExpiryDate[0]);
        int year = 2000 + DecodeBcd(ExpiryDate[1]);
        if (month is < 1 or > 12)
        {
            throw new FormatException($"证书失效日期月份必须在 1～12，实际 {month}");
        }

        return new DateOnly(year, month, DateTime.DaysInMonth(year, month));
    }

    private static int DecodeBcd(byte value)
    {
        int high = value >> 4;
        int low = value & 0x0F;
        if (high > 9 || low > 9)
        {
            throw new FormatException($"非 BCD 编码字节：0x{value:X2}");
        }

        return (high * 10) + low;
    }

    private static byte[] ReadField(ReadOnlySpan<byte> bytes, int field)
    {
        (int offset, int length) = FieldLayout[field];
        return bytes.Slice(offset, length).ToArray();
    }

    private static void WriteField(Span<byte> bytes, int field, byte[] value)
    {
        (int offset, int length) = FieldLayout[field];
        if (value.Length != length)
        {
            throw new ArgumentException($"第 {field + 1} 字段长度必须为 {length} 字节，实际 {value.Length}");
        }

        value.AsSpan().CopyTo(bytes[offset..]);
    }
}
