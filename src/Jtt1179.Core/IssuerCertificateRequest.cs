namespace Jtt1179.Core;

/// <summary>表 17 发卡机构公钥证书请求文件（116B，JT/T 1179—2018 9.2.1）。</summary>
public sealed class IssuerCertificateRequest
{
    /// <summary>文件总长度（字节）。</summary>
    public const int Length = 116;

    // 序号→偏移→长度：docs/SPEC-QRCODE.md §5 表 17 偏移量表（0 起，大端）。
    private const int FieldRecordHeader = 0;
    private const int FieldServiceIndicator = 1;
    private const int FieldCertificateFormat = 2;
    private const int FieldIssuerCode = 3;
    private const int FieldExpiryDate = 4;
    private const int FieldRecordNo = 5;
    private const int FieldSignAlgId = 6;
    private const int FieldEncAlgId = 7;
    private const int FieldKeyParamsId = 8;
    private const int FieldPublicKeyLength = 9;
    private const int FieldPublicKey = 10;
    private const int FieldSignature = 11;

    private static readonly (int Offset, int Length)[] FieldLayout =
    [
        (0, 1),    // 1 记录头
        (1, 4),    // 2 服务标识
        (5, 1),    // 3 证书格式
        (6, 4),    // 4 发卡机构代码
        (10, 2),   // 5 证书失效日期
        (12, 3),   // 6 记录号
        (15, 1),   // 7 发卡机构公钥签名算法标识
        (16, 1),   // 8 发卡机构公钥加密算法标识
        (17, 1),   // 9 公钥参数标识
        (18, 1),   // 10 发卡机构公钥模长
        (19, 33),  // 11 发卡机构公钥
        (52, 64),  // 12 数字签名
    ];

    // 签名范围：第 1～11 字段 = 布局起点到数字签名偏移。
    private static readonly int SignedStart = FieldLayout[FieldRecordHeader].Offset;
    private static readonly int SignedLength = FieldLayout[FieldSignature].Offset - SignedStart;

    /// <summary>记录头，规范值 0x23；Parse 不校验、原样保留。</summary>
    public byte RecordHeader { get; init; }

    /// <summary>服务标识，4B（'01010000' = 交通电子现金应用）。</summary>
    public byte[] ServiceIndicator { get; init; } = [];

    /// <summary>证书格式，规范值 0x02。</summary>
    public byte CertificateFormat { get; init; }

    /// <summary>发卡机构代码，4B cn8。</summary>
    public byte[] IssuerCode { get; init; } = [];

    /// <summary>证书失效日期，2B BCD MMYY。</summary>
    public byte[] ExpiryDate { get; init; } = [];

    /// <summary>记录号，3B n6。</summary>
    public byte[] RecordNo { get; init; } = [];

    /// <summary>发卡机构公钥签名算法标识，'04' = SM2。</summary>
    public byte SignAlgId { get; init; }

    /// <summary>发卡机构公钥加密算法标识，'04' = SM2（保留项）。</summary>
    public byte EncAlgId { get; init; }

    /// <summary>公钥参数标识，默认 '00'。</summary>
    public byte KeyParamsId { get; init; }

    /// <summary>发卡机构公钥模长，33（0x21）。</summary>
    public byte PublicKeyLength { get; init; }

    /// <summary>发卡机构公钥，33B 压缩。</summary>
    public byte[] PublicKey { get; init; } = [];

    /// <summary>数字签名，64B r||s，覆盖第 1～11 字段。</summary>
    public byte[] Signature { get; init; } = [];

    /// <summary>从恰好 116B 解析；长度不符抛 QrCodeException(BadCertificateLength)。</summary>
    public static IssuerCertificateRequest Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Length)
        {
            throw new QrCodeException(QrCodeError.BadCertificateLength,
                $"证书请求长度必须恰好为 {Length} 字节，实际 {bytes.Length}");
        }

        return new IssuerCertificateRequest
        {
            RecordHeader = bytes[FieldLayout[FieldRecordHeader].Offset],
            ServiceIndicator = ReadField(bytes, FieldServiceIndicator),
            CertificateFormat = bytes[FieldLayout[FieldCertificateFormat].Offset],
            IssuerCode = ReadField(bytes, FieldIssuerCode),
            ExpiryDate = ReadField(bytes, FieldExpiryDate),
            RecordNo = ReadField(bytes, FieldRecordNo),
            SignAlgId = bytes[FieldLayout[FieldSignAlgId].Offset],
            EncAlgId = bytes[FieldLayout[FieldEncAlgId].Offset],
            KeyParamsId = bytes[FieldLayout[FieldKeyParamsId].Offset],
            PublicKeyLength = bytes[FieldLayout[FieldPublicKeyLength].Offset],
            PublicKey = ReadField(bytes, FieldPublicKey),
            Signature = ReadField(bytes, FieldSignature),
        };
    }

    /// <summary>按偏移量表序列化为 116B；数组字段长度不符抛 ArgumentException。</summary>
    public byte[] ToBytes()
    {
        var bytes = new byte[Length];
        bytes[FieldLayout[FieldRecordHeader].Offset] = RecordHeader;
        WriteField(bytes, FieldServiceIndicator, ServiceIndicator);
        bytes[FieldLayout[FieldCertificateFormat].Offset] = CertificateFormat;
        WriteField(bytes, FieldIssuerCode, IssuerCode);
        WriteField(bytes, FieldExpiryDate, ExpiryDate);
        WriteField(bytes, FieldRecordNo, RecordNo);
        bytes[FieldLayout[FieldSignAlgId].Offset] = SignAlgId;
        bytes[FieldLayout[FieldEncAlgId].Offset] = EncAlgId;
        bytes[FieldLayout[FieldKeyParamsId].Offset] = KeyParamsId;
        bytes[FieldLayout[FieldPublicKeyLength].Offset] = PublicKeyLength;
        WriteField(bytes, FieldPublicKey, PublicKey);
        WriteField(bytes, FieldSignature, Signature);
        return bytes;
    }

    /// <summary>被签名字节：第 1～11 字段（52B）。</summary>
    public ReadOnlyMemory<byte> SignedBytes() => ToBytes().AsMemory(SignedStart, SignedLength);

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
