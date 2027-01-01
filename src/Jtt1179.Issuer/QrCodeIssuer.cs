using Jtt1179.Core;
using Jtt1179.Crypto;

namespace Jtt1179.Issuer;

/// <summary>
/// 发码核心（6.3.1 申请二维码 / 6.6.1 发码流程）：联机发码产出完整 17 字段码值。
/// 签名顺序（6.6.1 步骤 2→3）：先发卡机构私钥签第 3～14 字段，补生成时间后用户私钥签第 1～16 字段。
/// 编排复用 QrCodeData.IssuerSignedBytes()/UserSignedBytes() 与 QrCodeCodec.Encode，不复制偏移逻辑。
/// 版本固定 0x80（PLAN 版本范围 0x80～0xFF；可配置性见 OPEN-QUESTIONS Q16）。
/// </summary>
public sealed class QrCodeIssuer(IssuerProfile profile)
{
    /// <summary>本实现固定的二维码版本号。</summary>
    public const byte Version = 0x80;

    /// <summary>联机发码：平台托管用户私钥，直接产出完整码值（6.3.1 b)2)）。</summary>
    public IssuedQrCode IssueOnline(IssueRequest request, byte[] userPrivateKey32, IssueOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(userPrivateKey32);
        ArgumentNullException.ThrowIfNull(options);

        // 1) 用户公钥由私钥推导；请求显式提供时必须与推导结果一致
        byte[] userPublicKey = Sm2.FromPrivateKey(userPrivateKey32).PublicKeyCompressed33;
        if (request.UserPublicKey33 is { } provided && !provided.AsSpan().SequenceEqual(userPublicKey))
        {
            throw new ArgumentException(
                $"request.UserPublicKey33 与用户私钥推导的压缩公钥不一致", nameof(request));
        }

        // 2) 构造码数据（签名占位 0x15 + 64 个 0）；3) 发卡机构签名第 3～14 字段
        QrCodeData unsigned = BuildData(request, options, userPublicKey, PlaceholderSignature(), PlaceholderSignature());
        Sm2Signature issuerSignature = SignIssuer(unsigned);

        // 4) 用户签名第 1～16 字段（含真实发卡机构签名与生成时间）
        QrCodeData issuerSigned = BuildData(request, options, userPublicKey, issuerSignature, PlaceholderSignature());
        byte[] userRs = Sm2.Sign(userPrivateKey32, issuerSigned.UserSignedBytes().Span, profile.Sm2UserId);
        Sm2Signature userSignature = Sm2Signature.FromRS(userRs.AsSpan(0, 32), userRs.AsSpan(32, 32));

        // 5) 编码完整码值并计算有效期
        QrCodeData data = BuildData(request, options, userPublicKey, issuerSignature, userSignature);
        byte[] bytes = QrCodeCodec.Encode(data);
        return new IssuedQrCode(bytes, data, options.Now.AddSeconds(options.ValidSeconds));
    }

    /// <summary>
    /// 脱机发码：平台不持有用户私钥，产出第 1、3～15 字段的 OfflinePayload（6.3.1 b)3)）。
    /// 请求必须携带 33B 压缩用户公钥；仅计算发卡机构授权签名，生成时间与用户签名由客户端补齐。
    /// </summary>
    public OfflinePayload IssueOffline(IssueRequest request, IssueOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);

        if (request.UserPublicKey33 is not { } userPublicKey)
        {
            throw new ArgumentException(
                "脱机发码要求 request.UserPublicKey33 非空（平台不持有用户私钥，无法推导 33B 压缩公钥）", nameof(request));
        }

        QrCodeData unsigned = BuildData(request, options, userPublicKey, PlaceholderSignature(), PlaceholderSignature());
        Sm2Signature issuerSignature = SignIssuer(unsigned);
        return new OfflinePayload(Version, unsigned.IssuerSignedBytes().ToArray(), issuerSignature.Raw.ToArray());
    }

    /// <summary>按表 2 组装码数据；字段非法在 Encode 时抛 QrCodeException。</summary>
    private QrCodeData BuildData(
        IssueRequest request, IssueOptions options, byte[] userPublicKey,
        Sm2Signature issuerSignature, Sm2Signature userSignature)
        => new()
        {
            Version = Version,
            Certificate = profile.Certificate,
            PaymentAccountNo = request.PaymentAccountNo,
            UserAccountNo = request.UserAccountNo10,
            IssuerCode = profile.IssuerCode4,
            PlatformNo = profile.PlatformNo4,
            UserAccountType = request.UserAccountType,
            SingleTransactionLimit = request.SingleTransactionLimit,
            UserPublicKey = userPublicKey,
            AuthorizationExpiryUtc = options.AuthorizationExpiryUtc,
            ValidSeconds = options.ValidSeconds,
            IssuerCustomData = request.IssuerCustomData ?? [],
            IssuerSignature = issuerSignature,
            CreatedAtUtc = checked((uint)options.Now.ToUnixTimeSeconds()),
            UserSignature = userSignature,
        };

    /// <summary>发卡机构授权签名：Sm2.Sign（64B r||s）→ FromRS 组装 0x15||r||s。</summary>
    private Sm2Signature SignIssuer(QrCodeData data)
    {
        byte[] rs = Sm2.Sign(profile.IssuerPrivateKey32, data.IssuerSignedBytes().Span, profile.Sm2UserId);
        return Sm2Signature.FromRS(rs.AsSpan(0, 32), rs.AsSpan(32, 32));
    }

    /// <summary>占位签名：0x15 + 64 个 0（补签前保持字段长度/格式合法）。</summary>
    internal static Sm2Signature PlaceholderSignature()
    {
        var raw = new byte[Sm2Signature.Length];
        raw[0] = Sm2Signature.FormatByte;
        return new Sm2Signature(raw);
    }
}
