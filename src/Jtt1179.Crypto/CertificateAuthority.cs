using Jtt1179.Core;

namespace Jtt1179.Crypto;

/// <summary>中心 CA 侧证书签发与验证（表 17 请求 / 表 18 证书），测试与运维工具用。</summary>
public static class CertificateAuthority
{
    private const byte RequestRecordHeader = 0x23;
    private const byte CertificateRecordHeader = 0x24;
    private const byte RequestCertificateFormat = 0x02;
    private const byte CertificateCertificateFormat = 0x12;
    private const byte Sm2AlgId = 0x04;
    private const byte DefaultKeyParamsId = 0x00;
    private const byte Sm2PublicKeyLength = 33;
    private const int SignatureLength = 64;

    /// <summary>服务标识 '01010000' = 交通电子现金应用（OPEN-QUESTIONS Q13：待与中心确认）。</summary>
    private static readonly byte[] ServiceIndicator = [0x01, 0x01, 0x00, 0x00];

    /// <summary>组装未签名的证书请求（表 17），签名字段先填 64 个 0；数组长度不符抛 ArgumentException。</summary>
    public static IssuerCertificateRequest CreateRequest(byte[] issuerCode4, byte[] expiryMMYY, byte[] recordNo3, Sm2KeyPair issuerKeys)
    {
        RequireLength(issuerCode4, 4, nameof(issuerCode4));
        RequireLength(expiryMMYY, 2, nameof(expiryMMYY));
        RequireLength(recordNo3, 3, nameof(recordNo3));
        RequireLength(issuerKeys.PublicKeyCompressed33, Sm2PublicKeyLength, $"{nameof(issuerKeys)}.{nameof(Sm2KeyPair.PublicKeyCompressed33)}");

        return new IssuerCertificateRequest
        {
            RecordHeader = RequestRecordHeader,
            ServiceIndicator = ServiceIndicator.ToArray(),
            CertificateFormat = RequestCertificateFormat,
            IssuerCode = issuerCode4,
            ExpiryDate = expiryMMYY,
            RecordNo = recordNo3,
            SignAlgId = Sm2AlgId,
            EncAlgId = Sm2AlgId,
            KeyParamsId = DefaultKeyParamsId,
            PublicKeyLength = Sm2PublicKeyLength,
            PublicKey = issuerKeys.PublicKeyCompressed33,
            Signature = new byte[SignatureLength],
        };
    }

    /// <summary>用发卡机构私钥对请求第 1～11 字段（52B）签名，返回带签名的新请求。</summary>
    public static IssuerCertificateRequest SignRequest(IssuerCertificateRequest req, ReadOnlySpan<byte> issuerPrivateKey32)
    {
        byte[] signature = Sm2.Sign(issuerPrivateKey32, req.SignedBytes().Span);
        return new IssuerCertificateRequest
        {
            RecordHeader = req.RecordHeader,
            ServiceIndicator = req.ServiceIndicator,
            CertificateFormat = req.CertificateFormat,
            IssuerCode = req.IssuerCode,
            ExpiryDate = req.ExpiryDate,
            RecordNo = req.RecordNo,
            SignAlgId = req.SignAlgId,
            EncAlgId = req.EncAlgId,
            KeyParamsId = req.KeyParamsId,
            PublicKeyLength = req.PublicKeyLength,
            PublicKey = req.PublicKey,
            Signature = signature,
        };
    }

    /// <summary>按表 18 签发证书：中心私钥对第 4～12 字段（47B）签名。</summary>
    public static IssuerCertificate Issue(IssuerCertificateRequest req, byte centerCaKeyIndex, byte[] serial3, byte[] expiryMMYY, ReadOnlySpan<byte> centerPrivateKey32)
    {
        RequireLength(serial3, 3, nameof(serial3));
        RequireLength(expiryMMYY, 2, nameof(expiryMMYY));

        IssuerCertificate unsigned = BuildCertificate(req, centerCaKeyIndex, serial3, expiryMMYY, new byte[SignatureLength]);
        byte[] signature = Sm2.Sign(centerPrivateKey32, unsigned.SignedBytes().Span);
        return BuildCertificate(req, centerCaKeyIndex, serial3, expiryMMYY, signature);
    }

    /// <summary>用中心公钥验证证书（覆盖范围 = 证书第 4～12 字段）。</summary>
    public static bool VerifyCertificate(IssuerCertificate cert, ReadOnlySpan<byte> centerPublicKey, string? userId = null)
    {
        return Sm2.Verify(centerPublicKey, cert.SignedBytes().Span, cert.Signature, userId);
    }

    private static IssuerCertificate BuildCertificate(IssuerCertificateRequest req, byte centerCaKeyIndex, byte[] serial3, byte[] expiryMMYY, byte[] signature)
    {
        return new IssuerCertificate
        {
            RecordHeader = CertificateRecordHeader,
            ServiceIndicator = req.ServiceIndicator,
            CenterCaPublicKeyIndex = centerCaKeyIndex,
            CertificateFormat = CertificateCertificateFormat,
            IssuerId = req.IssuerCode,
            ExpiryDate = expiryMMYY,
            SerialNumber = serial3,
            SignAlgId = req.SignAlgId,
            EncAlgId = req.EncAlgId,
            KeyParamsId = req.KeyParamsId,
            PublicKeyLength = Sm2PublicKeyLength,
            PublicKey = req.PublicKey,
            Signature = signature,
        };
    }

    private static void RequireLength(byte[] value, int length, string name)
    {
        if (value.Length != length)
        {
            throw new ArgumentException($"{name} 长度必须为 {length} 字节，实际 {value.Length}");
        }
    }
}
