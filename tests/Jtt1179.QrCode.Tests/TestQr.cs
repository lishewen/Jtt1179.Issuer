using Jtt1179.Core;

namespace Jtt1179.QrCode.Tests;

/// <summary>测试用最小 QrCodeData 构造（与 Core.Tests 同构；测试项目间不互相引用）。</summary>
internal static class TestQr
{
    // 测试密钥/字段均为固定值，勿用于生产
    internal static IssuerCertificate MakeCertificate() => new()
    {
        RecordHeader = 0x24,
        ServiceIndicator = [0x01, 0x01, 0x00, 0x00],
        CenterCaPublicKeyIndex = 0x01,
        CertificateFormat = 0x12,
        IssuerId = [0x11, 0x01, 0x08, 0x00],
        ExpiryDate = [0x12, 0x99],
        SerialNumber = [0x00, 0xA1, 0xB2],
        SignAlgId = 0x04,
        EncAlgId = 0x04,
        KeyParamsId = 0x00,
        PublicKeyLength = 33,
        PublicKey = [0x02, .. new byte[32]],
        Signature = new byte[64],
    };

    private static byte[] Fill32(byte seed)
    {
        var bytes = new byte[32];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)(seed + i);
        }

        return bytes;
    }

    private static Sm2Signature MakeSignature(byte seed) => Sm2Signature.FromRS(Fill32(seed), Fill32((byte)(seed + 1)));

    internal static QrCodeData MakeMinimal(byte version = 0x80, byte[]? custom = null) => new()
    {
        Version = version,
        Certificate = MakeCertificate(),
        PaymentAccountNo = "ABC123",
        UserAccountNo = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A],
        IssuerCode = [0x11, 0x01, 0x08, 0x00],
        PlatformNo = [0x21, 0x22, 0x23, 0x24],
        UserAccountType = UserAccountTypes.Ordinary,
        SingleTransactionLimit = 500,
        UserPublicKey = [0x03, .. Fill32(0x10)[..32]],
        AuthorizationExpiryUtc = 1735689600u + 3600,
        ValidSeconds = 60,
        IssuerCustomData = custom ?? [],
        IssuerSignature = MakeSignature(0x40),
        CreatedAtUtc = 1735689600,
        UserSignature = MakeSignature(0x60),
    };

    internal static byte[] Payload332() => QrCodeCodec.Encode(MakeMinimal());

    internal static byte[] Payload364() => QrCodeCodec.Encode(MakeMinimal(0xFF, Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()));
}
