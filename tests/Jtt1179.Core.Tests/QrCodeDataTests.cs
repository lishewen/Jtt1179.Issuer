using Jtt1179.Core;
using Xunit;

namespace Jtt1179.Core.Tests;

/// <summary>QrCodeData（表 2）模型：DataLength、两个 SignedBytes 与结构校验（WP2.2）。</summary>
public class QrCodeDataTests
{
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

    internal static Sm2Signature MakeSignature(byte seed) => Sm2Signature.FromRS(Fill32(seed), Fill32((byte)(seed + 1)));

    internal static byte[] Fill32(byte seed)
    {
        var bytes = new byte[32];
        Array.Fill(bytes, seed);
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)(seed + i);
        }

        return bytes;
    }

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

    [Fact]
    public void DataLength_329WithoutCustom_361With32BytesCustom()
    {
        Assert.Equal(329, MakeMinimal().DataLength);
        Assert.Equal(361, MakeMinimal(custom: new byte[32]).DataLength);
    }

    [Fact]
    public void SignedBytes_Lengths_195PlusN_And_267PlusN()
    {
        var noCustom = MakeMinimal();
        Assert.Equal(195, noCustom.IssuerSignedBytes().Length);
        Assert.Equal(267, noCustom.UserSignedBytes().Length);

        var withCustom = MakeMinimal(custom: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        Assert.Equal(200, withCustom.IssuerSignedBytes().Length);
        Assert.Equal(272, withCustom.UserSignedBytes().Length);
    }

    [Fact]
    public void NullCustomData_TreatedAsEmpty()
    {
        var data = new QrCodeData
        {
            Version = 0x80,
            Certificate = MakeCertificate(),
            PaymentAccountNo = "ABC123",
            UserAccountNo = MakeMinimal().UserAccountNo,
            IssuerCode = MakeMinimal().IssuerCode,
            PlatformNo = MakeMinimal().PlatformNo,
            UserAccountType = UserAccountTypes.Ordinary,
            SingleTransactionLimit = 500,
            UserPublicKey = MakeMinimal().UserPublicKey,
            AuthorizationExpiryUtc = 1735689600u + 3600,
            ValidSeconds = 60,
            IssuerCustomData = null!,
            IssuerSignature = MakeSignature(0x40),
            CreatedAtUtc = 1735689600,
            UserSignature = MakeSignature(0x60),
        };

        Assert.Equal(0, data.CustomLength);
        Assert.Equal(329, data.DataLength);
        Assert.Equal(267, data.UserSignedBytes().Length);
        Assert.Equal(329u, BinaryPrimitivesReadUInt16(data.UserSignedBytes().Span[1..3]));
    }

    [Fact]
    public void CustomDataOver32_ThrowsBadCustomDataLength()
    {
        var data = MakeMinimal(custom: new byte[33]);
        var ex1 = Assert.Throws<QrCodeException>(() => data.IssuerSignedBytes());
        Assert.Equal(QrCodeError.BadCustomDataLength, ex1.Error);
        var ex2 = Assert.Throws<QrCodeException>(() => data.UserSignedBytes());
        Assert.Equal(QrCodeError.BadCustomDataLength, ex2.Error);
    }

    [Theory]
    [InlineData(0x7F)]
    [InlineData(0x00)]
    [InlineData(0x01)]
    public void VersionOutside80ToFF_ThrowsBadVersion(byte version)
    {
        var data = MakeMinimal(version: version);
        var ex = Assert.Throws<QrCodeException>(() => data.UserSignedBytes());
        Assert.Equal(QrCodeError.BadVersion, ex.Error);
    }

    [Fact]
    public void NullCertificate_ThrowsBadFieldLength()
    {
        var data = MakeMinimal();
        var bad = new QrCodeData
        {
            Version = data.Version,
            Certificate = null!,
            PaymentAccountNo = data.PaymentAccountNo,
            UserAccountNo = data.UserAccountNo,
            IssuerCode = data.IssuerCode,
            PlatformNo = data.PlatformNo,
            UserAccountType = data.UserAccountType,
            SingleTransactionLimit = data.SingleTransactionLimit,
            UserPublicKey = data.UserPublicKey,
            AuthorizationExpiryUtc = data.AuthorizationExpiryUtc,
            ValidSeconds = data.ValidSeconds,
            IssuerCustomData = data.IssuerCustomData,
            IssuerSignature = data.IssuerSignature,
            CreatedAtUtc = data.CreatedAtUtc,
            UserSignature = data.UserSignature,
        };

        var ex = Assert.Throws<QrCodeException>(() => bad.UserSignedBytes());
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    [Fact]
    public void UserSignedBytes_WithoutIssuerSignature_ThrowsBadSignatureFormat()
    {
        var unsigned = new QrCodeData
        {
            Version = 0x80,
            Certificate = MakeCertificate(),
            PaymentAccountNo = "ABC123",
            UserAccountNo = MakeMinimal().UserAccountNo,
            IssuerCode = MakeMinimal().IssuerCode,
            PlatformNo = MakeMinimal().PlatformNo,
            UserAccountType = UserAccountTypes.Ordinary,
            SingleTransactionLimit = 500,
            UserPublicKey = MakeMinimal().UserPublicKey,
            AuthorizationExpiryUtc = 1735689600u + 3600,
            ValidSeconds = 60,
            CreatedAtUtc = 1735689600,
        };

        // IssuerSignedBytes 只覆盖第 3～14 字段，不含发卡机构签名，可不填签名先算
        Assert.Equal(195, unsigned.IssuerSignedBytes().Length);

        var ex = Assert.Throws<QrCodeException>(() => unsigned.UserSignedBytes());
        Assert.Equal(QrCodeError.BadSignatureFormat, ex.Error);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(20)]
    public void PaymentAccountNoTooLong_ThrowsBadFieldLength(int length)
    {
        var data = MakeMinimal();
        var bad = CloneWith(data, paymentAccountNo: new string('A', length));
        var ex = Assert.Throws<QrCodeException>(() => bad.UserSignedBytes());
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    [Fact]
    public void PaymentAccountNoNonAscii_ThrowsBadFieldLength()
    {
        var data = MakeMinimal();
        var bad = CloneWith(data, paymentAccountNo: "支付账户");
        var ex = Assert.Throws<QrCodeException>(() => bad.UserSignedBytes());
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    [Theory]
    [InlineData(0xA0)]
    [InlineData(0xC8)]
    public void ReservedUserAccountType_ThrowsBadFieldLength(byte accountType)
    {
        var data = MakeMinimal();
        var bad = CloneWith(data, userAccountType: accountType);
        var ex = Assert.Throws<QrCodeException>(() => bad.UserSignedBytes());
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    [Fact]
    public void SingleTransactionLimitOver24Bits_ThrowsBadFieldLength()
    {
        var data = MakeMinimal();
        var bad = CloneWith(data, singleTransactionLimit: 0x01000000);
        var ex = Assert.Throws<QrCodeException>(() => bad.UserSignedBytes());
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    [Fact]
    public void UserSignedBytes_Layouts_MatchTable2Offsets()
    {
        var data = MakeMinimal();
        var signed = data.UserSignedBytes().ToArray();

        Assert.Equal(0x80, signed[0]);                                   // 字段 1 版本
        Assert.Equal(0x01, signed[1]);                                   // 字段 2 长度 329 = 0x0149
        Assert.Equal(0x49, signed[2]);
        Assert.Equal(0x24, signed[3]);                                   // 字段 3 证书记录头
        System.Text.Encoding.ASCII.GetBytes("ABC123", signed.AsSpan(120));  // 字段 4 左靠
        for (int i = 6; i < 16; i++)
        {
            Assert.Equal(0x20, signed[120 + i]);                          // 右补空格
        }

        Assert.Equal(0x21, signed[150]);                                 // 字段 7 尾字节后是字段 8
        Assert.Equal(UserAccountTypes.Ordinary, signed[154]);            // 字段 8
        Assert.Equal(500 >> 16, signed[155]);                            // 字段 9 3B 大端
        Assert.Equal((500 >> 8) & 0xFF, signed[156]);
        Assert.Equal(500 & 0xFF, signed[157]);
        Assert.Equal(0x03, signed[158]);                                 // 字段 10 公钥前缀
        Assert.Equal(0x00, signed[197]);                                 // 字段 13 自定义域长 0
        Assert.Equal(0x15, signed[198]);                                 // 字段 15 签名格式字节
        Assert.Equal(0x40, signed[199]);                                 // r 起始（Fill32 递增）
        Assert.Equal(1735689600 >> 24, signed[263]);                     // 字段 16 生成时间大端
    }

    internal static QrCodeData CloneWith(
        QrCodeData data,
        string? paymentAccountNo = null,
        byte userAccountType = 0,
        uint singleTransactionLimit = 0) => new()
    {
        Version = data.Version,
        Certificate = data.Certificate,
        PaymentAccountNo = paymentAccountNo ?? data.PaymentAccountNo,
        UserAccountNo = data.UserAccountNo,
        IssuerCode = data.IssuerCode,
        PlatformNo = data.PlatformNo,
        UserAccountType = userAccountType == 0 ? data.UserAccountType : userAccountType,
        SingleTransactionLimit = singleTransactionLimit == 0 ? data.SingleTransactionLimit : singleTransactionLimit,
        UserPublicKey = data.UserPublicKey,
        AuthorizationExpiryUtc = data.AuthorizationExpiryUtc,
        ValidSeconds = data.ValidSeconds,
        IssuerCustomData = data.IssuerCustomData,
        IssuerSignature = data.IssuerSignature,
        CreatedAtUtc = data.CreatedAtUtc,
        UserSignature = data.UserSignature,
    };

    private static ushort BinaryPrimitivesReadUInt16(ReadOnlySpan<byte> bytes)
        => (ushort)((bytes[0] << 8) | bytes[1]);
}
