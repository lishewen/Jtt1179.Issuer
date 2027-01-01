using Xunit;

using Jtt1179.Core;

namespace Jtt1179.Core.Tests;

/// <summary>表 17/表 18 类型编解码测试（公钥/签名为占位字节，非真实密钥）。</summary>
public class CertificateTypesTests
{
    private static readonly byte[] TestPublicKey33 =
        Convert.FromHexString("02" + string.Concat(Enumerable.Repeat("0123456789abcdeffedcba9876543210", 2)));

    private static byte[] TestSignature64()
    {
        var signature = new byte[64];
        for (var i = 0; i < signature.Length; i++)
        {
            signature[i] = (byte)(0x30 + (i % 64));
        }

        return signature;
    }

    private static IssuerCertificateRequest BuildRequest() => new()
    {
        RecordHeader = 0x23,
        ServiceIndicator = [0x01, 0x01, 0x00, 0x00],
        CertificateFormat = 0x02,
        IssuerCode = [0x11, 0x22, 0x33, 0x44],
        ExpiryDate = [0x12, 0x99],
        RecordNo = [0x00, 0x00, 0x01],
        SignAlgId = 0x04,
        EncAlgId = 0x04,
        KeyParamsId = 0x00,
        PublicKeyLength = 33,
        PublicKey = TestPublicKey33,
        Signature = TestSignature64(),
    };

    private static IssuerCertificate BuildCertificate(string expiryMmYY = "1299") => new()
    {
        RecordHeader = 0x24,
        ServiceIndicator = [0x01, 0x01, 0x00, 0x00],
        CenterCaPublicKeyIndex = 0x01,
        CertificateFormat = 0x12,
        IssuerId = [0x11, 0x22, 0x33, 0x44],
        ExpiryDate = Convert.FromHexString(expiryMmYY),
        SerialNumber = [0x00, 0xA1, 0xB2],
        SignAlgId = 0x04,
        EncAlgId = 0x04,
        KeyParamsId = 0x00,
        PublicKeyLength = 33,
        PublicKey = TestPublicKey33,
        Signature = TestSignature64(),
    };

    [Fact]
    public void Request_ParseToBytes_RoundTripBytesEqual()
    {
        var request = BuildRequest();
        var bytes = request.ToBytes();

        Assert.Equal(IssuerCertificateRequest.Length, bytes.Length);

        var parsed = IssuerCertificateRequest.Parse(bytes);

        Assert.Equal(bytes, parsed.ToBytes());
    }

    [Fact]
    public void Request_SignedBytes_IsFirst52BytesOfToBytes()
    {
        var request = BuildRequest();
        var bytes = request.ToBytes();

        var signed = request.SignedBytes();

        Assert.Equal(52, signed.Length);
        Assert.Equal(bytes.Take(52).ToArray(), signed.ToArray());
    }

    [Theory]
    [InlineData(115)]
    [InlineData(118)]
    public void Request_Parse_WrongLength_ThrowsBadCertificateLength(int length)
    {
        var good = BuildRequest().ToBytes();
        var bad = new byte[length];
        good.AsSpan(0, Math.Min(good.Length, length)).CopyTo(bad);

        var ex = Assert.Throws<QrCodeException>(() => IssuerCertificateRequest.Parse(bad));

        Assert.Equal(QrCodeError.BadCertificateLength, ex.Error);
    }

    [Fact]
    public void Request_Parse_PreservesRecordHeaderWithoutValidation()
    {
        var bytes = BuildRequest().ToBytes();
        bytes[0] = 0x7F;

        var parsed = IssuerCertificateRequest.Parse(bytes);

        Assert.Equal(0x7F, parsed.RecordHeader);
        Assert.Equal(0x7F, parsed.ToBytes()[0]);
    }

    [Fact]
    public void Certificate_ParseToBytes_RoundTripBytesEqual()
    {
        var certificate = BuildCertificate();
        var bytes = certificate.ToBytes();

        Assert.Equal(IssuerCertificate.Length, bytes.Length);

        var parsed = IssuerCertificate.Parse(bytes);

        Assert.Equal(bytes, parsed.ToBytes());
    }

    [Fact]
    public void Certificate_SignedBytes_IsOffset6Length47OfToBytes()
    {
        var certificate = BuildCertificate();
        var bytes = certificate.ToBytes();

        var signed = certificate.SignedBytes();

        Assert.Equal(47, signed.Length);
        Assert.Equal(bytes.Skip(6).Take(47).ToArray(), signed.ToArray());
    }

    [Theory]
    [InlineData(116)]
    [InlineData(118)]
    public void Certificate_Parse_WrongLength_ThrowsBadCertificateLength(int length)
    {
        var good = BuildCertificate().ToBytes();
        var bad = new byte[length];
        good.AsSpan(0, Math.Min(good.Length, length)).CopyTo(bad);

        var ex = Assert.Throws<QrCodeException>(() => IssuerCertificate.Parse(bad));

        Assert.Equal(QrCodeError.BadCertificateLength, ex.Error);
    }

    [Fact]
    public void Certificate_Parse_PreservesRecordHeaderWithoutValidation()
    {
        var bytes = BuildCertificate().ToBytes();
        bytes[0] = 0x7F;

        var parsed = IssuerCertificate.Parse(bytes);

        Assert.Equal(0x7F, parsed.RecordHeader);
        Assert.Equal(0x7F, parsed.ToBytes()[0]);
    }

    [Theory]
    [InlineData("1299", 2099, 12, 31)]
    [InlineData("0224", 2024, 2, 29)]
    [InlineData("0123", 2023, 1, 31)]
    public void GetExpiryEnd_ReturnsLastDayOfMonth(string expiryHex, int year, int month, int day)
    {
        Assert.Equal(new DateOnly(year, month, day), BuildCertificate(expiryHex).GetExpiryEnd());
    }

    [Theory]
    [InlineData("1300")]
    [InlineData("0000")]
    [InlineData("99FF")]
    public void GetExpiryEnd_InvalidMonthOrBcd_ThrowsFormatException(string expiryHex)
    {
        Assert.Throws<FormatException>(() => BuildCertificate(expiryHex).GetExpiryEnd());
    }
}
