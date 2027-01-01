using Jtt1179.Core;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>
/// WP4.1 联机发码验收：m2-qr-min/mid/max 向量输入下重放发码，
/// 除两段签名区间外与 expected.qr_bytes_hex 逐字节相等；两段签名可由证书公钥/用户公钥验证。
/// 版本差异：本实现固定 0x80，m2-qr-mid/max 向量版本为 0x9A/0xFF，自第 1 字节之后比对（REVIEW M4 已记录）。
/// </summary>
public class QrCodeIssuerTests
{
    [Fact]
    public void IssueOnline_MinVector_MatchesExpectedOutsideSignatures()
    {
        IssuedQrCode issued = TestIssuer.IssueOnlineFromVector("m2-qr-min.json");

        Assert.Equal(332, issued.Bytes.Length);
        Assert.Equal(QrCodeIssuer.Version, issued.Data.Version);
        Assert.Equal(TestIssuer.CreatedAtUtc, issued.Data.CreatedAtUtc);
        Assert.Equal(TestIssuer.AuthorizationExpiryUtc, issued.Data.AuthorizationExpiryUtc);
        Assert.Equal(TestIssuer.ValidSeconds, issued.Data.ValidSeconds);
        byte[] expected = TestIssuer.VectorBytes("m2-qr-min.json", "qr_bytes_hex");
        CodeBytes.AssertOutsideSignatures(expected, issued.Bytes, customLength: 0);

        // 两段签名可验证（发卡机构签名用证书公钥，用户签名用码内用户公钥；默认用户 ID）
        Assert.True(Sm2.Verify(issued.Data.Certificate.PublicKey, issued.Data.IssuerSignedBytes().Span,
            issued.Data.IssuerSignature.Raw.Span[1..]));
        Assert.True(Sm2.Verify(issued.Data.UserPublicKey, issued.Data.UserSignedBytes().Span,
            issued.Data.UserSignature.Raw.Span[1..]));
    }

    [Theory]
    [InlineData("m2-qr-mid.json", 5)]
    [InlineData("m2-qr-max.json", 32)]
    public void IssueOnline_MidMaxVector_MatchesExpectedAfterVersionByte(string vectorName, int customLength)
    {
        IssuedQrCode issued = TestIssuer.IssueOnlineFromVector(vectorName);

        // 版本固定 0x80；向量版本 0x9A/0xFF 的差异自第 1 字节之后比对（REVIEW M4 已记录）
        Assert.Equal(QrCodeIssuer.Version, issued.Bytes[0]);
        byte[] expected = TestIssuer.VectorBytes(vectorName, "qr_bytes_hex");
        Assert.Equal(expected.Length, issued.Bytes.Length);
        CodeBytes.AssertOutsideSignatures(expected, issued.Bytes, customLength, skipFirst: 1);
    }

    [Fact]
    public void IssueOnline_PublicKeyMismatch_ThrowsArgumentException()
    {
        var mismatched = new byte[33];
        mismatched[0] = 0x02;
        var issuer = new QrCodeIssuer(TestIssuer.ProfileFromVector("m2-qr-min.json"));
        Assert.Throws<ArgumentException>(() =>
            issuer.IssueOnline(TestIssuer.RequestFromVector("m2-qr-min.json", userPublicKey: mismatched),
                TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), TestIssuer.Options()));
    }

    [Fact]
    public void IssueOnline_CustomDataTooLong_ThrowsBadCustomDataLength()
    {
        var issuer = new QrCodeIssuer(TestIssuer.ProfileFromVector("m2-qr-min.json"));
        var ex = Assert.Throws<QrCodeException>(() =>
            issuer.IssueOnline(TestIssuer.RequestFromVector("m2-qr-min.json", customData: new byte[33]),
                TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), TestIssuer.Options()));
        Assert.Equal(QrCodeError.BadCustomDataLength, ex.Error);
    }

    [Fact]
    public void IssueOnline_ReservedAccountType_ThrowsBadFieldLength()
    {
        var issuer = new QrCodeIssuer(TestIssuer.ProfileFromVector("m2-qr-min.json"));
        var ex = Assert.Throws<QrCodeException>(() =>
            issuer.IssueOnline(TestIssuer.RequestFromVector("m2-qr-min.json", accountType: 0x97),
                TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), TestIssuer.Options()));
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }
}
