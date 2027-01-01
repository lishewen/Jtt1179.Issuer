using Jtt1179.Core;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>
/// WP4.1 联机发码验收：m2-qr-min/mid/max 向量输入下重放发码，
/// 除两段签名区间外与 expected.qr_bytes_hex 逐字节相等；两段签名可由证书公钥/用户公钥验证。
/// 版本差异：本实现固定 0x80，m2-qr-mid/max 向量版本为 0x9A/0xFF，仅比对第 1 字节之后（REVIEW M4 已记录）。
/// </summary>
public class QrCodeIssuerTests
{
    private const long CreatedAtUtc = 1735689600;           // m2 向量生成时间 2025-01-01T00:00:00Z
    private const uint AuthorizationExpiryUtc = 1735693200; // m2 向量授权过期 created+3600
    private const ushort ValidSeconds = 60;
    private const string PaymentAccountNo = "1234567890123456";

    private static IssuerProfile ProfileFromVector(string vectorName)
    {
        using var doc = VectorJson.Load(vectorName);
        var inputs = doc.RootElement.GetProperty("inputs");
        var certificate = IssuerCertificate.Parse(VectorJson.HexOf(inputs, "certificate_hex"));
        return new IssuerProfile(
            VectorJson.HexOf(inputs, "issuer_code_hex"),
            VectorJson.HexOf(inputs, "platform_no_hex"),
            certificate,
            VectorJson.HexOf(inputs, "issuer_private_key_hex"));
    }

    private static IssueRequest RequestFromVector(string vectorName, byte[]? userPublicKey = null, byte[]? customData = null, byte accountType = UserAccountTypes.Ordinary)
    {
        using var doc = VectorJson.Load(vectorName);
        var inputs = doc.RootElement.GetProperty("inputs");
        return new IssueRequest(
            PaymentAccountNo,
            VectorJson.HexOf(inputs, "user_account_no_hex"),
            accountType,
            500,
            userPublicKey,
            customData);
    }

    private static IssueOptions Options() => new(
        DateTimeOffset.FromUnixTimeSeconds(CreatedAtUtc), ValidSeconds, AuthorizationExpiryUtc);

    private static IssuedQrCode IssueFromVector(string vectorName, byte[]? customData = null, byte accountType = UserAccountTypes.Ordinary)
    {
        using var doc = VectorJson.Load(vectorName);
        var inputs = doc.RootElement.GetProperty("inputs");
        byte[] userPrivateKey = VectorJson.HexOf(inputs, "user_private_key_hex");
        customData ??= VectorJson.HexOf(inputs, "issuer_custom_data_hex");
        var issuer = new QrCodeIssuer(ProfileFromVector(vectorName));
        return issuer.IssueOnline(
            RequestFromVector(vectorName, customData: customData, accountType: accountType), userPrivateKey, Options());
    }

    /// <summary>比对签名区间之外的字节：[0, 198+N) 与 [263+N, 267+N)（第 15/17 字段为 65B 签名，跳过）。</summary>
    private static void AssertBytesOutsideSignatures(byte[] expected, byte[] actual, int customLength, int skipFirst = 0)
    {
        int issuerSigStart = 198 + customLength;
        int createdAtStart = 263 + customLength;
        int createdAtEnd = 267 + customLength;
        for (int i = skipFirst; i < issuerSigStart; i++)
        {
            Assert.True(expected[i] == actual[i],
                $"偏移 {i} 不相等：期望 0x{expected[i]:X2}，实际 0x{actual[i]:X2}");
        }

        for (int i = createdAtStart; i < createdAtEnd; i++)
        {
            Assert.True(expected[i] == actual[i],
                $"偏移 {i} 不相等：期望 0x{expected[i]:X2}，实际 0x{actual[i]:X2}");
        }
    }

    [Fact]
    public void IssueOnline_MinVector_MatchesExpectedOutsideSignatures()
    {
        IssuedQrCode issued = IssueFromVector("m2-qr-min.json");

        Assert.Equal(332, issued.Bytes.Length);
        Assert.Equal(QrCodeIssuer.Version, issued.Data.Version);
        using var doc = VectorJson.Load("m2-qr-min.json");
        byte[] expected = VectorJson.HexOf(doc.RootElement.GetProperty("expected"), "qr_bytes_hex");
        AssertBytesOutsideSignatures(expected, issued.Bytes, customLength: 0);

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
        IssuedQrCode issued = IssueFromVector(vectorName);

        // 版本固定 0x80；向量版本 0x9A/0xFF 的差异自第 1 字节之后比对（REVIEW M4 已记录）
        Assert.Equal(QrCodeIssuer.Version, issued.Bytes[0]);
        using var doc = VectorJson.Load(vectorName);
        byte[] expected = VectorJson.HexOf(doc.RootElement.GetProperty("expected"), "qr_bytes_hex");
        Assert.Equal(expected.Length, issued.Bytes.Length);
        AssertBytesOutsideSignatures(expected, issued.Bytes, customLength, skipFirst: 1);
    }

    [Fact]
    public void IssueOnline_PublicKeyMismatch_ThrowsArgumentException()
    {
        var mismatched = new byte[33];
        mismatched[0] = 0x02;
        var issuer = new QrCodeIssuer(ProfileFromVector("m2-qr-min.json"));
        Assert.Throws<ArgumentException>(() =>
            issuer.IssueOnline(RequestFromVector("m2-qr-min.json", userPublicKey: mismatched),
                PrivateKeyOf("m2-qr-min.json"), Options()));
    }

    [Fact]
    public void IssueOnline_CustomDataTooLong_ThrowsBadCustomDataLength()
    {
        var issuer = new QrCodeIssuer(ProfileFromVector("m2-qr-min.json"));
        var ex = Assert.Throws<QrCodeException>(() =>
            issuer.IssueOnline(RequestFromVector("m2-qr-min.json", customData: new byte[33]),
                PrivateKeyOf("m2-qr-min.json"), Options()));
        Assert.Equal(QrCodeError.BadCustomDataLength, ex.Error);
    }

    [Fact]
    public void IssueOnline_ReservedAccountType_ThrowsBadFieldLength()
    {
        var issuer = new QrCodeIssuer(ProfileFromVector("m2-qr-min.json"));
        var ex = Assert.Throws<QrCodeException>(() =>
            issuer.IssueOnline(RequestFromVector("m2-qr-min.json", accountType: 0x97),
                PrivateKeyOf("m2-qr-min.json"), Options()));
        Assert.Equal(QrCodeError.BadFieldLength, ex.Error);
    }

    private static byte[] PrivateKeyOf(string vectorName)
    {
        using var doc = VectorJson.Load(vectorName);
        return VectorJson.HexOf(doc.RootElement.GetProperty("inputs"), "user_private_key_hex");
    }
}
