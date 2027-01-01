using Jtt1179.Core;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>
/// WP4.2 脱机发码验收：IssueOffline 产出第 1、3～15 字段载体，Complete 补第 16/17 字段后
/// 与联机码（同输入、同生成时间）除第 16/17 字段外逐字节相等；载体被篡改后仍可编码但发卡机构验签失败。
/// </summary>
public class OfflineCompleterTests
{
    [Fact]
    public void Complete_MatchesOnlineOutsideSignatureFields()
    {
        OfflinePayload payload = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");
        IssuedQrCode online = TestIssuer.IssueOnlineFromVector("m2-qr-min.json");

        IssuedQrCode completed = OfflineCompleter.Complete(
            payload, TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc);

        Assert.Equal(332, completed.Bytes.Length);
        Assert.Equal(QrCodeIssuer.Version, payload.Version);
        Assert.Equal(online.Bytes.Length, completed.Bytes.Length);

        // 载体第 3～14 字段（确定性字段）与联机码逐字节相等；版本/生成时间同输入同 CreatedAt 亦相等
        Assert.True(online.Data.IssuerSignedBytes().Span.SequenceEqual(payload.IssuerSignedBytes));

        // 补签后除两段 65B 签名（第 15/17 字段，SM2 随机签名两次发码不重合）外逐字节相等
        CodeBytes.AssertOutsideSignatures(online.Bytes, completed.Bytes, customLength: 0);

        // 脱机链路的发卡机构签名独立可验（覆盖载体第 15 字段与联机码不一致的部分）
        Assert.True(Sm2.Verify(completed.Data.Certificate.PublicKey, completed.Data.IssuerSignedBytes().Span,
            completed.Data.IssuerSignature.Raw.Span[1..]));
    }

    [Fact]
    public void Complete_MinVector_MatchesExpectedOutsideSignatures()
    {
        OfflinePayload payload = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");

        IssuedQrCode completed = OfflineCompleter.Complete(
            payload, TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc);

        byte[] expected = TestIssuer.VectorBytes("m2-qr-min.json", "qr_bytes_hex");
        CodeBytes.AssertOutsideSignatures(expected, completed.Bytes, customLength: 0);
        Assert.True(Sm2.Verify(completed.Data.UserPublicKey, completed.Data.UserSignedBytes().Span,
            completed.Data.UserSignature.Raw.Span[1..]));
    }

    [Fact]
    public void Complete_TamperedPayload_EncodesButIssuerSignatureFails()
    {
        OfflinePayload payload = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");

        // 篡改第 4 字段（支付账户号，载体相对偏移 117 = 码内绝对偏移 120）首字节
        var tampered = new OfflinePayload(payload.Version, (byte[])payload.IssuerSignedBytes.Clone(), payload.IssuerSignature65);
        tampered.IssuerSignedBytes[117] ^= 0x01;

        IssuedQrCode completed = OfflineCompleter.Complete(
            tampered, TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc);

        Assert.Equal(332, completed.Bytes.Length);
        var certificate = IssuerCertificate.Parse(tampered.IssuerSignedBytes.AsSpan(0, IssuerCertificate.Length));
        Assert.False(Sm2.Verify(certificate.PublicKey, completed.Data.IssuerSignedBytes().Span,
            completed.Data.IssuerSignature.Raw.Span[1..]));
    }

    [Fact]
    public void Complete_TooShortOrTooLongSignedBytes_ThrowsArgumentException()
    {
        var valid = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");
        Assert.Throws<ArgumentException>(() => OfflineCompleter.Complete(
            new OfflinePayload(valid.Version, new byte[194], valid.IssuerSignature65),
            TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc));
        Assert.Throws<ArgumentException>(() => OfflineCompleter.Complete(
            new OfflinePayload(valid.Version, new byte[228], valid.IssuerSignature65),
            TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc));
        Assert.Throws<ArgumentException>(() => OfflineCompleter.Complete(
            new OfflinePayload(valid.Version, valid.IssuerSignedBytes, new byte[64]),
            TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc));
    }
}
