using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Verifier;

namespace Jtt1179.Issuer.Tests;

/// <summary>
/// WP4.4 闭环辅助：发码 → 受理端验码闭环。中心公钥按证书第 3 字段索引注册（m1-cert-issue 向量的中心私钥推导），
/// 白名单收录 profile 的（发卡机构代码, 发码平台编号），sm2UserId 与 profile 一致（默认 GB/T 32918 用户 ID）。
/// </summary>
internal static class ClosedLoop
{
    /// <summary>中心私钥（m1-cert-issue.json）：向量证书由该密钥签发，推导公钥注册后证书可验。</summary>
    internal static byte[] CenterPrivateKey()
        => VectorJson.HexOf(
            VectorJson.Load("m1-cert-issue.json").RootElement.GetProperty("inputs"), "center_private_key_hex");

    /// <summary>验码器：注册中心公钥 + 白名单 + InMemoryReplayStore + 固定时钟（created + 30s）。</summary>
    internal static (QrCodeVerifier Verifier, FakeTimeProvider Clock) MakeVerifier(
        IssuerProfile profile, byte[]? centerPublicKey33 = null)
    {
        var registry = new CertificateAuthorityRegistry();
        registry.Add(profile.Certificate.CenterCaPublicKeyIndex,
            centerPublicKey33 ?? Sm2.FromPrivateKey(CenterPrivateKey()).PublicKeyCompressed33);

        var institutions = new InMemoryInteroperableInstitutions();
        institutions.Add(profile.IssuerCode4, profile.PlatformNo4);

        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestIssuer.CreatedAtUtc + 30));
        var verifier = new QrCodeVerifier(registry, institutions, new InMemoryReplayStore(clock), clock);
        return (verifier, clock);
    }

    /// <summary>随机闭环比专用：机构/中心/用户密钥与证书全新生成，参数由 rnd 决定。</summary>
    internal static (IssuerProfile Profile, QrCodeIssuer Issuer, IssueRequest Request, IssueOptions Options,
        byte[] UserPrivateKey32, long CreatedAtUtc, byte[] CenterPublicKey33)
        MakeRandomCase(Random rnd)
    {
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair userKeys = Sm2.GenerateKeyPair();

        byte[] issuerCode4 = RandomBytes(rnd, 4);
        byte[] platformNo4 = RandomBytes(rnd, 4);
        byte[] expiryMmyy = Convert.FromHexString("1299"); // 2099-12-31 末日，覆盖随机时间窗
        var request = CertificateAuthority.CreateRequest(issuerCode4, expiryMmyy, Convert.FromHexString("000001"), issuerKeys);
        var certificate = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32),
            0x01, RandomBytes(rnd, 3), expiryMmyy, centerKeys.PrivateKey32);

        var profile = new IssuerProfile(issuerCode4, platformNo4, certificate, issuerKeys.PrivateKey32);
        var issuer = new QrCodeIssuer(profile);

        long createdAt = TestIssuer.CreatedAtUtc - 86400 + rnd.Next(0, 172801); // created ± 86400s
        var issueRequest = new IssueRequest(
            TestIssuer.PaymentAccountNo,
            RandomBytes(rnd, 10),
            UserAccountTypes.Ordinary,
            500,
            userKeys.PublicKeyCompressed33,
            RandomBytes(rnd, rnd.Next(0, 33)));
        var options = new IssueOptions(
            DateTimeOffset.FromUnixTimeSeconds(createdAt), TestIssuer.ValidSeconds,
            (uint)(createdAt + 3600));

        return (profile, issuer, issueRequest, options, userKeys.PrivateKey32, createdAt, centerKeys.PublicKeyCompressed33);
    }

    private static byte[] RandomBytes(Random rnd, int length)
    {
        var bytes = new byte[length];
        rnd.NextBytes(bytes);
        return bytes;
    }
}
