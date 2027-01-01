using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Jtt1179.Verifier;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>WP5.8 验收：主密钥来源优先级 + Issuer:SingleTransactionLimit 可配。</summary>
public sealed class MasterKeyConfigTests
{
    [Fact]
    public void Environment_Variable_Takes_Precedence_Over_Configured_MasterKey()
    {
        byte[] environmentKey = RandomNumberGenerator.GetBytes(16);
        byte[] configKey = RandomNumberGenerator.GetBytes(16);
        Environment.SetEnvironmentVariable(MasterKeyResolver.EnvironmentVariableName, Convert.ToBase64String(environmentKey));
        try
        {
            using TestHost host = new(new Dictionary<string, string?>
            {
                ["Keys:MasterKey"] = Convert.ToBase64String(configKey),
            });
            using IServiceScope scope = host.Factory.Services.CreateScope();
            KeyProtector protector = scope.ServiceProvider.GetRequiredService<KeyProtector>();
            byte[] secret = RandomNumberGenerator.GetBytes(32);
            string protectedValue = protector.Protect(secret);

            // DI 的 KeyProtector 用的是环境变量密钥，而非 Keys:MasterKey
            Assert.Equal(secret, new KeyProtector(environmentKey).Unprotect(protectedValue));
            Assert.ThrowsAny<CryptographicException>(() => new KeyProtector(configKey).Unprotect(protectedValue));
        }
        finally
        {
            Environment.SetEnvironmentVariable(MasterKeyResolver.EnvironmentVariableName, null);
        }
    }
}

/// <summary>Issuer:SingleTransactionLimit 配 100 → 联机码第 9 字段 = 100。</summary>
public sealed class SingleTransactionLimitTests
{
    [Fact]
    public async Task Configured_Limit_Reaches_Qr_Field_9()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TestHost host = new(new Dictionary<string, string?>
        {
            ["Issuer:SingleTransactionLimit"] = "100",
        });
        InstallIssuerProfile(host);

        HttpClient client = host.CreateClient();
        await host.CreateUserAsync("13811110003", "limit-pw", ct: ct);
        (_, JsonElement login) = await host.LoginAsync(client, "13811110003", "limit-pw", "limit-device", ct);
        string token = login.GetProperty("token").GetString()!;

        using HttpRequestMessage apply = new(HttpMethod.Post, "/api/v1/qrcode/apply")
        {
            Content = JsonContent.Create(new { mode = "online" }),
        };
        apply.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        HttpResponseMessage applyResponse = await client.SendAsync(apply, ct);
        Assert.Equal(HttpStatusCode.OK, applyResponse.StatusCode);
        JsonElement body = JsonDocument.Parse(await applyResponse.Content.ReadAsStringAsync(ct)).RootElement;
        byte[] qr = Convert.FromBase64String(body.GetProperty("qrBase64").GetString()!);

        QrCodeData data = QrCodeCodec.Decode(qr);
        Assert.Equal(100u, data.SingleTransactionLimit);
    }

    /// <summary>直写库装档案/证书/白名单，中心公钥入单例注册表（同 E2eFixture 方式）。</summary>
    private static void InstallIssuerProfile(TestHost host)
    {
        using IServiceScope scope = host.Factory.Services.CreateScope();
        KeyProtector protector = scope.ServiceProvider.GetRequiredService<KeyProtector>();
        CertificateAuthorityRegistry registry = scope.ServiceProvider.GetRequiredService<CertificateAuthorityRegistry>();

        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        byte[] issuerCode = Convert.FromHexString("E1E2E3E4");
        byte[] platformNo = Convert.FromHexString("00AA00BB");
        byte[] expiry = Convert.FromHexString("1299");
        IssuerCertificate certificate = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(
                CertificateAuthority.CreateRequest(issuerCode, expiry, Convert.FromHexString("000001"), issuerKeys),
                issuerKeys.PrivateKey32),
            0x01, Convert.FromHexString("112233"), expiry, centerKeys.PrivateKey32);
        registry.Add(0x01, centerKeys.PublicKeyCompressed33);

        host.ScopeDbContext.IssuerProfile.Add(new IssuerProfileEntity
        {
            Id = 1,
            IssuerCode4 = issuerCode,
            PlatformNo4 = platformNo,
            Certificate = certificate.ToBytes(),
            ProtectedIssuerPrivateKey = protector.Protect(issuerKeys.PrivateKey32),
            UpdatedAt = host.Clock.GetUtcNow(),
        });
        host.ScopeDbContext.InstitutionWhitelist.Add(new InstitutionWhitelistEntity
        {
            IssuerCode4 = issuerCode,
            PlatformNo4 = platformNo,
        });
        host.ScopeDbContext.CaKeys.Add(new CaKey
        {
            CenterCaPublicKeyIndex = 0x01,
            PublicKey = centerKeys.PublicKeyCompressed33,
        });
        host.ScopeDbContext.SaveChanges();
    }
}
