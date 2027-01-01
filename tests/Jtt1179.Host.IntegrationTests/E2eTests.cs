using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Jtt1179.Verifier;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>
/// WP5.6 fixture：Seed 配置触发 Program 启动种子（admin 用户）+ 直写库装证书/中心公钥/白名单（admin API 在 M5b）。
/// </summary>
public sealed class E2eFixture : IDisposable
{
    public const string AdminPhone = "13900000000";
    public const string AdminPassword = "e2e-admin-pw";

    public E2eFixture()
    {
        Host = new TestHost(settings: new Dictionary<string, string?>
        {
            ["Seed:AdminPhone"] = AdminPhone,
            ["Seed:AdminPassword"] = AdminPassword,
            ["Otp:ExposeInResponse"] = "true", // M6c H-2：密钥下发前置 OTP 复核需取码（仅测试）
        });

        using IServiceScope scope = Host.Factory.Services.CreateScope();
        KeyProtector protector = scope.ServiceProvider.GetRequiredService<KeyProtector>();
        CertificateAuthorityRegistry registry = scope.ServiceProvider.GetRequiredService<CertificateAuthorityRegistry>();

        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        byte[] issuerCode4 = Convert.FromHexString("E1E2E3E4");
        byte[] platformNo4 = Convert.FromHexString("00AA00BB");
        byte[] expiryMmyy = Convert.FromHexString("1299");
        IssuerCertificateRequest request = CertificateAuthority.CreateRequest(
            issuerCode4, expiryMmyy, Convert.FromHexString("000001"), issuerKeys);
        IssuerCertificate certificate = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32),
            0x01, Convert.FromHexString("112233"), expiryMmyy, centerKeys.PrivateKey32);

        registry.Add(0x01, centerKeys.PublicKeyCompressed33);

        Host.ScopeDbContext.IssuerProfile.Add(new IssuerProfileEntity
        {
            Id = 1,
            IssuerCode4 = issuerCode4,
            PlatformNo4 = platformNo4,
            Certificate = certificate.ToBytes(),
            ProtectedIssuerPrivateKey = protector.Protect(issuerKeys.PrivateKey32),
            Sm2UserId = null,
            UpdatedAt = Host.Clock.GetUtcNow(),
        });
        Host.ScopeDbContext.InstitutionWhitelist.Add(new InstitutionWhitelistEntity
        {
            IssuerCode4 = issuerCode4,
            PlatformNo4 = platformNo4,
        });
        Host.ScopeDbContext.CaKeys.Add(new CaKey { CenterCaPublicKeyIndex = 0x01, PublicKey = centerKeys.PublicKeyCompressed33 });
        Host.ScopeDbContext.SaveChanges();
    }

    public TestHost Host { get; }

    public void Dispose() => Host.Dispose();
}

/// <summary>WP5.6 端到端：seed admin → 装档案 → 登录 → key → 脱机发码 → 补签 → 验码 Ok → 重放拒 → 联机 Ok → 换端下线。</summary>
public class E2eTests(E2eFixture fixture) : IClassFixture<E2eFixture>
{
    private static async Task<HttpResponseMessage> PostJsonWithTokenAsync(
        HttpClient client, string url, string token, object payload, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, url) { Content = JsonContent.Create(payload) };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private static async Task<HttpResponseMessage> GetWithTokenAsync(HttpClient client, string url, string token, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, url);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private static async Task<HttpResponseMessage> PostWithTokenAsync(HttpClient client, string url, string token, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, url);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private static string? JwtPayloadClaim(string token, string claimName)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        string padded = parts[1].Replace('-', '+').Replace('_', '/');
        byte[] json = Convert.FromBase64String(padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '='));
        using JsonDocument document = JsonDocument.Parse(json);
        return document.RootElement.TryGetProperty(claimName, out JsonElement value) ? value.GetString() : null;
    }

    [Fact]
    public async Task Seed_Admin_Login_IssueOffline_Verify_Replay_IssueOnline_DeviceKick()
    {
        HttpClient client = fixture.Host.CreateClient();

        // 1) seed admin → 登录（role=admin 由 AdminPhone 比对赋予）
        (_, JsonElement login1) = await fixture.Host.LoginAsync(
            client, E2eFixture.AdminPhone, E2eFixture.AdminPassword, "device-1", TestContext.Current.CancellationToken);
        string token1 = login1.GetProperty("token").GetString()!;
        Assert.Equal("admin", JwtPayloadClaim(token1, "role"));

        // 2) 脱机密钥下发（首个密钥按需分配；Q9 临时方案 TLS 明文；M6c H-2：先 OTP 复核再取 key）
        HttpResponseMessage otpResponse = await PostWithTokenAsync(client, "/api/v1/auth/otp", token1, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, otpResponse.StatusCode);
        JsonElement otpBody = JsonDocument.Parse(await otpResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        string otpCode = otpBody.GetProperty("code").GetString()!;
        HttpResponseMessage reverify = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token1, new { method = "otp", value = otpCode }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, reverify.StatusCode);

        HttpResponseMessage keyResponse = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/key", token1, new { }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, keyResponse.StatusCode);
        JsonElement keyBody = JsonDocument.Parse(await keyResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        byte[] privateKey = Convert.FromBase64String(keyBody.GetProperty("privateKeyBase64").GetString()!);
        byte[] publicKey = Convert.FromBase64String(keyBody.GetProperty("publicKeyBase64").GetString()!);

        // 3) apply offline → 载体（第 1、3～15 字段）
        HttpResponseMessage offlineApply = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token1, new { mode = "offline" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, offlineApply.StatusCode);
        JsonElement offlineBody = JsonDocument.Parse(await offlineApply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        JsonElement payloadJson = offlineBody.GetProperty("payload");
        var payload = new OfflinePayload(
            (byte)payloadJson.GetProperty("version").GetInt32(),
            Convert.FromBase64String(payloadJson.GetProperty("issuerSignedBytesBase64").GetString()!),
            Convert.FromBase64String(payloadJson.GetProperty("issuerSignatureBase64").GetString()!));

        // 4) 客户端补签（生成时间 = 当前时钟）→ 完整码值
        uint createdAtUtc = checked((uint)fixture.Host.Clock.GetUtcNow().ToUnixTimeSeconds());
        IssuedQrCode completed = OfflineCompleter.Complete(payload, privateKey, createdAtUtc);
        Assert.Equal(publicKey, completed.Data.UserPublicKey);

        // 5) 受理端验码（时钟 = 生成 + 30s）→ Ok
        QrCodeVerifier verifier = fixture.Host.Factory.Services.CreateScope().ServiceProvider.GetRequiredService<QrCodeVerifier>();
        fixture.Host.Clock.Advance(TimeSpan.FromSeconds(30));
        VerificationReport first = await verifier.VerifyAsync(completed.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, first.Result);

        // 6) 同码再次验码（InMemoryReplayStore 单例）→ Replay
        VerificationReport replay = await verifier.VerifyAsync(completed.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Replay, replay.Result);

        // 7) apply online → 验码 Ok
        HttpResponseMessage onlineApply = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token1, new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, onlineApply.StatusCode);
        JsonElement onlineBody = JsonDocument.Parse(await onlineApply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        byte[] onlineQr = Convert.FromBase64String(onlineBody.GetProperty("qrBase64").GetString()!);
        fixture.Host.Clock.Advance(TimeSpan.FromSeconds(30));
        VerificationReport onlineVerify = await verifier.VerifyAsync(onlineQr, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, onlineVerify.Result);

        // 8) 第二设备登录 → 旧 token 401（9.5 b)），新 token 可用
        (_, JsonElement login2) = await fixture.Host.LoginAsync(
            client, E2eFixture.AdminPhone, E2eFixture.AdminPassword, "device-2", TestContext.Current.CancellationToken);
        string token2 = login2.GetProperty("token").GetString()!;

        HttpResponseMessage meOld = await GetWithTokenAsync(client, "/api/v1/me", token1, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, meOld.StatusCode);

        HttpResponseMessage meNew = await GetWithTokenAsync(client, "/api/v1/me", token2, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, meNew.StatusCode);
        JsonElement meBody = JsonDocument.Parse(await meNew.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal(2, meBody.GetProperty("consecutiveIssues").GetInt32());
    }
}
