using System.Net;
using System.Net.Http.Json;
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
/// WP5.3 fixture：MaxConsecutiveIssues=3、ExposeInResponse；种子 issuer_profile（证书由随机中心密钥签发）、
/// ca_keys（索引 0x01）、institution_whitelist——均直接写库；CertificateAuthorityRegistry 由 DI 单例 Add。
/// </summary>
public sealed class IssueFixture : IDisposable
{
    public IssueFixture()
    {
        Host = new TestHost(settings: new Dictionary<string, string?>
        {
            ["Otp:ExposeInResponse"] = "true",
            ["Issuer:MaxConsecutiveIssues"] = "3",
            ["Issuer:RefreshMinIntervalSeconds"] = "55",
        });

        using IServiceScope scope = Host.Factory.Services.CreateScope();
        KeyProtector protector = scope.ServiceProvider.GetRequiredService<KeyProtector>();
        CertificateAuthorityRegistry registry = scope.ServiceProvider.GetRequiredService<CertificateAuthorityRegistry>();

        // 中心/机构密钥与证书（表 17/表 18 流程）
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        byte[] issuerCode4 = Convert.FromHexString("A1B2C3D4");
        byte[] platformNo4 = Convert.FromHexString("00112233");
        byte[] expiryMmyy = Convert.FromHexString("1299"); // 2099-12 月底
        IssuerCertificateRequest request = CertificateAuthority.CreateRequest(
            issuerCode4, expiryMmyy, Convert.FromHexString("000001"), issuerKeys);
        IssuerCertificate certificate = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32),
            0x01, Convert.FromHexString("ABCDEF"), expiryMmyy, centerKeys.PrivateKey32);

        // 受理端注册表（DI 单例，M5b 管理 API 前测试直接 Add）
        registry.Add(0x01, centerKeys.PublicKeyCompressed33);

        // 库：单行档案 + 白名单 + 中心公钥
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

/// <summary>WP5.3 验收：发码 → Verifier 闭环、连续生码限制（9.5 c)）、refresh 节流（9.5 e)）、审计行数。</summary>
public class IssueTests(IssueFixture fixture) : IClassFixture<IssueFixture>
{
    private static int _phoneSeed;

    private static string NextPhone() => "139" + Interlocked.Increment(ref _phoneSeed).ToString("D8", System.Globalization.CultureInfo.InvariantCulture);

    private async Task<(string Token, string AccountNo16)> LoginNewUserAsync(HttpClient client, string password = "pw-issue")
    {
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, password, AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement body) = await fixture.Host.LoginAsync(client, phone, password, "device-1", TestContext.Current.CancellationToken);
        return (body.GetProperty("token").GetString()!, body.GetProperty("accountNo16").GetString()!);
    }

    private async Task<HttpResponseMessage> PostJsonWithTokenAsync(HttpClient client, string url, string token, object payload, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, url) { Content = JsonContent.Create(payload) };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private async Task<HttpResponseMessage> PostWithTokenAsync(HttpClient client, string url, string token, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, url);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    [Fact]
    public async Task ApplyOnline_VerifierReturnsOk()
    {
        HttpClient client = fixture.Host.CreateClient();
        (string token, string accountNo16) = await LoginNewUserAsync(client);

        HttpResponseMessage apply = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token, new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, apply.StatusCode);
        JsonElement body = JsonDocument.Parse(await apply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("online", body.GetProperty("mode").GetString());
        byte[] qr = Convert.FromBase64String(body.GetProperty("qrBase64").GetString()!);
        long createdAtUtc = body.GetProperty("createdAtUtc").GetInt64();

        // 受理端验码（DI 里的 QrCodeVerifier，时钟 = 生成 + 30s）
        QrCodeVerifier verifier = fixture.Host.Factory.Services.CreateScope().ServiceProvider.GetRequiredService<QrCodeVerifier>();
        fixture.Host.Clock.Advance(TimeSpan.FromSeconds(30));
        VerificationReport report = await verifier.VerifyAsync(qr, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, report.Result);
        Assert.Equal(accountNo16, report.Data!.PaymentAccountNo);
        Assert.Equal(createdAtUtc, (long)report.Data.CreatedAtUtc);
    }

    [Fact]
    public async Task ApplyOffline_CompletesAndVerifies()
    {
        HttpClient client = fixture.Host.CreateClient();
        (string token, string accountNo16) = await LoginNewUserAsync(client);

        HttpResponseMessage apply = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token, new { mode = "offline" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, apply.StatusCode);
        JsonElement body = JsonDocument.Parse(await apply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("offline", body.GetProperty("mode").GetString());
        JsonElement payload = body.GetProperty("payload");
        byte[] issuerSignedBytes = Convert.FromBase64String(payload.GetProperty("issuerSignedBytesBase64").GetString()!);
        byte[] issuerSignature = Convert.FromBase64String(payload.GetProperty("issuerSignatureBase64").GetString()!);

        // M6c H-2 缓解：密钥下发要求 5 分钟内 OTP 身份复核（ExposeInResponse 取码）
        HttpResponseMessage otpResponse = await PostWithTokenAsync(
            client, "/api/v1/auth/otp", token, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, otpResponse.StatusCode);
        JsonElement otpBody = JsonDocument.Parse(await otpResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        string otpCode = otpBody.GetProperty("code").GetString()!;
        HttpResponseMessage reverify = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token, new { method = "otp", value = otpCode }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, reverify.StatusCode);

        // 客户端侧密钥下发（Q9 临时方案）→ 补签完整码值
        HttpResponseMessage key = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/key", token, new { }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, key.StatusCode);
        JsonElement keyBody = JsonDocument.Parse(await key.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        byte[] privateKey = Convert.FromBase64String(keyBody.GetProperty("privateKeyBase64").GetString()!);

        var offlinePayload = new OfflinePayload(0x80, issuerSignedBytes, issuerSignature);
        uint createdAtUtc = checked((uint)fixture.Host.Clock.GetUtcNow().ToUnixTimeSeconds());
        IssuedQrCode completed = OfflineCompleter.Complete(offlinePayload, privateKey, createdAtUtc);

        QrCodeVerifier verifier = fixture.Host.Factory.Services.CreateScope().ServiceProvider.GetRequiredService<QrCodeVerifier>();
        fixture.Host.Clock.Advance(TimeSpan.FromSeconds(30));
        VerificationReport report = await verifier.VerifyAsync(completed.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, report.Result);
        Assert.Equal(accountNo16, report.Data!.PaymentAccountNo);
    }

    [Fact]
    public async Task ConsecutiveLimit_RequiresIdentityVerification_ThenReverifyAllows()
    {
        HttpClient client = fixture.Host.CreateClient();
        string password = "pw-limit";
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, password, AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement login) = await fixture.Host.LoginAsync(client, phone, password, "device-1", TestContext.Current.CancellationToken);
        string token = login.GetProperty("token").GetString()!;

        for (int i = 0; i < 3; i++)
        {
            HttpResponseMessage ok = await PostJsonWithTokenAsync(
                client, "/api/v1/qrcode/apply", token, new { mode = "online" }, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        HttpResponseMessage limited = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token, new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        JsonElement limitedBody = JsonDocument.Parse(await limited.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("identity-verification-required", limitedBody.GetProperty("error").GetString());

        // M6c H-3：口令复核不再解除限额（见 PentestRegressionTests.PasswordReverify_DoesNotResetConsecutiveIssues）；
        // 本用例按 9.5 c) 以 OTP 动态码复核（强因子）→ 计数清零 → 再发码成功
        HttpResponseMessage otpResponse = await PostWithTokenAsync(
            client, "/api/v1/auth/otp", token, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, otpResponse.StatusCode);
        JsonElement otpBody = JsonDocument.Parse(await otpResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        string code = otpBody.GetProperty("code").GetString()!;

        HttpResponseMessage reverify = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token, new { method = "otp", value = code }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, reverify.StatusCode);

        HttpResponseMessage after = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token, new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
    }

    [Fact]
    public async Task Refresh_Throttled_UntilIntervalPassed()
    {
        HttpClient client = fixture.Host.CreateClient();
        (string token, _) = await LoginNewUserAsync(client);

        HttpResponseMessage first = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/refresh", token, new { }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        HttpResponseMessage fast = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/refresh", token, new { }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.TooManyRequests, fast.StatusCode);
        JsonElement fastBody = JsonDocument.Parse(await fast.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("refresh-too-fast", fastBody.GetProperty("error").GetString());
        Assert.InRange(fastBody.GetProperty("retryAfterSeconds").GetInt32(), 1, 55);

        fixture.Host.Clock.Advance(TimeSpan.FromSeconds(56));
        HttpResponseMessage after = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/refresh", token, new { }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
    }

    [Fact]
    public async Task FrozenUser_Apply_Returns403()
    {
        HttpClient client = fixture.Host.CreateClient();
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, "pw-frozen", AccountStatus.Frozen, ct: TestContext.Current.CancellationToken);

        // 冻结用户登录本身即 403（9.5 b) 前置）；发码链路对"已登录后冻结"的 403 账户在 WP5.2 已覆盖登录矩阵。
        HttpResponseMessage loginResponse = await client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { phone, password = "pw-frozen", deviceId = "device-1" },
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, loginResponse.StatusCode);
        JsonElement loginBody = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("account-frozen", loginBody.GetProperty("error").GetString());

        // 已登录用户被冻结后发码 → 策略 403 account-frozen
        string activePhone = NextPhone();
        await fixture.Host.CreateUserAsync(activePhone, "pw-active", AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement activeLogin) = await fixture.Host.LoginAsync(client, activePhone, "pw-active", "device-1", TestContext.Current.CancellationToken);
        string token = activeLogin.GetProperty("token").GetString()!;
        using IServiceScope scope = fixture.Host.Factory.Services.CreateScope();
        User active = await scope.ServiceProvider.GetRequiredService<IssuerDbContext>()
            .Users.SingleAsync(u => u.Phone == activePhone, TestContext.Current.CancellationToken);
        active.Status = AccountStatus.Frozen;
        await scope.ServiceProvider.GetRequiredService<IssuerDbContext>().SaveChangesAsync(TestContext.Current.CancellationToken);

        HttpResponseMessage apply = await PostJsonWithTokenAsync(
            client, "/api/v1/qrcode/apply", token, new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, apply.StatusCode);
        JsonElement body = JsonDocument.Parse(await apply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("account-frozen", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Unauthenticated_401_And_AuditRowsCountSuccesses()
    {
        HttpClient client = fixture.Host.CreateClient();

        // 未登录 → 401
        HttpResponseMessage anonymous = await client.PostAsJsonAsync(
            "/api/v1/qrcode/apply", new { mode = "online" }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        using IServiceScope before = fixture.Host.Factory.Services.CreateScope();
        int rowsBefore = await before.ServiceProvider.GetRequiredService<IssuerDbContext>()
            .IssuedCodes.CountAsync(TestContext.Current.CancellationToken);

        // 两次成功发码 → 审计 +2
        (string token, _) = await LoginNewUserAsync(client);
        for (int i = 0; i < 2; i++)
        {
            HttpResponseMessage ok = await PostJsonWithTokenAsync(
                client, "/api/v1/qrcode/apply", token, new { mode = i == 0 ? "online" : "offline" }, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        using IServiceScope after = fixture.Host.Factory.Services.CreateScope();
        int rowsAfter = await after.ServiceProvider.GetRequiredService<IssuerDbContext>()
            .IssuedCodes.CountAsync(TestContext.Current.CancellationToken);
        Assert.Equal(rowsBefore + 2, rowsAfter);
    }
}
