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

/// <summary>WP5.4 fixture：Seed admin（role=admin 由 AdminPhone 比对赋予），管理 API 走 admin 策略。</summary>
public sealed class AdminFixture : IDisposable
{
    public const string AdminPhone = "13700000001";
    public const string AdminPassword = "m5b-admin-pw";

    public AdminFixture()
    {
        Host = new TestHost(new Dictionary<string, string?>
        {
            ["Seed:AdminPhone"] = AdminPhone,
            ["Seed:AdminPassword"] = AdminPassword,
        });
    }

    public TestHost Host { get; }

    public void Dispose() => Host.Dispose();
}

/// <summary>管理 API 测试（WP5.4）：鉴权、完整管理链、白名单替换、注册表生效、过期证书、无档案。</summary>
public sealed class AdminAuthTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    public const string IssuerCodeHex = "E1E2E3E4";
    public const string PlatformNoHex = "00AA00BB";

    internal static async Task<(HttpResponseMessage Response, JsonElement Body)> SendAsync(
        HttpClient client, HttpMethod method, string url, string? token, object? payload, CancellationToken ct)
    {
        using HttpRequestMessage request = new(method, url)
        {
            Content = payload is null ? null : JsonContent.Create(payload),
        };
        if (token is not null)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        }

        HttpResponseMessage response = await client.SendAsync(request, ct);
        string text = await response.Content.ReadAsStringAsync(ct);
        JsonElement body = text.Length == 0
            ? JsonDocument.Parse("{}").RootElement.Clone()
            : JsonDocument.Parse(text).RootElement.Clone();
        return (response, body);
    }

    internal static async Task<string> LoginAdminAsync(AdminFixture fixture, HttpClient client, CancellationToken ct)
    {
        (_, JsonElement login) = await fixture.Host.LoginAsync(
            client, AdminFixture.AdminPhone, AdminFixture.AdminPassword, "admin-device", ct);
        return login.GetProperty("token").GetString()!;
    }

    internal static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    [Fact]
    public async Task NonAdmin_403_And_Unauthenticated_401_On_All_Admin_Endpoints()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        await fixture.Host.CreateUserAsync("13811110001", "user-pw", ct: ct);
        (_, JsonElement login) = await fixture.Host.LoginAsync(client, "13811110001", "user-pw", "user-device", ct);
        string userToken = login.GetProperty("token").GetString()!;

        var endpoints = new (HttpMethod Method, string Url, object? Payload)[]
        {
            (HttpMethod.Post, "/api/v1/admin/issuer-profile",
                new { issuerCodeHex = IssuerCodeHex, platformNoHex = PlatformNoHex, expiryMMYYHex = "1299", recordNoHex = "000001" }),
            (HttpMethod.Post, "/api/v1/admin/certificate-request",
                new { expiryMMYYHex = "1299", recordNoHex = "000001" }),
            (HttpMethod.Put, "/api/v1/admin/certificate",
                new { certificateHex = new string('0', 234), centerCaPublicKeyHex = new string('2', 66) }),
            (HttpMethod.Put, "/api/v1/admin/whitelist", new { items = Array.Empty<object>() }),
            (HttpMethod.Put, "/api/v1/admin/ca-keys",
                new { index = 1, publicKeyHex = new string('2', 66) }),
            (HttpMethod.Get, "/api/v1/admin/status", null),
        };

        foreach ((HttpMethod method, string url, object? payload) in endpoints)
        {
            (HttpResponseMessage forbidden, JsonElement _) = await SendAsync(client, method, url, userToken, payload, ct);
            Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

            (HttpResponseMessage unauthorized, JsonElement _) = await SendAsync(client, method, url, null, payload, ct);
            Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        }
    }
}

/// <summary>完整管理链：建档 → 证书请求 → 测试中心签发 → 安装 → 状态；篡改证书拒绝；重复建档 409。</summary>
public sealed class AdminChainTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    [Fact]
    public async Task Full_Management_Chain_Profile_Request_Issue_Install_Status()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        string token = await AdminAuthTests.LoginAdminAsync(fixture, client, ct);

        // 1) 建档：返回机构公钥（压缩 66 hex）
        (HttpResponseMessage profileResponse, JsonElement profile) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/issuer-profile",
            token,
            new
            {
                issuerCodeHex = AdminAuthTests.IssuerCodeHex,
                platformNoHex = AdminAuthTests.PlatformNoHex,
                expiryMMYYHex = "1299",
                recordNoHex = "000001",
            }, ct);
        Assert.Equal(HttpStatusCode.OK, profileResponse.StatusCode);
        Assert.Equal(AdminAuthTests.IssuerCodeHex.ToLowerInvariant(), profile.GetProperty("issuerCodeHex").GetString());
        Assert.Equal(AdminAuthTests.PlatformNoHex.ToLowerInvariant(), profile.GetProperty("platformNoHex").GetString());
        string issuerPublicKeyHex = profile.GetProperty("publicKeyCompressedHex").GetString()!;
        Assert.Equal(66, issuerPublicKeyHex.Length);

        // 2) 证书请求：116B（232 hex），机构私钥签名可验
        (HttpResponseMessage requestResponse, JsonElement request) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/certificate-request",
            token, new { expiryMMYYHex = "1299", recordNoHex = "000001" }, ct);
        Assert.Equal(HttpStatusCode.OK, requestResponse.StatusCode);
        string requestHex = request.GetProperty("requestHex").GetString()!;
        Assert.Equal(232, requestHex.Length);
        Assert.Equal(issuerPublicKeyHex, request.GetProperty("publicKeyCompressedHex").GetString());
        IssuerCertificateRequest parsed = IssuerCertificateRequest.Parse(Convert.FromHexString(requestHex));
        Assert.True(Sm2.Verify(Convert.FromHexString(issuerPublicKeyHex), parsed.SignedBytes().Span, parsed.Signature));

        // 3) 测试中心私钥签发证书并安装（同时登记中心公钥）
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        byte[] expiry = Convert.FromHexString("1299");
        IssuerCertificate certificate = CertificateAuthority.Issue(
            parsed, 0x01, Convert.FromHexString("000001"), expiry, centerKeys.PrivateKey32);
        string certificateHex = AdminAuthTests.Hex(certificate.ToBytes());
        (HttpResponseMessage installResponse, JsonElement install) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/certificate",
            token,
            new
            {
                certificateHex,
                centerCaPublicKeyHex = AdminAuthTests.Hex(centerKeys.PublicKeyCompressed33),
            }, ct);
        Assert.Equal(HttpStatusCode.OK, installResponse.StatusCode);
        Assert.Equal(1, install.GetProperty("centerCaPublicKeyIndex").GetInt32());
        Assert.Equal(AdminAuthTests.IssuerCodeHex.ToLowerInvariant(), install.GetProperty("issuerIdHex").GetString());
        Assert.Equal("2099-12-31", install.GetProperty("expiryEnd").GetString());

        // 4) 状态：hasProfile/hasCertificate/caKeyIndexes
        (HttpResponseMessage statusResponse, JsonElement status) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Get, "/api/v1/admin/status", token, null, ct);
        Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
        Assert.True(status.GetProperty("hasProfile").GetBoolean());
        Assert.True(status.GetProperty("hasCertificate").GetBoolean());
        Assert.Equal("2099-12-31", status.GetProperty("certificateExpiryEnd").GetString());
        int[] caKeyIndexes = status.GetProperty("caKeyIndexes").EnumerateArray().Select(i => i.GetInt32()).ToArray();
        Assert.Single(caKeyIndexes);
        Assert.Equal(1, caKeyIndexes[0]);

        // 5) 篡改证书 → 400 certificate-invalid（表 18 签名覆盖第 4～12 字段：记录头 0x24 不在被签范围，
        // 篡改偏移 0 不影响验签；此处篡改被签范围首字节 = 偏移 6 证书格式 0x12）
        byte[] tampered = certificate.ToBytes();
        tampered[6] ^= 0x01;
        (HttpResponseMessage tamperResponse, JsonElement tamper) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/certificate",
            token,
            new
            {
                certificateHex = AdminAuthTests.Hex(tampered),
                centerCaPublicKeyHex = AdminAuthTests.Hex(centerKeys.PublicKeyCompressed33),
            }, ct);
        Assert.Equal(HttpStatusCode.BadRequest, tamperResponse.StatusCode);
        Assert.Equal("certificate-invalid", tamper.GetProperty("error").GetString());

        // 6) 重复建档 → 409 already-exists
        (HttpResponseMessage duplicateResponse, JsonElement duplicate) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/issuer-profile",
            token,
            new
            {
                issuerCodeHex = AdminAuthTests.IssuerCodeHex,
                platformNoHex = AdminAuthTests.PlatformNoHex,
                expiryMMYYHex = "1299",
                recordNoHex = "000002",
            }, ct);
        Assert.Equal(HttpStatusCode.Conflict, duplicateResponse.StatusCode);
        Assert.Equal("already-exists", duplicate.GetProperty("error").GetString());
    }
}

/// <summary>白名单整体替换（先删后插同事务）；/me 不受影响。</summary>
public sealed class AdminWhitelistTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    [Fact]
    public async Task Whitelist_Whole_Replace_Keeps_Only_Latest_Set()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        string token = await AdminAuthTests.LoginAdminAsync(fixture, client, ct);

        (HttpResponseMessage firstResponse, JsonElement first) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/whitelist", token,
            new
            {
                items = new object[]
                {
                    new { issuerCodeHex = "AAAAAAAA", platformNoHex = "11111111" },
                    new { issuerCodeHex = "BBBBBBBB", platformNoHex = "22222222" },
                },
            }, ct);
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        Assert.Equal(2, first.GetProperty("count").GetInt32());
        Assert.Equal(2, await CountWhitelistAsync(ct));

        // 第二次整体替换：只剩 1 条
        (HttpResponseMessage secondResponse, JsonElement second) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/whitelist", token,
            new
            {
                items = new object[]
                {
                    new { issuerCodeHex = "CCCCCCCC", platformNoHex = "33333333" },
                },
            }, ct);
        Assert.Equal(HttpStatusCode.OK, secondResponse.StatusCode);
        Assert.Equal(1, second.GetProperty("count").GetInt32());

        List<InstitutionWhitelistEntity> rows = await fixture.Host.ScopeDbContext.InstitutionWhitelist.ToListAsync(ct);
        Assert.Single(rows);
        Assert.Equal(Convert.FromHexString("CCCCCCCC"), rows[0].IssuerCode4);
        Assert.Equal(Convert.FromHexString("33333333"), rows[0].PlatformNo4);

        // 空白名单 → count 0
        (HttpResponseMessage emptyResponse, JsonElement empty) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/whitelist", token,
            new { items = Array.Empty<object>() }, ct);
        Assert.Equal(HttpStatusCode.OK, emptyResponse.StatusCode);
        Assert.Equal(0, empty.GetProperty("count").GetInt32());
        Assert.Equal(0, await CountWhitelistAsync(ct));

        // 格式错 → 400 invalid-request
        (HttpResponseMessage badResponse, JsonElement _) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/whitelist", token,
            new
            {
                items = new object[]
                {
                    new { issuerCodeHex = "ZZ", platformNoHex = "00000000" },
                },
            }, ct);
        Assert.Equal(HttpStatusCode.BadRequest, badResponse.StatusCode);
        Assert.Equal("invalid-request", (await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/whitelist", token,
            new { items = new object[] { new { issuerCodeHex = "ZZ", platformNoHex = "00000000" } } }, ct)).Body.GetProperty("error").GetString());

        // /me 正常（管理 API 不影响用户端点）
        (HttpResponseMessage me, JsonElement _) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Get, "/api/v1/me", token, null, ct);
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
    }

    private async Task<int> CountWhitelistAsync(CancellationToken ct)
        => await fixture.Host.ScopeDbContext.InstitutionWhitelist.CountAsync(ct);
}

/// <summary>PUT ca-keys 后单例注册表生效：M5a 发码 → 验码链路 Ok。</summary>
public sealed class AdminCaKeyRegistryTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    [Fact]
    public async Task PutCaKeys_Registry_Takes_Effect_For_Issue_Verify_Chain()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        string token = await AdminAuthTests.LoginAdminAsync(fixture, client, ct);

        // 1) admin API 登记中心公钥（索引 0x03）
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        (HttpResponseMessage caResponse, JsonElement _) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/ca-keys", token,
            new { index = 3, publicKeyHex = AdminAuthTests.Hex(centerKeys.PublicKeyCompressed33) }, ct);
        Assert.Equal(HttpStatusCode.OK, caResponse.StatusCode);

        // 2) 直写库装档案/证书/白名单（M5a 方式，证书中心索引 0x03 与登记一致）
        using IServiceScope scope = fixture.Host.Factory.Services.CreateScope();
        KeyProtector protector = scope.ServiceProvider.GetRequiredService<KeyProtector>();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        byte[] issuerCode = Convert.FromHexString(AdminAuthTests.IssuerCodeHex);
        byte[] platformNo = Convert.FromHexString(AdminAuthTests.PlatformNoHex);
        byte[] expiry = Convert.FromHexString("1299");
        IssuerCertificate certificate = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(
                CertificateAuthority.CreateRequest(issuerCode, expiry, Convert.FromHexString("000001"), issuerKeys),
                issuerKeys.PrivateKey32),
            0x03, Convert.FromHexString("112233"), expiry, centerKeys.PrivateKey32);
        fixture.Host.ScopeDbContext.IssuerProfile.Add(new IssuerProfileEntity
        {
            Id = 1,
            IssuerCode4 = issuerCode,
            PlatformNo4 = platformNo,
            Certificate = certificate.ToBytes(),
            ProtectedIssuerPrivateKey = protector.Protect(issuerKeys.PrivateKey32),
            UpdatedAt = fixture.Host.Clock.GetUtcNow(),
        });
        fixture.Host.ScopeDbContext.InstitutionWhitelist.Add(new InstitutionWhitelistEntity
        {
            IssuerCode4 = issuerCode,
            PlatformNo4 = platformNo,
        });
        await fixture.Host.ScopeDbContext.SaveChangesAsync(ct);

        // 3) 发码 → 用 DI 验码器验证 Ok（验码中心公钥来自 admin API 写入的注册表）
        await fixture.Host.CreateUserAsync("13811110002", "issue-pw", ct: ct);
        (_, JsonElement login) = await fixture.Host.LoginAsync(client, "13811110002", "issue-pw", "user-device", ct);
        string userToken = login.GetProperty("token").GetString()!;
        (HttpResponseMessage applyResponse, JsonElement apply) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/qrcode/apply", userToken, new { mode = "online" }, ct);
        Assert.Equal(HttpStatusCode.OK, applyResponse.StatusCode);
        byte[] qr = Convert.FromBase64String(apply.GetProperty("qrBase64").GetString()!);

        QrCodeVerifier verifier = scope.ServiceProvider.GetRequiredService<QrCodeVerifier>();
        VerificationReport report = await verifier.VerifyAsync(qr, ct);
        Assert.Equal(VerifyResult.Ok, report.Result);
    }
}

/// <summary>过期/非法失效日期证书 → 400 certificate-expired。</summary>
public sealed class AdminExpiredCertificateTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    [Fact]
    public async Task Expired_Certificate_Rejected_With_Certificate_Expired()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        string token = await AdminAuthTests.LoginAdminAsync(fixture, client, ct);

        // 建档（过期用例独立 fixture 实例，profile 不存在时先建）
        (HttpResponseMessage profileResponse, JsonElement profile) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/issuer-profile", token,
            new
            {
                issuerCodeHex = AdminAuthTests.IssuerCodeHex,
                platformNoHex = AdminAuthTests.PlatformNoHex,
                expiryMMYYHex = "0001",
                recordNoHex = "000001",
            }, ct);
        Assert.Equal(HttpStatusCode.OK, profileResponse.StatusCode);

        (HttpResponseMessage requestResponse, JsonElement request) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/certificate-request", token,
            new { expiryMMYYHex = "0001", recordNoHex = "000001" }, ct);
        Assert.Equal(HttpStatusCode.OK, requestResponse.StatusCode);
        IssuerCertificateRequest parsed = IssuerCertificateRequest.Parse(
            Convert.FromHexString(request.GetProperty("requestHex").GetString()!));

        // 中心签发失效日期 "0001"（MM=00 非法 BCD 月 → 按过期处理）的证书
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        IssuerCertificate certificate = CertificateAuthority.Issue(
            parsed, 0x01, Convert.FromHexString("000001"), Convert.FromHexString("0001"), centerKeys.PrivateKey32);
        (HttpResponseMessage installResponse, JsonElement install) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/certificate", token,
            new
            {
                certificateHex = AdminAuthTests.Hex(certificate.ToBytes()),
                centerCaPublicKeyHex = AdminAuthTests.Hex(centerKeys.PublicKeyCompressed33),
            }, ct);
        Assert.Equal(HttpStatusCode.BadRequest, installResponse.StatusCode);
        Assert.Equal("certificate-expired", install.GetProperty("error").GetString());
    }
}

/// <summary>无档案时证书请求/安装 → 409 no-profile；status hasProfile=false。</summary>
public sealed class AdminNoProfileTests(AdminFixture fixture) : IClassFixture<AdminFixture>
{
    [Fact]
    public async Task Certificate_Operations_Without_Profile_Return_409()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpClient client = fixture.Host.CreateClient();
        string token = await AdminAuthTests.LoginAdminAsync(fixture, client, ct);

        (HttpResponseMessage statusResponse, JsonElement status) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Get, "/api/v1/admin/status", token, null, ct);
        Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
        Assert.False(status.GetProperty("hasProfile").GetBoolean());
        Assert.False(status.GetProperty("hasCertificate").GetBoolean());
        Assert.Null(status.GetProperty("issuerCodeHex").GetString());
        Assert.Equal(0, status.GetProperty("whitelistCount").GetInt32());

        (HttpResponseMessage requestResponse, JsonElement request) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Post, "/api/v1/admin/certificate-request", token,
            new { expiryMMYYHex = "1299", recordNoHex = "000001" }, ct);
        Assert.Equal(HttpStatusCode.Conflict, requestResponse.StatusCode);
        Assert.Equal("no-profile", request.GetProperty("error").GetString());

        (HttpResponseMessage installResponse, JsonElement install) = await AdminAuthTests.SendAsync(
            client, HttpMethod.Put, "/api/v1/admin/certificate", token,
            new { certificateHex = new string('2', 234), centerCaPublicKeyHex = new string('2', 66) }, ct);
        Assert.Equal(HttpStatusCode.Conflict, installResponse.StatusCode);
        Assert.Equal("no-profile", install.GetProperty("error").GetString());
    }
}
