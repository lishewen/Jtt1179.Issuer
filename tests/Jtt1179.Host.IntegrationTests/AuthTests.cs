using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>WP5.2 fixture：Otp:ExposeInResponse=true（取码用，仅测试）。</summary>
public sealed class AuthFixture : IDisposable
{
    public AuthFixture()
    {
        Host = new TestHost(settings: new Dictionary<string, string?> { ["Otp:ExposeInResponse"] = "true" });
    }

    public TestHost Host { get; }

    public void Dispose() => Host.Dispose();
}

/// <summary>WP5.2 验收：登录/单终端下线（9.5 b)）、logout、身份复核（9.6 a) 密码 / b) 动态码）、登录失败矩阵。</summary>
public class AuthTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static int _phoneSeed;

    private static string NextPhone() => "138" + Interlocked.Increment(ref _phoneSeed).ToString("D8", System.Globalization.CultureInfo.InvariantCulture);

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

    /// <summary>带 Bearer token 的 JSON POST（reverify 等需认证且有请求体的端点）。</summary>
    private static async Task<HttpResponseMessage> PostJsonWithTokenAsync(
        HttpClient client, string url, string token, object payload, CancellationToken ct)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, url)
        {
            Content = JsonContent.Create(payload),
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private static async Task<(HttpResponseMessage Response, JsonElement Body)> PostLoginAsync(
        HttpClient client, string phone, string password, string deviceId)
    {
        HttpResponseMessage response = await client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { phone, password, deviceId },
            TestContext.Current.CancellationToken);
        JsonElement body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement.Clone();
        return (response, body);
    }

    [Fact]
    public async Task Login_TwoDevices_OldTokenGets401()
    {
        HttpClient client = fixture.Host.CreateClient();
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, "pw-1", AccountStatus.Active, ct: TestContext.Current.CancellationToken);

        (_, JsonElement first) = await fixture.Host.LoginAsync(client, phone, "pw-1", "device-1", TestContext.Current.CancellationToken);
        string token1 = first.GetProperty("token").GetString()!;

        // 第一设备 token 可用
        HttpResponseMessage me1 = await GetWithTokenAsync(client, "/api/v1/me", token1, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, me1.StatusCode);

        // 第二设备登录 → 旧会话撤销（9.5 b)）
        (_, JsonElement second) = await fixture.Host.LoginAsync(client, phone, "pw-1", "device-2", TestContext.Current.CancellationToken);
        string token2 = second.GetProperty("token").GetString()!;

        HttpResponseMessage meOld = await GetWithTokenAsync(client, "/api/v1/me", token1, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, meOld.StatusCode);

        HttpResponseMessage meNew = await GetWithTokenAsync(client, "/api/v1/me", token2, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, meNew.StatusCode);
    }

    [Fact]
    public async Task Logout_RevokesCurrentToken()
    {
        HttpClient client = fixture.Host.CreateClient();
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, "pw-2", AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement body) = await fixture.Host.LoginAsync(client, phone, "pw-2", "device-1", TestContext.Current.CancellationToken);
        string token = body.GetProperty("token").GetString()!;

        HttpResponseMessage logoutResponse = await PostWithTokenAsync(client, "/api/v1/auth/logout", token, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, logoutResponse.StatusCode);

        HttpResponseMessage after = await GetWithTokenAsync(client, "/api/v1/me", token, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);

        // 未认证 logout → 401
        using var anonymous = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout");
        HttpResponseMessage anonymousResponse = await client.SendAsync(anonymous, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymousResponse.StatusCode);
    }

    [Fact]
    public async Task Reverify_Password_Success_And_Failure()
    {
        HttpClient client = fixture.Host.CreateClient();
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, "pw-3", AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement body) = await fixture.Host.LoginAsync(client, phone, "pw-3", "device-1", TestContext.Current.CancellationToken);
        string token = body.GetProperty("token").GetString()!;

        // 先把连续生码计数造到非零（H-3：口令复核不得重置该计数）
        using (IServiceScope setup = fixture.Host.Factory.Services.CreateScope())
        {
            IssuerDbContext setupDb = setup.ServiceProvider.GetRequiredService<IssuerDbContext>();
            User before = await setupDb.Users.SingleAsync(u => u.Phone == phone, TestContext.Current.CancellationToken);
            before.ConsecutiveIssues = 7;
            await setupDb.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        // 失败：错口令
        HttpResponseMessage wrong = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token,
            new { method = "password", value = "wrong-password" },
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        JsonElement wrongBody = JsonDocument.Parse(await wrong.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("reverify-failed", wrongBody.GetProperty("error").GetString());

        // 成功：IdentityVerifiedAt 置为当前；ConsecutiveIssues 保持不变（M6c H-3：口令复核不再清零）
        HttpResponseMessage ok = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token,
            new { method = "password", value = "pw-3" },
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);

        using IServiceScope scope = fixture.Host.Factory.Services.CreateScope();
        User user = await scope.ServiceProvider.GetRequiredService<IssuerDbContext>()
            .Users.AsNoTracking().SingleAsync(u => u.Phone == phone, TestContext.Current.CancellationToken);
        Assert.NotNull(user.IdentityVerifiedAt);
        Assert.Equal(7, user.ConsecutiveIssues);
    }

    [Fact]
    public async Task Reverify_Otp_Success_Then_Expired()
    {
        HttpClient client = fixture.Host.CreateClient();

        // 成功路径：取码（ExposeInResponse）→ 复核 204
        string phone1 = NextPhone();
        await fixture.Host.CreateUserAsync(phone1, "pw-4", AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement login1) = await fixture.Host.LoginAsync(client, phone1, "pw-4", "device-1", TestContext.Current.CancellationToken);
        string token1 = login1.GetProperty("token").GetString()!;

        HttpResponseMessage otpResponse = await PostWithTokenAsync(client, "/api/v1/auth/otp", token1, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, otpResponse.StatusCode);
        JsonElement otpBody = JsonDocument.Parse(await otpResponse.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal(300, otpBody.GetProperty("expiresIn").GetInt32());
        string code = otpBody.GetProperty("code").GetString()!;

        HttpResponseMessage ok = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token1,
            new { method = "otp", value = code },
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);

        // 过期路径：推进 6 分钟后复核 → 401
        string phone2 = NextPhone();
        await fixture.Host.CreateUserAsync(phone2, "pw-5", AccountStatus.Active, ct: TestContext.Current.CancellationToken);
        (_, JsonElement login2) = await fixture.Host.LoginAsync(client, phone2, "pw-5", "device-1", TestContext.Current.CancellationToken);
        string token2 = login2.GetProperty("token").GetString()!;

        HttpResponseMessage otp2 = await PostWithTokenAsync(client, "/api/v1/auth/otp", token2, TestContext.Current.CancellationToken);
        JsonElement otp2Body = JsonDocument.Parse(await otp2.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        string code2 = otp2Body.GetProperty("code").GetString()!;

        fixture.Host.Clock.Advance(TimeSpan.FromMinutes(6));
        HttpResponseMessage expired = await PostJsonWithTokenAsync(
            client, "/api/v1/auth/reverify", token2,
            new { method = "otp", value = code2 },
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        JsonElement expiredBody = JsonDocument.Parse(await expired.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("reverify-failed", expiredBody.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Login_Failure_Matrix()
    {
        HttpClient client = fixture.Host.CreateClient();
        string phone = NextPhone();
        await fixture.Host.CreateUserAsync(phone, "pw-6", AccountStatus.Active, ct: TestContext.Current.CancellationToken);

        // 错误口令 → 401
        (HttpResponseMessage wrongPw, JsonElement wrongBody) = await PostLoginAsync(client, phone, "nope", "device-1");
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPw.StatusCode);
        Assert.Equal("invalid-credentials", wrongBody.GetProperty("error").GetString());

        // 未知手机号 → 401
        (HttpResponseMessage unknown, _) = await PostLoginAsync(client, "10000000000", "pw-6", "device-1");
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);

        // 冻结 → 403 account-frozen；关闭 → 403 account-closed
        string frozenPhone = NextPhone();
        await fixture.Host.CreateUserAsync(frozenPhone, "pw-7", AccountStatus.Frozen, ct: TestContext.Current.CancellationToken);
        (HttpResponseMessage frozen, JsonElement frozenBody) = await PostLoginAsync(client, frozenPhone, "pw-7", "device-1");
        Assert.Equal(HttpStatusCode.Forbidden, frozen.StatusCode);
        Assert.Equal("account-frozen", frozenBody.GetProperty("error").GetString());

        string closedPhone = NextPhone();
        await fixture.Host.CreateUserAsync(closedPhone, "pw-8", AccountStatus.Closed, ct: TestContext.Current.CancellationToken);
        (HttpResponseMessage closed, JsonElement closedBody) = await PostLoginAsync(client, closedPhone, "pw-8", "device-1");
        Assert.Equal(HttpStatusCode.Forbidden, closed.StatusCode);
        Assert.Equal("account-closed", closedBody.GetProperty("error").GetString());

        // 未认证访问 /me → 401
        HttpResponseMessage anonymous = await client.GetAsync("/api/v1/me", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
    }
}
