using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Jtt1179.Host;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>
/// 集成测试宿主：SQLite 内存连接保持打开（覆盖 appsettings 连接串）、FakeTimeProvider 替换 TimeProvider、
/// 配置经 InMemoryCollection 覆盖（主密钥/JWT 密钥在测试里随机生成，不落仓库）。
/// </summary>
public sealed class TestHost : IDisposable
{
    public TestHost(Dictionary<string, string?>? settings = null, Action<IServiceCollection>? configureServices = null)
    {
        Connection.Open();
        var config = new Dictionary<string, string?>(settings ?? [])
        {
            ["Database:Provider"] = "Sqlite",
            ["Database:ConnectionString"] = "Data Source=overridden-by-test-connection",
            ["Keys:MasterKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
            ["Jwt:SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
            ["Jwt:Issuer"] = "https://issuer.test",
            ["Jwt:Audience"] = "jtt1179-test-client",
            ["Jwt:LifetimeMinutes"] = "1440",
        };

        // host 构建（Program 种子逻辑在构建期查询 users 表）之前先建表
        var bootstrapOptions = new DbContextOptionsBuilder<IssuerDbContext>().UseSqlite(Connection).Options;
        using (var bootstrap = new IssuerDbContext(bootstrapOptions))
        {
            bootstrap.Database.EnsureCreated();
        }

        Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(config));
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<TimeProvider>(Clock);
                services.AddDbContext<IssuerDbContext>(options => options.UseSqlite(Connection));
                configureServices?.Invoke(services);
            });
        });

        Scope = Factory.Services.CreateScope();
        ScopeDbContext = Scope.ServiceProvider.GetRequiredService<IssuerDbContext>();
    }

    public SqliteConnection Connection { get; } = new("DataSource=:memory:");

    /// <summary>测试时钟：起始值后移 1 小时（JWT 生命周期校验用库内真实时钟，后移保证 notBefore 恒在过去）。</summary>
    public FakeTimeProvider Clock { get; } = new(DateTimeOffset.UtcNow - TimeSpan.FromHours(1));

    public WebApplicationFactory<Program> Factory { get; }

    /// <summary>持有 scope 防止 DbContext 被连带 Dispose（连接即库，随 TestHost 一起释放）。</summary>
    private IServiceScope Scope { get; }

    /// <summary>建库所用上下文（EnsureCreated 之后的种子数据可直接用它写入）。</summary>
    public IssuerDbContext ScopeDbContext { get; }

    public HttpClient CreateClient() => Factory.CreateClient();

    /// <summary>直接写库建用户（PasswordHasher 哈希）。</summary>
    public async Task<User> CreateUserAsync(
        string phone, string password, AccountStatus status = AccountStatus.Active, int riskLevel = 0, CancellationToken ct = default)
    {
        var user = new User
        {
            Id = Guid.NewGuid(),
            AccountNo16 = NewAccountNo16(),
            UserAccountNo10 = RandomNumberGenerator.GetBytes(10),
            Phone = phone,
            PasswordHash = PasswordHasher.Hash(password),
            Status = status,
            RiskLevel = riskLevel,
            CreatedAt = Clock.GetUtcNow(),
        };
        ScopeDbContext.Users.Add(user);
        await ScopeDbContext.SaveChangesAsync(ct);
        return user;
    }

    /// <summary>HTTP 登录；返回（响应, body JsonElement）。</summary>
    public async Task<(HttpResponseMessage Response, JsonElement Body)> LoginAsync(
        HttpClient client, string phone, string password, string deviceId, CancellationToken ct = default)
    {
        HttpResponseMessage response = await client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { phone, password, deviceId },
            ct);
        response.EnsureSuccessStatusCode();
        JsonElement body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct)).RootElement.Clone();
        return (response, body);
    }

    private static string NewAccountNo16()
    {
        char[] digits = new char[16];
        digits[0] = (char)('1' + RandomNumberGenerator.GetInt32(9));
        for (int i = 1; i < digits.Length; i++)
        {
            digits[i] = (char)('0' + RandomNumberGenerator.GetInt32(10));
        }

        return new string(digits);
    }

    public void Dispose()
    {
        ScopeDbContext.Dispose();
        Scope.Dispose();
        Factory.Dispose();
        Connection.Dispose();
    }
}
