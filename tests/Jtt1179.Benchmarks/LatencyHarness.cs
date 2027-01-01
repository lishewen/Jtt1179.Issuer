using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Host;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Jtt1179.Benchmarks;

/// <summary>
/// 端到端时延模式（--latency）：WAF + SQLite 内存库 + 真实时钟 + Seed admin（与 M5b 集成测试基建一致），
/// 管理链装入机构档案/证书后，预热 30 次、计时 N=300 次 POST /api/v1/qrcode/apply（online），
/// 输出 p50/p95/p99/max；p95 ≥ 50ms 时退出码 1。
/// </summary>
public static class LatencyHarness
{
    private const int WarmupCount = 30;
    private const int SampleCount = 300;
    private const double P95ThresholdMs = 50.0;

    public static async Task<int> RunAsync()
    {
        return await RunCoreAsync();
    }

    private static async Task<int> RunCoreAsync()
    {
        // Seed admin（与宿主种子语义一致：Phone = Seed:AdminPhone → 角色 admin）
        const string phone = "13900001000";
        const string password = "bench-pw-2027";

        using SqliteConnection connection = new("DataSource=:memory:");
        connection.Open();
        Dictionary<string, string?> settings = new()
        {
            ["Database:Provider"] = "Sqlite",
            ["Database:ConnectionString"] = "Data Source=bench-connection",
            ["Keys:MasterKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
            ["Jwt:SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
            ["Jwt:Issuer"] = "https://bench.test",
            ["Jwt:Audience"] = "jtt1179-bench",
            ["Jwt:LifetimeMinutes"] = "1440",
            ["Issuer:MaxConsecutiveIssues"] = "1000000",
            ["Issuer:IssueWindowSeconds"] = "999999999",
            ["Seed:AdminPhone"] = phone,
            ["Seed:AdminPassword"] = password,
        };

        using WebApplicationFactory<Program> factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(settings));
            builder.ConfigureServices(services =>
            {
                services.AddDbContext<IssuerDbContext>(options => options.UseSqlite(connection));
            });
        });

        // Host 种子逻辑在构建期查询 users 表：先经独立上下文建表（与 TestHost 同序）
        var bootstrapOptions = new DbContextOptionsBuilder<IssuerDbContext>().UseSqlite(connection).Options;
        using (var bootstrap = new IssuerDbContext(bootstrapOptions))
        {
            await bootstrap.Database.EnsureCreatedAsync();
        }

        using IServiceScope scope = factory.Services.CreateScope();
        IssuerDbContext db = scope.ServiceProvider.GetRequiredService<IssuerDbContext>();

        // admin 用户由 Host 构建期种子逻辑创建（Seed:AdminPhone/Password 已配）

        HttpClient client = factory.CreateClient();
        HttpResponseMessage loginResponse = await client.PostAsJsonAsync(
            "/api/v1/auth/login", new { phone, password, deviceId = "bench" });
        loginResponse.EnsureSuccessStatusCode();
        string token = (await JsonDocument.ParseAsync(await loginResponse.Content.ReadAsStreamAsync()))
            .RootElement.GetProperty("token").GetString()!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await InstallCertificateAsync(client);

        await WarmupAsync(client, WarmupCount);
        var elapsedMs = new double[SampleCount];
        for (int i = 0; i < SampleCount; i++)
        {
            long start = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await client.PostAsJsonAsync("/api/v1/qrcode/apply", new { mode = "online" });
            response.EnsureSuccessStatusCode();
            await response.Content.ReadAsStringAsync();
            elapsedMs[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }

        Array.Sort(elapsedMs);
        double p50 = Percentile(elapsedMs, 50);
        double p95 = Percentile(elapsedMs, 95);
        double p99 = Percentile(elapsedMs, 99);
        double max = elapsedMs[^1];
        Console.WriteLine($"apply latency n={SampleCount} (WAF, SQLite 内存库, 真实时钟): p50={p50:F3}ms, p95={p95:F3}ms, p99={p99:F3}ms, max={max:F3}ms");
        if (p95 >= P95ThresholdMs)
        {
            Console.WriteLine($"FAIL: p95={p95:F3}ms ≥ 阈值 {P95ThresholdMs}ms");
            return 1;
        }

        Console.WriteLine($"OK: p95={p95:F3}ms < 阈值 {P95ThresholdMs}ms");
        return 0;
    }

    /// <summary>管理链：建档 → 表 17 请求 → 进程内中心签发表 18 → 安装（与 M5b AdminTests 同链）。</summary>
    private static async Task InstallCertificateAsync(HttpClient client)
    {
        HttpResponseMessage profileResponse = await client.PostAsJsonAsync("/api/v1/admin/issuer-profile", new
        {
            issuerCodeHex = "11010800",
            platformNoHex = "21222324",
            expiryMMYYHex = "1299",
            recordNoHex = "000001",
        });
        profileResponse.EnsureSuccessStatusCode();

        HttpResponseMessage requestResponse = await client.PostAsJsonAsync(
            "/api/v1/admin/certificate-request", new { expiryMMYYHex = "1299", recordNoHex = "000001" });
        requestResponse.EnsureSuccessStatusCode();
        string requestHex = (await JsonDocument.ParseAsync(await requestResponse.Content.ReadAsStreamAsync()))
            .RootElement.GetProperty("requestHex").GetString()!;

        Sm2KeyPair center = Sm2.GenerateKeyPair();
        IssuerCertificate certificate = CertificateAuthority.Issue(
            IssuerCertificateRequest.Parse(Convert.FromHexString(requestHex)),
            1,
            new byte[] { 0x00, 0x00, 0x01 },
            new byte[] { 0x12, 0x99 },
            center.PrivateKey32);

        HttpResponseMessage installResponse = await client.PutAsJsonAsync("/api/v1/admin/certificate", new
        {
            certificateHex = Convert.ToHexString(certificate.ToBytes()).ToLowerInvariant(),
            centerCaPublicKeyHex = Convert.ToHexString(center.PublicKeyCompressed33).ToLowerInvariant(),
        });
        installResponse.EnsureSuccessStatusCode();
    }

    private static async Task WarmupAsync(HttpClient client, int count)
    {
        for (int i = 0; i < count; i++)
        {
            using HttpResponseMessage response = await client.PostAsJsonAsync("/api/v1/qrcode/apply", new { mode = "online" });
            response.EnsureSuccessStatusCode();
            await response.Content.ReadAsStringAsync();
        }
    }

    private static double Percentile(double[] sorted, int percentile)
        => sorted[(int)Math.Ceiling(sorted.Length * percentile / 100.0) - 1];
}
