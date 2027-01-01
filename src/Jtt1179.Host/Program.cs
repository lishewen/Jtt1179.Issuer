using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// 配置节绑定（appsettings.json + 环境变量覆盖）
builder.Services.Configure<DatabaseOptions>(builder.Configuration.GetSection("Database"));
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection("Jwt"));
builder.Services.Configure<IssuerOptions>(builder.Configuration.GetSection("Issuer"));
builder.Services.Configure<KeysOptions>(builder.Configuration.GetSection("Keys"));
builder.Services.Configure<SeedOptions>(builder.Configuration.GetSection("Seed"));
builder.Services.Configure<OtpOptions>(builder.Configuration.GetSection("Otp"));

// EF Core：按 Database:Provider 选 Sqlite/Postgres
builder.Services.AddDbContext<IssuerDbContext>((serviceProvider, options) =>
{
    DatabaseOptions database = serviceProvider.GetRequiredService<IOptions<DatabaseOptions>>().Value;
    if (string.Equals(database.Provider, "Postgres", StringComparison.OrdinalIgnoreCase))
    {
        options.UseNpgsql(database.ConnectionString);
    }
    else
    {
        options.UseSqlite(database.ConnectionString);
    }
});

// 时间统一走 TimeProvider（测试替换为 FakeTimeProvider）
builder.Services.AddSingleton(TimeProvider.System);

// 主密钥保护的密钥服务（启动校验见下方 Run 前）
builder.Services.AddSingleton(serviceProvider =>
{
    KeysOptions keys = serviceProvider.GetRequiredService<IOptions<KeysOptions>>().Value;
    return new KeyProtector(Convert.FromBase64String(keys.MasterKey));
});

var app = builder.Build();

// Keys:MasterKey 为空启动即失败（EF 设计期工具在 Build 处截获，不受影响）
KeysOptions keysOptions = app.Services.GetRequiredService<IOptions<KeysOptions>>().Value;
if (string.IsNullOrWhiteSpace(keysOptions.MasterKey))
{
    throw new InvalidOperationException("Keys:MasterKey 未配置：需要 base64 编码的 16 字节主密钥");
}

app.MapGet("/", () => "Jtt1179.Host");

app.Run();

// WebApplicationFactory&lt;Program&gt; 可见性
public partial class Program
{
}
