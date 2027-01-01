using System.Security.Claims;
using System.Security.Cryptography;
using Jtt1179.Crypto;
using Jtt1179.Host;
using Jtt1179.Host.Auth;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Jtt1179.Verifier;
using Jtt1179.Host.Admin;
using Jtt1179.Host.QrCode;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// L-3：关闭 Kestrel Server 响应头，不暴露技术栈
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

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

// 主密钥保护的密钥服务（启动校验见 Build 之后）：来源 = env JTT1179_MASTER_KEY > Keys:MasterKeyFile > Keys:MasterKey（WP5.8）
builder.Services.AddSingleton(serviceProvider =>
{
    IConfiguration configuration = serviceProvider.GetRequiredService<IConfiguration>();
    KeysOptions keys = serviceProvider.GetRequiredService<IOptions<KeysOptions>>().Value;
    ILogger resolverLogger = serviceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Jtt1179.MasterKey");
    return new KeyProtector(Convert.FromBase64String(MasterKeyResolver.Resolve(configuration, keys, resolverLogger)));
});

// JWT 签发与认证（WP5.2）：HS256，验证 Issuer/Audience/Lifetime，ClockSkew 10s，仅接受 HS256

builder.Services.AddSingleton(serviceProvider =>
{
    JwtOptions jwt = serviceProvider.GetRequiredService<IOptions<JwtOptions>>().Value;
        return new JwtTokenIssuer(
        Convert.FromBase64String(jwt.SigningKey),
        jwt.Issuer,
        jwt.Audience,
        TimeSpan.FromMinutes(jwt.LifetimeMinutes));
});
// JwtBearer 选项在“选项解析期”绑定 JwtOptions（而非注册期捕获快照），
// 保证 WAF/环境变量覆盖配置后签名与验证使用同一密钥。
builder.Services.AddSingleton(serviceProvider => serviceProvider.GetRequiredService<IOptions<JwtOptions>>().Value);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer();
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<JwtOptions>((bearer, jwt) =>
    {
        bearer.MapInboundClaims = false; // 保持 sub/jti/device/role 原始 claim 名
        bearer.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(DecodeBase64OrPlaceholder(jwt.SigningKey)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(10),
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            NameClaimType = "sub",
            RoleClaimType = "role",
        };
    });
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("admin", policy => policy.RequireClaim("role", "admin"));
});

// 认证会话服务（M6c WP6.9a：新增登录/复核节流单例，进程内内存计数；
// M6c WP6.9b M-2：刷新节流按 userId 键控，节流窗口取 Issuer:RefreshMinIntervalSeconds）
builder.Services.AddSingleton<OtpStore>();
builder.Services.AddScoped<SessionValidator>();
builder.Services.AddSingleton(serviceProvider => new RefreshThrottle(
    serviceProvider.GetRequiredService<TimeProvider>(),
    TimeSpan.FromSeconds(Math.Max(1, serviceProvider.GetRequiredService<IOptions<IssuerOptions>>().Value.RefreshMinIntervalSeconds))));
builder.Services.AddSingleton<LoginThrottle>();
builder.Services.AddSingleton<ReverifyThrottle>();

// 发码核心（WP5.3）：策略/用户密钥服务/验码器（注册表与防重放单例，白名单每次请求查库）
builder.Services.AddSingleton<CertificateAuthorityRegistry>();
builder.Services.AddSingleton(serviceProvider =>
    new InMemoryReplayStore(serviceProvider.GetRequiredService<TimeProvider>()));
builder.Services.AddScoped<DbInteroperableInstitutions>();
builder.Services.AddScoped(serviceProvider =>
{
    IssuerOptions issuerOptions = serviceProvider.GetRequiredService<IOptions<IssuerOptions>>().Value;
    return new QrCodeVerifier(
        serviceProvider.GetRequiredService<CertificateAuthorityRegistry>(),
        serviceProvider.GetRequiredService<DbInteroperableInstitutions>(),
        serviceProvider.GetRequiredService<InMemoryReplayStore>(),
        serviceProvider.GetRequiredService<TimeProvider>(),
        clockSkew: TimeSpan.Zero,
        sm2UserId: issuerOptions.Sm2UserId);
});
builder.Services.AddSingleton(serviceProvider =>
{
    IssuerOptions issuerOptions = serviceProvider.GetRequiredService<IOptions<IssuerOptions>>().Value;
    return new IssuancePolicy(new IssuancePolicyOptions(
        issuerOptions.MaxConsecutiveIssues,
        TimeSpan.FromSeconds(issuerOptions.IssueWindowSeconds),
        (ushort)issuerOptions.ValidSeconds,
        issuerOptions.MaxRiskLevel));
});
builder.Services.AddSingleton(serviceProvider =>
    new UserKeyService(serviceProvider.GetRequiredService<KeyProtector>()));

var app = builder.Build();

// ── 中间件 ──
// L-2/L-3 全局异常兜底：未处理异常记日志（含 traceId）→ 返回 500 空体，不向客户端泄露堆栈与内部路径
app.Use(async (context, next) =>
{
    try
    {
        await next(context);
    }
    catch (Exception exception)
    {
        ILogger exceptionLogger = context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Jtt1179.Host.UnhandledException");
        exceptionLogger.LogError(
            exception,
            "未处理异常 traceId={TraceId} method={Method} path={Path}",
            context.TraceIdentifier,
            context.Request.Method,
            context.Request.Path);
        if (!context.Response.HasStarted)
        {
            context.Response.Clear();
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        }
    }
});

// ── 启动校验（EF 设计期工具在 Build 处截获 host，不会执行到这里）──
// 主密钥解析（WP5.8）：env JTT1179_MASTER_KEY > Keys:MasterKeyFile > Keys:MasterKey；全部为空抛 InvalidOperationException
KeysOptions keysOptions = app.Services.GetRequiredService<IOptions<KeysOptions>>().Value;
string resolvedMasterKey = MasterKeyResolver.Resolve(builder.Configuration, keysOptions);
byte[] masterKeyBytes;
try
{
    masterKeyBytes = Convert.FromBase64String(resolvedMasterKey);
}
catch (FormatException ex)
{
    throw new InvalidOperationException("主密钥不是合法 base64（来源顺序：JTT1179_MASTER_KEY > Keys:MasterKeyFile > Keys:MasterKey）", ex);
}

if (masterKeyBytes.Length != 16)
{
    throw new InvalidOperationException(
        "主密钥未配置或不足 16 字节（需要 base64 编码的 16 字节；来源顺序：JTT1179_MASTER_KEY > Keys:MasterKeyFile > Keys:MasterKey）");
}

if (builder.Configuration.GetSection("Jwt").Get<JwtOptions>() is { SigningKey.Length: > 0 } jwtStartup && DecodeBase64OrPlaceholder(jwtStartup.SigningKey).Length < 32)
{
    throw new InvalidOperationException("Jwt:SigningKey 未配置或解码后不足 32 字节（HS256 要求）");
}

// Seed：非空且库为空时创建 admin 用户（role 由 AdminPhone 比对在登录时赋予）
await using (var scope = app.Services.CreateAsyncScope())
{
    SeedOptions seed = scope.ServiceProvider.GetRequiredService<IOptions<SeedOptions>>().Value;
    if (!string.IsNullOrWhiteSpace(seed.AdminPhone) && !string.IsNullOrWhiteSpace(seed.AdminPassword))
    {
        IssuerDbContext seedDb = scope.ServiceProvider.GetRequiredService<IssuerDbContext>();
        if (!await seedDb.Users.AnyAsync())
        {
            TimeProvider clock = scope.ServiceProvider.GetRequiredService<TimeProvider>();
            seedDb.Users.Add(new User
            {
                Id = Guid.NewGuid(),
                AccountNo16 = NewAccountNo16(),
                UserAccountNo10 = RandomNumberGenerator.GetBytes(10),
                Phone = seed.AdminPhone,
                PasswordHash = PasswordHasher.Hash(seed.AdminPassword),
                Status = AccountStatus.Active,
                RiskLevel = 0,
                CreatedAt = clock.GetUtcNow(),
            });
            await seedDb.SaveChangesAsync();
        }
    }
}

app.UseAuthentication();

// 会话复核：已认证请求的 jti 必须对应存在、未撤销且未过期的 LoginSession（9.5 b) 单终端即时下线）
app.Use(async (context, next) =>
{
    if (context.User.Identity?.IsAuthenticated == true)
    {
        Guid.TryParse(context.User.FindFirstValue("jti"), out Guid jti);
        SessionValidator validator = context.RequestServices.GetRequiredService<SessionValidator>();
        if (jti == Guid.Empty || !await validator.IsValidAsync(jti, context.RequestAborted))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = "session-invalid" }, context.RequestAborted);
            return;
        }
    }

    await next(context);
});

app.UseAuthorization();

// ── 端点 ──
var api = app.MapGroup("/api/v1");
api.MapAuthEndpoints();
api.MapAdminEndpoints();
api.MapIssueEndpoints();

app.MapGet("/", () => "Jtt1179.Host");

app.Run();

// base64 解码；配置缺失/非法时返回占位密钥（启动校验会在 Run 前抛出，EF 设计期不受影响）
static byte[] DecodeBase64OrPlaceholder(string value)
{
    try
    {
        byte[] decoded = Convert.FromBase64String(value);
        return decoded.Length > 0 ? decoded : new byte[32];
    }
    catch (FormatException)
    {
        return new byte[32];
    }
}

// 随机 16 位数字支付账户号（首位非 0）
static string NewAccountNo16()
{
    char[] digits = new char[16];
    digits[0] = (char)('1' + RandomNumberGenerator.GetInt32(9));
    for (int i = 1; i < digits.Length; i++)
    {
        digits[i] = (char)('0' + RandomNumberGenerator.GetInt32(10));
    }

    return new string(digits);
}

// WebApplicationFactory&lt;Program&gt; 可见性
public partial class Program
{
}
