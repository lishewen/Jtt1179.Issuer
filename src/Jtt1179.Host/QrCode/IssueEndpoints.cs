using Jtt1179.Core;
using System.Security.Claims;
using System.Security.Cryptography;
using Jtt1179.Crypto;
using Jtt1179.Host.Auth;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Jtt1179.Host.QrCode;

/// <summary>生码请求（POST /api/v1/qrcode/apply）：mode = "online" | "offline"。</summary>
public sealed record ApplyRequest(string Mode);

/// <summary>发码端点（WP5.3，6.3.1 / 9.5 a)c)e)）：apply / refresh / 脱机密钥下发。</summary>
public static class IssueEndpoints
{
    public static RouteGroupBuilder MapIssueEndpoints(this RouteGroupBuilder group)
    {
        group.MapPost("/qrcode/apply", ApplyAsync).RequireAuthorization();
        group.MapPost("/qrcode/refresh", RefreshAsync).RequireAuthorization();
        group.MapPost("/qrcode/key", KeyAsync).RequireAuthorization();
        return group;
    }

    private static async Task<IResult> ApplyAsync(
        ApplyRequest request, ClaimsPrincipal principal, IssuerDbContext db,
        UserKeyService userKeys, KeyProtector protector, IssuancePolicy policy,
        IOptions<IssuerOptions> issuerOptions, RefreshThrottle throttle,
        TimeProvider clock, CancellationToken ct)
    {
        // M-3：mode 必须精确为 "online"/"offline"（区分大小写），非法输入返回 400 而非 500
        bool? offline = request.Mode switch
        {
            "online" => false,
            "offline" => true,
            _ => null,
        };
        if (offline is null)
        {
            return Results.Json(new { error = "invalid-mode" }, statusCode: StatusCodes.Status400BadRequest);
        }

        IssueContext context;
        try
        {
            context = await PrepareAsync(
                principal, db, userKeys, protector, policy, issuerOptions.Value, throttle,
                refreshRequest: false, clock, ct);
            if (context.Rejection is not null)
            {
                return context.Rejection;
            }
        }
        catch (Exception ex) when (ex is QrCodeException or FormatException or CryptographicException)
        {
            // M-3：库内档案/密钥数据异常等可预期异常 → 400 invalid-request（其余由全局处理器兜底）
            return Results.Json(new { error = "invalid-request" }, statusCode: StatusCodes.Status400BadRequest);
        }

        object response;
        byte[] auditBytes;
        long createdAtUtc;
        int validSeconds;
        try
        {
            (response, auditBytes, createdAtUtc, validSeconds) = Issue(
                context.Issuer!, context.IssueRequest!, context.UserPrivateKey32!, offline.Value, issuerOptions.Value, clock);
        }
        catch (Exception ex) when (ex is QrCodeException or FormatException or CryptographicException)
        {
            return Results.Json(new { error = "invalid-request" }, statusCode: StatusCodes.Status400BadRequest);
        }

        await RecordSuccessAsync(context, db, request.Mode, createdAtUtc, validSeconds, auditBytes, throttle, ct);

        return Results.Ok(response);
    }

    private static async Task<IResult> RefreshAsync(
        ClaimsPrincipal principal, IssuerDbContext db,
        UserKeyService userKeys, KeyProtector protector, IssuancePolicy policy,
        IOptions<IssuerOptions> issuerOptions, RefreshThrottle throttle,
        TimeProvider clock, CancellationToken ct)
    {
        IssuerOptions options = issuerOptions.Value;
        IssueContext context = await PrepareAsync(
            principal, db, userKeys, protector, policy, options, throttle,
            refreshRequest: true, clock, ct);
        if (context.Rejection is not null)
        {
            return context.Rejection;
        }

        (object response, byte[] auditBytes, long createdAtUtc, int validSeconds) = Issue(
            context.Issuer!, context.IssueRequest!, context.UserPrivateKey32!, offline: false, options, clock);
        await RecordSuccessAsync(context, db, "online", createdAtUtc, validSeconds, auditBytes, throttle, ct);

        return Results.Ok(response);
    }

    /// <summary>
    /// 脱机密钥下发（Q9/Q17 临时方案，H-2 缓解 M6c WP6.9b）：要求最近 Issuer:KeyDeliveryVerifyMinutes
    /// （默认 5）分钟内完成身份复核，且每个密钥仅首次调用交付（user_keys.DeliveredAt），重复调用 409。
    /// 生产必须走安全通道并由客户端存入安全区域（11.2），长期建议端侧生成私钥永不出端。
    /// </summary>
    private static async Task<IResult> KeyAsync(
        ClaimsPrincipal principal, IssuerDbContext db, UserKeyService userKeys,
        KeyProtector protector, IOptions<IssuerOptions> issuerOptions, TimeProvider clock, CancellationToken ct)
    {
        if (!Guid.TryParse(principal.FindFirstValue("sub"), out Guid userId))
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        User? user = await db.Users.FindAsync([userId], ct);
        if (user is null)
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        DateTimeOffset now = clock.GetUtcNow();
        // H-2 缓解：私钥下发要求最近（默认 5 分钟）内完成身份复核（OTP 复核置 IdentityVerifiedAt）
        int verifyMinutes = Math.Max(1, issuerOptions.Value.KeyDeliveryVerifyMinutes);
        if (user.IdentityVerifiedAt is not { } verifiedAt || now - verifiedAt > TimeSpan.FromMinutes(verifyMinutes))
        {
            return Results.Json(new { error = "reverify-required" }, statusCode: StatusCodes.Status403Forbidden);
        }

        // 当前密钥（最新且未撤销）；无则分配（6.6.1），首次分配即视为已交付
        List<UserKey> candidates = await db.UserKeys
            .Where(k => k.UserId == user.Id && k.RevokedAt == null)
            .ToListAsync(ct);
        UserKey? current = candidates.Count == 0 ? null : candidates.MaxBy(k => k.CreatedAt);
        if (current is null)
        {
            UserKeyMaterial material = userKeys.Allocate();
            current = new UserKey
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                PublicKey33 = material.Keys.PublicKeyCompressed33,
                ProtectedPrivateKey = material.ProtectedPrivateKey,
                CreatedAt = now,
                DeliveredAt = now,
            };
            db.UserKeys.Add(current);
            await db.SaveChangesAsync(ct);
            return Results.Ok(new
            {
                publicKeyBase64 = Convert.ToBase64String(current.PublicKey33),
                privateKeyBase64 = Convert.ToBase64String(material.Keys.PrivateKey32),
            });
        }

        // H-2 缓解：一次性交付——已交付过的密钥不再重复下发
        if (current.DeliveredAt is not null)
        {
            return Results.Json(new { error = "key-already-delivered" }, statusCode: StatusCodes.Status409Conflict);
        }

        current.DeliveredAt = now;
        await db.SaveChangesAsync(ct);
        byte[] privateKey = protector.Unprotect(current.ProtectedPrivateKey);
        return Results.Ok(new
        {
            publicKeyBase64 = Convert.ToBase64String(current.PublicKey33),
            privateKeyBase64 = Convert.ToBase64String(privateKey),
        });
    }

    // ── 共用流程 ──

    private sealed record UserKeyRow(User User, UserKey Key, byte[] PrivateKey32);

    private sealed class IssueContext
    {
        public IResult? Rejection { get; init; }
        public QrCodeIssuer? Issuer { get; init; }
        public IssueRequest? IssueRequest { get; init; }
        public byte[]? UserPrivateKey32 { get; init; }
        public DateTimeOffset Now { get; init; }
        public User User { get; init; } = null!;
    }

    private static async Task<IssueContext> PrepareAsync(
        ClaimsPrincipal principal, IssuerDbContext db, UserKeyService userKeys, KeyProtector protector,
        IssuancePolicy policy, IssuerOptions options, RefreshThrottle throttle,
        bool refreshRequest, TimeProvider clock, CancellationToken ct)
    {
        if (!Guid.TryParse(principal.FindFirstValue("sub"), out Guid userId)
            || !Guid.TryParse(principal.FindFirstValue("jti"), out _))
        {
            return new IssueContext { Rejection = Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized) };
        }

        User? user = await db.Users.FindAsync([userId], ct);
        if (user is null)
        {
            return new IssueContext { Rejection = Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized) };
        }

        DateTimeOffset now = clock.GetUtcNow();

        // 9.5 e) 节流检查仅 refresh；apply 不查但成功同样登记（M-2：按 userId 键控，重登录不重置）
        if (refreshRequest && throttle.TryGetLastOk(user.Id.ToString(), out DateTimeOffset lastOk))
        {
            TimeSpan sinceLast = now - lastOk;
            if (sinceLast < TimeSpan.FromSeconds(options.RefreshMinIntervalSeconds))
            {
                int retryAfter = (int)Math.Ceiling(TimeSpan.FromSeconds(options.RefreshMinIntervalSeconds).TotalSeconds - sinceLast.TotalSeconds);
                return new IssueContext
                {
                    Rejection = Results.Json(
                        new { error = "refresh-too-fast", retryAfterSeconds = retryAfter },
                        statusCode: StatusCodes.Status429TooManyRequests),
                };
            }
        }

        // 机构档案（单行 Id=1；M5b 管理 API 装入；M-3：缺失/缺证书返回 409 业务码而非 500）
        IssuerProfileEntity? profileRow = await db.IssuerProfile.AsNoTracking().SingleOrDefaultAsync(p => p.Id == 1, ct);
        if (profileRow is null)
        {
            return new IssueContext
            {
                Rejection = Results.Json(new { error = "no-profile" }, statusCode: StatusCodes.Status409Conflict),
            };
        }

        if (profileRow.Certificate.Length == 0)
        {
            return new IssueContext
            {
                Rejection = Results.Json(new { error = "no-certificate" }, statusCode: StatusCodes.Status409Conflict),
            };
        }

        var issuerProfile = new IssuerProfile(
            profileRow.IssuerCode4,
            profileRow.PlatformNo4,
            IssuerCertificate.Parse(profileRow.Certificate),
            protector.Unprotect(profileRow.ProtectedIssuerPrivateKey),
            profileRow.Sm2UserId);
        var issuer = new QrCodeIssuer(issuerProfile);

        // 当前密钥（最新且未撤销）；无则分配（6.6.1）
        UserKeyRow keyRow = await EnsureUserKeyRowAsync(db, userKeys, user, now, ct);
        byte[] userPrivateKey32 = keyRow.Key.RevokedAt is null && keyRow.PrivateKey32.Length == 32
            ? keyRow.PrivateKey32
            : protector.Unprotect(keyRow.Key.ProtectedPrivateKey);

        // 风控状态映射：窗口过期计数清零；30 分钟内身份复核视为近期已验证（9.5 c)）
        if (user.WindowStartedAt is { } windowStart
            && now - windowStart > TimeSpan.FromSeconds(options.IssueWindowSeconds))
        {
            user.ConsecutiveIssues = 0;
            user.WindowStartedAt = null;
        }

        var state = new UserRiskState(
            user.Id.ToString(),
            user.Status,
            user.ConsecutiveIssues,
            user.WindowStartedAt,
            // H-3：30 分钟"近期已验证"豁免停用（IdentityVerifiedAt 已不能区分复核方式）。
            // 限额恢复仅由 OTP 复核重置 ConsecutiveIssues 实现（9.5 c) 超限需验证用户身份合法性）。
            IdentityVerifiedRecently: false,
            user.RiskLevel);
        PolicyDecision decision = policy.Evaluate(state, now);
        if (!decision.Allowed)
        {
            int statusCode = decision.RequiresIdentityVerification
                ? StatusCodes.Status429TooManyRequests
                : StatusCodes.Status403Forbidden;
            string error = decision.RequiresIdentityVerification
                ? "identity-verification-required"
                : decision.Reason;
            return new IssueContext
            {
                Rejection = Results.Json(new { error }, statusCode: statusCode),
            };
        }

        var issueRequest = new IssueRequest(
            user.AccountNo16,
            user.UserAccountNo10,
            user.AccountType,
            options.SingleTransactionLimit, // 表 2 第 9 字段，Issuer:SingleTransactionLimit（WP5.8，Q18 已定）
            UserPublicKey33: keyRow.Key.PublicKey33,
            IssuerCustomData: null);

        return new IssueContext
        {
            Issuer = issuer,
            IssueRequest = issueRequest,
            UserPrivateKey32 = userPrivateKey32,
            Now = now,
            User = user,
        };
    }

    private static (object Response, byte[] AuditBytes, long CreatedAtUtc, int ValidSeconds) Issue(
        QrCodeIssuer issuer, IssueRequest request, byte[] userPrivateKey32, bool offline,
        IssuerOptions options, TimeProvider clock)
    {
        DateTimeOffset now = clock.GetUtcNow();
        var issueOptions = new IssueOptions(
            now,
            ValidSeconds: checked((ushort)options.ValidSeconds),
            AuthorizationExpiryUtc: checked((uint)now.AddMinutes(options.AuthorizationLifetimeMinutes).ToUnixTimeSeconds()));

        if (offline)
        {
            // 脱机：平台不持用户私钥，只产出载体（6.3.1 b)3)）；审计哈希取载体 IssuerSignedBytes
            OfflinePayload payload = issuer.IssueOffline(request, issueOptions);
            long createdAtUtc = issueOptions.Now.ToUnixTimeSeconds();
            object response = new
            {
                mode = "offline",
                payload = new
                {
                    version = (int)payload.Version,
                    issuerSignedBytesBase64 = Convert.ToBase64String(payload.IssuerSignedBytes),
                    issuerSignatureBase64 = Convert.ToBase64String(payload.IssuerSignature65),
                },
                validSeconds = (int)issueOptions.ValidSeconds,
                authorizationExpiryUtc = issueOptions.AuthorizationExpiryUtc,
            };
            return (response, SHA256.HashData(payload.IssuerSignedBytes), createdAtUtc, issueOptions.ValidSeconds);
        }

        // 联机：完整码值（6.3.1 b)2)）；审计哈希取码值本体
        IssuedQrCode issued = issuer.IssueOnline(request, userPrivateKey32, issueOptions);
        object onlineResponse = new
        {
            mode = "online",
            qrBase64 = Convert.ToBase64String(issued.Bytes),
            createdAtUtc = (long)issued.Data.CreatedAtUtc,
            expiresAt = issued.ExpiresAt,
        };
        return (onlineResponse, SHA256.HashData(issued.Bytes), issued.Data.CreatedAtUtc, issueOptions.ValidSeconds);
    }

    private static async Task RecordSuccessAsync(
        IssueContext context, IssuerDbContext db, string mode, long createdAtUtc, int validSeconds,
        byte[] auditBytes, RefreshThrottle throttle, CancellationToken ct)
    {
        // 成功后：连续生码 +1（窗口起点为空则设为当前）、写审计、登记刷新节流（9.5 c)e)）
        context.User.ConsecutiveIssues += 1;
        context.User.WindowStartedAt ??= context.Now;
        db.IssuedCodes.Add(new IssuedCode
        {
            UserId = context.User.Id,
            Mode = mode,
            CreatedAtUtc = createdAtUtc,
            ValidSeconds = validSeconds,
            IssuedAt = context.Now,
            CodeHash = auditBytes,
        });
        await db.SaveChangesAsync(ct);
        throttle.MarkOk(context.User.Id.ToString());
    }

    private static async Task<UserKeyRow> EnsureUserKeyRowAsync(
        IssuerDbContext db, UserKeyService userKeys, User user, DateTimeOffset now, CancellationToken ct)
    {
        // SQLite 不支持 DateTimeOffset ORDER BY：取回未撤销密钥后在内存选最新（用户密钥数量极小）
        List<UserKey> candidates = await db.UserKeys
            .Where(k => k.UserId == user.Id && k.RevokedAt == null)
            .ToListAsync(ct);
        UserKey? current = candidates.Count == 0 ? null : candidates.MaxBy(k => k.CreatedAt);
        if (current is not null)
        {
            // 私钥解出供联机发码使用
            return new UserKeyRow(user, current, userKeys.Unprotect(current.ProtectedPrivateKey));
        }

        UserKeyMaterial material = userKeys.Allocate();
        var row = new UserKey
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            PublicKey33 = material.Keys.PublicKeyCompressed33,
            ProtectedPrivateKey = material.ProtectedPrivateKey,
            CreatedAt = now,
        };
        db.UserKeys.Add(row);
        await db.SaveChangesAsync(ct);
        return new UserKeyRow(user, row, material.Keys.PrivateKey32);
    }
}
