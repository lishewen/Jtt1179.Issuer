using System.Security.Claims;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Jtt1179.Host.Auth;

/// <summary>登录请求（POST /api/v1/auth/login）。</summary>
public sealed record LoginRequest(string Phone, string Password, string DeviceId);

/// <summary>身份复核请求（POST /api/v1/auth/reverify；method = "password" | "otp"）。</summary>
public sealed record ReverifyRequest(string Method, string Value);

/// <summary>认证与会话端点（WP5.2，9.5 b)、9.6 a)/b)）。</summary>
public static class AuthEndpoints
{
    public static RouteGroupBuilder MapAuthEndpoints(this RouteGroupBuilder group)
    {
        group.MapPost("/auth/login", LoginAsync);
        group.MapPost("/auth/logout", LogoutAsync).RequireAuthorization();
        group.MapPost("/auth/otp", RequestOtpAsync).RequireAuthorization();
        group.MapPost("/auth/reverify", ReverifyAsync).RequireAuthorization();
        group.MapGet("/me", MeAsync).RequireAuthorization();
        return group;
    }

    private static async Task<IResult> LoginAsync(
        LoginRequest request, IssuerDbContext db, JwtTokenIssuer tokens,
        IOptions<SeedOptions> seed, TimeProvider clock, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Phone)
            || string.IsNullOrEmpty(request.Password)
            || string.IsNullOrWhiteSpace(request.DeviceId)
            || request.DeviceId.Length > 64)
        {
            return Results.Json(new { error = "invalid-request" }, statusCode: StatusCodes.Status400BadRequest);
        }

        User? user = await db.Users.SingleOrDefaultAsync(u => u.Phone == request.Phone, ct);
        if (user is null || !PasswordHasher.Verify(user.PasswordHash, request.Password))
        {
            return Results.Json(new { error = "invalid-credentials" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        if (user.Status == AccountStatus.Frozen)
        {
            return Results.Json(new { error = "account-frozen" }, statusCode: StatusCodes.Status403Forbidden);
        }

        if (user.Status == AccountStatus.Closed)
        {
            return Results.Json(new { error = "account-closed" }, statusCode: StatusCodes.Status403Forbidden);
        }

        DateTimeOffset now = clock.GetUtcNow();

        // 9.5 b) 单终端：新登录撤销该用户全部未撤销会话（旧设备自动下线）
        List<LoginSession> activeSessions = await db.LoginSessions
            .Where(s => s.UserId == user.Id && s.RevokedAt == null)
            .ToListAsync(ct);
        foreach (LoginSession old in activeSessions)
        {
            old.RevokedAt = now;
        }

        Guid jti = Guid.NewGuid();
        db.LoginSessions.Add(new LoginSession
        {
            Id = jti,
            UserId = user.Id,
            DeviceId = request.DeviceId,
            IssuedAt = now,
            ExpiresAt = now + tokens.Lifetime,
        });

        string? role = !string.IsNullOrWhiteSpace(seed.Value.AdminPhone) && user.Phone == seed.Value.AdminPhone ? "admin" : null;
        (string token, DateTimeOffset expiresAt) = tokens.Issue(user.Id, jti, request.DeviceId, role, now);
        await db.SaveChangesAsync(ct);

        return Results.Ok(new { token, expiresAt, userId = user.Id, accountNo16 = user.AccountNo16 });
    }

    private static async Task<IResult> LogoutAsync(
        ClaimsPrincipal principal, IssuerDbContext db, TimeProvider clock, CancellationToken ct)
    {
        if (Guid.TryParse(principal.FindFirstValue("jti"), out Guid jti))
        {
            LoginSession? session = await db.LoginSessions.SingleOrDefaultAsync(s => s.Id == jti, ct);
            if (session is not null && session.RevokedAt is null)
            {
                session.RevokedAt = clock.GetUtcNow();
                await db.SaveChangesAsync(ct);
            }
        }

        return Results.NoContent();
    }

    private static IResult RequestOtpAsync(
        ClaimsPrincipal principal, OtpStore otpStore,
        IOptions<JwtOptions> jwt, IOptions<OtpOptions> otpOptions)
    {
        if (!Guid.TryParse(principal.FindFirstValue("sub"), out Guid userId)
            || !Guid.TryParse(principal.FindFirstValue("jti"), out Guid jti))
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        (string code, _) = otpStore.Generate(userId, jti, Convert.FromBase64String(jwt.Value.SigningKey));
        int expiresIn = (int)OtpStore.Lifetime.TotalSeconds;
        object response = otpOptions.Value.ExposeInResponse
            ? new { expiresIn, code } // 仅测试模式（Otp:ExposeInResponse）
            : new { expiresIn };
        return Results.Ok(response);
    }

    private static async Task<IResult> ReverifyAsync(
        ReverifyRequest request, ClaimsPrincipal principal, IssuerDbContext db, OtpStore otpStore,
        TimeProvider clock, CancellationToken ct)
    {
        if (!Guid.TryParse(principal.FindFirstValue("sub"), out Guid userId))
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        User? user = await db.Users.FindAsync([userId], ct);
        if (user is null)
        {
            return Results.Json(new { error = "reverify-failed" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        bool ok = (request.Method, request.Value) switch
        {
            ("password", { Length: > 0 } value) => PasswordHasher.Verify(user.PasswordHash, value),
            ("otp", { Length: > 0 } value) => otpStore.TryConsume(userId, value),
            _ => false,
        };
        if (!ok)
        {
            return Results.Json(new { error = "reverify-failed" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        // 9.5 c)：身份复核通过 → 重置连续生码计数并刷新验证时刻
        user.IdentityVerifiedAt = clock.GetUtcNow();
        user.ConsecutiveIssues = 0;
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> MeAsync(ClaimsPrincipal principal, IssuerDbContext db, CancellationToken ct)
    {
        if (!Guid.TryParse(principal.FindFirstValue("sub"), out Guid userId))
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        User? user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return Results.Json(new { error = "session-invalid" }, statusCode: StatusCodes.Status401Unauthorized);
        }

        return Results.Ok(new
        {
            userId = user.Id,
            accountNo16 = user.AccountNo16,
            status = user.Status.ToString(),
            identityVerifiedAt = user.IdentityVerifiedAt,
            consecutiveIssues = user.ConsecutiveIssues,
        });
    }
}
