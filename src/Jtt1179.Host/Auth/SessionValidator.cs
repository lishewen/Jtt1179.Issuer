using Jtt1179.Host.Data;
using Microsoft.EntityFrameworkCore;

namespace Jtt1179.Host.Auth;

/// <summary>
/// 会话复核（WP5.2）：每个已认证请求校验 jti 对应 LoginSession 存在、未撤销且未过期；
/// 使"新设备登录撤销旧会话"（9.5 b)）与 logout 对既有 token 即时生效。
/// </summary>
public sealed class SessionValidator(IssuerDbContext db, TimeProvider clock)
{
    public async Task<bool> IsValidAsync(Guid jti, CancellationToken ct = default)
    {
        LoginSession? session = await db.LoginSessions.AsNoTracking().SingleOrDefaultAsync(s => s.Id == jti, ct);
        return session is not null && session.RevokedAt is null && session.ExpiresAt > clock.GetUtcNow();
    }
}
