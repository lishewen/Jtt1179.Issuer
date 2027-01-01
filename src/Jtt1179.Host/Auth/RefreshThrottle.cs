namespace Jtt1179.Host.Auth;

/// <summary>
/// 刷新节流（WP5.3 / 9.5 e) 每分钟自动更新；M6c WP6.9b M-2 改为按 userId 键控）：
/// 内存 Dictionary<userId, lastOkAt>，同一用户两次成功发码间隔不足 Issuer:RefreshMinIntervalSeconds
/// 返回 refresh-too-fast（重登录换会话/换 jti 不再绕过）；超过窗口的条目随访问顺带清理（L-3）。
/// </summary>
public sealed class RefreshThrottle(TimeProvider clock, TimeSpan minInterval)
{
    private readonly object _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _lastOk = [];

    /// <summary>查询该用户上次成功发码时刻；未发过返回 false。</summary>
    public bool TryGetLastOk(string userId, out DateTimeOffset lastOk)
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            Sweep(now);
            return _lastOk.TryGetValue(userId, out lastOk);
        }
    }

    /// <summary>登记成功发码时刻。</summary>
    public void MarkOk(string userId)
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            Sweep(now);
            _lastOk[userId] = now;
        }
    }

    /// <summary>清理超过节流窗口的条目（每次访问锁内执行）。</summary>
    private void Sweep(DateTimeOffset now)
    {
        List<string> stale = [.. _lastOk.Where(kv => now - kv.Value > minInterval).Select(kv => kv.Key)];
        foreach (string userId in stale)
        {
            _lastOk.Remove(userId);
        }
    }
}
