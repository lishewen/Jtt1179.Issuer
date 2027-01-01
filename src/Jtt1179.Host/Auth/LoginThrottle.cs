namespace Jtt1179.Host.Auth;

/// <summary>
/// 登录节流（M6c WP6.9a M-1）：按手机号内存计数；连续失败 5 次锁 15 分钟，
/// 期间登录返回 429 login-locked；口令验证成功即清零；条目按过期清理（锁定到期或失败连续窗超过锁时长）。
/// 对不存在的手机号同样计数，避免借节流差异枚举手机号。
/// </summary>
public sealed class LoginThrottle(TimeProvider clock)
{
    public const int MaxConsecutiveFailures = 5;

    public static readonly TimeSpan LockDuration = TimeSpan.FromMinutes(15);

    private readonly object _gate = new();
    private readonly Dictionary<string, (int Failures, DateTimeOffset LastFailureAt, DateTimeOffset? LockedUntil)> _entries = [];

    /// <summary>查询该手机号是否处于锁定期；锁定时输出剩余秒数（向上取整）。</summary>
    public bool IsLocked(string phone, out int retryAfterSeconds)
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            Sweep(now);
            if (_entries.TryGetValue(phone, out (int, DateTimeOffset, DateTimeOffset? LockedUntil) entry)
                && entry.LockedUntil is { } lockedUntil
                && lockedUntil > now)
            {
                retryAfterSeconds = (int)Math.Ceiling((lockedUntil - now).TotalSeconds);
                return true;
            }

            retryAfterSeconds = 0;
            return false;
        }
    }

    /// <summary>登记一次登录失败；连续失败达到上限即锁定。</summary>
    public void RegisterFailure(string phone)
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            Sweep(now);
            (int Failures, DateTimeOffset, DateTimeOffset?) entry = _entries.TryGetValue(phone, out var existing)
                ? existing
                : default;
            int failures = entry.Failures + 1;
            _entries[phone] = failures >= MaxConsecutiveFailures
                ? (failures, now, now + LockDuration)
                : (failures, now, null);
        }
    }

    /// <summary>口令验证成功后清零该手机号计数。</summary>
    public void Reset(string phone)
    {
        lock (_gate)
        {
            _entries.Remove(phone);
        }
    }

    /// <summary>清理过期条目：锁定到期，或无锁失败连续窗超过锁时长（视为连击中断）。</summary>
    private void Sweep(DateTimeOffset now)
    {
        List<string> stale = [.. _entries
            .Where(kv => kv.Value.LockedUntil is { } until && until <= now
                || kv.Value.LockedUntil is null && now - kv.Value.LastFailureAt > LockDuration)
            .Select(kv => kv.Key)];
        foreach (string key in stale)
        {
            _entries.Remove(key);
        }
    }
}
