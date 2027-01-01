namespace Jtt1179.Host.Auth;

/// <summary>
/// 刷新节流（WP5.3 / 9.5 e) 每分钟自动更新）：内存 Dictionary<jti, lastOkAt>，
/// 同一会话两次成功发码间隔不足 Issuer:RefreshMinIntervalSeconds 返回 refresh-too-fast。
/// </summary>
public sealed class RefreshThrottle(TimeProvider clock)
{
    private readonly object _gate = new();
    private readonly Dictionary<Guid, DateTimeOffset> _lastOk = [];

    /// <summary>查询该会话上次成功发码时刻；未发过返回 false。</summary>
    public bool TryGetLastOk(Guid jti, out DateTimeOffset lastOk)
    {
        lock (_gate)
        {
            return _lastOk.TryGetValue(jti, out lastOk);
        }
    }

    /// <summary>登记成功发码时刻。</summary>
    public void MarkOk(Guid jti)
    {
        lock (_gate)
        {
            _lastOk[jti] = clock.GetUtcNow();
        }
    }
}
