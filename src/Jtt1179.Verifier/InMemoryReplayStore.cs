using System.Security.Cryptography;

namespace Jtt1179.Verifier;

/// <summary>
/// 内存版防重放存储（9.4 b)：键 = SHA-256(码值) 小写 hex；
/// TryBeginAsync 先清理已过期项，键存在且未过期返回 false，否则登记（过期时刻 = 当前时间 + window）返回 true。
/// </summary>
public sealed class InMemoryReplayStore(TimeProvider clock) : IReplayStore
{
    private readonly Dictionary<string, DateTimeOffset> _seen = [];

    /// <summary>当前登记数（读取前先清理已过期项）。</summary>
    public int Count
    {
        get
        {
            Cleanup();
            return _seen.Count;
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct)
    {
        Cleanup();
        string key = ToKey(qrBytes.Span);
        DateTimeOffset now = clock.GetUtcNow();
        if (_seen.TryGetValue(key, out DateTimeOffset expiresAt) && expiresAt > now)
        {
            return ValueTask.FromResult(false);
        }

        _seen[key] = now + window;
        return ValueTask.FromResult(true);
    }

    private void Cleanup()
    {
        DateTimeOffset now = clock.GetUtcNow();
        List<string> expired = [];
        foreach (KeyValuePair<string, DateTimeOffset> entry in _seen)
        {
            if (entry.Value <= now)
            {
                expired.Add(entry.Key);
            }
        }

        foreach (string key in expired)
        {
            _seen.Remove(key);
        }
    }

    private static string ToKey(ReadOnlySpan<byte> qrBytes)
        => Convert.ToHexString(SHA256.HashData(qrBytes)).ToLowerInvariant();
}
