using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Jtt1179.Host.Auth;

/// <summary>
/// 动态码存储（WP5.2 / 9.6 b)；M6c WP6.9a H-4 重写）：6 位 OTP 由 CSPRNG 随机生成（100000–999999），
/// 与 JWT 签名密钥彻底解耦；每条记录 { code, expiresAt, attemptsLeft=5 }，校验错误递减尝试次数、
/// 耗尽立即作废（需重新请求），正确即消费（一次性）；每次生成/校验顺带清理过期条目（L-3）。
/// Generate 的 jti/hmacKey 参数仅为保持既有调用签名（对外行为不变），H-4 后不参与 OTP 推导。
/// </summary>
public sealed class OtpStore(TimeProvider clock)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>单条 OTP 允许的校验尝试次数；耗尽立即作废（H-4：阻断在线爆破）。</summary>
    public const int MaxAttempts = 5;

    private readonly object _gate = new();
    private readonly Dictionary<Guid, (string Code, DateTimeOffset ExpiresAt, int AttemptsLeft)> _codes = [];

    /// <summary>为用户生成新 OTP；同用户覆盖旧码（旧码作废），尝试次数重置。</summary>
    public (string Code, DateTimeOffset ExpiresAt) Generate(Guid userId, Guid jti, byte[] hmacKey)
    {
        _ = jti;
        _ = hmacKey;
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            SweepExpired(now);
            DateTimeOffset expiresAt = now + Lifetime;
            string code = RandomNumberGenerator.GetInt32(100000, 1000000).ToString("D", CultureInfo.InvariantCulture);
            _codes[userId] = (code, expiresAt, MaxAttempts);
            return (code, expiresAt);
        }
    }

    /// <summary>校验并消费 OTP：正确一次性消费；错误递减 attemptsLeft（耗尽即作废）；过期/不存在返回 false。</summary>
    public bool TryConsume(Guid userId, string code)
    {
        lock (_gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            SweepExpired(now);
            if (!_codes.TryGetValue(userId, out (string Code, DateTimeOffset ExpiresAt, int AttemptsLeft) entry))
            {
                return false;
            }

            if (entry.ExpiresAt <= now)
            {
                _codes.Remove(userId);
                return false;
            }

            byte[] expected = Encoding.UTF8.GetBytes(entry.Code);
            byte[] actual = Encoding.UTF8.GetBytes(code);
            if (expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual))
            {
                _codes.Remove(userId);
                return true;
            }

            if (entry.AttemptsLeft <= 1)
            {
                _codes.Remove(userId);
            }
            else
            {
                _codes[userId] = (entry.Code, entry.ExpiresAt, entry.AttemptsLeft - 1);
            }

            return false;
        }
    }

    /// <summary>顺带清理全部过期条目（每次 Generate/TryConsume 锁内执行）。</summary>
    private void SweepExpired(DateTimeOffset now)
    {
        List<Guid> expired = [.. _codes.Where(kv => kv.Value.ExpiresAt <= now).Select(kv => kv.Key)];
        foreach (Guid userId in expired)
        {
            _codes.Remove(userId);
        }
    }
}
