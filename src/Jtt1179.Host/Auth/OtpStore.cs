using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Jtt1179.Host.Auth;

/// <summary>
/// 动态码存储（WP5.2 / 9.6 b)）：6 位 OTP = HMAC-SHA256(SigningKey, userId|jti|counter) 十进制后 6 位；
/// 内存单例 Dictionary(userId → (code, expiresAt))，5 分钟有效，验证通过即消费。
/// </summary>
public sealed class OtpStore(TimeProvider clock)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly object _gate = new();
    private readonly Dictionary<Guid, (string Code, DateTimeOffset ExpiresAt)> _codes = [];
    private readonly Dictionary<Guid, long> _counters = [];

    /// <summary>为（用户, 会话）生成新 OTP；同用户覆盖旧码，计数器自增。</summary>
    public (string Code, DateTimeOffset ExpiresAt) Generate(Guid userId, Guid jti, byte[] hmacKey)
    {
        lock (_gate)
        {
            long counter = _counters.TryGetValue(userId, out long value) ? value + 1 : 1;
            _counters[userId] = counter;

            byte[] message = Encoding.UTF8.GetBytes(userId + "|" + jti + "|" + counter.ToString("D", System.Globalization.CultureInfo.InvariantCulture));
            byte[] mac = HMACSHA256.HashData(hmacKey, message);

            // 摘要按大端无符号十进制展开，取末 6 位（前置 0 字节避免 BigInteger 符号位歧义）
            byte[] unsignedLittleEndian = [.. mac.Reverse(), (byte)0];
            string decimalDigits = new BigInteger(unsignedLittleEndian).ToString("D", System.Globalization.CultureInfo.InvariantCulture);
            string code = decimalDigits[^6..];

            DateTimeOffset expiresAt = clock.GetUtcNow() + Lifetime;
            _codes[userId] = (code, expiresAt);
            return (code, expiresAt);
        }
    }

    /// <summary>校验并消费 OTP；不存在/已过期/不匹配返回 false（过期项顺带清理）。</summary>
    public bool TryConsume(Guid userId, string code)
    {
        lock (_gate)
        {
            if (_codes.TryGetValue(userId, out (string Code, DateTimeOffset ExpiresAt) entry) && entry.ExpiresAt > clock.GetUtcNow())
            {
                byte[] expected = Encoding.UTF8.GetBytes(entry.Code);
                byte[] actual = Encoding.UTF8.GetBytes(code);
                if (expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual))
                {
                    _codes.Remove(userId);
                    return true;
                }

                return false;
            }

            _codes.Remove(userId);
            return false;
        }
    }
}
