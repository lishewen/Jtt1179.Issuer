using System.Security.Cryptography;

namespace Jtt1179.Host;

/// <summary>
/// 口令哈希（WP5.1）：格式 "pbkdf2-sha256$100000$saltB64$hashB64"，
/// PBKDF2-SHA256 10 万次、16B 随机盐、32B 输出；验证用 CryptographicOperations.FixedTimeEquals 防时序侧信道。
/// </summary>
public static class PasswordHasher
{
    private const string Prefix = "pbkdf2-sha256";
    private const int Iterations = 100000;
    private const int SaltLength = 16;
    private const int HashLength = 32;

    /// <summary>
    /// 固定哑哈希（M6c WP6.9a M-1 时序抹平）：手机号不存在时对它执行一次等价 PBKDF2 再返回 401，
    /// 使响应耗时与"存在用户+错口令"一致，阻断耗时侧信道枚举；值不含任何真实口令，固定 16B 盐 + 32B 串。
    /// </summary>
    public const string DummyHash =
        "pbkdf2-sha256$100000$SnR0MTE3OWR1bW15c2FsdA==$Sh0qPQixNRMOo75ubx7doOrURO6uTSQQJ4dPXhOqLyQ=";

    /// <summary>生成口令哈希串。</summary>
    public static string Hash(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashLength);
        return Prefix + "$" + Iterations + "$" + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(hash);
    }

    /// <summary>验证口令；格式非法一律返回 false。</summary>
    public static bool Verify(string hash, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(hash);

        string[] parts = hash.Split('$');
        if (parts.Length != 4 || parts[0] != Prefix || !int.TryParse(parts[1], out int iterations) || iterations <= 0)
        {
            return false;
        }

        byte[] salt;
        byte[] expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        if (expected.Length != HashLength)
        {
            return false;
        }

        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
