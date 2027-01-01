using Org.BouncyCastle.Crypto.Digests;

namespace Jtt1179.Crypto;

/// <summary>SM3 密码杂凑算法（GB/T 32905），封装 BouncyCastle SM3Digest。</summary>
public static class Sm3
{
    /// <summary>计算 SM3 摘要，返回 32B。</summary>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        var digest = new SM3Digest();
        digest.BlockUpdate(data.ToArray(), 0, data.Length);
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }
}
