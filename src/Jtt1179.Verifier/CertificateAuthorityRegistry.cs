namespace Jtt1179.Verifier;

/// <summary>
/// 中心 CA 公钥注册表（6.4/6.3.2 b)1)：受理端持有的中心公钥按索引登记，
/// 验码时按证书第 3 字段（中心 CA 公钥索引）取钥。同索引重复 Add 覆盖旧值。
/// </summary>
public sealed class CertificateAuthorityRegistry
{
    private readonly Dictionary<byte, byte[]> _keys = [];

    /// <summary>登记/覆盖指定索引的中心公钥（33B 压缩或 65B 非压缩，内部保存副本）。</summary>
    public void Add(byte centerCaPublicKeyIndex, ReadOnlySpan<byte> centerPublicKey)
        => _keys[centerCaPublicKeyIndex] = centerPublicKey.ToArray();

    /// <summary>按索引取中心公钥副本；未注册返回 false 且公钥为空数组。</summary>
    public bool TryGet(byte centerCaPublicKeyIndex, out byte[] centerPublicKey)
    {
        if (_keys.TryGetValue(centerCaPublicKeyIndex, out byte[]? key))
        {
            centerPublicKey = [.. key];
            return true;
        }

        centerPublicKey = [];
        return false;
    }
}
