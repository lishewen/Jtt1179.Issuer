namespace Jtt1179.Verifier;

/// <summary>
/// 内存版互联互通机构白名单：HashSet&lt;string&gt;，
/// 键 = ToHexString(发卡机构代码) + ":" + ToHexString(发码平台编号)（大写 hex，精确匹配）。
/// </summary>
public sealed class InMemoryInteroperableInstitutions : IInteroperableInstitutionSet
{
    private readonly HashSet<string> _institutions = new(StringComparer.Ordinal);

    /// <summary>加入一个（发卡机构代码, 发码平台编号）白名单条目；重复加入为幂等。</summary>
    public void Add(byte[] issuerCode4, byte[] platformNo4)
        => _institutions.Add(Key(issuerCode4, platformNo4));

    /// <inheritdoc />
    public bool Contains(ReadOnlySpan<byte> issuerCode4, ReadOnlySpan<byte> platformNo4)
        => _institutions.Contains(Key(issuerCode4, platformNo4));

    private static string Key(ReadOnlySpan<byte> issuerCode4, ReadOnlySpan<byte> platformNo4)
        => Convert.ToHexString(issuerCode4) + ":" + Convert.ToHexString(platformNo4);
}
