using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Verifier.Tests;

/// <summary>WP3.1 验收：Contains 命中与未命中（发卡机构代码 + 发码平台编号精确匹配）。</summary>
public class InMemoryInteroperableInstitutionsTests
{
    private static readonly byte[] IssuerCode = [0x11, 0x01, 0x08, 0x00];
    private static readonly byte[] PlatformNo = [0x21, 0x22, 0x23, 0x24];

    [Fact]
    public void Contains_HitAndMiss()
    {
        var institutions = new InMemoryInteroperableInstitutions();
        institutions.Add(IssuerCode, PlatformNo);

        // 命中：(发卡机构代码, 发码平台编号) 全同
        Assert.True(institutions.Contains(IssuerCode, PlatformNo));

        // 未命中：平台编号不同 / 发卡机构代码不同 / 从未加入
        Assert.False(institutions.Contains(IssuerCode, [0x21, 0x22, 0x23, 0x25]));
        Assert.False(institutions.Contains([0x11, 0x01, 0x08, 0x01], PlatformNo));
        Assert.False(new InMemoryInteroperableInstitutions().Contains(IssuerCode, PlatformNo));
    }
}
