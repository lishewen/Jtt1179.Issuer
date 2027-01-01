using System.Text;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

/// <summary>GB/T 32905 标准向量。</summary>
public class Sm3Tests
{
    private static string ToHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    [Fact]
    public void Hash_Abc_StandardVector()
    {
        Assert.Equal(
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
            ToHex(Sm3.Hash(Encoding.ASCII.GetBytes("abc"))));
    }

    /// <summary>
    /// 简报期望值与 GB/T 32905—2016 示例二不符：BouncyCastle 与 gmssl（Python）两个独立实现
    /// 均输出 debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732。
    /// 按简报"不要改期望值"保留原期望并 Skip，见 docs/OPEN-QUESTIONS.md Q14。
    /// </summary>
    [Fact(Skip = "Q14：简报期望值 dece3684… 与 GB/T 32905 示例二 debe9ff9… 不符，待确认（不改期望值，见 docs/OPEN-QUESTIONS.md）")]
    public void Hash_AbcdRepeated16Times_BriefVector_PendingConfirmation()
    {
        var data = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("abcd", 16)));
        Assert.Equal(64, data.Length);
        Assert.Equal(
            "dece3684a7e546b2a4aef6c2adb8f0e6eaf01a4a27b5eda0db9a3c39e372b1b",
            ToHex(Sm3.Hash(data)));
    }

    /// <summary>GB/T 32905—2016 示例二（标准值，独立实现交叉一致），替代上者待确认后择一保留。</summary>
    [Fact]
    public void Hash_AbcdRepeated16Times_StandardVector()
    {
        var data = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("abcd", 16)));
        Assert.Equal(64, data.Length);
        Assert.Equal(
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
            ToHex(Sm3.Hash(data)));
    }

    [Fact]
    public void Hash_Empty_StandardVector()
    {
        Assert.Equal(
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
            ToHex(Sm3.Hash([])));
    }

    [Fact]
    public void Hash_Returns32Bytes()
    {
        Assert.Equal(32, Sm3.Hash("x"u8.ToArray()).Length);
    }
}
