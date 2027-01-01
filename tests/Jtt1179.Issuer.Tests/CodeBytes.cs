using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>码值字节比对辅助：跳过两段 65B 签名区间（表 2 第 15/17 字段，SM2 签名随机化不可逐字节重放）。</summary>
internal static class CodeBytes
{
    /// <summary>签名区间偏移：发卡机构签名 [198+N, 263+N)，用户签名 [267+N, 332+N)。</summary>
    internal static void AssertOutsideSignatures(byte[] expected, byte[] actual, int customLength, int skipFirst = 0)
    {
        int issuerSigStart = 198 + customLength;
        int createdAtStart = 263 + customLength;
        int createdAtEnd = 267 + customLength;
        AssertRangeEqual(expected, actual, skipFirst, issuerSigStart);
        AssertRangeEqual(expected, actual, createdAtStart, createdAtEnd);
    }

    /// <summary>比对 [skipFirst, excludeStart) 与 [excludeEnd, actual.Length)（exclude 区间整段跳过）。</summary>
    internal static void AssertExcludingRange(byte[] expected, byte[] actual, int skipFirst, int excludeStart, int excludeEnd)
    {
        AssertRangeEqual(expected, actual, skipFirst, excludeStart);
        AssertRangeEqual(expected, actual, excludeEnd, Math.Min(expected.Length, actual.Length));
    }

    private static void AssertRangeEqual(byte[] expected, byte[] actual, int start, int end)
    {
        for (int i = start; i < end; i++)
        {
            Assert.True(expected[i] == actual[i],
                $"偏移 {i} 不相等：期望 0x{expected[i]:X2}，实际 0x{actual[i]:X2}");
        }
    }
}
