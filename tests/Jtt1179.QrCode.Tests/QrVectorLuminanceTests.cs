using System.Text.Json;
using Jtt1179.QrCode;
using Xunit;

namespace Jtt1179.QrCode.Tests;

/// <summary>M2 黄金向量 → RenderLuminance → TryDecodeLuminance 字节相等（WP2.5）。</summary>
public class QrVectorLuminanceTests
{
    internal static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Jtt1179.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("未找到仓库根（Jtt1179.sln）");
    }

    internal static byte[] VectorQrBytes(string name)
    {
        var path = Path.Combine(RepoRoot(), "vectors", name);
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var hex = doc.RootElement.GetProperty("expected").GetProperty("qr_bytes_hex").GetString()
            ?? throw new FormatException($"向量 {name} 缺少 expected.qr_bytes_hex");
        return Convert.FromHexString(hex);
    }

    [Theory]
    [InlineData("m2-qr-min.json")]
    [InlineData("m2-qr-mid.json")]
    [InlineData("m2-qr-max.json")]
    public void RenderLuminance_DecodeRoundtrip_MatchesVectorBytes(string vectorName)
    {
        var payload = VectorQrBytes(vectorName);
        var gray = BinaryQrCode.RenderLuminance(payload);
        int size = (int)Math.Sqrt(gray.Length);
        Assert.True(BinaryQrCode.TryDecodeLuminance(gray, size, size, out var decoded), $"向量 {vectorName} 灰度解码失败");
        Assert.Equal(payload, decoded);
    }
}
