using System.Text.Json;

namespace Jtt1179.Issuer.Tests;

/// <summary>向量文件加载与仓库根定位辅助（与 Jtt1179.Crypto.Tests 的同名辅助保持一致）。</summary>
internal static class VectorJson
{
    /// <summary>生成模式环境变量：置 1 时向量生成用例才会运行。</summary>
    internal const string GenerateVectorsEnv = "JTT1179_GENERATE_VECTORS";

    internal static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Jtt1179.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("未找到仓库根（Jtt1179.sln）");
    }

    internal static string VectorPath(string name) => Path.Combine(RepoRoot(), "vectors", name);

    internal static JsonDocument Load(string name) => JsonDocument.Parse(File.ReadAllText(VectorPath(name)));

    internal static byte[] HexOf(JsonElement element, string property)
        => Convert.FromHexString(element.GetProperty(property).GetString()
            ?? throw new FormatException($"向量字段 {property} 缺失"));
}
