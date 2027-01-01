using System.Text.Json;

namespace Jtt1179.Crypto.Tests;

/// <summary>向量文件加载与仓库根定位辅助（测试项目共用）。</summary>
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

    internal static JsonDocument Load(string name)
    {
        var path = VectorPath(name);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"缺少向量文件 {path}；用环境变量 {GenerateVectorsEnv}=1 运行测试生成，再按 docs/REVIEW.md 补充 python 签名字段");
        }

        return JsonDocument.Parse(File.ReadAllText(path));
    }

    internal static byte[] GetHex(JsonElement element, string property)
        => Convert.FromHexString(GetString(element, property));

    internal static string GetString(JsonElement element, string property)
        => element.GetProperty(property).GetString() ?? throw new FormatException($"向量字段 {property} 缺失");
}
