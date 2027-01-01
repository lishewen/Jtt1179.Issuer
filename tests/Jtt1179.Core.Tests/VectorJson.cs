using System.Text.Json;

namespace Jtt1179.Core.Tests;

/// <summary>向量文件加载与仓库根定位辅助（与 Crypto.Tests 的 VectorJson 同构，测试项目间不互相引用）。</summary>
internal static class VectorJson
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

    internal static string VectorPath(string name) => Path.Combine(RepoRoot(), "vectors", name);

    internal static JsonDocument Load(string name)
    {
        var path = VectorPath(name);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"缺少向量文件 {path}");
        }

        return JsonDocument.Parse(File.ReadAllText(path));
    }

    internal static string GetString(JsonElement element, string property)
        => element.GetProperty(property).GetString() ?? throw new FormatException($"向量字段 {property} 缺失");

    internal static byte[] GetHex(JsonElement element, string property)
        => Convert.FromHexString(GetString(element, property));
}
