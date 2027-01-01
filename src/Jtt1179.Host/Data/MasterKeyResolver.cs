using Microsoft.Extensions.Logging;

namespace Jtt1179.Host.Data;

/// <summary>
/// 主密钥来源解析（WP5.8，WP6.1 的配置部分）。优先级：
/// 环境变量 JTT1179_MASTER_KEY（base64）&gt; Keys:MasterKeyFile（文件内容 base64，
/// 组/其他可写时打警告日志）&gt; Keys:MasterKey（appsettings）。
/// 全部为空返回空串，由启动校验抛 InvalidOperationException（现状保留）。
/// </summary>
public static class MasterKeyResolver
{
    public const string EnvironmentVariableName = "JTT1179_MASTER_KEY";

    public static string Resolve(IConfiguration configuration, KeysOptions keys, ILogger? logger = null)
    {
        string? fromEnvironment = Environment.GetEnvironmentVariable(EnvironmentVariableName);
        if (!string.IsNullOrWhiteSpace(fromEnvironment))
        {
            return fromEnvironment;
        }

        if (!string.IsNullOrWhiteSpace(keys.MasterKeyFile))
        {
            if (!File.Exists(keys.MasterKeyFile))
            {
                throw new InvalidOperationException($"Keys:MasterKeyFile 指定的文件不存在：{keys.MasterKeyFile}");
            }

            WarnIfGroupOrOtherWritable(keys.MasterKeyFile, logger);
            string content = File.ReadAllText(keys.MasterKeyFile).Trim();
            if (content.Length > 0)
            {
                return content;
            }
        }

        return keys.MasterKey;
    }

    /// <summary>Unix 权限含组/其他写位时告警（只记路径，不记内容）。</summary>
    private static void WarnIfGroupOrOtherWritable(string path, ILogger? logger)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            UnixFileMode mode = File.GetUnixFileMode(path);
            if (mode.HasFlag(UnixFileMode.GroupWrite) || mode.HasFlag(UnixFileMode.OtherWrite))
            {
                logger?.LogWarning("主密钥文件 {MasterKeyFile} 权限包含组/其他写位，建议收紧为 0600", path);
            }
        }
        catch (IOException)
        {
            // 权限查询失败不阻塞启动
        }
    }
}
