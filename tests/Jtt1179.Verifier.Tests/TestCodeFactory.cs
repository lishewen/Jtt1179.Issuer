using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Verifier;

namespace Jtt1179.Verifier.Tests;

/// <summary>
/// WP3.2 测试辅助：按 m2/m1 向量组装验码器输入——
/// 中心公钥 = Sm2.FromPrivateKey(m1-cert-issue.json 的 center_private_key_hex).PublicKeyCompressed33，
/// 注册到证书的 CenterCaPublicKeyIndex；白名单 = m2-qr-min 的（issuer_code_hex, platform_no_hex）；
/// 时钟默认固定 2025-01-01T00:00:30Z（向量 created 1735689600 + 30s，有效期 60s）。
/// </summary>
internal static class TestCodeFactory
{
    /// <summary>m2 向量生成时间：2025-01-01T00:00:00Z。</summary>
    internal const long CreatedAtUtc = 1735689600;

    /// <summary>默认固定时钟：created + 30s（有效期 60s，尚余 30s）。</summary>
    internal const long DefaultNowUnix = CreatedAtUtc + 30;

    internal static string VectorPath(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Jtt1179.sln")))
        {
            dir = dir.Parent;
        }

        string root = dir?.FullName ?? throw new InvalidOperationException("未找到仓库根（Jtt1179.sln）");
        return Path.Combine(root, "vectors", name);
    }

    /// <summary>读取向量码值（expected.qr_bytes_hex）。</summary>
    internal static byte[] VectorQrBytes(string name)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(VectorPath(name)));
        return Convert.FromHexString(
            doc.RootElement.GetProperty("expected").GetProperty("qr_bytes_hex").GetString()!);
    }

    /// <summary>中心公钥（33B 压缩）：由 m1-cert-issue.json 的 center_private_key_hex 推导。</summary>
    internal static byte[] CenterCaPublicKey33()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(VectorPath("m1-cert-issue.json")));
        string centerPrivateKeyHex = doc.RootElement.GetProperty("inputs")
            .GetProperty("center_private_key_hex").GetString()!;
        return Sm2.FromPrivateKey(Convert.FromHexString(centerPrivateKeyHex)).PublicKeyCompressed33;
    }

    /// <summary>中心 CA 公钥索引：m1-cert-issue.json 证书第 3 字段（CenterCaPublicKeyIndex）的记录值。</summary>
    internal static byte CenterCaPublicKeyIndex()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(VectorPath("m1-cert-issue.json")));
        byte[] index = Convert.FromHexString(doc.RootElement.GetProperty("expected")
            .GetProperty("center_ca_public_key_index_hex").GetString()!);
        return index[0];
    }

    /// <summary>白名单条目：m2-qr-min 的（发卡机构代码, 发码平台编号），即码内第 6/7 字段（Q4）。</summary>
    internal static (byte[] IssuerCode4, byte[] PlatformNo4) WhitelistPair()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(VectorPath("m2-qr-min.json")));
        JsonElement inputs = doc.RootElement.GetProperty("inputs");
        return (
            Convert.FromHexString(inputs.GetProperty("issuer_code_hex").GetString()!),
            Convert.FromHexString(inputs.GetProperty("platform_no_hex").GetString()!));
    }

    /// <summary>固定时钟工厂。</summary>
    internal static FakeTimeProvider ClockAt(long unixSeconds)
        => new(DateTimeOffset.FromUnixTimeSeconds(unixSeconds));

    /// <summary>
    /// 组装验码器：注册中心公钥 + 白名单；replay 缺省用 SingleUseReplayStore 测试桩。
    /// registerCa=false / fillWhitelist=false 用于“不注册中心索引 / 白名单为空”负例。
    /// </summary>
    internal static QrCodeVerifier MakeVerifier(FakeTimeProvider clock, IReplayStore? replay = null,
        TimeSpan? clockSkew = null, bool registerCa = true, bool fillWhitelist = true)
    {
        var registry = new CertificateAuthorityRegistry();
        if (registerCa)
        {
            registry.Add(CenterCaPublicKeyIndex(), CenterCaPublicKey33());
        }

        var institutions = new InMemoryInteroperableInstitutions();
        if (fillWhitelist)
        {
            (byte[] issuerCode4, byte[] platformNo4) = WhitelistPair();
            institutions.Add(issuerCode4, platformNo4);
        }

        return new QrCodeVerifier(registry, institutions, replay ?? new SingleUseReplayStore(),
            clock, clockSkew ?? TimeSpan.Zero);
    }
}
