using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Issuer;
using Jtt1179.Verifier;

namespace Jtt1179.Benchmarks;

/// <summary>基准公共装配：m2-qr-min 向量输入 → 发码器/验码器（仓库根运行，CWD/vectors）。</summary>
internal static class BenchFlow
{
    public static (QrCodeIssuer Issuer, IssueRequest Request, IssueOptions Options, byte[] UserPrivateKey32)
        BuildIssueInputs(string vectorPath)
    {
        JsonElement inputs = Section(vectorPath, "inputs");
        byte[] certificate = FromHex(inputs, "certificate_hex");
        byte[] issuerKey = FromHex(inputs, "issuer_private_key_hex");
        byte[] userKey = FromHex(inputs, "user_private_key_hex");
        byte[] userPub33 = FromHex(inputs, "user_public_key_compressed_hex");
        var profile = new IssuerProfile(
            FromHex(inputs, "issuer_code_hex"),
            FromHex(inputs, "platform_no_hex"),
            IssuerCertificate.Parse(certificate),
            issuerKey,
            Sm2UserId: null);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(inputs.GetProperty("created_at_utc").GetInt64());
        var request = new IssueRequest(
            inputs.GetProperty("payment_account_no").GetString()!,
            FromHex(inputs, "user_account_no_hex"),
            inputs.GetProperty("user_account_type").GetByte(),
            (uint)inputs.GetProperty("single_transaction_limit").GetInt32(),
            UserPublicKey33: userPub33,
            IssuerCustomData: null);
        var options = new IssueOptions(
            now,
            ValidSeconds: checked((ushort)inputs.GetProperty("valid_seconds").GetInt32()),
            AuthorizationExpiryUtc: checked((uint)inputs.GetProperty("authorization_expiry_utc").GetInt64()));
        return (new QrCodeIssuer(profile), request, options, userKey);
    }

    /// <summary>m2-qr-min 码值 + m4-roundtrip 中心密钥 → 验证器（Ok 路径，防重放全放行，固定时钟 = 建码 +5s）。</summary>
    public static async Task<(QrCodeVerifier Verifier, byte[] QrBytes)> BuildVerifierOkAsync(
        string qrVectorPath, string centerVectorPath)
    {
        JsonElement inputs = Section(qrVectorPath, "inputs");
        byte[] qrBytes = Convert.FromHexString(Section(qrVectorPath, "expected").GetProperty("qr_bytes_hex").GetString()!);
        IssuerCertificate certificate = IssuerCertificate.Parse(FromHex(inputs, "certificate_hex"));
        byte[] centerPub33 = Sm2.FromPrivateKey(FromHex(Section(centerVectorPath, "inputs"), "center_private_key_hex"))
            .PublicKeyCompressed33;

        var registry = new CertificateAuthorityRegistry();
        registry.Add(certificate.CenterCaPublicKeyIndex, centerPub33);
        var institutions = new InMemoryInteroperableInstitutions();
        institutions.Add(FromHex(inputs, "issuer_code_hex"), FromHex(inputs, "platform_no_hex"));

        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(inputs.GetProperty("created_at_utc").GetInt64())
            .AddSeconds(5);
        var verifier = new QrCodeVerifier(
            registry, institutions, new PassThroughReplayStore(), new FixedTimeProvider(now), TimeSpan.Zero);

        VerificationReport sanity = await verifier.VerifyAsync(qrBytes);
        if (sanity.Result != VerifyResult.Ok)
        {
            throw new InvalidOperationException(
                $"基准 GlobalSetup 验证失败：{sanity.Result} {sanity.Detail}（向量与中心密钥不匹配？）");
        }

        return (verifier, qrBytes);
    }

    private static JsonElement Section(string vectorPath, string name)
    {
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(vectorPath));
        return document.RootElement.GetProperty(name).Clone();
    }

    private static byte[] FromHex(JsonElement element, string name)
        => Convert.FromHexString(element.GetProperty(name).GetString()!);
}

/// <summary>固定时钟（BDN 环境无 xunit FakeTimeProvider）。</summary>
internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>防重放桩（M3 WP3.3 同语义）：总是放行，排除防重放开销。</summary>
internal sealed class PassThroughReplayStore : IReplayStore
{
    public ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct)
        => ValueTask.FromResult(true);
}
