using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;

namespace Jtt1179.Issuer.Tests;

/// <summary>WP4 测试辅助：按 m2 向量组装发码输入（机构档案/请求/选项），时间与 m2 向量一致。</summary>
internal static class TestIssuer
{
    /// <summary>m2 向量生成时间：2025-01-01T00:00:00Z。</summary>
    internal const long CreatedAtUtc = 1735689600;

    /// <summary>m2 向量授权过期时间：created + 3600。</summary>
    internal const uint AuthorizationExpiryUtc = 1735693200;

    /// <summary>二维码有效时间：60 秒。</summary>
    internal const ushort ValidSeconds = 60;

    internal const string PaymentAccountNo = "1234567890123456";

    /// <summary>在文档存活作用域内读取向量（JsonElement 不可跨越已释放的 JsonDocument）。</summary>
    private static T ReadVector<T>(string vectorName, Func<JsonElement, JsonElement, T> read)
    {
        using var doc = VectorJson.Load(vectorName);
        return read(doc.RootElement.GetProperty("inputs"), doc.RootElement.GetProperty("expected"));
    }

    internal static byte[] VectorBytes(string vectorName, string expectedProperty)
        => ReadVector(vectorName, (_, expected) => VectorJson.HexOf(expected, expectedProperty));

    internal static IssuerProfile ProfileFromVector(string vectorName)
        => ReadVector(vectorName, (inputs, _) =>
        {
            var certificate = IssuerCertificate.Parse(VectorJson.HexOf(inputs, "certificate_hex"));
            return new IssuerProfile(
                VectorJson.HexOf(inputs, "issuer_code_hex"),
                VectorJson.HexOf(inputs, "platform_no_hex"),
                certificate,
                VectorJson.HexOf(inputs, "issuer_private_key_hex"));
        });

    internal static IssueRequest RequestFromVector(
        string vectorName, byte[]? userPublicKey = null, byte[]? customData = null, byte accountType = UserAccountTypes.Ordinary)
        => ReadVector(vectorName, (inputs, _) => new IssueRequest(
            PaymentAccountNo,
            VectorJson.HexOf(inputs, "user_account_no_hex"),
            accountType,
            500,
            userPublicKey,
            customData));

    internal static IssueOptions Options() => new(
        DateTimeOffset.FromUnixTimeSeconds(CreatedAtUtc), ValidSeconds, AuthorizationExpiryUtc);

    internal static byte[] UserPrivateKeyOf(string vectorName)
        => ReadVector(vectorName, (inputs, _) => VectorJson.HexOf(inputs, "user_private_key_hex"));

    internal static byte[] UserPublicKeyOf(string vectorName)
        => ReadVector(vectorName, (inputs, _) => VectorJson.HexOf(inputs, "user_public_key_compressed_hex"));

    /// <summary>向量自定义域（min 为空、mid 5B、max 32B）。</summary>
    internal static byte[] CustomDataOf(string vectorName)
        => ReadVector(vectorName, (inputs, _) => VectorJson.HexOf(inputs, "issuer_custom_data_hex"));

    /// <summary>m2 向量输入整包（生成 m4-roundtrip 用）。</summary>
    internal sealed record VectorInputs(
        IssuerCertificate Certificate,
        string PaymentAccountNo,
        byte[] UserAccountNo,
        byte UserAccountType,
        uint SingleTransactionLimit,
        byte[] UserPublicKey,
        byte[] UserPrivateKey,
        byte[] IssuerPrivateKey,
        byte[] IssuerCode,
        byte[] PlatformNo,
        byte[] CustomData);

    internal static VectorInputs LoadVectorInputs(string vectorName)
        => ReadVector(vectorName, (inputs, _) => new VectorInputs(
            IssuerCertificate.Parse(VectorJson.HexOf(inputs, "certificate_hex")),
            inputs.GetProperty("payment_account_no").GetString()!,
            VectorJson.HexOf(inputs, "user_account_no_hex"),
            (byte)inputs.GetProperty("user_account_type").GetInt32(),
            (uint)inputs.GetProperty("single_transaction_limit").GetInt64(),
            VectorJson.HexOf(inputs, "user_public_key_compressed_hex"),
            VectorJson.HexOf(inputs, "user_private_key_hex"),
            VectorJson.HexOf(inputs, "issuer_private_key_hex"),
            VectorJson.HexOf(inputs, "issuer_code_hex"),
            VectorJson.HexOf(inputs, "platform_no_hex"),
            VectorJson.HexOf(inputs, "issuer_custom_data_hex")));

    internal static IssuedQrCode IssueOnlineFromVector(
        string vectorName, byte[]? customData = null, byte accountType = UserAccountTypes.Ordinary)
        => new QrCodeIssuer(ProfileFromVector(vectorName)).IssueOnline(
            RequestFromVector(vectorName, customData: customData ?? CustomDataOf(vectorName), accountType: accountType),
            UserPrivateKeyOf(vectorName),
            Options());

    /// <summary>脱机发码（公钥取自向量）。</summary>
    internal static OfflinePayload IssueOfflineFromVector(string vectorName)
        => new QrCodeIssuer(ProfileFromVector(vectorName)).IssueOffline(
            RequestFromVector(vectorName, userPublicKey: UserPublicKeyOf(vectorName)), Options());
}
