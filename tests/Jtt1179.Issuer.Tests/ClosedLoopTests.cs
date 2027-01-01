using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>
/// WP4.4 发码→验码闭环（Issuer.Tests 引用 Jtt1179.Verifier）：随机 1000 组全 Ok；
/// 第 1～16 字段逐字段单字节篡改均不 Ok 并记录结果码；脱机闭环与载体篡改负例；
/// m4-roundtrip 固定输入回归（非签名区间逐字节相等）。
/// </summary>
public class ClosedLoopTests
{
    /// <summary>随机闭环迭代数（种子固定，结果可复现；每次仍生成全新密钥/时间/自定义域）。</summary>
    private const int RandomIterations = 1000;

    [Fact]
    public async Task IssueOnline_Verify_1000RandomGroups_AllOk()
    {
        var rnd = new Random(20270101);
        for (int i = 0; i < RandomIterations; i++)
        {
            (IssuerProfile profile, QrCodeIssuer issuer, IssueRequest request, IssueOptions options,
                byte[] userPrivateKey, long createdAt, byte[] centerPublicKey33) = ClosedLoop.MakeRandomCase(rnd);
            IssuedQrCode issued = issuer.IssueOnline(request, userPrivateKey, options);

            Assert.InRange(issued.Bytes.Length, QrCodeCodec.MinLength, QrCodeCodec.MaxLength);

            (QrCodeVerifier verifier, FakeTimeProvider clock) = ClosedLoop.MakeVerifier(profile, centerPublicKey33);
            clock.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(createdAt + 30));
            VerificationReport report = await verifier.VerifyAsync(issued.Bytes, TestContext.Current.CancellationToken);
            Assert.True(report.Result == VerifyResult.Ok, $"第 {i} 组结果 {report.Result}（{report.Detail}）");
            Assert.Equal(TestIssuer.PaymentAccountNo, report.Data!.PaymentAccountNo);
        }
    }

    /// <summary>
    /// 第 1～16 字段首字节 ^0x01 篡改（m2-qr-mid 输入，自定义域 5B 使第 14 字段存在）。
    /// 结果码为实测确定值；简报预期差异记 REVIEW M4：
    /// 第 1 字段 0x80^0x01=0x81 仍在版本区间 → UserSignatureInvalid；
    /// 第 13 字段为长度字节（5→4 与总长不符）→ Malformed；
    /// 第 15 字段首字节为 0x15 格式字节 → Malformed（另以 r 首字节 204 表达 IssuerSignatureInvalid）；
    /// 附加证书内偏移 7（码内偏移 10，被 CA 签名覆盖）→ CertificateInvalid。
    /// </summary>
    [Theory]
    [InlineData(1, 0, VerifyResult.UserSignatureInvalid)]      // 版本 0x80→0x81 仍合法，用户签名失效
    [InlineData(2, 1, VerifyResult.Malformed)]                // 数据长度 331→330 ≠ 总长-3
    [InlineData(3, 3, VerifyResult.IssuerSignatureInvalid)]    // 证书记录头 0x24→0x25（Parse 不校验，机构签名覆盖）
    [InlineData(3, 10, VerifyResult.CertificateInvalid)]       // 证书内偏移 7：发卡机构标识，CA 签名覆盖
    [InlineData(4, 120, VerifyResult.IssuerSignatureInvalid)]  // 支付账户号
    [InlineData(5, 136, VerifyResult.IssuerSignatureInvalid)]  // 用户账户号
    [InlineData(6, 146, VerifyResult.IssuerSignatureInvalid)]  // 发卡机构代码
    [InlineData(7, 150, VerifyResult.IssuerSignatureInvalid)]  // 发码平台编号
    [InlineData(8, 154, VerifyResult.IssuerSignatureInvalid)]  // 用户账户类型 0x01→0x00（非保留值）
    [InlineData(9, 155, VerifyResult.IssuerSignatureInvalid)]  // 单次消费上限 0x00→0x01（仍在 3B 范围）
    [InlineData(10, 158, VerifyResult.IssuerSignatureInvalid)] // 用户公钥 0x03→0x02（前缀仍合法）
    [InlineData(11, 191, VerifyResult.IssuerSignatureInvalid)] // 授权过期时间
    [InlineData(12, 195, VerifyResult.IssuerSignatureInvalid)] // 有效时间 60→61
    [InlineData(13, 197, VerifyResult.Malformed)]             // 自定义域长度 5→4 与总长不符
    [InlineData(14, 198, VerifyResult.IssuerSignatureInvalid)] // 自定义域首字节
    [InlineData(15, 203, VerifyResult.Malformed)]             // 机构签名格式字节 0x15→0x14
    [InlineData(15, 204, VerifyResult.IssuerSignatureInvalid)] // 机构签名 r 首字节（格式字节之后）
    [InlineData(16, 268, VerifyResult.UserSignatureInvalid)]   // 生成时间（仅用户签名覆盖）
    public async Task Verify_AfterSingleByteTamper_FailsWithRecordedResult(int fieldNo, int offset, VerifyResult expected)
    {
        IssuedQrCode issued = TestIssuer.IssueOnlineFromVector("m2-qr-mid.json");
        var tampered = (byte[])issued.Bytes.Clone();
        tampered[offset] ^= 0x01;

        (QrCodeVerifier verifier, FakeTimeProvider clock) = ClosedLoop.MakeVerifier(TestIssuer.ProfileFromVector("m2-qr-mid.json"));
        clock.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(TestIssuer.CreatedAtUtc + 30));
        VerificationReport report = await verifier.VerifyAsync(tampered, TestContext.Current.CancellationToken);

        Assert.True(report.Result != VerifyResult.Ok, $"第 {fieldNo} 字段偏移 {offset} 篡改后仍 Ok");
        Assert.True(report.Result == expected, $"第 {fieldNo} 字段偏移 {offset}：期望 {expected}，实际 {report.Result}");
    }

    [Fact]
    public async Task OfflineLoop_Complete_Verify_Ok()
    {
        OfflinePayload payload = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");
        IssuedQrCode completed = OfflineCompleter.Complete(
            payload, TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc);

        (QrCodeVerifier verifier, FakeTimeProvider clock) = ClosedLoop.MakeVerifier(TestIssuer.ProfileFromVector("m2-qr-min.json"));
        VerificationReport report = await verifier.VerifyAsync(completed.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, report.Result);
    }

    [Fact]
    public async Task OfflineLoop_TamperedPayload_VerifyFailsWithIssuerSignatureInvalid()
    {
        OfflinePayload payload = TestIssuer.IssueOfflineFromVector("m2-qr-min.json");
        var tampered = new OfflinePayload(payload.Version, (byte[])payload.IssuerSignedBytes.Clone(), payload.IssuerSignature65);
        tampered.IssuerSignedBytes[120] ^= 0x01; // 第 4 字段支付账户号（码内绝对偏移 120 起）

        IssuedQrCode completed = OfflineCompleter.Complete(
            tampered, TestIssuer.UserPrivateKeyOf("m2-qr-min.json"), (uint)TestIssuer.CreatedAtUtc);

        (QrCodeVerifier verifier, FakeTimeProvider clock) = ClosedLoop.MakeVerifier(TestIssuer.ProfileFromVector("m2-qr-min.json"));
        VerificationReport report = await verifier.VerifyAsync(completed.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.IssuerSignatureInvalid, report.Result);
    }

    [Fact]
    public async Task RoundtripVector_MatchesNonSignatureBytes_AndVerifiesOk()
    {
        string path = VectorJson.VectorPath("m4-roundtrip.json");
        Assert.True(File.Exists(path), $"缺少 {path}；用 {VectorJson.GenerateVectorsEnv}=1 运行生成用例产出 vectors/m4-roundtrip.json");
        using var doc = VectorJson.Load("m4-roundtrip.json");
        var inputs = doc.RootElement.GetProperty("inputs");
        var expected = doc.RootElement.GetProperty("expected");

        var certificate = IssuerCertificate.Parse(VectorJson.HexOf(inputs, "certificate_hex"));
        var profile = new IssuerProfile(
            VectorJson.HexOf(inputs, "issuer_code_hex"),
            VectorJson.HexOf(inputs, "platform_no_hex"),
            certificate,
            VectorJson.HexOf(inputs, "issuer_private_key_hex"));
        var request = new IssueRequest(
            inputs.GetProperty("payment_account_no").GetString()!,
            VectorJson.HexOf(inputs, "user_account_no_hex"),
            (byte)inputs.GetProperty("user_account_type").GetInt32(),
            (uint)inputs.GetProperty("single_transaction_limit").GetInt64(),
            VectorJson.HexOf(inputs, "user_public_key_compressed_hex"),
            VectorJson.HexOf(inputs, "issuer_custom_data_hex"));
        long createdAt = inputs.GetProperty("created_at_utc").GetInt64();
        var options = new IssueOptions(
            DateTimeOffset.FromUnixTimeSeconds(createdAt),
            (ushort)inputs.GetProperty("valid_seconds").GetInt32(),
            (uint)inputs.GetProperty("authorization_expiry_utc").GetInt64());

        IssuedQrCode issued = new QrCodeIssuer(profile).IssueOnline(
            request, VectorJson.HexOf(inputs, "user_private_key_hex"), options);

        Assert.Equal(expected.GetProperty("length").GetInt32(), issued.Bytes.Length);
        byte[] qrBytes = Convert.FromHexString(expected.GetProperty("qr_bytes_hex").GetString()!);
        int n = issued.Bytes.Length - QrCodeCodec.MinLength;
        CodeBytes.AssertOutsideSignatures(qrBytes, issued.Bytes, customLength: n);

        (QrCodeVerifier verifier, _) = ClosedLoop.MakeVerifier(profile);
        VerificationReport report = await verifier.VerifyAsync(issued.Bytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, report.Result);
    }

    /// <summary>生成 vectors/m4-roundtrip.json（JTT1179_GENERATE_VECTORS=1 时运行；固定输入，签名随机仅记录）。</summary>
    [Fact]
    public async Task Generate_RoundtripVector()
    {
        if (Environment.GetEnvironmentVariable(VectorJson.GenerateVectorsEnv) != "1")
        {
            Assert.Skip($"跳过：设置 {VectorJson.GenerateVectorsEnv}=1 后运行生成 vectors/m4-roundtrip.json");
        }

        var inputs = TestIssuer.LoadVectorInputs("m2-qr-min.json");
        IssuedQrCode issued = new QrCodeIssuer(TestIssuer.ProfileFromVector("m2-qr-min.json")).IssueOnline(
            TestIssuer.RequestFromVector("m2-qr-min.json", userPublicKey: TestIssuer.UserPublicKeyOf("m2-qr-min.json")),
            TestIssuer.UserPrivateKeyOf("m2-qr-min.json"),
            TestIssuer.Options());

        var root = new
        {
            name = "m4-roundtrip",
            source = "M4 WP4.4 闭环第 1 组（固定密钥与时间，输入同 m2-qr-min；SM2 签名随机化，仅记录当次值）",
            created = "2027-01-01",
            inputs = new
            {
                issuer_private_key_hex = BytesHex(inputs.IssuerPrivateKey),
                center_private_key_hex = BytesHex(ClosedLoop.CenterPrivateKey()),
                certificate_hex = BytesHex(inputs.Certificate.ToBytes()),
                payment_account_no = inputs.PaymentAccountNo,
                user_account_no_hex = BytesHex(inputs.UserAccountNo),
                user_account_type = (int)inputs.UserAccountType,
                single_transaction_limit = (long)inputs.SingleTransactionLimit,
                user_public_key_compressed_hex = BytesHex(inputs.UserPublicKey),
                user_private_key_hex = BytesHex(inputs.UserPrivateKey),
                issuer_code_hex = BytesHex(inputs.IssuerCode),
                platform_no_hex = BytesHex(inputs.PlatformNo),
                issuer_custom_data_hex = BytesHex(inputs.CustomData),
                created_at_utc = TestIssuer.CreatedAtUtc,
                valid_seconds = (int)TestIssuer.ValidSeconds,
                authorization_expiry_utc = (long)TestIssuer.AuthorizationExpiryUtc,
            },
            expected = new
            {
                length = issued.Bytes.Length,
                qr_bytes_hex = BytesHex(issued.Bytes),
                issuer_signed_bytes_hex = BytesHex(issued.Data.IssuerSignedBytes().Span),
                issuer_signature_hex = BytesHex(issued.Data.IssuerSignature.Raw.Span),
                user_signature_hex = BytesHex(issued.Data.UserSignature.Raw.Span),
            },
        };

        string json = JsonSerializer.Serialize(root, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(VectorJson.VectorPath("m4-roundtrip.json"), json, TestContext.Current.CancellationToken);
    }

    private static string BytesHex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}
