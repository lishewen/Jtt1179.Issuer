using System.Text.Json;
using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Verifier.Tests;

/// <summary>
/// WP3.2 验收：vectors/m3-verify-matrix.json 逐条断言（正例 3 + skew 1 + 负例矩阵），
/// 另加三个桩级负例——不注册中心索引 / 白名单为空 / 同码重放。
/// </summary>
public class QrCodeVerifierTests
{
    private const string PaymentAccountNo = "1234567890123456";

    private sealed record MatrixCase(
        string Name,
        string Base,
        byte[]? FixedBytes,
        (int Offset, byte Xor)[]? Patch,
        long ClockUnix,
        long SkewSeconds,
        VerifyResult ExpectedResult,
        string ExpectedDetail);

    private static List<MatrixCase> LoadMatrix()
    {
        using JsonDocument doc = JsonDocument.Parse(
            File.ReadAllText(TestCodeFactory.VectorPath("m3-verify-matrix.json")));
        var cases = new List<MatrixCase>();
        foreach (var element in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            byte[]? fixedBytes = element.TryGetProperty("bytes_hex", out var bytesHex)
                ? Convert.FromHexString(bytesHex.GetString()!)
                : null;
            (int Offset, byte Xor)[]? patch = element.TryGetProperty("patch", out var patchArray)
                ? [.. patchArray.EnumerateArray().Select(p => (
                    p.GetProperty("offset").GetInt32(),
                    Convert.FromHexString(p.GetProperty("xor_hex").GetString()!)[0]))]
                : null;
            cases.Add(new MatrixCase(
                element.GetProperty("name").GetString()!,
                element.GetProperty("base").GetString()!,
                fixedBytes,
                patch,
                element.TryGetProperty("clock", out var clockEl) ? clockEl.GetInt64() : TestCodeFactory.DefaultNowUnix,
                element.TryGetProperty("skew_seconds", out var skew) ? skew.GetInt64() : 0,
                Enum.Parse<VerifyResult>(element.GetProperty("expected_result").GetString()!),
                element.GetProperty("expected_detail").GetString()!));
        }

        return cases;
    }

    /// <summary>矩阵逐条断言：结果码、detail、Ok 时 Data 非空且支付账户号一致、失败时 Data 为 null。</summary>
    [Fact]
    public async Task Matrix_AllCases_MatchExpected()
    {
        List<MatrixCase> cases = LoadMatrix();
        Assert.True(cases.Count >= 14, $"矩阵用例数 {cases.Count} 少于预期 14");
        foreach (MatrixCase entry in cases)
        {
            byte[] qrBytes = entry.Base == "random"
                ? entry.FixedBytes ?? throw new InvalidOperationException("random 用例缺少 bytes_hex")
                : TestCodeFactory.VectorQrBytes(entry.Base + ".json");
            foreach ((int offset, byte xor) in entry.Patch ?? [])
            {
                qrBytes[offset] ^= xor;
            }

            FakeTimeProvider clock = TestCodeFactory.ClockAt(entry.ClockUnix);
            QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(
                clock, new SingleUseReplayStore(), TimeSpan.FromSeconds(entry.SkewSeconds));
            VerificationReport report = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);

            Assert.True(report.Result == entry.ExpectedResult,
                $"{entry.Name}: 期望 {entry.ExpectedResult}，实际 {report.Result}（detail={report.Detail}）");
            Assert.True(report.Detail == entry.ExpectedDetail,
                $"{entry.Name}: 期望 detail '{entry.ExpectedDetail}'，实际 '{report.Detail}'");
            if (entry.ExpectedResult == VerifyResult.Ok)
            {
                Assert.True(report.Data is not null, $"{entry.Name}: Ok 但 Data 为空");
                Assert.Equal(PaymentAccountNo, report.Data!.PaymentAccountNo);
            }
            else
            {
                Assert.True((int)report.Result >= 1, $"{entry.Name}: 负例结果码必须 ≥ 1");
                Assert.True(report.Data is null, $"{entry.Name}: 失败分支 Data 必须为 null");
            }
        }
    }

    /// <summary>负例：中心公钥索引未注册（空注册表）→ CertificateInvalid / ca-index-missing。</summary>
    [Fact]
    public async Task CertificateInvalid_WhenCaIndexNotRegistered()
    {
        byte[] qrBytes = TestCodeFactory.VectorQrBytes("m2-qr-min.json");
        FakeTimeProvider clock = TestCodeFactory.ClockAt(TestCodeFactory.DefaultNowUnix);
        QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(clock, registerCa: false);

        VerificationReport report = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);

        Assert.Equal(VerifyResult.CertificateInvalid, report.Result);
        Assert.Equal("ca-index-missing", report.Detail);
        Assert.Null(report.Data);
    }

    /// <summary>负例：白名单为空 → InstitutionNotListed（白名单比对无法用码值补丁表达：第 6/7 字段被发卡机构签名覆盖）。</summary>
    [Fact]
    public async Task InstitutionNotListed_WhenWhitelistEmpty()
    {
        byte[] qrBytes = TestCodeFactory.VectorQrBytes("m2-qr-min.json");
        FakeTimeProvider clock = TestCodeFactory.ClockAt(TestCodeFactory.DefaultNowUnix);
        QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(clock, fillWhitelist: false);

        VerificationReport report = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);

        Assert.Equal(VerifyResult.InstitutionNotListed, report.Result);
        Assert.Equal("institution-not-listed", report.Detail);
        Assert.Null(report.Data);
    }

    /// <summary>负例：同一码两次 VerifyAsync，第一次 Ok、第二次 Replay。</summary>
    [Fact]
    public async Task Replay_SecondVerifyOfSameCode_ReturnsReplay()
    {
        byte[] qrBytes = TestCodeFactory.VectorQrBytes("m2-qr-min.json");
        FakeTimeProvider clock = TestCodeFactory.ClockAt(TestCodeFactory.DefaultNowUnix);
        QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(clock, new SingleUseReplayStore());

        VerificationReport first = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);
        VerificationReport second = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);

        Assert.Equal(VerifyResult.Ok, first.Result);
        Assert.Equal(VerifyResult.Replay, second.Result);
        Assert.Equal("replay", second.Detail);
        Assert.Null(second.Data);
    }
}
