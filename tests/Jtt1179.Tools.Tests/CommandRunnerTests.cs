using System.Text.Json;
using Jtt1179.Crypto;
using Jtt1179.Tools;
using Xunit;

namespace Jtt1179.Tools.Tests;

/// <summary>WP5.5 验收：CommandRunner 进程内跑全链与单项命令。</summary>
public sealed class CommandRunnerTests : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory("jtt1179-cli-tests").FullName;

    private static (int Code, string Stdout, string Stderr) Run(params string[] args)
    {
        using StringWriter stdout = new();
        using StringWriter stderr = new();
        int code = CommandRunner.Run(args, stdout, stderr);
        return (code, stdout.ToString(), stderr.ToString());
    }

    private static JsonElement ParseJson(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    [Fact]
    public void CaInit_CertIssue_QrIssue_QrVerify_Result_Is_Ok()
    {
        string caFile = Path.Combine(_tempDir, "ca.json");
        (int initCode, string initOut, string initErr) = Run("ca", "init", "--out", caFile);
        Assert.Equal(0, initCode);
        Assert.Contains("WARNING: development/test keys only", initErr);
        Assert.True(File.Exists(caFile));
        JsonElement ca = ParseJson(initOut);
        Assert.Equal(232, ca.GetProperty("requestHex").GetString()!.Length);
        Assert.Equal(234, ca.GetProperty("certificateHex").GetString()!.Length);
        Assert.Equal("01", ca.GetProperty("centerCaKeyIndex").GetString());

        (int issueCode, string issueOut, string _) = Run(
            "cert", "issue",
            "--center-key", ca.GetProperty("centerPrivateKeyHex").GetString()!,
            "--request", ca.GetProperty("requestHex").GetString()!);
        Assert.Equal(0, issueCode);
        JsonElement issued = ParseJson(issueOut);
        string certificateHex = issued.GetProperty("certificateHex").GetString()!;
        Assert.Equal(234, certificateHex.Length);
        Assert.Equal("01", issued.GetProperty("centerCaPublicKeyIndex").GetString());

        Sm2KeyPair userKeys = Sm2.GenerateKeyPair();
        const string account = "1234567890123456";
        (int qrCode, string qrOut, string _) = Run(
            "qr", "issue",
            "--cert", certificateHex,
            "--issuer-code", CommandRunner.DevIssuerCodeHex,
            "--platform", CommandRunner.DevPlatformNoHex,
            "--issuer-key", ca.GetProperty("issuerPrivateKeyHex").GetString()!,
            "--user-key", Convert.ToHexString(userKeys.PrivateKey32).ToLowerInvariant(),
            "--account", account);
        Assert.Equal(0, qrCode);
        JsonElement qr = ParseJson(qrOut);
        Assert.Equal(qr.GetProperty("qrHex").GetString()!.Length, Convert.FromBase64String(qr.GetProperty("qrBase64").GetString()!).Length * 2);

        (int verifyCode, string verifyOut, string _) = Run(
            "qr", "verify",
            "--qr", qr.GetProperty("qrHex").GetString()!,
            "--ca", $"01:{ca.GetProperty("centerPublicKeyHex").GetString()!}",
            "--whitelist", $"{CommandRunner.DevIssuerCodeHex}:{CommandRunner.DevPlatformNoHex}");
        Assert.Equal(0, verifyCode);
        JsonElement verify = ParseJson(verifyOut);
        Assert.Equal("Ok", verify.GetProperty("result").GetString());
        Assert.Equal("ok", verify.GetProperty("detail").GetString());
        Assert.Equal(account, verify.GetProperty("paymentAccountNo").GetString());
        Assert.Equal(CommandRunner.DevIssuerCodeHex.ToLowerInvariant(), verify.GetProperty("issuerCodeHex").GetString());
        Assert.Equal(CommandRunner.DevPlatformNoHex.ToLowerInvariant(), verify.GetProperty("platformNoHex").GetString());
    }

    [Fact]
    public void Parse_Prints_17_Fields()
    {
        string qrHex = IssueTestQr();
        (int code, string stdout, string _) = Run("parse", "--qr", qrHex);
        Assert.Equal(0, code);
        JsonElement body = ParseJson(stdout);
        Assert.Equal(332, body.GetProperty("qrLength").GetInt32());
        JsonElement[] fields = body.GetProperty("fields").EnumerateArray().ToArray();
        Assert.Equal(17, fields.Length);
        int[] numbers = fields.Select(f => f.GetProperty("no").GetInt32()).ToArray();
        Assert.Equal(Enumerable.Range(1, 17).ToArray(), numbers);
        Assert.Equal("版本号", fields[0].GetProperty("name").GetString());
        Assert.Equal("80", fields[0].GetProperty("hex").GetString());
    }

    [Fact]
    public void QrPng_Writes_Png_With_Signature_Header()
    {
        string qrHex = IssueTestQr();
        string pngPath = Path.Combine(_tempDir, "qr.png");
        (int code, string stdout, string _) = Run("qr", "png", "--qr", qrHex, "--out", pngPath);
        Assert.Equal(0, code);
        byte[] png = File.ReadAllBytes(pngPath);
        Assert.True(png.Length > 100);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, png[..4]);
        JsonElement body = ParseJson(stdout);
        Assert.Equal(png.Length, body.GetProperty("bytes").GetInt32());
        Assert.EndsWith("qr.png", body.GetProperty("path").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void NoArgs_Prints_Usage_To_Stderr_And_Exits_1()
    {
        (int code, string stdout, string stderr) = Run();
        Assert.Equal(1, code);
        Assert.Equal(string.Empty, stdout);
        Assert.Contains("用法：jtt1179", stderr);
    }

    [Fact]
    public void Bad_Hex_Input_Exits_1()
    {
        (int code, string stdout, string stderr) = Run(
            "qr", "verify", "--qr", "zz-not-hex",
            "--ca", $"01:{new string('2', 66)}",
            "--whitelist", $"{CommandRunner.DevIssuerCodeHex}:{CommandRunner.DevPlatformNoHex}");
        Assert.Equal(1, code);
        Assert.Equal(string.Empty, stdout);
        Assert.NotEqual(string.Empty, stderr.TrimEnd());
    }

    /// <summary>ca init → cert issue → qr issue 最短链，返回码值 hex（供 parse/png 用例复用）。</summary>
    private string IssueTestQr()
    {
        string caFile = Path.Combine(_tempDir, $"ca-{Guid.NewGuid():N}.json");
        (int initCode, string initOut, string _) = Run("ca", "init", "--out", caFile);
        Assert.Equal(0, initCode);
        JsonElement ca = ParseJson(initOut);
        (int issueCode, string issueOut, string _) = Run(
            "cert", "issue",
            "--center-key", ca.GetProperty("centerPrivateKeyHex").GetString()!,
            "--request", ca.GetProperty("requestHex").GetString()!);
        Assert.Equal(0, issueCode);
        JsonElement certificate = ParseJson(issueOut);
        Sm2KeyPair userKeys = Sm2.GenerateKeyPair();
        (int qrCode, string qrOut, string _) = Run(
            "qr", "issue",
            "--cert", certificate.GetProperty("certificateHex").GetString()!,
            "--issuer-code", CommandRunner.DevIssuerCodeHex,
            "--platform", CommandRunner.DevPlatformNoHex,
            "--issuer-key", ca.GetProperty("issuerPrivateKeyHex").GetString()!,
            "--user-key", Convert.ToHexString(userKeys.PrivateKey32).ToLowerInvariant(),
            "--account", "1234567890123456");
        Assert.Equal(0, qrCode);
        return ParseJson(qrOut).GetProperty("qrHex").GetString()!;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_tempDir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 临时目录清理失败不影响测试结论
        }
    }
}
