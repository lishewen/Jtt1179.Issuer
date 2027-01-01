using BenchmarkDotNet.Attributes;
using Jtt1179.Issuer;
using Jtt1179.Verifier;

namespace Jtt1179.Benchmarks;

// 工具链由 Program.cs 的 ManualConfig 统一设为 InProcessEmit：
// BDN 0.15.8 未识别 net11.0 运行时，CsProj 工具链的 SDK 校验直接抛 NotImplementedException。

/// <summary>联机发码（m2-qr-min 输入，332B 码值，两级 SM2 签名）。</summary>
[MemoryDiagnoser]
public class IssueOnlineBenchmark
{
    private QrCodeIssuer _issuer = null!;
    private IssueRequest _request = null!;
    private IssueOptions _options = null!;
    private byte[] _userPrivateKey32 = null!;

    [GlobalSetup]
    public void Setup()
    {
        (_issuer, _request, _options, _userPrivateKey32) = BenchFlow.BuildIssueInputs("vectors/m2-qr-min.json");
    }

    [Benchmark]
    public IssuedQrCode IssueOnline() => _issuer.IssueOnline(_request, _userPrivateKey32, _options);
}

/// <summary>验码 Ok 路径（m2-qr-min 码值，含证书链 + 两级验签 + 白名单 + 有效期，防重放桩放行）。</summary>
[MemoryDiagnoser]
public class VerifierOkBenchmark
{
    private QrCodeVerifier _verifier = null!;
    private byte[] _qrBytes = null!;

    [GlobalSetup]
    public async Task SetupAsync()
    {
        (_verifier, _qrBytes) = await BenchFlow.BuildVerifierOkAsync("vectors/m2-qr-min.json", "vectors/m4-roundtrip.json");
    }

    [Benchmark]
    public async ValueTask<VerificationReport> VerifyOk() => await _verifier.VerifyAsync(_qrBytes);
}
