using System.Diagnostics;
using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Verifier.Tests;

/// <summary>
/// WP3.3 性能冒烟（含 3 次 SM2 验签/次）：预热 50 次后计时 1000 次 VerifyAsync，
/// p95 &lt; 100ms 断言；p50/p95 经 ITestOutputHelper 输出并人工记入 docs/REVIEW.md"M3 小结"。
/// 正式基准（BenchmarkDotNet）在 M6 WP6.2。
/// </summary>
public class PerformanceSmokeTests(ITestOutputHelper output)
{
    private const int WarmupCount = 50;
    private const int SampleCount = 1000;

    [Fact]
    public async Task VerifyAsync_1000Runs_P95_Under100ms()
    {
        byte[] qrBytes = TestCodeFactory.VectorQrBytes("m2-qr-min.json");
        FakeTimeProvider clock = TestCodeFactory.ClockAt(TestCodeFactory.DefaultNowUnix);
        QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(clock, new PassThroughReplayStore());

        for (int i = 0; i < WarmupCount; i++)
        {
            await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);
        }

        var elapsedMs = new double[SampleCount];
        for (int i = 0; i < SampleCount; i++)
        {
            long start = Stopwatch.GetTimestamp();
            await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);
            elapsedMs[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }

        Array.Sort(elapsedMs);
        double p50 = elapsedMs[(int)Math.Ceiling(SampleCount * 0.50) - 1];
        double p95 = elapsedMs[(int)Math.Ceiling(SampleCount * 0.95) - 1];
        double max = elapsedMs[^1];
        output.WriteLine($"VerifyAsync n={SampleCount} (m2-qr-min, 332B): p50={p50:F3}ms, p95={p95:F3}ms, max={max:F3}ms");

        Assert.True(p95 < 100, $"p95 {p95:F3}ms 不小于 100ms");
    }
}
