using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Verifier.Tests;

/// <summary>WP3.3 验收：同码第二次拒绝；时钟推进超过 window 后同码放行；Count 随添加增长、清理后减少。</summary>
public class InMemoryReplayStoreTests
{
    private static readonly byte[] CodeA = [0x80, 0x01, 0x49, 0xAA];
    private static readonly byte[] CodeB = [0x80, 0x01, 0x49, 0xBB];

    private static FakeTimeProvider Clock() => new(DateTimeOffset.FromUnixTimeSeconds(1735689630));

    [Fact]
    public async Task SameCode_SecondBegin_ReturnsFalse()
    {
        var store = new InMemoryReplayStore(Clock());

        Assert.True(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
        Assert.False(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ClockAdvanced_PastWindow_SameCode_BeginAgain_True()
    {
        FakeTimeProvider clock = Clock();
        var store = new InMemoryReplayStore(clock);

        Assert.True(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));

        clock.SetUtcNow(clock.GetUtcNow().AddSeconds(31));
        Assert.True(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Count_Grows_Then_Shrinks_AfterCleanup()
    {
        FakeTimeProvider clock = Clock();
        var store = new InMemoryReplayStore(clock);

        Assert.True(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
        Assert.Equal(1, store.Count);
        Assert.True(await store.TryBeginAsync(CodeB, TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
        Assert.Equal(2, store.Count);

        // 推进超过 window：TryBeginAsync 触发清理，A/B 过期被移除，仅剩新登记
        clock.SetUtcNow(clock.GetUtcNow().AddSeconds(61));
        Assert.True(await store.TryBeginAsync(CodeA, TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
        Assert.Equal(1, store.Count);
    }

    /// <summary>
    /// 端到端（验码器 + InMemoryReplayStore）：第一次验证 Ok 后把时钟推进一个完整窗口（30s）到
    /// 生成时间 + 60s——登记恰好过期被清理，且码值有效期边界为闭区间（now &gt; expiresAt + skew 才判过期），
    /// 同码再次 Ok。
    /// </summary>
    [Fact]
    public async Task Verifier_SameCode_OkAgainAfterFullWindow()
    {
        byte[] qrBytes = TestCodeFactory.VectorQrBytes("m2-qr-min.json");
        FakeTimeProvider clock = TestCodeFactory.ClockAt(TestCodeFactory.DefaultNowUnix);
        var store = new InMemoryReplayStore(clock);
        QrCodeVerifier verifier = TestCodeFactory.MakeVerifier(clock, store);

        Assert.Equal(VerifyResult.Ok, (await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken)).Result);

        clock.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(TestCodeFactory.CreatedAtUtc + 60));
        VerificationReport second = await verifier.VerifyAsync(qrBytes, TestContext.Current.CancellationToken);
        Assert.Equal(VerifyResult.Ok, second.Result);
        Assert.Equal("ok", second.Detail);
    }
}
