namespace Jtt1179.Verifier.Tests;

/// <summary>测试用固定时钟（简报约束：自写 FakeTimeProvider : TimeProvider，不新增 NuGet 包）。</summary>
internal sealed class FakeTimeProvider(DateTimeOffset initialUtcNow) : TimeProvider
{
    private DateTimeOffset _utcNow = initialUtcNow;

    /// <summary>推进/设定当前 UTC 时间。</summary>
    public void SetUtcNow(DateTimeOffset value) => _utcNow = value;

    public override DateTimeOffset GetUtcNow() => _utcNow;
}
