namespace Jtt1179.Issuer.Tests;

/// <summary>测试用固定时钟（自写 : TimeProvider，不新增 NuGet 包；与 Verifier.Tests 同构）。</summary>
internal sealed class FakeTimeProvider(DateTimeOffset initialUtcNow) : TimeProvider
{
    private DateTimeOffset _utcNow = initialUtcNow;

    /// <summary>推进/设定当前 UTC 时间。</summary>
    public void SetUtcNow(DateTimeOffset value) => _utcNow = value;

    public override DateTimeOffset GetUtcNow() => _utcNow;
}
