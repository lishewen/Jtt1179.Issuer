namespace Jtt1179.Host.IntegrationTests;

/// <summary>测试时钟：替换 DI 的 TimeProvider，用 Advance 推进（同 M3/M4 链的自写实现）。</summary>
public sealed class FakeTimeProvider(DateTimeOffset? start = null) : TimeProvider
{
    private DateTimeOffset _now = start ?? DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan delta) => _now += delta;
}
