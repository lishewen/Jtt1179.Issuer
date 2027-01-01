using System.Security.Cryptography;

namespace Jtt1179.Verifier.Tests;

/// <summary>测试桩（WP3.2）：同一码只放行一次，窗口语义不实现（键 = 码值 SHA-256 hex）。</summary>
internal sealed class SingleUseReplayStore : IReplayStore
{
    private readonly HashSet<string> _seen = [];

    public ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct)
        => ValueTask.FromResult(_seen.Add(Convert.ToHexString(SHA256.HashData(qrBytes.Span))));
}

/// <summary>测试桩（WP3.3 性能冒烟）：总是放行，排除防重放开销。</summary>
internal sealed class PassThroughReplayStore : IReplayStore
{
    public ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct)
        => ValueTask.FromResult(true);
}
