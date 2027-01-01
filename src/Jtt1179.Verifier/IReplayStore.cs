namespace Jtt1179.Verifier;

/// <summary>防重放存储（9.4 b)：按码值登记首次验证，窗口内重复提交拒绝。</summary>
public interface IReplayStore
{
    /// <summary>该码在窗口内已见过返回 false；否则登记（过期时刻 = 当前时间 + window）并返回 true。</summary>
    ValueTask<bool> TryBeginAsync(ReadOnlyMemory<byte> qrBytes, TimeSpan window, CancellationToken ct);
}
