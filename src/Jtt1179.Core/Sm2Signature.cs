namespace Jtt1179.Core;

/// <summary>表 3 数据签名：1B 格式 0x15 + 64B SM2 签名 r||s（共 65B）。</summary>
public readonly record struct Sm2Signature
{
    /// <summary>签名的数据格式字节，规范值 0x15。</summary>
    public const byte FormatByte = 0x15;

    /// <summary>签名总长度（字节）。</summary>
    public const int Length = 65;

    private const int ROffset = 1;
    private const int RLength = 32;
    private const int SOffset = 33;
    private const int SLength = 32;

    private readonly ReadOnlyMemory<byte> _raw;

    public Sm2Signature(ReadOnlyMemory<byte> raw65)
    {
        if (raw65.Length != Length)
        {
            throw new QrCodeException(QrCodeError.BadSignatureFormat,
                $"签名长度必须为 {Length} 字节，实际 {raw65.Length}");
        }

        _raw = raw65;
    }

    /// <summary>完整 65B 原始签名。</summary>
    public ReadOnlyMemory<byte> Raw => _raw;

    /// <summary>32B 签名 r。</summary>
    public ReadOnlyMemory<byte> R => _raw.Slice(ROffset, RLength);

    /// <summary>32B 签名 s。</summary>
    public ReadOnlyMemory<byte> S => _raw.Slice(SOffset, SLength);

    /// <summary>由 32B r 与 32B s 组装 0x15||r||s；长度不符抛 ArgumentException。</summary>
    public static Sm2Signature FromRS(ReadOnlySpan<byte> r32, ReadOnlySpan<byte> s32)
    {
        if (r32.Length != RLength || s32.Length != SLength)
        {
            throw new ArgumentException($"r 与 s 必须各为 {RLength} 字节，实际 r={r32.Length}、s={s32.Length}");
        }

        var raw = new byte[Length];
        raw[0] = FormatByte;
        r32.CopyTo(raw.AsSpan(ROffset));
        s32.CopyTo(raw.AsSpan(SOffset));
        return new Sm2Signature(raw);
    }
}
