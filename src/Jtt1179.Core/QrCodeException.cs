namespace Jtt1179.Core;

/// <summary>二维码结构解析/编码的结构化错误码。</summary>
public enum QrCodeError
{
    /// <summary>无错误。</summary>
    None,
    /// <summary>输入过短。</summary>
    TooShort,
    /// <summary>输入过长。</summary>
    TooLong,
    /// <summary>版本号非法。</summary>
    BadVersion,
    /// <summary>数据长度域非法。</summary>
    BadDataLength,
    /// <summary>签名格式非法（表 3）。</summary>
    BadSignatureFormat,
    /// <summary>证书长度非法（表 17/18）。</summary>
    BadCertificateLength,
    /// <summary>自定义域长度非法（表 2 字段 13/14）。</summary>
    BadCustomDataLength,
    /// <summary>字段长度非法。</summary>
    BadFieldLength,
}

/// <summary>二维码/证书数据结构解析或编码失败时抛出的异常。</summary>
public sealed class QrCodeException : Exception
{
    /// <summary>结构化错误码。</summary>
    public QrCodeError Error { get; }

    public QrCodeException(QrCodeError error, string? message = null)
        : base(message ?? $"QrCodeError: {error}")
    {
        Error = error;
    }
}
