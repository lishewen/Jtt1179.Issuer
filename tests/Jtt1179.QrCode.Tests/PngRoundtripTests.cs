using Jtt1179.QrCode;
using Xunit;

namespace Jtt1179.QrCode.Tests;

/// <summary>PNG 像素读取：EncodePng → SkiaSharp 灰度 → TryDecodeLuminance 字节相等（WP2.4b）。</summary>
public class PngRoundtripTests
{
    [Fact]
    public void PngRoundtrip_332Bytes()
    {
        var payload = TestQr.Payload332();
        Assert.Equal(payload, PngToLuminance.DecodeAndTry(BinaryQrCode.EncodePng(payload)));
    }

    [Fact]
    public void PngRoundtrip_364Bytes()
    {
        var payload = TestQr.Payload364();
        Assert.Equal(payload, PngToLuminance.DecodeAndTry(BinaryQrCode.EncodePng(payload)));
    }

    [Fact]
    public void PngRoundtrip_340RandomBytes()
    {
        var payload = new byte[340];
        new Random(20270101).NextBytes(payload);
        Assert.Equal(payload, PngToLuminance.DecodeAndTry(BinaryQrCode.EncodePng(payload)));
    }
}
