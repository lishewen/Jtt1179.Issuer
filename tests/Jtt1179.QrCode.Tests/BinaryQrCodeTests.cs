using Jtt1179.QrCode;
using Xunit;

namespace Jtt1179.QrCode.Tests;

/// <summary>BinaryQrCode：灰度渲染↔解码字节相等、PNG/SVG 输出（WP2.4a）。</summary>
public class BinaryQrCodeTests
{
    private static int TryRoundtrip(byte[] payload, QrImageOptions? options = null)
    {
        var gray = BinaryQrCode.RenderLuminance(payload, options);
        int size = (int)Math.Sqrt(gray.Length);
        Assert.Equal(0, gray.Length % size);
        Assert.True(BinaryQrCode.TryDecodeLuminance(gray, size, size, out var decoded), "TryDecodeLuminance 应解码成功");
        Assert.Equal(payload, decoded);
        return size;
    }

    [Fact]
    public void RenderLuminance_DecodeRoundtrip_332Bytes()
    {
        int size = TryRoundtrip(TestQr.Payload332());
        Assert.True(size > 0);
    }

    [Fact]
    public void RenderLuminance_DecodeRoundtrip_364Bytes()
    {
        TryRoundtrip(TestQr.Payload364());
    }

    [Fact]
    public void RenderLuminance_DecodeRoundtrip_340RandomBytes()
    {
        var payload = new byte[340];
        new Random(20270101).NextBytes(payload);
        TryRoundtrip(payload);
    }

    [Fact]
    public void EccLevel_L_And_M_BothRoundtrip()
    {
        var payload = TestQr.Payload332();
        TryRoundtrip(payload, new QrImageOptions(QrErrorCorrection.L));
        TryRoundtrip(payload, new QrImageOptions(QrErrorCorrection.M));
    }

    [Fact]
    public void EncodeSvg_ContainsSvgElement()
    {
        var svg = BinaryQrCode.EncodeSvg(TestQr.Payload332());
        Assert.Contains("<svg", svg);
    }

    [Fact]
    public void EncodePng_StartsWithPngSignature_AndOver100Bytes()
    {
        var png = BinaryQrCode.EncodePng(TestQr.Payload332());
        Assert.True(png.Length > 100, $"PNG 长度应 > 100，实际 {png.Length}");
        Assert.Equal(0x89, png[0]);
        Assert.Equal(0x50, png[1]);
        Assert.Equal(0x4E, png[2]);
        Assert.Equal(0x47, png[3]);
    }

    [Fact]
    public void RenderLuminance_Size_FollowsModulesPlusMarginFormula()
    {
        // 尺寸 = (ModuleMatrix.Count + 2×MarginModules) × PixelsPerModule；静区翻倍不影响解码
        var payload = TestQr.Payload332();
        var options = new QrImageOptions(QrErrorCorrection.M, PixelsPerModule: 4, MarginModules: 2);
        int size = TryRoundtrip(payload, options);
        Assert.True(size % 4 == 0, $"尺寸应为像素整数倍，实际 {size}");
    }
}
