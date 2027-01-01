using Jtt1179.QrCode;
using SkiaSharp;

namespace Jtt1179.QrCode.Tests;

/// <summary>测试辅助：EncodePng 输出 → SkiaSharp 解码 → 8 位灰度（BT.601）→ BinaryQrCode.TryDecodeLuminance（WP2.4b）。</summary>
internal static class PngToLuminance
{
    /// <summary>PNG 转 8 位灰度方阵，并尝试解码；失败返回 null。</summary>
    internal static byte[]? DecodeAndTry(byte[] png)
    {
        using var bitmap = SKBitmap.Decode(png);
        if (bitmap is null)
        {
            return null;
        }

        int width = bitmap.Width;
        int height = bitmap.Height;
        var gray = new byte[width * height];
        SKColor[] pixels = bitmap.Pixels;
        for (int i = 0; i < pixels.Length; i++)
        {
            gray[i] = (byte)(((77 * pixels[i].Red) + (150 * pixels[i].Green) + (29 * pixels[i].Blue)) >> 8);
        }

        return BinaryQrCode.TryDecodeLuminance(gray, width, height, out var payload) ? payload : null;
    }
}
