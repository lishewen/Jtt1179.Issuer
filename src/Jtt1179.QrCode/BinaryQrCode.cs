using System.Text;
using QRCoder;
using ZXing;
using ZXing.Common;

namespace Jtt1179.QrCode;

/// <summary>QR 纠错等级（值 = 可纠错百分比，JT/T 1179 L989 要求 ≥ 7%，L 即满足）。</summary>
public enum QrErrorCorrection
{
    /// <summary>L：约 7%。</summary>
    L = 7,
    /// <summary>M：约 15%（默认）。</summary>
    M = 15,
    /// <summary>Q：约 25%。</summary>
    Q = 25,
    /// <summary>H：约 30%。</summary>
    H = 30,
}

/// <summary>QR 图像参数：纠错等级、每模块像素、四周静区模块数。</summary>
public sealed record QrImageOptions(
    QrErrorCorrection ErrorCorrection = QrErrorCorrection.M,
    int PixelsPerModule = 8,
    int MarginModules = 4);

/// <summary>二进制码值与 QR 图（PNG/SVG/8 位灰度）互转。二进制载荷走 byte 模式，字节级可逆。</summary>
public static class BinaryQrCode
{
    /// <summary>编码为 PNG。实际 API：QRCoder 1.10.0 无 PayloadGenerator.Bytes，改用 QRCodeGenerator.CreateQrCode(byte[], ECCLevel) 直接字节重载（同等语义：byte 模式、无 UTF-8 转换）。</summary>
    public static byte[] EncodePng(ReadOnlySpan<byte> payload, QrImageOptions? options = null)
    {
        options ??= new QrImageOptions();
        using var qrData = CreateQrCodeData(payload, options);
        using var qrCode = new PngByteQRCode(qrData);
        return qrCode.GetGraphic(options.PixelsPerModule);
    }

    /// <summary>编码为 SVG 字符串。</summary>
    public static string EncodeSvg(ReadOnlySpan<byte> payload, QrImageOptions? options = null)
    {
        options ??= new QrImageOptions();
        using var qrData = CreateQrCodeData(payload, options);
        using var qrCode = new SvgQRCode(qrData);
        return qrCode.GetGraphic(options.PixelsPerModule);
    }

    /// <summary>
    /// 渲染 8 位灰度（黑 0x00 / 白 0xFF）：每模块 PixelsPerModule 像素，
    /// 四周 MarginModules 个模块白边；返回长宽相等的方阵（size = (ModuleMatrix.Count + 2×MarginModules) × PixelsPerModule，
    /// QRCoder 的 ModuleMatrix 自带静区模块，叠加 MarginModules 只会扩大静区，不影响解码）。
    /// </summary>
    public static byte[] RenderLuminance(ReadOnlySpan<byte> payload, QrImageOptions? options = null)
    {
        options ??= new QrImageOptions();
        using var qrData = CreateQrCodeData(payload, options);
        var matrix = qrData.ModuleMatrix;
        int modules = matrix.Count;
        int ppm = options.PixelsPerModule;
        int margin = options.MarginModules;
        int size = (modules + (2 * margin)) * ppm;
        var gray = new byte[size * size];
        Array.Fill(gray, (byte)0xFF);
        for (int row = 0; row < modules; row++)
        {
            System.Collections.BitArray line = matrix[row];
            if (line is null)
            {
                continue;
            }

            for (int col = 0; col < line.Length && col < modules; col++)
            {
                if (!line[col])
                {
                    continue;
                }

                for (int py = 0; py < ppm; py++)
                {
                    int y = ((row + margin) * ppm) + py;
                    for (int px = 0; px < ppm; px++)
                    {
                        int x = ((col + margin) * ppm) + px;
                        gray[(y * size) + x] = 0x00;
                    }
                }
            }
        }

        return gray;
    }

    /// <summary>
    /// 解码 8 位灰度图。实际 API：ZXing.Net 0.16.11 无 ByteLuminanceSource，改用
    /// RGBLuminanceSource(gray8, width, height, BitmapFormat.Gray8)（同等语义：逐字节灰度）。
    /// 优先取 ResultMetadata[BYTE_SEGMENTS] 拼接原始字节；无该元数据时按 ISO-8859-1 把 result.Text 转回字节。
    /// 任何异常返回 false。
    /// </summary>
    public static bool TryDecodeLuminance(ReadOnlySpan<byte> gray8, int width, int height, out byte[] payload)
    {
        payload = [];
        try
        {
            var source = new RGBLuminanceSource(gray8.ToArray(), width, height, RGBLuminanceSource.BitmapFormat.Gray8);
            var bitmap = new BinaryBitmap(new HybridBinarizer(source));
            // ZXing.Net 0.16.11：不传 hints 时部分版本/掩码组合（实测 v12-L）检测失败；传 PURE_BARCODE=false（与默认假设一致）
            // 走另一条检测路径，实测各版本/纠错档全部通过；TRY_HARDER=true 反而失败，勿加。
            var hints = new Dictionary<DecodeHintType, object> { [DecodeHintType.PURE_BARCODE] = false };
            var result = new ZXing.QrCode.QRCodeReader().decode(bitmap, hints);
            if (result is null)
            {
                return false;
            }

            if (result.ResultMetadata.TryGetValue(ResultMetadataType.BYTE_SEGMENTS, out var segmentsObject)
                && segmentsObject is IEnumerable<byte[]> segments)
            {
                var combined = segments.SelectMany(segment => segment).ToArray();
                if (combined.Length > 0)
                {
                    payload = combined;
                    return true;
                }
            }

            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            payload = Encoding.GetEncoding("ISO-8859-1").GetBytes(result.Text);
            return payload.Length > 0;
        }
        catch (Exception)
        {
            payload = [];
            return false;
        }
    }

    private static QRCodeData CreateQrCodeData(ReadOnlySpan<byte> payload, QrImageOptions options)
    {
        using var generator = new QRCodeGenerator();
        return generator.CreateQrCode(payload.ToArray(), ToEccLevel(options.ErrorCorrection));
    }

    internal static QRCodeGenerator.ECCLevel ToEccLevel(QrErrorCorrection correction) => correction switch
    {
        QrErrorCorrection.L => QRCodeGenerator.ECCLevel.L,
        QrErrorCorrection.M => QRCodeGenerator.ECCLevel.M,
        QrErrorCorrection.Q => QRCodeGenerator.ECCLevel.Q,
        QrErrorCorrection.H => QRCodeGenerator.ECCLevel.H,
        _ => throw new ArgumentOutOfRangeException(nameof(correction), correction, "未知纠错等级"),
    };
}
