using Xunit;

using Jtt1179.Core;

namespace Jtt1179.Core.Tests;

public class Sm2SignatureTests
{
    [Fact]
    public void FromRS_ProducesFormatByteFollowedByRAndS()
    {
        byte[] r = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        byte[] s = Enumerable.Range(33, 32).Select(i => (byte)i).ToArray();

        var signature = Sm2Signature.FromRS(r, s);

        Assert.Equal(Sm2Signature.Length, signature.Raw.Length);
        Assert.Equal(Sm2Signature.FormatByte, signature.Raw.Span[0]);
        Assert.Equal(r, signature.R.ToArray());
        Assert.Equal(s, signature.S.ToArray());
    }

    [Fact]
    public void Constructor_Length64_ThrowsBadSignatureFormat()
    {
        var ex = Assert.Throws<QrCodeException>(() => new Sm2Signature(new byte[64]));
        Assert.Equal(QrCodeError.BadSignatureFormat, ex.Error);
    }

    [Fact]
    public void Constructor_Length66_ThrowsBadSignatureFormat()
    {
        var ex = Assert.Throws<QrCodeException>(() => new Sm2Signature(new byte[66]));
        Assert.Equal(QrCodeError.BadSignatureFormat, ex.Error);
    }

    [Fact]
    public void Constructor_65Bytes_Accepted()
    {
        var raw = new byte[65];
        raw[0] = Sm2Signature.FormatByte;

        var signature = new Sm2Signature(raw);

        Assert.Equal(65, signature.Raw.Length);
    }

    [Fact]
    public void FromRS_R31Bytes_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm2Signature.FromRS(new byte[31], new byte[32]));
    }

    [Fact]
    public void FromRS_S31Bytes_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm2Signature.FromRS(new byte[32], new byte[31]));
    }
}
