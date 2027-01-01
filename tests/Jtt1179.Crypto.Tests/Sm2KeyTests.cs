using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

public class Sm2KeyTests
{
    // 测试密钥，勿用于生产
    private const string TestPrivateKeyHex = "2a3b4c5d6e7f8091a2b3c4d5e6f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8";

    [Fact]
    public void GenerateKeyPair_100Pairs_HaveCorrectShapes()
    {
        for (var i = 0; i < 100; i++)
        {
            var keys = Sm2.GenerateKeyPair();

            Assert.Equal(32, keys.PrivateKey32.Length);
            Assert.Equal(33, keys.PublicKeyCompressed33.Length);
            Assert.True(keys.PublicKeyCompressed33[0] is 0x02 or 0x03,
                $"公钥前缀应为 0x02/0x03，实际 0x{keys.PublicKeyCompressed33[0]:X2}");
        }
    }

    [Fact]
    public void CompressDecompress_100Roundtrips()
    {
        for (var i = 0; i < 100; i++)
        {
            var keys = Sm2.GenerateKeyPair();

            var uncompressed = Sm2.DecompressPublicKey(keys.PublicKeyCompressed33);

            Assert.Equal(65, uncompressed.Length);
            Assert.Equal(0x04, uncompressed[0]);

            Assert.Equal(keys.PublicKeyCompressed33, Sm2.CompressPublicKey(uncompressed));
        }
    }

    [Fact]
    public void FromPrivateKey_MatchesGeneratedPublicKeyAndKeepsPrivateKey()
    {
        var keys = Sm2.GenerateKeyPair();

        var derived = Sm2.FromPrivateKey(keys.PrivateKey32);

        Assert.Equal(keys.PrivateKey32, derived.PrivateKey32);
        Assert.Equal(keys.PublicKeyCompressed33, derived.PublicKeyCompressed33);
    }

    [Fact]
    public void FromPrivateKey_FixedD_IsDeterministicAndCompressed()
    {
        var privateKey = Convert.FromHexString(TestPrivateKeyHex);

        var first = Sm2.FromPrivateKey(privateKey);
        var second = Sm2.FromPrivateKey(privateKey);

        Assert.Equal(32, first.PrivateKey32.Length);
        Assert.Equal(33, first.PublicKeyCompressed33.Length);
        Assert.True(first.PublicKeyCompressed33[0] is 0x02 or 0x03);
        Assert.Equal(first.PublicKeyCompressed33, second.PublicKeyCompressed33);

        // 与压缩/解压回环一致（Generate 对应路径）
        var uncompressed = Sm2.DecompressPublicKey(first.PublicKeyCompressed33);
        Assert.Equal(first.PublicKeyCompressed33, Sm2.CompressPublicKey(uncompressed));
    }

    [Fact]
    public void DecompressPublicKey_Prefix05_ThrowsArgumentException()
    {
        var bad = new byte[33];
        bad[0] = 0x05;

        Assert.Throws<ArgumentException>(() => Sm2.DecompressPublicKey(bad));
    }

    [Theory]
    [InlineData(31)]
    [InlineData(64)]
    public void FromPrivateKey_WrongLength_ThrowsArgumentException(int length)
    {
        Assert.Throws<ArgumentException>(() => Sm2.FromPrivateKey(new byte[length]));
    }

    [Fact]
    public void CompressPublicKey_WrongLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm2.CompressPublicKey(new byte[33]));
    }

    [Fact]
    public void DecompressPublicKey_WrongLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm2.DecompressPublicKey(new byte[65]));
    }
}
