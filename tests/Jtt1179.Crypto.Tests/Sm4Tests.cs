using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

public class Sm4Tests
{
    private static byte[] RandomBytes(int length) => RandomNumberGenerator.GetBytes(length);

    private static string ToHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    /// <summary>GB/T 32907 标准向量：测试内直接用 SM4Engine（ECB 单块），仅测试用。</summary>
    [Fact]
    public void Sm4Engine_StandardVector()
    {
        var key = Convert.FromHexString("0123456789abcdeffedcba9876543210");
        var engine = new SM4Engine();
        engine.Init(true, new KeyParameter(key));

        var output = new byte[16];
        engine.ProcessBlock(key, 0, output, 0);

        Assert.Equal("681edf34d206965e86b3e94f536e4246", ToHex(output));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(33)]
    public void EncryptDecryptGcm_Roundtrip(int plaintextLength)
    {
        var key = RandomBytes(16);
        var nonce = RandomBytes(12);
        var aad = RandomBytes(8);
        var plaintext = RandomBytes(plaintextLength);

        var ciphertext = Sm4.EncryptGcm(key, nonce, plaintext, aad);

        Assert.Equal(plaintextLength + 16, ciphertext.Length);
        Assert.Equal(plaintext, Sm4.DecryptGcm(key, nonce, ciphertext, aad));
    }

    [Fact]
    public void EncryptGcm_OutputLengthIsPlaintextPlusTag()
    {
        var ciphertext = Sm4.EncryptGcm(RandomBytes(16), RandomBytes(12), RandomBytes(37), []);

        Assert.Equal(37 + 16, ciphertext.Length);
    }

    public static TheoryData<byte[], byte[], byte[], byte[], byte[]> TamperCases()
    {
        var key = Convert.FromHexString("00112233445566778899aabbccddeeff");
        var nonce = Convert.FromHexString("0102030405060708090a0b0c");
        var aad = Convert.FromHexString("aaaaaabb");
        var plaintext = Convert.FromHexString("deadbeef00112233445566778899aabb");
        var good = Sm4.EncryptGcm(key, nonce, plaintext, aad);

        var badKey = (byte[])key.Clone();
        badKey[0] ^= 0x01;
        var badNonce = (byte[])nonce.Clone();
        badNonce[11] ^= 0x01;
        var badAad = (byte[])aad.Clone();
        badAad[0] ^= 0x01;
        var badCiphertext = (byte[])good.Clone();
        badCiphertext[5] ^= 0x01;
        var badTag = (byte[])good.Clone();
        badTag[^1] ^= 0x01;

        return new TheoryData<byte[], byte[], byte[], byte[], byte[]>
        {
            { badKey, nonce, aad, good, plaintext },
            { key, badNonce, aad, good, plaintext },
            { key, nonce, badAad, good, plaintext },
            { key, nonce, aad, badCiphertext, plaintext },
            { key, nonce, aad, badTag, plaintext },
        };
    }

    [Theory]
    [MemberData(nameof(TamperCases))]
    public void DecryptGcm_AnyTamper_ThrowsCryptographicException(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext, byte[] _)
    {
        Assert.Throws<CryptographicException>(() => Sm4.DecryptGcm(key, nonce, ciphertext, aad));
    }

    [Fact]
    public void EncryptGcm_WrongKeyOrNonceLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm4.EncryptGcm(new byte[15], RandomBytes(12), [0x01], []));
        Assert.Throws<ArgumentException>(() => Sm4.EncryptGcm(RandomBytes(16), new byte[13], [0x01], []));
    }
}
