using System.Security.Cryptography;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

public class KeyProtectorTests
{
    // 测试密钥，勿用于生产
    private const string MasterKeyHex = "00112233445566778899aabbccddeeff";

    private static KeyProtector CreateProtector() => new(Convert.FromHexString(MasterKeyHex));

    private static byte[] PrivateKey32() => RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void ProtectUnprotect_Roundtrip()
    {
        var privateKey = PrivateKey32();
        var protector = CreateProtector();

        var protectedValue = protector.Protect(privateKey);

        Assert.Equal(privateKey, protector.Unprotect(protectedValue));
    }

    [Fact]
    public void Protect_SamePrivateKeyTwice_DifferentCiphertext()
    {
        var privateKey = PrivateKey32();
        var protector = CreateProtector();

        Assert.NotEqual(protector.Protect(privateKey), protector.Protect(privateKey));
    }

    [Fact]
    public void Protect_OutputIsBase64WithNonceCiphertextTagLayout()
    {
        var privateKey = PrivateKey32();

        var protectedValue = CreateProtector().Protect(privateKey);

        var payload = Convert.FromBase64String(protectedValue);
        Assert.Equal(12 + 32 + 16, payload.Length);
    }

    [Fact]
    public void Unprotect_WrongMasterKey_ThrowsCryptographicException()
    {
        var privateKey = PrivateKey32();
        var wrongProtector = new KeyProtector(Convert.FromHexString("ffffffffffffffffffffffffffffffff"));

        var protectedValue = CreateProtector().Protect(privateKey);

        Assert.Throws<CryptographicException>(() => wrongProtector.Unprotect(protectedValue));
    }

    [Fact]
    public void Unprotect_InvalidBase64_ThrowsFormatException()
    {
        Assert.Throws<FormatException>(() => CreateProtector().Unprotect("not-base64!!!"));
    }

    [Fact]
    public void Unprotect_PayloadShorterThan28_ThrowsFormatException()
    {
        var shortPayload = Convert.ToBase64String(new byte[27]);

        Assert.Throws<FormatException>(() => CreateProtector().Unprotect(shortPayload));
    }

    [Fact]
    public void Constructor_WrongMasterKeyLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new KeyProtector(new byte[15]));
        Assert.Throws<ArgumentException>(() => new KeyProtector(new byte[17]));
    }
}
