using System;
using System.Security.Cryptography;
using Jtt1179.Crypto;
using Jtt1179.Issuer;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>WP4.3 用户密钥分配验收：生成不重复、密文不含明文、解密回环、主密钥错误拒绝。</summary>
public class UserKeyServiceTests
{
    /// <summary>测试主密钥（16B SM4，仅测试用；生产从环境/密钥库读取，不入 src）。</summary>
    private static readonly byte[] MasterKey = Convert.FromHexString("00112233445566778899aabbccddeeff");

    private static UserKeyService NewService() => new(new KeyProtector(MasterKey));

    [Fact]
    public void Allocate_TwoCalls_ProduceDistinctKeys()
    {
        UserKeyMaterial first = NewService().Allocate();
        UserKeyMaterial second = NewService().Allocate();
        Assert.False(first.Keys.PrivateKey32.AsSpan().SequenceEqual(second.Keys.PrivateKey32));
        Assert.False(first.Keys.PublicKeyCompressed33.AsSpan().SequenceEqual(second.Keys.PublicKeyCompressed33));
    }

    [Fact]
    public void Allocate_ProtectedValueDoesNotContainPrivateKeyHex()
    {
        UserKeyMaterial material = NewService().Allocate();
        string hexUpper = Convert.ToHexString(material.Keys.PrivateKey32);
        string hexLower = hexUpper.ToLowerInvariant();
        Assert.DoesNotContain(hexUpper, material.ProtectedPrivateKey, StringComparison.Ordinal);
        Assert.DoesNotContain(hexLower, material.ProtectedPrivateKey, StringComparison.Ordinal);
    }

    [Fact]
    public void Unprotect_RoundTripsToOriginalPrivateKey()
    {
        UserKeyMaterial material = NewService().Allocate();
        byte[] privateKey = NewService().Unprotect(material.ProtectedPrivateKey);
        Assert.True(material.Keys.PrivateKey32.AsSpan().SequenceEqual(privateKey));
    }

    [Fact]
    public void Unprotect_WithWrongMasterKey_ThrowsCryptographicException()
    {
        UserKeyMaterial material = NewService().Allocate();
        var wrongKey = new KeyProtector(RandomNumberGenerator.GetBytes(16));
        Assert.ThrowsAny<CryptographicException>(() => new UserKeyService(wrongKey).Unprotect(material.ProtectedPrivateKey));
    }
}
