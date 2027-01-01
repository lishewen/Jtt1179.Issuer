using Jtt1179.Verifier;
using Xunit;

namespace Jtt1179.Verifier.Tests;

/// <summary>WP3.1 验收：Add/TryGet 往返；同索引覆盖后取到新值；未注册返回 false。</summary>
public class CertificateAuthorityRegistryTests
{
    private static readonly byte[] KeyA =
    [
        0x03, 0x2c, 0x0b, 0x62, 0x44, 0xc4, 0xd0, 0x61, 0x60, 0xdb, 0x15, 0x4d, 0xb0, 0xf5, 0x7c, 0xb3,
        0xda, 0xf3, 0xd7, 0x7f, 0x55, 0x07, 0xc7, 0x29, 0x59, 0xa6, 0x6b, 0x22, 0x0e, 0x61, 0x5e, 0x50, 0x77,
    ];

    private static readonly byte[] KeyB =
    [
        0x02, 0x26, 0xbd, 0x62, 0x38, 0xa4, 0xeb, 0x3e, 0x82, 0x7b, 0xce, 0xb9, 0xaf, 0xf7, 0xfa, 0x31,
        0xc1, 0x0d, 0xef, 0x47, 0xa0, 0xc0, 0x61, 0xe1, 0xc4, 0x96, 0xe6, 0xba, 0x1d, 0x1f, 0x44, 0x65, 0x15,
    ];

    [Fact]
    public void Add_TryGet_Roundtrip()
    {
        var registry = new CertificateAuthorityRegistry();
        registry.Add(0x01, KeyA);

        Assert.True(registry.TryGet(0x01, out byte[] publicKey));
        Assert.Equal(KeyA, publicKey);
    }

    [Fact]
    public void TryGet_ReturnsCopy_OfRegisteredKey()
    {
        var registry = new CertificateAuthorityRegistry();
        registry.Add(0x01, KeyA);
        Assert.True(registry.TryGet(0x01, out byte[] first));
        first[0] = 0xFF;

        Assert.True(registry.TryGet(0x01, out byte[] second));
        Assert.Equal(KeyA, second);
    }

    [Fact]
    public void Add_SameIndex_Overwrites()
    {
        var registry = new CertificateAuthorityRegistry();
        registry.Add(0x01, KeyA);
        registry.Add(0x01, KeyB);

        Assert.True(registry.TryGet(0x01, out byte[] publicKey));
        Assert.Equal(KeyB, publicKey);
    }

    [Fact]
    public void TryGet_Unregistered_ReturnsFalse()
    {
        var registry = new CertificateAuthorityRegistry();
        registry.Add(0x01, KeyA);

        Assert.False(registry.TryGet(0x02, out byte[] publicKey));
        Assert.Empty(publicKey);
    }
}
