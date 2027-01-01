using System.Text;

using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;

namespace Jtt1179.Crypto;

/// <summary>SM2 密钥对：32B 私钥 + 33B 压缩公钥。</summary>
public readonly record struct Sm2KeyPair(byte[] PrivateKey32, byte[] PublicKeyCompressed33);

/// <summary>SM2 密钥与签名（GB/T 32918），封装 BouncyCastle sm2p256v1 曲线。</summary>
public static class Sm2
{
    /// <summary>SM2 签名默认用户 ID（GB/T 32918 示例默认值，见 OPEN-QUESTIONS Q1）。</summary>
    public const string DefaultUserId = "1234567812345678";

    private const int PrivateKeyLength = 32;
    private const int CompressedPublicKeyLength = 33;
    private const int UncompressedPublicKeyLength = 65;

    private static readonly X9ECParameters Curve = GMNamedCurves.GetByName("sm2p256v1");
    private static readonly ECDomainParameters Domain = new(Curve);

    /// <summary>生成随机 SM2 密钥对（私钥恒 32B，公钥恒 33B 压缩）。</summary>
    public static Sm2KeyPair GenerateKeyPair()
    {
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(Domain, new SecureRandom()));
        AsymmetricCipherKeyPair pair = generator.GenerateKeyPair();
        var privateKey = (ECPrivateKeyParameters)pair.Private;
        var publicKey = (ECPublicKeyParameters)pair.Public;
        return new Sm2KeyPair(ToFixed32(privateKey.D), publicKey.Q.GetEncoded(true));
    }

    /// <summary>由 32B 私钥导出密钥对（Q = dG）；长度不符抛 ArgumentException。</summary>
    public static Sm2KeyPair FromPrivateKey(ReadOnlySpan<byte> privateKey32)
    {
        if (privateKey32.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"私钥必须为 {PrivateKeyLength} 字节，实际 {privateKey32.Length}");
        }

        byte[] key = privateKey32.ToArray();
        var d = new BigInteger(1, key);
        ECPoint q = Domain.G.Multiply(d).Normalize();
        return new Sm2KeyPair(key, q.GetEncoded(true));
    }

    /// <summary>65B 非压缩公钥（前缀 0x04）压缩为 33B；不符抛 ArgumentException。</summary>
    public static byte[] CompressPublicKey(ReadOnlySpan<byte> uncompressed65)
    {
        if (uncompressed65.Length != UncompressedPublicKeyLength)
        {
            throw new ArgumentException($"非压缩公钥必须为 {UncompressedPublicKeyLength} 字节，实际 {uncompressed65.Length}");
        }

        return DecodePoint(uncompressed65).GetEncoded(true);
    }

    /// <summary>33B 压缩公钥（前缀 0x02/0x03）还原为 65B 非压缩；不符抛 ArgumentException。</summary>
    public static byte[] DecompressPublicKey(ReadOnlySpan<byte> compressed33)
    {
        if (compressed33.Length != CompressedPublicKeyLength)
        {
            throw new ArgumentException($"压缩公钥必须为 {CompressedPublicKeyLength} 字节，实际 {compressed33.Length}");
        }

        if (compressed33[0] != 0x02 && compressed33[0] != 0x03)
        {
            throw new ArgumentException($"压缩公钥前缀必须为 0x02 或 0x03，实际 0x{compressed33[0]:X2}");
        }

        return DecodePoint(compressed33).GetEncoded(false);
    }

    /// <summary>SM2 签名（PlainDSAEncoding，返回 64B r||s）；userId 为空用 DefaultUserId。</summary>
    public static byte[] Sign(ReadOnlySpan<byte> privateKey32, ReadOnlySpan<byte> data, string? userId = null)
    {
        if (privateKey32.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"私钥必须为 {PrivateKeyLength} 字节，实际 {privateKey32.Length}");
        }

        var d = new BigInteger(1, privateKey32.ToArray());
        var signer = new Org.BouncyCastle.Crypto.Signers.SM2Signer(Org.BouncyCastle.Crypto.Signers.PlainDsaEncoding.Instance);
        signer.Init(true, new ParametersWithID(
            new ParametersWithRandom(new ECPrivateKeyParameters(d, Domain), new SecureRandom()),
            Encoding.UTF8.GetBytes(userId ?? DefaultUserId)));
        signer.BlockUpdate(data.ToArray(), 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>验证 SM2 签名；公钥接受 33B 压缩或 65B 非压缩；任何异常一律返回 false。</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature64, string? userId = null)
    {
        try
        {
            if (publicKey.Length != CompressedPublicKeyLength && publicKey.Length != UncompressedPublicKeyLength)
            {
                return false;
            }

            ECPoint point = Curve.Curve.DecodePoint(publicKey.ToArray());
            var signer = new Org.BouncyCastle.Crypto.Signers.SM2Signer(Org.BouncyCastle.Crypto.Signers.PlainDsaEncoding.Instance);
            signer.Init(false, new ParametersWithID(
                new ECPublicKeyParameters(point, Domain),
                Encoding.UTF8.GetBytes(userId ?? DefaultUserId)));
            signer.BlockUpdate(data.ToArray(), 0, data.Length);
            return signer.VerifySignature(signature64.ToArray());
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static ECPoint DecodePoint(ReadOnlySpan<byte> encoded)
    {
        return Curve.Curve.DecodePoint(encoded.ToArray());
    }

    private static byte[] ToFixed32(BigInteger value)
    {
        byte[] raw = value.ToByteArrayUnsigned();
        if (raw.Length == PrivateKeyLength)
        {
            return raw;
        }

        var padded = new byte[PrivateKeyLength];
        raw.CopyTo(padded, PrivateKeyLength - raw.Length);
        return padded;
    }
}
