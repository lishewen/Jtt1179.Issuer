using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Jtt1179.Crypto;

/// <summary>SM4 分组密码（GB/T 32907）GCM 模式封装（128 位 tag，密文 = 加密数据 || tag16）。</summary>
public static class Sm4
{
    private const int KeyLength = 16;
    private const int NonceLength = 12;
    private const int TagLengthBits = 128;

    /// <summary>SM4-GCM 加密，返回 密文 || tag(16B)；密钥/nonce 长度不符抛 ArgumentException。</summary>
    public static byte[] EncryptGcm(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var cipher = CreateCipher(key16, nonce12, associatedData);
        cipher.Init(true, MakeParameters(key16, nonce12, associatedData));
        return Execute(cipher, plaintext);
    }

    /// <summary>SM4-GCM 解密；完整性校验失败抛 CryptographicException。</summary>
    public static byte[] DecryptGcm(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> ciphertextWithTag, ReadOnlySpan<byte> associatedData)
    {
        var cipher = CreateCipher(key16, nonce12, associatedData);
        cipher.Init(false, MakeParameters(key16, nonce12, associatedData));
        try
        {
            return Execute(cipher, ciphertextWithTag);
        }
        catch (InvalidCipherTextException e)
        {
            throw new CryptographicException("SM4-GCM 解密失败（完整性校验未通过）", e);
        }
    }

    private static GcmBlockCipher CreateCipher(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> associatedData)
    {
        if (key16.Length != KeyLength)
        {
            throw new ArgumentException($"密钥必须为 {KeyLength} 字节，实际 {key16.Length}");
        }

        if (nonce12.Length != NonceLength)
        {
            throw new ArgumentException($"nonce 必须为 {NonceLength} 字节，实际 {nonce12.Length}");
        }

        return new GcmBlockCipher(new SM4Engine());
    }

    private static AeadParameters MakeParameters(ReadOnlySpan<byte> key16, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> associatedData)
    {
        return new AeadParameters(
            new KeyParameter(key16.ToArray()),
            TagLengthBits,
            nonce12.ToArray(),
            associatedData.ToArray());
    }

    private static byte[] Execute(GcmBlockCipher cipher, ReadOnlySpan<byte> input)
    {
        var output = new byte[cipher.GetOutputSize(input.Length)];
        int written = cipher.ProcessBytes(input.ToArray(), 0, input.Length, output, 0);
        written += cipher.DoFinal(output, written);
        if (written != output.Length)
        {
            throw new CryptographicException($"SM4-GCM 输出长度异常：期望 {output.Length}，实际 {written}");
        }

        return output;
    }
}
