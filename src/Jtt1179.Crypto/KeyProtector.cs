using System.Security.Cryptography;

namespace Jtt1179.Crypto;

/// <summary>SM4-GCM 私钥密文保护（6.6.1 b)：平台内用户私钥密文存储），输出 base64(nonce12 || 密文 || tag16)。</summary>
public sealed class KeyProtector
{
    private const int MasterKeyLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MinPayloadLength = NonceLength + TagLength;

    private readonly byte[] _masterKey;

    public KeyProtector(ReadOnlySpan<byte> masterKey16)
    {
        if (masterKey16.Length != MasterKeyLength)
        {
            throw new ArgumentException($"主密钥必须为 {MasterKeyLength} 字节，实际 {masterKey16.Length}");
        }

        _masterKey = masterKey16.ToArray();
    }

    /// <summary>加密 32B 私钥，返回 base64(nonce12 || 密文 || tag16)。</summary>
    public string Protect(ReadOnlySpan<byte> privateKey32)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var ciphertext = Sm4.EncryptGcm(_masterKey, nonce, privateKey32, []);

        var payload = new byte[NonceLength + ciphertext.Length];
        nonce.CopyTo(payload, 0);
        ciphertext.CopyTo(payload, NonceLength);
        return Convert.ToBase64String(payload);
    }

    /// <summary>解密 Protect 的输出；base64 非法或长度不足抛 FormatException，解密失败抛 CryptographicException。</summary>
    public byte[] Unprotect(string protectedValue)
    {
        byte[] payload = Convert.FromBase64String(protectedValue);
        if (payload.Length < MinPayloadLength)
        {
            throw new FormatException($"密文长度必须至少 {MinPayloadLength} 字节，实际 {payload.Length}");
        }

        return Sm4.DecryptGcm(_masterKey, payload.AsSpan(0, NonceLength), payload.AsSpan(NonceLength), []);
    }
}
