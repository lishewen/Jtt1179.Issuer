using Jtt1179.Crypto;

namespace Jtt1179.Issuer;

/// <summary>用户密钥材料：SM2 密钥对与密文保护的私钥。</summary>
public sealed record UserKeyMaterial(Sm2KeyPair Keys, string ProtectedPrivateKey);

/// <summary>
/// 用户密钥分配（表 1 发码平台用户级密钥 / 6.6.1）：为用户分配独立、不重复的公私钥对；
/// 平台托管的用户私钥以密文形式存储（6.6.1 b)，KeyProtector SM4-GCM）。
/// </summary>
public sealed class UserKeyService(KeyProtector protector)
{
    /// <summary>分配新用户密钥对；私钥经 KeyProtector 密文保护后随材料返回。</summary>
    public UserKeyMaterial Allocate()
    {
        Sm2KeyPair keys = Sm2.GenerateKeyPair();
        return new UserKeyMaterial(keys, protector.Protect(keys.PrivateKey32));
    }

    /// <summary>解出受保护的用户私钥（发码时使用）；主密钥不符抛 CryptographicException。</summary>
    public byte[] Unprotect(string protectedPrivateKey) => protector.Unprotect(protectedPrivateKey);
}
