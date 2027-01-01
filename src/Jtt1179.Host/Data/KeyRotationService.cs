using Jtt1179.Crypto;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Jtt1179.Host.Data;

/// <summary>
/// 主密钥轮换（WP6.1）：事务内把 user_keys.ProtectedPrivateKey 与
/// issuer_profile.ProtectedIssuerPrivateKey 全部用旧主密钥 Unprotect、再用新主密钥 Protect，
/// 返回改写行数。任一条解密失败即抛（CryptographicException 等），事务回滚，库中密文不变。
/// </summary>
public static class KeyRotationService
{
    public static async Task<int> RotateAsync(IssuerDbContext db, byte[] oldMaster16, byte[] newMaster16, CancellationToken ct)
    {
        // 长度校验前置（KeyProtector 构造函数要求恰 16 字节），失败时不开启事务
        var oldProtector = new KeyProtector(oldMaster16);
        var newProtector = new KeyProtector(newMaster16);

        await using IDbContextTransaction transaction = await db.Database.BeginTransactionAsync(ct);
        try
        {
            int rotated = 0;

            List<UserKey> userKeys = await db.UserKeys.ToListAsync(ct);
            foreach (UserKey key in userKeys)
            {
                byte[] privateKey32 = oldProtector.Unprotect(key.ProtectedPrivateKey);
                key.ProtectedPrivateKey = newProtector.Protect(privateKey32);
                rotated++;
            }

            List<IssuerProfileEntity> profiles = await db.IssuerProfile.ToListAsync(ct);
            foreach (IssuerProfileEntity profile in profiles)
            {
                byte[] privateKey32 = oldProtector.Unprotect(profile.ProtectedIssuerPrivateKey);
                profile.ProtectedIssuerPrivateKey = newProtector.Protect(privateKey32);
                rotated++;
            }

            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return rotated;
        }
        catch
        {
            await transaction.RollbackAsync(ct);
            throw;
        }
    }
}
