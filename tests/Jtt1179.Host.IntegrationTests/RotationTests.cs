using System.Security.Cryptography;
using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>WP6.1 主密钥轮换：user_keys + issuer_profile 密文全部换新主密钥；解密失败事务回滚。</summary>
public sealed class RotationTests
{
    [Fact]
    public async Task Rotate_ReturnsRowCount_OldMasterFails_NewMasterDecrypts()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var db = new HostTestDb();
        byte[] oldMaster = RandomNumberGenerator.GetBytes(16);
        byte[] newMaster = RandomNumberGenerator.GetBytes(16);
        var oldProtector = new KeyProtector(oldMaster);
        var newProtector = new KeyProtector(newMaster);

        (byte[] key1, byte[] key2, byte[] issuerKey) = await SeedAsync(db.Context, oldProtector, ct);

        int rotated = await KeyRotationService.RotateAsync(db.Context, oldMaster, newMaster, ct);
        Assert.Equal(3, rotated);

        using IssuerDbContext fresh = db.CreateContext();
        // SQLite 不支持 DateTimeOffset ORDER BY：取回后在内存排序（与 M5a 偏离 6 一致）
        List<UserKey> rows = (await fresh.UserKeys.ToListAsync(ct)).OrderBy(k => k.CreatedAt).ToList();
        Assert.Equal(2, rows.Count);

        // 旧主密钥解密失败（CryptographicException）；新主密钥解出原明文
        Assert.Throws<CryptographicException>(() => oldProtector.Unprotect(rows[0].ProtectedPrivateKey));
        Assert.Throws<CryptographicException>(() => oldProtector.Unprotect(rows[1].ProtectedPrivateKey));
        Assert.Equal(key1, newProtector.Unprotect(rows[0].ProtectedPrivateKey));
        Assert.Equal(key2, newProtector.Unprotect(rows[1].ProtectedPrivateKey));

        IssuerProfileEntity profile = await fresh.IssuerProfile.SingleAsync(ct);
        Assert.Throws<CryptographicException>(() => oldProtector.Unprotect(profile.ProtectedIssuerPrivateKey));
        Assert.Equal(issuerKey, newProtector.Unprotect(profile.ProtectedIssuerPrivateKey));
    }

    [Fact]
    public async Task Rotate_WrongOldMaster_Throws_AndCiphertextUnchanged()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var db = new HostTestDb();
        byte[] oldMaster = RandomNumberGenerator.GetBytes(16);
        byte[] wrongMaster = RandomNumberGenerator.GetBytes(16);
        byte[] newMaster = RandomNumberGenerator.GetBytes(16);

        (byte[] _, byte[] _, byte[] _) = await SeedAsync(db.Context, new KeyProtector(oldMaster), ct);

        using IssuerDbContext before = db.CreateContext();
        List<string> beforeKeyCiphertexts = (await before.UserKeys.ToListAsync(ct)).Select(k => k.ProtectedPrivateKey).ToList();
        string beforeIssuerCiphertext = (await before.IssuerProfile.SingleAsync(ct)).ProtectedIssuerPrivateKey;

        await Assert.ThrowsAsync<CryptographicException>(
            () => KeyRotationService.RotateAsync(db.Context, wrongMaster, newMaster, ct));

        // 事务回滚：库中密文与轮换前一致
        using IssuerDbContext fresh = db.CreateContext();
        List<string> afterKeyCiphertexts = (await fresh.UserKeys.ToListAsync(ct)).Select(k => k.ProtectedPrivateKey).ToList();
        Assert.Equal(beforeKeyCiphertexts, afterKeyCiphertexts);
        Assert.Equal(beforeIssuerCiphertext, (await fresh.IssuerProfile.SingleAsync(ct)).ProtectedIssuerPrivateKey);
    }

    /// <summary>写入 1 个用户 + 2 条 user_keys + 1 行 issuer_profile，全部用给定主密钥保护，返回各自明文私钥。</summary>
    private static async Task<(byte[] Key1, byte[] Key2, byte[] IssuerKey)> SeedAsync(
        IssuerDbContext db, KeyProtector protector, CancellationToken ct)
    {
        var user = new User
        {
            Id = Guid.NewGuid(),
            AccountNo16 = "2345678901234567",
            UserAccountNo10 = RandomNumberGenerator.GetBytes(10),
            Phone = "13800009999",
            PasswordHash = PasswordHasher.Hash("rotation-pw"),
            Status = AccountStatus.Active,
            RiskLevel = 0,
            CreatedAt = DateTimeOffset.UtcNow,
        };
        db.Users.Add(user);

        byte[] key1 = RandomNumberGenerator.GetBytes(32);
        byte[] key2 = RandomNumberGenerator.GetBytes(32);
        db.UserKeys.Add(new UserKey
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            PublicKey33 = RandomNumberGenerator.GetBytes(33),
            ProtectedPrivateKey = protector.Protect(key1),
            CreatedAt = DateTimeOffset.UtcNow.AddMinutes(-1),
        });
        db.UserKeys.Add(new UserKey
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            PublicKey33 = RandomNumberGenerator.GetBytes(33),
            ProtectedPrivateKey = protector.Protect(key2),
            CreatedAt = DateTimeOffset.UtcNow,
        });

        byte[] issuerKey = RandomNumberGenerator.GetBytes(32);
        db.IssuerProfile.Add(new IssuerProfileEntity
        {
            Id = 1,
            IssuerCode4 = new byte[] { 0x11, 0x01, 0x08, 0x00 },
            PlatformNo4 = new byte[] { 0x21, 0x22, 0x23, 0x24 },
            Certificate = new byte[117],
            ProtectedIssuerPrivateKey = protector.Protect(issuerKey),
            UpdatedAt = DateTimeOffset.UtcNow,
        });

        await db.SaveChangesAsync(ct);
        return (key1, key2, issuerKey);
    }
}
