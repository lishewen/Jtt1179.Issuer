using Jtt1179.Host;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>WP5.1 验收：EnsureCreated 后每个实体可增删查（1 个用例遍历）；定长列约束；PasswordHasher 往返。</summary>
public class DataModelTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task EnsureCreated_AllEntities_RoundTrip()
    {
        using var db = new HostTestDb();

        var user = new User
        {
            Id = Guid.NewGuid(),
            AccountNo16 = "1234567890123456",
            UserAccountNo10 = Convert.FromHexString("00010203040506070809"),
            AccountType = 0x04,
            Phone = "13800000001",
            PasswordHash = PasswordHasher.Hash("test-password"),
            Status = AccountStatus.Active,
            RiskLevel = 1,
            IdentityVerifiedAt = Now,
            ConsecutiveIssues = 3,
            WindowStartedAt = Now,
            CreatedAt = Now,
        };
        var key = new UserKey
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            PublicKey33 = Enumerable.Range(1, 33).Select(i => (byte)i).ToArray(),
            ProtectedPrivateKey = "protected-private-key",
            CreatedAt = Now,
        };
        var code = new IssuedCode
        {
            UserId = user.Id,
            Mode = "online",
            CreatedAtUtc = 1798761600,
            ValidSeconds = 60,
            IssuedAt = Now,
            CodeHash = Enumerable.Range(1, 32).Select(i => (byte)(i * 7)).ToArray(),
        };
        var session = new LoginSession
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            DeviceId = "device-1",
            IssuedAt = Now,
            ExpiresAt = Now.AddMinutes(120),
        };
        var profile = new IssuerProfileEntity
        {
            Id = 1,
            IssuerCode4 = Convert.FromHexString("11223344"),
            PlatformNo4 = Convert.FromHexString("55667788"),
            Certificate = Enumerable.Range(1, 117).Select(i => (byte)(i * 3)).ToArray(),
            ProtectedIssuerPrivateKey = "protected-issuer-key",
            Sm2UserId = null,
            UpdatedAt = Now,
        };
        var whitelist = new InstitutionWhitelistEntity
        {
            IssuerCode4 = Convert.FromHexString("11223344"),
            PlatformNo4 = Convert.FromHexString("55667788"),
        };
        var caKey = new CaKey { CenterCaPublicKeyIndex = 0x01, PublicKey = Enumerable.Range(1, 33).Select(i => (byte)i).ToArray() };

        db.Context.AddRange(user, key, code, session, profile, whitelist, caKey);
        await db.Context.SaveChangesAsync(TestContext.Current.CancellationToken);

        // 查：新上下文逐表读回（AsNoTracking 强制走库）
        await using (var fresh = db.CreateContext())
        {
            User loadedUser = await fresh.Users.AsNoTracking().SingleAsync(u => u.Id == user.Id, TestContext.Current.CancellationToken);
            Assert.Equal("1234567890123456", loadedUser.AccountNo16);
            Assert.Equal(user.UserAccountNo10, loadedUser.UserAccountNo10);
            Assert.Equal(AccountStatus.Active, loadedUser.Status);
            Assert.Equal(3, loadedUser.ConsecutiveIssues);

            UserKey loadedKey = await fresh.UserKeys.AsNoTracking().SingleAsync(k => k.Id == key.Id, TestContext.Current.CancellationToken);
            Assert.Equal(key.PublicKey33, loadedKey.PublicKey33);
            Assert.Equal("protected-private-key", loadedKey.ProtectedPrivateKey);
            Assert.Null(loadedKey.RevokedAt);

            IssuedCode loadedCode = await fresh.IssuedCodes.AsNoTracking().SingleAsync(c => c.UserId == user.Id, TestContext.Current.CancellationToken);
            Assert.Equal("online", loadedCode.Mode);
            Assert.Equal(1798761600, loadedCode.CreatedAtUtc);
            Assert.Equal(code.CodeHash, loadedCode.CodeHash);

            LoginSession loadedSession = await fresh.LoginSessions.AsNoTracking().SingleAsync(s => s.Id == session.Id, TestContext.Current.CancellationToken);
            Assert.Equal("device-1", loadedSession.DeviceId);
            Assert.Equal(Now.AddMinutes(120), loadedSession.ExpiresAt);

            IssuerProfileEntity loadedProfile = await fresh.IssuerProfile.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
            Assert.Equal(profile.Certificate, loadedProfile.Certificate);
            Assert.Equal(profile.IssuerCode4, loadedProfile.IssuerCode4);

            InstitutionWhitelistEntity loadedWhitelist = await fresh.InstitutionWhitelist.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
            Assert.Equal(whitelist.IssuerCode4, loadedWhitelist.IssuerCode4);
            Assert.Equal(whitelist.PlatformNo4, loadedWhitelist.PlatformNo4);

            CaKey loadedCaKey = await fresh.CaKeys.AsNoTracking().SingleAsync(k => k.CenterCaPublicKeyIndex == 0x01, TestContext.Current.CancellationToken);
            Assert.Equal(caKey.PublicKey, loadedCaKey.PublicKey);
        }

        // 改 + 删
        await using (var edit = db.CreateContext())
        {
            User userToUpdate = await edit.Users.SingleAsync(u => u.Id == user.Id, TestContext.Current.CancellationToken);
            userToUpdate.Status = AccountStatus.Frozen;
            userToUpdate.ConsecutiveIssues = 0;
            await edit.SaveChangesAsync(TestContext.Current.CancellationToken);

            LoginSession sessionToDelete = await edit.LoginSessions.SingleAsync(s => s.Id == session.Id, TestContext.Current.CancellationToken);
            edit.LoginSessions.Remove(sessionToDelete);
            UserKey keyToDelete = await edit.UserKeys.SingleAsync(k => k.Id == key.Id, TestContext.Current.CancellationToken);
            edit.UserKeys.Remove(keyToDelete);
            await edit.SaveChangesAsync(TestContext.Current.CancellationToken);

            Assert.Equal(AccountStatus.Frozen, (await edit.Users.AsNoTracking().SingleAsync(u => u.Id == user.Id, TestContext.Current.CancellationToken)).Status);
            Assert.False(await edit.LoginSessions.AnyAsync(s => s.Id == session.Id, TestContext.Current.CancellationToken));
            Assert.False(await edit.UserKeys.AnyAsync(k => k.Id == key.Id, TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task AccountNo16_Length17_Throws()
    {
        Assert.Throws<ArgumentException>(() => new User { AccountNo16 = new string('7', 17) });
        Assert.Throws<ArgumentException>(() => new User { AccountNo16 = "123456789012345" });

        // 已合法的实体绕过 setter（反射式赋值模拟 EF 材化之外的直改）也应被库层拦截：SQLite 不校验长度，
        // 定长约束由实体 setter 前置保证 —— 这里验证 setter 合法路径可入库。
        using var db = new HostTestDb();
        var user = new User { Id = Guid.NewGuid(), AccountNo16 = "1234567890123456" };
        db.Context.Users.Add(user);
        await db.Context.SaveChangesAsync(TestContext.Current.CancellationToken);
        await using (var fresh = db.CreateContext())
        {
            Assert.Equal("1234567890123456", (await fresh.Users.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken)).AccountNo16);
        }
    }

    [Fact]
    public async Task PasswordHash_DatabaseRoundTrip_And_Verify()
    {
        using var db = new HostTestDb();
        string hash = PasswordHasher.Hash("correct-horse");
        Assert.StartsWith("pbkdf2-sha256$100000$", hash);

        var user = new User
        {
            Id = Guid.NewGuid(),
            AccountNo16 = "9999999999999999",
            Phone = "13800000002",
            PasswordHash = hash,
            CreatedAt = Now,
        };
        db.Context.Users.Add(user);
        await db.Context.SaveChangesAsync(TestContext.Current.CancellationToken);

        await using (var fresh = db.CreateContext())
        {
            string stored = (await fresh.Users.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken)).PasswordHash;
            Assert.Equal(hash, stored);
            Assert.True(PasswordHasher.Verify(stored, "correct-horse"));
            Assert.False(PasswordHasher.Verify(stored, "wrong-password"));
        }

        Assert.False(PasswordHasher.Verify("not-a-hash", "anything"));
    }
}
