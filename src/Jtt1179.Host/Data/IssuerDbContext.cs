using Microsoft.EntityFrameworkCore;

namespace Jtt1179.Host.Data;

/// <summary>
/// 发码平台数据库上下文。表名小写蛇形；byte[] 列定长（HasMaxLength + IsFixedLength）；
/// DateTimeOffset 统一 UTC；枚举按 int 存储。开发 SQLite / 生产 PostgreSQL（由 Database:Provider 选择）。
/// </summary>
public sealed class IssuerDbContext(DbContextOptions<IssuerDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();

    public DbSet<UserKey> UserKeys => Set<UserKey>();

    public DbSet<IssuedCode> IssuedCodes => Set<IssuedCode>();

    public DbSet<LoginSession> LoginSessions => Set<LoginSession>();

    public DbSet<IssuerProfileEntity> IssuerProfile => Set<IssuerProfileEntity>();

    public DbSet<InstitutionWhitelistEntity> InstitutionWhitelist => Set<InstitutionWhitelistEntity>();

    public DbSet<CaKey> CaKeys => Set<CaKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>(entity =>
        {
            entity.ToTable("users");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.AccountNo16).IsRequired().HasMaxLength(User.AccountNoLength).IsFixedLength();
            entity.Property(x => x.UserAccountNo10).IsRequired().HasMaxLength(10).IsFixedLength();
            entity.Property(x => x.Phone).HasMaxLength(32);
            entity.Property(x => x.PasswordHash).IsRequired().HasMaxLength(256);
            entity.Property(x => x.Status).HasConversion<int>();
            entity.HasIndex(x => x.AccountNo16).IsUnique();
            entity.HasIndex(x => x.Phone).IsUnique();
        });

        modelBuilder.Entity<UserKey>(entity =>
        {
            entity.ToTable("user_keys");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.PublicKey33).IsRequired().HasMaxLength(33).IsFixedLength();
            entity.Property(x => x.ProtectedPrivateKey).IsRequired();
            entity.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            entity.HasIndex(x => x.UserId);
        });

        modelBuilder.Entity<IssuedCode>(entity =>
        {
            entity.ToTable("issued_codes");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Mode).IsRequired().HasMaxLength(8);
            entity.Property(x => x.CodeHash).IsRequired().HasMaxLength(32).IsFixedLength();
            entity.HasIndex(x => x.UserId);
        });

        modelBuilder.Entity<LoginSession>(entity =>
        {
            entity.ToTable("login_sessions");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.DeviceId).IsRequired().HasMaxLength(64);
            entity.HasIndex(x => x.UserId);
        });

        modelBuilder.Entity<IssuerProfileEntity>(entity =>
        {
            entity.ToTable("issuer_profile");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.IssuerCode4).IsRequired().HasMaxLength(4).IsFixedLength();
            entity.Property(x => x.PlatformNo4).IsRequired().HasMaxLength(4).IsFixedLength();
            entity.Property(x => x.Certificate).IsRequired().HasMaxLength(117).IsFixedLength();
            entity.Property(x => x.ProtectedIssuerPrivateKey).IsRequired();
        });

        modelBuilder.Entity<InstitutionWhitelistEntity>(entity =>
        {
            entity.ToTable("institution_whitelist");
            entity.HasKey(x => new { x.IssuerCode4, x.PlatformNo4 });
            entity.Property(x => x.IssuerCode4).IsRequired().HasMaxLength(4).IsFixedLength();
            entity.Property(x => x.PlatformNo4).IsRequired().HasMaxLength(4).IsFixedLength();
        });

        modelBuilder.Entity<CaKey>(entity =>
        {
            entity.ToTable("ca_keys");
            entity.HasKey(x => x.CenterCaPublicKeyIndex);
            entity.Property(x => x.PublicKey).IsRequired();
        });
    }
}
