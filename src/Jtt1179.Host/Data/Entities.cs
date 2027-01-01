using Jtt1179.Issuer;

namespace Jtt1179.Host.Data;

/// <summary>用户账户（users 表）：支付账户号 16B ans、用户账户号 10B、状态与发码风控计数（9.5 c)）。</summary>
public sealed class User
{
    /// <summary>支付账户号定长（表 2 第 4 字段，16B ans）。</summary>
    public const int AccountNoLength = 16;

    private string _accountNo16 = "";

    public Guid Id { get; set; }

    /// <summary>支付账户号（16 字符 ans）；长度不符抛 ArgumentException（定长列约束前置校验）。</summary>
    public string AccountNo16
    {
        get => _accountNo16;
        set => _accountNo16 = value.Length == AccountNoLength
            ? value
            : throw new ArgumentException("AccountNo16 必须为 " + AccountNoLength + " 字符，实际 " + value.Length, nameof(value));
    }

    /// <summary>用户账户号（表 2 第 5 字段，10B，发卡机构账户管理平台定义）。</summary>
    public byte[] UserAccountNo10 { get; set; } = [];

    /// <summary>用户账户类型（表 2 第 8 字段）。</summary>
    public byte AccountType { get; set; }

    /// <summary>手机号（登录凭证，唯一）。</summary>
    public string? Phone { get; set; }

    /// <summary>PBKDF2-SHA256 口令哈希（PasswordHasher 格式）。</summary>
    public string PasswordHash { get; set; } = "";

    /// <summary>账户状态（Jtt1179.Issuer.AccountStatus：Active/Frozen/Closed）。</summary>
    public AccountStatus Status { get; set; } = AccountStatus.Active;

    /// <summary>风控等级（9.5 c)，超过 MaxRiskLevel 拒绝发码）。</summary>
    public int RiskLevel { get; set; }

    /// <summary>最近一次身份复核通过时刻（9.5 c)/9.6；30 分钟内视为近期已验证）。</summary>
    public DateTimeOffset? IdentityVerifiedAt { get; set; }

    /// <summary>当前窗口内连续生码次数。</summary>
    public int ConsecutiveIssues { get; set; }

    /// <summary>连续生码窗口起点（超过 IssueWindowSeconds 计数清零）。</summary>
    public DateTimeOffset? WindowStartedAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>用户密钥（user_keys 表）：33B 压缩公钥 + KeyProtector 密文私钥；当前密钥 = 最新且未撤销。</summary>
public sealed class UserKey
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    public byte[] PublicKey33 { get; set; } = [];

    public string ProtectedPrivateKey { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>私钥一次性交付时刻（H-2 缓解，M6c WP6.9b）；null = 尚未经 /qrcode/key 交付。</summary>
    public DateTimeOffset? DeliveredAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>发码审计（issued_codes 表）：只存码内时间/有效期与码值哈希，不存码值。</summary>
public sealed class IssuedCode
{
    public long Id { get; set; }

    public Guid UserId { get; set; }

    /// <summary>"online" / "offline"。</summary>
    public string Mode { get; set; } = "";

    /// <summary>码内第 16 字段（二维码生成时间，1970 UTC 秒）。</summary>
    public long CreatedAtUtc { get; set; }

    /// <summary>码内第 12 字段（二维码有效时间，秒）。</summary>
    public int ValidSeconds { get; set; }

    public DateTimeOffset IssuedAt { get; set; }

    /// <summary>码值 SHA-256（联机=完整码值；脱机=载体 IssuerSignedBytes）。</summary>
    public byte[] CodeHash { get; set; } = [];
}

/// <summary>登录会话（login_sessions 表）：Id = JWT jti；9.5 b) 单终端，新登录撤销旧会话。</summary>
public sealed class LoginSession
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    /// <summary>设备标识（最长 64）。</summary>
    public string DeviceId { get; set; } = "";

    public DateTimeOffset IssuedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>发码平台档案（issuer_profile 表，单行 Id=1）：机构代码/平台编号/117B 证书/密文机构私钥。</summary>
public sealed class IssuerProfileEntity
{
    public int Id { get; set; }

    public byte[] IssuerCode4 { get; set; } = [];

    public byte[] PlatformNo4 { get; set; } = [];

    /// <summary>表 18 发卡机构公钥证书（117B）。</summary>
    public byte[] Certificate { get; set; } = [];

    /// <summary>KeyProtector 密文保护的机构私钥（32B）。</summary>
    public string ProtectedIssuerPrivateKey { get; set; } = "";

    public string? Sm2UserId { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>互联互通机构白名单（institution_whitelist 表）：(发卡机构代码, 发码平台编号) 复合主键。</summary>
public sealed class InstitutionWhitelistEntity
{
    public byte[] IssuerCode4 { get; set; } = [];

    public byte[] PlatformNo4 { get; set; } = [];
}

/// <summary>中心 CA 公钥（ca_keys 表）：按索引登记，验证证书用。</summary>
public sealed class CaKey
{
    public byte CenterCaPublicKeyIndex { get; set; }

    public byte[] PublicKey { get; set; } = [];
}
