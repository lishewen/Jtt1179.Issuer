namespace Jtt1179.Host.Data;

/// <summary>"Database" 配置节：Provider = Sqlite | Postgres。</summary>
public sealed class DatabaseOptions
{
    public string Provider { get; set; } = "Sqlite";

    public string ConnectionString { get; set; } = "";
}

/// <summary>"Jwt" 配置节：HS256 签发/验证参数（SigningKey base64 ≥32 字节）。</summary>
public sealed class JwtOptions
{
    public string SigningKey { get; set; } = "";

    public string Issuer { get; set; } = "";

    public string Audience { get; set; } = "";

    public int LifetimeMinutes { get; set; } = 120;
}

/// <summary>"Issuer" 配置节：发码策略与联机授权参数。</summary>
public sealed class IssuerOptions
{
    public string? Sm2UserId { get; set; }

    public int ValidSeconds { get; set; } = 60;

    public int AuthorizationLifetimeMinutes { get; set; } = 1440;

    public int MaxConsecutiveIssues { get; set; } = 10;

    public int IssueWindowSeconds { get; set; } = 60;

    public int MaxRiskLevel { get; set; } = 2;

    public int RefreshMinIntervalSeconds { get; set; } = 55;

    /// <summary>私钥下发要求的身份复核时限（分钟；H-2 缓解，M6c WP6.9b，默认 5）。</summary>
    public int KeyDeliveryVerifyMinutes { get; set; } = 5;

    /// <summary>单次消费金额上限（表 2 第 9 字段，单位"分"，Q6；Q18 已定可配，WP5.8）。</summary>
    public uint SingleTransactionLimit { get; set; } = 500;
}

/// <summary>"Keys" 配置节：主密钥（base64 16 字节，KeyProtector SM4-GCM）。</summary>
public sealed class KeysOptions
{
    public string MasterKey { get; set; } = "";

    /// <summary>主密钥文件（内容 base64 16 字节）；解析顺序见 MasterKeyResolver（WP5.8）。</summary>
    public string? MasterKeyFile { get; set; }
}

/// <summary>"Seed" 配置节：库为空时创建 admin 用户（可空）。</summary>
public sealed class SeedOptions
{
    public string? AdminPhone { get; set; }

    public string? AdminPassword { get; set; }
}

/// <summary>"Otp" 配置节：ExposeInResponse 仅测试用，生产禁止开启。</summary>
public sealed class OtpOptions
{
    public bool ExposeInResponse { get; set; }
}
