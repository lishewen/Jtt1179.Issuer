using Jtt1179.Core;

namespace Jtt1179.Verifier;

/// <summary>验码结果码（WP3.2 顺序 = 6.3.2 流程：解码 → 证书 → 发卡机构签名 → 用户签名 → 白名单 → 有效期 → 防重放）。</summary>
public enum VerifyResult
{
    /// <summary>验证通过。</summary>
    Ok,
    /// <summary>码值结构非法（解码失败，版本号除外）。</summary>
    Malformed,
    /// <summary>版本号非法（6.3.2 a)：版本不在 0x80～0xFF）。</summary>
    BadVersion,
    /// <summary>发卡机构公钥证书无效：中心公钥索引未注册或中心验签失败（6.3.2 b)1)）。</summary>
    CertificateInvalid,
    /// <summary>发卡机构授权签名验证失败（6.3.2 b)2)）。</summary>
    IssuerSignatureInvalid,
    /// <summary>用户私钥签名验证失败（6.3.2 b)3)）。</summary>
    UserSignatureInvalid,
    /// <summary>（发卡机构代码, 发码平台编号）不在互联互通白名单（6.3.2 c)）。</summary>
    InstitutionNotListed,
    /// <summary>发卡机构公钥证书已过有效期（6.3.2 d)：MMYY 当月最后一天）。</summary>
    CertificateExpired,
    /// <summary>支付账户系统授权已过期（6.3.2 d)）。</summary>
    AuthorizationExpired,
    /// <summary>二维码已过有效期（生成时间 + 有效时间，含时钟偏差）。</summary>
    QrExpired,
    /// <summary>二维码生成时间晚于当前时间（含时钟偏差）。</summary>
    NotYetValid,
    /// <summary>同一码值重复提交（9.4 b) 防重放）。</summary>
    Replay,
}

/// <summary>验码结果：结果码 + 解析出的码数据（仅 Ok 非空）+ 英文短码明细。</summary>
public sealed record VerificationReport(VerifyResult Result, QrCodeData? Data, string Detail);
