using Jtt1179.Core;

namespace Jtt1179.Issuer;

/// <summary>发码平台档案：机构身份、发码平台编号、机构证书与机构私钥（6.6.1 发码流程的机构侧输入）。</summary>
public sealed record IssuerProfile(
    byte[] IssuerCode4,
    byte[] PlatformNo4,
    IssuerCertificate Certificate,
    byte[] IssuerPrivateKey32,
    string? Sm2UserId = null);

/// <summary>
/// 生码请求（6.3.1 a) 客户端采集的申请信息）。用户公钥为空时由用户私钥推导；
/// 非空时必须与私钥推导结果一致，否则拒绝（防公钥错绑）。
/// </summary>
public sealed record IssueRequest(
    string PaymentAccountNo,
    byte[] UserAccountNo10,
    byte UserAccountType,
    uint SingleTransactionLimit,
    byte[]? UserPublicKey33 = null,
    byte[]? IssuerCustomData = null);

/// <summary>发码选项：当前时间、二维码有效时间（9.5 a) 分钟级时效可调）与授权过期时间。</summary>
public sealed record IssueOptions(DateTimeOffset Now, ushort ValidSeconds, uint AuthorizationExpiryUtc);

/// <summary>联机发码结果：完整码值、码数据与有效期时刻。</summary>
public sealed record IssuedQrCode(byte[] Bytes, QrCodeData Data, DateTimeOffset ExpiresAt);
