using Jtt1179.Core;
using Jtt1179.Crypto;

namespace Jtt1179.Verifier;

/// <summary>
/// 验码编排（6.3.2 受理终端验证二维码 + 6.6.2 受理终端验签流程，PLAN §5 M3 WP3.2）：
/// 解码 → 中心 CA 验证书 → 发卡机构授权签名 → 用户私钥签名 → 白名单 → 有效期 → 防重放。
/// 步骤与结果码顺序固定，每步失败即返回；Detail 为英文短码；失败分支 Data 一律 null。
/// 本项目只依赖 Core/Crypto，不复用发码端签名编排（独立测试神谕）。
/// </summary>
public sealed class QrCodeVerifier(
    CertificateAuthorityRegistry registry,
    IInteroperableInstitutionSet institutions,
    IReplayStore replayStore,
    TimeProvider clock,
    TimeSpan clockSkew = default,
    string? sm2UserId = null)
{
    /// <summary>验证完整码值（332～364B），返回结果码与解析数据。</summary>
    public async ValueTask<VerificationReport> VerifyAsync(ReadOnlyMemory<byte> qrBytes, CancellationToken ct = default)
    {
        string userId = sm2UserId ?? Sm2.DefaultUserId;

        // 1) 6.3.2 a)：结构解码（含版本号 0x80～0xFF）
        if (!QrCodeCodec.TryDecode(qrBytes.Span, out QrCodeData data, out QrCodeError decodeError))
        {
            return decodeError == QrCodeError.BadVersion
                ? Fail(VerifyResult.BadVersion, "decode:BadVersion")
                : Fail(VerifyResult.Malformed, "decode:" + decodeError);
        }

        // 2) b)1)：中心公钥验证发卡机构公钥证书（先索引后签名）
        if (!registry.TryGet(data.Certificate.CenterCaPublicKeyIndex, out byte[] centerPublicKey))
        {
            return Fail(VerifyResult.CertificateInvalid, "ca-index-missing");
        }

        if (!Sm2.Verify(centerPublicKey, data.Certificate.SignedBytes().Span, data.Certificate.Signature, userId))
        {
            return Fail(VerifyResult.CertificateInvalid, "ca-signature-invalid");
        }

        // 3) b)2)：证书公钥验证发卡机构授权签名（覆盖第 3～14 字段；Raw[1..] 去掉 0x15 格式字节）
        if (!Sm2.Verify(data.Certificate.PublicKey, data.IssuerSignedBytes().Span,
                data.IssuerSignature.Raw.Span[1..], userId))
        {
            return Fail(VerifyResult.IssuerSignatureInvalid, "issuer-signature-invalid");
        }

        // 4) b)3)：用户公钥验证用户私钥签名（覆盖第 1～16 字段）
        if (!Sm2.Verify(data.UserPublicKey, data.UserSignedBytes().Span,
                data.UserSignature.Raw.Span[1..], userId))
        {
            return Fail(VerifyResult.UserSignatureInvalid, "user-signature-invalid");
        }

        // 5) c)：发卡机构代码 + 发码平台编号白名单（Q4：与证书发卡机构标识同值精确比对）
        if (!institutions.Contains(data.IssuerCode, data.PlatformNo))
        {
            return Fail(VerifyResult.InstitutionNotListed, "institution-not-listed");
        }

        // 6) d)：有效期——证书 MMYY 末日 → 授权过期时间 → 二维码有效期/生成时间
        DateTimeOffset now = clock.GetUtcNow();
        if (DateOnly.FromDateTime(now.UtcDateTime) > data.Certificate.GetExpiryEnd())
        {
            return Fail(VerifyResult.CertificateExpired, "certificate-expired");
        }

        long skewSeconds = (long)clockSkew.TotalSeconds;
        if (data.AuthorizationExpiryUtc != 0
            && now.ToUnixTimeSeconds() > data.AuthorizationExpiryUtc + skewSeconds)
        {
            return Fail(VerifyResult.AuthorizationExpired, "authorization-expired");
        }

        DateTimeOffset created = DateTimeOffset.FromUnixTimeSeconds(data.CreatedAtUtc);
        DateTimeOffset expiresAt = created.AddSeconds(data.ValidSeconds);
        if (now > expiresAt + clockSkew)
        {
            return Fail(VerifyResult.QrExpired, "qr-expired");
        }

        if (created > now + clockSkew)
        {
            return Fail(VerifyResult.NotYetValid, "not-yet-valid");
        }

        // 7) 9.4 b) 防重放：登记窗口 = 过期时刻 + 时钟偏差 − 当前时间
        if (!await replayStore.TryBeginAsync(qrBytes, expiresAt + clockSkew - now, ct))
        {
            return Fail(VerifyResult.Replay, "replay");
        }

        // 8) 全部通过
        return new VerificationReport(VerifyResult.Ok, data, "ok");
    }

    private static VerificationReport Fail(VerifyResult result, string detail) => new(result, null, detail);
}
