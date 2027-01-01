using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Jtt1179.Verifier;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Jtt1179.Host.Admin;

/// <summary>POST /api/v1/admin/issuer-profile 请求：全部要求已认证 + 策略 "admin"。</summary>
public sealed record IssuerProfileRequest(string IssuerCodeHex, string PlatformNoHex, string ExpiryMMYYHex, string RecordNoHex);

/// <summary>POST /api/v1/admin/certificate-request 请求。</summary>
public sealed record CertificateFetchRequest(string ExpiryMMYYHex, string RecordNoHex);

/// <summary>PUT /api/v1/admin/certificate 请求。</summary>
public sealed record CertificateInstallRequest(string CertificateHex, string CenterCaPublicKeyHex);

/// <summary>PUT /api/v1/admin/whitelist 请求（整体替换 institution_whitelist）。</summary>
public sealed record WhitelistReplaceRequest(List<WhitelistItem>? Items);

/// <summary>白名单条目：发卡机构代码 + 发码平台编号（hex）。</summary>
public sealed record WhitelistItem(string IssuerCodeHex, string PlatformNoHex);

/// <summary>PUT /api/v1/admin/ca-keys 请求：中心公钥索引 upsert。</summary>
public sealed record CaKeyUpsertRequest(int Index, string PublicKeyHex);

/// <summary>管理 API（WP5.4）：机构档案 / 证书请求与安装 / 白名单 / 中心公钥 / 状态查询。</summary>
public static class AdminEndpoints
{
    /// <summary>issuer_profile 单行主键（6.6.1 平台仅一个发卡机构身份）。</summary>
    private const int ProfileId = 1;

    public static RouteGroupBuilder MapAdminEndpoints(this RouteGroupBuilder group)
    {
        RouteGroupBuilder admin = group.MapGroup("/admin").RequireAuthorization("admin");
        admin.MapPost("/issuer-profile", IssuerProfileAsync);
        admin.MapPost("/certificate-request", CertificateRequestAsync);
        admin.MapPut("/certificate", InstallCertificateAsync);
        admin.MapPut("/whitelist", ReplaceWhitelistAsync);
        admin.MapPut("/ca-keys", UpsertCaKeyAsync);
        admin.MapGet("/status", StatusAsync);
        return group;
    }

    // ── POST /admin/issuer-profile：生成机构密钥对并建立单行档案（证书列先空）──

    private static async Task<IResult> IssuerProfileAsync(
        IssuerProfileRequest request, IssuerDbContext db, KeyProtector protector,
        IOptions<IssuerOptions> issuerOptions, TimeProvider clock, CancellationToken ct)
    {
        byte[]? issuerCode = ParseHexExact(request.IssuerCodeHex, 4);
        byte[]? platformNo = ParseHexExact(request.PlatformNoHex, 4);
        byte[]? expiry = ParseHexExact(request.ExpiryMMYYHex, 2);
        byte[]? recordNo = ParseHexExact(request.RecordNoHex, 3);
        if (issuerCode is null || platformNo is null || expiry is null || recordNo is null)
        {
            return InvalidRequest();
        }

        if (await db.IssuerProfile.AnyAsync(p => p.Id == ProfileId, ct))
        {
            return Results.Json(new { error = "already-exists" }, statusCode: StatusCodes.Status409Conflict);
        }

        Sm2KeyPair keys = Sm2.GenerateKeyPair();
        db.IssuerProfile.Add(new IssuerProfileEntity
        {
            Id = ProfileId,
            IssuerCode4 = issuerCode,
            PlatformNo4 = platformNo,
            Certificate = [],
            ProtectedIssuerPrivateKey = protector.Protect(keys.PrivateKey32),
            Sm2UserId = issuerOptions.Value.Sm2UserId,
            UpdatedAt = clock.GetUtcNow(),
        });
        await db.SaveChangesAsync(ct);
        return Results.Ok(new
        {
            issuerCodeHex = ToLowerHex(issuerCode),
            platformNoHex = ToLowerHex(platformNo),
            publicKeyCompressedHex = ToLowerHex(keys.PublicKeyCompressed33),
        });
    }

    // ── POST /admin/certificate-request：表 17 请求文件（机构私钥签名第 1～11 字段）──

    private static async Task<IResult> CertificateRequestAsync(
        CertificateFetchRequest request, IssuerDbContext db, KeyProtector protector, CancellationToken ct)
    {
        byte[]? expiry = ParseHexExact(request.ExpiryMMYYHex, 2);
        byte[]? recordNo = ParseHexExact(request.RecordNoHex, 3);
        if (expiry is null || recordNo is null)
        {
            return InvalidRequest();
        }

        IssuerProfileEntity? profile = await db.IssuerProfile.AsNoTracking()
            .SingleOrDefaultAsync(p => p.Id == ProfileId, ct);
        if (profile is null)
        {
            return NoProfile();
        }

        byte[] privateKey32 = protector.Unprotect(profile.ProtectedIssuerPrivateKey);
        Sm2KeyPair keys = Sm2.FromPrivateKey(privateKey32);
        IssuerCertificateRequest signed = CertificateAuthority.SignRequest(
            CertificateAuthority.CreateRequest(profile.IssuerCode4, expiry, recordNo, keys),
            privateKey32);
        return Results.Ok(new
        {
            requestHex = ToLowerHex(signed.ToBytes()),
            publicKeyCompressedHex = ToLowerHex(keys.PublicKeyCompressed33),
        });
    }

    // ── PUT /admin/certificate：安装表 18 证书（中心公钥验证链）并登记中心公钥 ──

    private static async Task<IResult> InstallCertificateAsync(
        CertificateInstallRequest request, IssuerDbContext db,
        CertificateAuthorityRegistry registry, TimeProvider clock, CancellationToken ct)
    {
        byte[]? certificateBytes = ParseHexExact(request.CertificateHex, IssuerCertificate.Length);
        byte[]? centerPublicKey = ParseCenterPublicKey(request.CenterCaPublicKeyHex);
        if (certificateBytes is null || centerPublicKey is null)
        {
            return InvalidRequest();
        }

        IssuerProfileEntity? profile = await db.IssuerProfile.SingleOrDefaultAsync(p => p.Id == ProfileId, ct);
        if (profile is null)
        {
            return NoProfile();
        }

        IssuerCertificate certificate;
        try
        {
            certificate = IssuerCertificate.Parse(certificateBytes);
        }
        catch (QrCodeException)
        {
            return InvalidRequest();
        }

        if (!CertificateAuthority.VerifyCertificate(certificate, centerPublicKey))
        {
            return Results.Json(new { error = "certificate-invalid" }, statusCode: StatusCodes.Status400BadRequest);
        }

        if (!certificate.IssuerId.AsSpan().SequenceEqual(profile.IssuerCode4))
        {
            return Results.Json(new { error = "issuer-mismatch" }, statusCode: StatusCodes.Status400BadRequest);
        }

        DateOnly expiryEnd;
        try
        {
            expiryEnd = certificate.GetExpiryEnd();
        }
        catch (FormatException)
        {
            // 失效日期无法按 BCD MMYY 解析（如验收用例 "0001"）按过期处理（WP5.4 验收 5)）
            return CertificateExpired();
        }

        if (expiryEnd < DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime))
        {
            return CertificateExpired();
        }

        profile.Certificate = certificateBytes;
        profile.UpdatedAt = clock.GetUtcNow();
        CaKey? caKey = await db.CaKeys.SingleOrDefaultAsync(
            k => k.CenterCaPublicKeyIndex == certificate.CenterCaPublicKeyIndex, ct);
        if (caKey is null)
        {
            db.CaKeys.Add(new CaKey
            {
                CenterCaPublicKeyIndex = certificate.CenterCaPublicKeyIndex,
                PublicKey = centerPublicKey,
            });
        }
        else
        {
            caKey.PublicKey = centerPublicKey;
        }

        await db.SaveChangesAsync(ct);
        registry.Add(certificate.CenterCaPublicKeyIndex, centerPublicKey);
        return Results.Ok(new
        {
            centerCaPublicKeyIndex = (int)certificate.CenterCaPublicKeyIndex,
            issuerIdHex = ToLowerHex(certificate.IssuerId),
            expiryEnd = expiryEnd.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
        });
    }

    // ── PUT /admin/whitelist：整体替换（先删后插，单次 SaveChanges 同一事务）──

    private static async Task<IResult> ReplaceWhitelistAsync(
        WhitelistReplaceRequest request, IssuerDbContext db, CancellationToken ct)
    {
        var rows = new List<InstitutionWhitelistEntity>();
        if (request.Items is not null)
        {
            foreach (WhitelistItem item in request.Items)
            {
                byte[]? issuerCode = ParseHexExact(item.IssuerCodeHex, 4);
                byte[]? platformNo = ParseHexExact(item.PlatformNoHex, 4);
                if (issuerCode is null || platformNo is null)
                {
                    return InvalidRequest();
                }

                bool duplicated = rows.Any(existing
                    => existing.IssuerCode4.AsSpan().SequenceEqual(issuerCode)
                    && existing.PlatformNo4.AsSpan().SequenceEqual(platformNo));
                if (!duplicated)
                {
                    rows.Add(new InstitutionWhitelistEntity { IssuerCode4 = issuerCode, PlatformNo4 = platformNo });
                }
            }
        }

        List<InstitutionWhitelistEntity> existing = await db.InstitutionWhitelist.ToListAsync(ct);
        db.InstitutionWhitelist.RemoveRange(existing);
        db.InstitutionWhitelist.AddRange(rows);
        await db.SaveChangesAsync(ct);
        return Results.Ok(new { count = rows.Count });
    }

    // ── PUT /admin/ca-keys：中心公钥 upsert（库 + 单例注册表同步生效）──

    private static async Task<IResult> UpsertCaKeyAsync(
        CaKeyUpsertRequest request, IssuerDbContext db, CertificateAuthorityRegistry registry, CancellationToken ct)
    {
        byte[]? publicKey = ParseCenterPublicKey(request.PublicKeyHex);
        if (publicKey is null || request.Index is < 0 or > 255)
        {
            return InvalidRequest();
        }

        byte index = (byte)request.Index;
        CaKey? existing = await db.CaKeys.SingleOrDefaultAsync(k => k.CenterCaPublicKeyIndex == index, ct);
        if (existing is null)
        {
            db.CaKeys.Add(new CaKey { CenterCaPublicKeyIndex = index, PublicKey = publicKey });
        }
        else
        {
            existing.PublicKey = publicKey;
        }

        await db.SaveChangesAsync(ct);
        registry.Add(index, publicKey);
        return Results.Ok(new { index = (int)index });
    }

    // ── GET /admin/status：档案/证书/白名单/中心公钥概况（不含任何私钥）──

    private static async Task<IResult> StatusAsync(IssuerDbContext db, CancellationToken ct)
    {
        IssuerProfileEntity? profile = await db.IssuerProfile.AsNoTracking()
            .SingleOrDefaultAsync(p => p.Id == ProfileId, ct);
        bool hasCertificate = profile is { Certificate.Length: IssuerCertificate.Length };
        string? certificateExpiryEnd = null;
        if (hasCertificate)
        {
            try
            {
                certificateExpiryEnd = IssuerCertificate.Parse(profile!.Certificate)
                    .GetExpiryEnd()
                    .ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            }
            catch (Exception ex) when (ex is QrCodeException or FormatException)
            {
                certificateExpiryEnd = null;
            }
        }

        List<int> caKeyIndexes = (await db.CaKeys.ToListAsync(ct))
            .Select(k => (int)k.CenterCaPublicKeyIndex)
            .OrderBy(index => index)
            .ToList();
        return Results.Ok(new
        {
            hasProfile = profile is not null,
            hasCertificate,
            issuerCodeHex = profile is null ? null : ToLowerHex(profile.IssuerCode4),
            platformNoHex = profile is null ? null : ToLowerHex(profile.PlatformNo4),
            certificateExpiryEnd,
            whitelistCount = await db.InstitutionWhitelist.CountAsync(ct),
            caKeyIndexes,
        });
    }

    // ── 助手 ──

    private static IResult InvalidRequest()
        => Results.Json(new { error = "invalid-request" }, statusCode: StatusCodes.Status400BadRequest);

    private static IResult NoProfile()
        => Results.Json(new { error = "no-profile" }, statusCode: StatusCodes.Status409Conflict);

    private static IResult CertificateExpired()
        => Results.Json(new { error = "certificate-expired" }, statusCode: StatusCodes.Status400BadRequest);

    /// <summary>精确长度 hex 解码；长度不符或含非 hex 字符返回 null。</summary>
    private static byte[]? ParseHexExact(string? value, int byteLength)
    {
        if (value is null || value.Length != byteLength * 2)
        {
            return null;
        }

        try
        {
            return Convert.FromHexString(value);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>中心公钥：33B 压缩或 65B 非压缩。</summary>
    private static byte[]? ParseCenterPublicKey(string? hex) => hex switch
    {
        { Length: 66 } => ParseHexExact(hex, 33),
        { Length: 130 } => ParseHexExact(hex, 65),
        _ => null,
    };

    private static string ToLowerHex(ReadOnlySpan<byte> bytes)
        => Convert.ToHexString(bytes).ToLowerInvariant();
}
