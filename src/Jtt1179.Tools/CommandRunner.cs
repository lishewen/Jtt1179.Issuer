using System.Globalization;
using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Jtt1179.Host.Data;
using Jtt1179.Issuer;
using Jtt1179.Verifier;
using Microsoft.EntityFrameworkCore;
using QRCoder;

namespace Jtt1179.Tools;

/// <summary>
/// CLI 命令执行器（WP5.5，进程内可测试）：jtt1179 &lt;command&gt; --opt value ...。
/// stdout 只输出一个 JSON 对象（缩进 2 空格）；错误向 stderr 输出一行并返回退出码 1。
/// 验码结论（result 非 Ok）不是错误：退出码仍为 0；只有输入非法（hex/base64 坏、缺参数）退出码 1。
/// </summary>
public static class CommandRunner
{
    /// <summary>ca init 固定开发/测试常量：机构代码与平台编号（证书请求表 17 无平台字段，qr 命令需显式传参）。</summary>
    public const string DevIssuerCodeHex = "E1E2E3E4";

    public const string DevPlatformNoHex = "00AA00BB";

    /// <summary>cert issue 缺省值：与 ca init 输出一致（serial 000001 / expiry 1299 / ca-index 01）。</summary>
    public const string DefaultSerialHex = "000001";

    public const string DefaultExpiryHex = "1299";

    public const string DefaultCaIndexHex = "01";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly IReadOnlySet<string> EmptyRepeatable = new HashSet<string>();

    private static readonly IReadOnlySet<string> CaInitOptions = new HashSet<string> { "out" };

    private static readonly IReadOnlySet<string> CertRequestOptions =
        new HashSet<string> { "issuer-key", "issuer-code", "platform", "expiry", "record", "issuer-public-key" };

    private static readonly IReadOnlySet<string> CertIssueOptions =
        new HashSet<string> { "center-key", "request", "serial", "expiry", "ca-index" };

    private static readonly IReadOnlySet<string> QrIssueOptions = new HashSet<string>
    {
        "cert", "issuer-code", "platform", "issuer-key", "user-key", "account",
        "user-account-no", "type", "limit", "valid", "auth-expiry", "custom",
    };

    private static readonly IReadOnlySet<string> QrVerifyOptions = new HashSet<string> { "qr", "ca", "whitelist", "now" };

    private static readonly IReadOnlySet<string> QrVerifyRepeatable = new HashSet<string> { "ca", "whitelist" };

    private static readonly IReadOnlySet<string> QrPngOptions = new HashSet<string> { "qr", "out", "size" };

    private static readonly IReadOnlySet<string> ParseOptions = new HashSet<string> { "qr" };

    private static readonly IReadOnlySet<string> VectorsExportOptions = new HashSet<string> { "out" };

    private static readonly IReadOnlySet<string> KeysRotateOptions =
        new HashSet<string> { "provider", "connection", "old-master", "new-master" };

    /// <summary>CLI 用户错误（stderr 一行 + 退出码 1）。</summary>
    private sealed class CliException(string message) : Exception(message);

    /// <summary>固定时钟（qr verify --now）。</summary>
    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>执行命令；任何用户错误输出 stderr 一行并返回 1，成功输出一个 JSON 对象并返回 0。</summary>
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        try
        {
            string json = RunCore(args, stderr);
            stdout.WriteLine(json);
            return 0;
        }
        catch (CliException ex)
        {
            stderr.WriteLine(ex.Message);
            return 1;
        }
        catch (Exception ex)
        {
            stderr.WriteLine(ex.Message);
            return 1;
        }
    }

    private static string RunCore(string[] args, TextWriter stderr)
    {
        if (args.Length == 0)
        {
            throw new CliException(Usage());
        }

        string[] rest = args.Length > 1 ? args[1..] : [];
        switch (args[0])
        {
            case "ca" when rest.Length > 0 && rest[0] == "init":
                return CaInit(OptionSet.Parse(rest[1..], CaInitOptions, EmptyRepeatable), stderr);
            case "cert" when rest.Length > 0 && rest[0] == "request":
                return CertRequest(OptionSet.Parse(rest[1..], CertRequestOptions, EmptyRepeatable));
            case "cert" when rest.Length > 0 && rest[0] == "issue":
                return CertIssue(OptionSet.Parse(rest[1..], CertIssueOptions, EmptyRepeatable));
            case "qr" when rest.Length > 0 && rest[0] == "issue":
                return QrIssue(OptionSet.Parse(rest[1..], QrIssueOptions, EmptyRepeatable));
            case "qr" when rest.Length > 0 && rest[0] == "verify":
                return QrVerify(OptionSet.Parse(rest[1..], QrVerifyOptions, QrVerifyRepeatable));
            case "qr" when rest.Length > 0 && rest[0] == "png":
                return QrPng(OptionSet.Parse(rest[1..], QrPngOptions, EmptyRepeatable));
            case "parse" when rest.Length > 0:
                return ParseQr(OptionSet.Parse(rest, ParseOptions, EmptyRepeatable));
            case "vectors" when rest.Length > 0 && rest[0] == "export":
                return VectorsExport(OptionSet.Parse(rest[1..], VectorsExportOptions, EmptyRepeatable));
            case "keys" when rest.Length > 0 && rest[0] == "rotate":
                return KeysRotate(OptionSet.Parse(rest[1..], KeysRotateOptions, EmptyRepeatable));
            default:
                throw new CliException(Usage());
        }
    }

    private static string Usage() => """
        用法：jtt1179 <command> [options]
        命令：
          ca init --out <file.json>
          cert request --issuer-key <hex64> --issuer-code <hex8> --platform <hex8> --expiry <MMYY> --record <hex6> [--issuer-public-key <hex66>]
          cert issue --center-key <hex64> --request <hex232> [--serial <hex6>] [--expiry <MMYY>] [--ca-index <hex2>]
          qr issue --cert <hex234> --issuer-code <hex8> --platform <hex8> --issuer-key <hex64> --user-key <hex64> --account <16字符> [--user-account-no <hex20>] [--type <hex2>] [--limit <uint>] [--valid <ushort>] [--auth-expiry <unix秒>] [--custom <hex≤64>]
          qr verify --qr <hex|base64> --ca <index:pubHex>（可重复） --whitelist <issuerCode:platform>（可重复） [--now <unix秒>]
          qr png --qr <hex|base64> --out <file.png> [--size 512]
          parse --qr <hex|base64>
          vectors export --out <dir>
          keys rotate --provider Sqlite|Postgres --connection <连接串|路径> --old-master <b64|env:VAR> --new-master <b64|env:VAR>
        说明：stdout 只输出一个 JSON 对象（缩进 2 空格）；错误输出 stderr 一行并返回退出码 1。
        ca init 固定开发常量：机构代码 E1E2E3E4、serial 000001、证书失效日期 1299、中心公钥索引 01。
        """;

    // ── ca init：生成中心/机构密钥对 → 请求签名 → 签发证书，全部 hex 写入 JSON 文件 ──

    private static string CaInit(OptionSet options, TextWriter stderr)
    {
        string outFile = options.Require("out");
        Sm2KeyPair centerKeys = Sm2.GenerateKeyPair();
        Sm2KeyPair issuerKeys = Sm2.GenerateKeyPair();
        byte[] issuerCode4 = Convert.FromHexString(DevIssuerCodeHex);
        byte[] expiry = Convert.FromHexString(DefaultExpiryHex);
        byte[] serial = Convert.FromHexString(DefaultSerialHex);
        IssuerCertificateRequest request = CertificateAuthority.SignRequest(
            CertificateAuthority.CreateRequest(issuerCode4, expiry, serial, issuerKeys),
            issuerKeys.PrivateKey32);
        IssuerCertificate certificate = CertificateAuthority.Issue(
            request, 0x01, serial, expiry, centerKeys.PrivateKey32);

        string json = JsonSerializer.Serialize(new
        {
            centerPrivateKeyHex = ToLowerHex(centerKeys.PrivateKey32),
            centerPublicKeyHex = ToLowerHex(centerKeys.PublicKeyCompressed33),
            issuerPrivateKeyHex = ToLowerHex(issuerKeys.PrivateKey32),
            issuerPublicKeyHex = ToLowerHex(issuerKeys.PublicKeyCompressed33),
            certificateHex = ToLowerHex(certificate.ToBytes()),
            requestHex = ToLowerHex(request.ToBytes()),
            centerCaKeyIndex = DefaultCaIndexHex,
        }, JsonOptions);
        File.WriteAllText(outFile, json + Environment.NewLine);
        stderr.WriteLine("WARNING: development/test keys only");
        return json;
    }

    // ── cert request：表 17 请求文件（机构私钥签名第 1～11 字段）──

    private static string CertRequest(OptionSet options)
    {
        byte[] issuerKey = HexBytes(options.Require("issuer-key"), "issuer-key", 32);
        byte[] issuerCode = HexBytes(options.Require("issuer-code"), "issuer-code", 4);
        _ = HexBytes(options.Require("platform"), "platform", 4); // 表 17 无平台字段：仅校验格式
        byte[] expiry = HexBytes(options.Require("expiry"), "expiry", 2);
        byte[] recordNo = HexBytes(options.Require("record"), "record", 3);
        byte[]? explicitPublicKey = options.Optional("issuer-public-key") is { } publicKeyHex
            ? HexBytes(publicKeyHex, "issuer-public-key", 33)
            : null;

        Sm2KeyPair keys = Sm2.FromPrivateKey(issuerKey);
        if (explicitPublicKey is { } provided && !provided.AsSpan().SequenceEqual(keys.PublicKeyCompressed33))
        {
            throw new CliException("--issuer-public-key 与私钥推导的压缩公钥不一致");
        }

        IssuerCertificateRequest request = CertificateAuthority.SignRequest(
            CertificateAuthority.CreateRequest(issuerCode, expiry, recordNo, keys),
            issuerKey);
        return JsonSerializer.Serialize(new
        {
            requestHex = ToLowerHex(request.ToBytes()),
            publicKeyCompressedHex = ToLowerHex(keys.PublicKeyCompressed33),
        }, JsonOptions);
    }

    // ── cert issue：中心私钥按表 18 签发证书 ──

    private static string CertIssue(OptionSet options)
    {
        byte[] centerKey = HexBytes(options.Require("center-key"), "center-key", 32);
        byte[] requestBytes = HexToBytes(options.Require("request"), "request");
        byte[] serial = HexBytes(options.Optional("serial") ?? DefaultSerialHex, "serial", 3);
        byte[] expiry = HexBytes(options.Optional("expiry") ?? DefaultExpiryHex, "expiry", 2);
        byte caIndex = HexBytes(options.Optional("ca-index") ?? DefaultCaIndexHex, "ca-index", 1)[0];

        IssuerCertificateRequest request;
        try
        {
            request = IssuerCertificateRequest.Parse(requestBytes);
        }
        catch (QrCodeException ex)
        {
            throw new CliException($"--request 解析失败：{ex.Message}");
        }

        IssuerCertificate certificate = CertificateAuthority.Issue(request, caIndex, serial, expiry, centerKey);
        return JsonSerializer.Serialize(new
        {
            certificateHex = ToLowerHex(certificate.ToBytes()),
            centerCaPublicKeyIndex = caIndex.ToString("X2", CultureInfo.InvariantCulture).ToLowerInvariant(),
        }, JsonOptions);
    }

    // ── qr issue：联机发码（完整 17 字段码值）──

    private static string QrIssue(OptionSet options)
    {
        byte[] certificateBytes = HexToBytes(options.Require("cert"), "cert");
        byte[] issuerCode = HexBytes(options.Require("issuer-code"), "issuer-code", 4);
        byte[] platformNo = HexBytes(options.Require("platform"), "platform", 4);
        byte[] issuerKey = HexBytes(options.Require("issuer-key"), "issuer-key", 32);
        byte[] userKey = HexBytes(options.Require("user-key"), "user-key", 32);
        string account = options.Require("account");
        if (account.Length != 16)
        {
            throw new CliException("--account 必须为 16 字符");
        }

        byte[] userAccountNo = HexBytes(options.Optional("user-account-no") ?? new string('0', 20), "user-account-no", 10);
        byte accountType = HexBytes(options.Optional("type") ?? "00", "type", 1)[0];
        uint limit = ParseUInt(options.Optional("limit") ?? "500", "limit", 0x00FFFFFF);
        ushort valid = ParseUShort(options.Optional("valid") ?? "60", "valid");
        long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        uint authExpiry = options.Optional("auth-expiry") is { } authExpiryText
            ? ParseUInt(authExpiryText, "auth-expiry", uint.MaxValue)
            : (uint)(nowUnix + (1440 * 60));
        byte[] custom = options.Optional("custom") is { } customHex ? HexToBytes(customHex, "custom") : [];
        if (custom.Length > 32) // 表 2 第 13 字段上限（QrCodeCodec.MaxCustomLength 为 internal）
        {
            throw new CliException("--custom 最长 32 字节");
        }

        IssuerCertificate certificate;
        try
        {
            certificate = IssuerCertificate.Parse(certificateBytes);
        }
        catch (QrCodeException ex)
        {
            throw new CliException($"--cert 解析失败：{ex.Message}");
        }

        var profile = new IssuerProfile(issuerCode, platformNo, certificate, issuerKey, Sm2UserId: null);
        var request = new IssueRequest(
            account,
            userAccountNo,
            accountType,
            limit,
            UserPublicKey33: null,
            IssuerCustomData: custom);
        var issueOptions = new IssueOptions(
            DateTimeOffset.FromUnixTimeSeconds(nowUnix),
            valid,
            authExpiry);
        IssuedQrCode issued;
        try
        {
            issued = new QrCodeIssuer(profile).IssueOnline(request, userKey, issueOptions);
        }
        catch (Exception ex) when (ex is QrCodeException or ArgumentException)
        {
            throw new CliException($"发码失败：{ex.Message}");
        }

        return JsonSerializer.Serialize(new
        {
            qrBase64 = Convert.ToBase64String(issued.Bytes),
            qrHex = ToLowerHex(issued.Bytes),
            createdAtUtc = issued.Data.CreatedAtUtc,
            expiresAt = ToIsoUtc(issued.ExpiresAt),
        }, JsonOptions);
    }

    // ── qr verify：受理端验码（结论非 Ok 仍退出码 0）──

    private static string QrVerify(OptionSet options)
    {
        byte[] qr = ParseQrInput(options.Require("qr"), "qr");
        var registry = new CertificateAuthorityRegistry();
        foreach (string ca in options.Multi("ca"))
        {
            int separator = ca.IndexOf(':');
            if (separator < 0)
            {
                throw new CliException($"--ca 必须为 index:publicKeyHex 格式：{ca}");
            }

            byte index = HexBytes(ca[..separator], "ca", 1)[0];
            byte[] publicKey = HexToBytes(ca[(separator + 1)..], "ca");
            if (publicKey.Length is not (33 or 65))
            {
                throw new CliException("--ca 公钥必须为 33B 压缩或 65B 非压缩");
            }

            registry.Add(index, publicKey);
        }

        var institutions = new InMemoryInteroperableInstitutions();
        foreach (string item in options.Multi("whitelist"))
        {
            string[] parts = item.Split(':');
            if (parts.Length != 2)
            {
                throw new CliException($"--whitelist 必须为 issuerCodeHex:platformHex 格式：{item}");
            }

            institutions.Add(HexBytes(parts[0], "whitelist", 4), HexBytes(parts[1], "whitelist", 4));
        }

        DateTimeOffset now = options.Optional("now") is { } nowText
            ? DateTimeOffset.FromUnixTimeSeconds(ParseLong(nowText, "now"))
            : DateTimeOffset.UtcNow;
        TimeProvider clock = new FixedTimeProvider(now);
        var verifier = new QrCodeVerifier(registry, institutions, new InMemoryReplayStore(clock), clock);
        VerificationReport report = verifier.VerifyAsync(qr).AsTask().GetAwaiter().GetResult();
        QrCodeData? data = report.Data;
        return JsonSerializer.Serialize(new
        {
            result = report.Result.ToString(),
            detail = report.Detail,
            paymentAccountNo = data?.PaymentAccountNo,
            userAccountNoHex = data is null ? null : ToLowerHex(data.UserAccountNo),
            issuerCodeHex = data is null ? null : ToLowerHex(data.IssuerCode),
            platformNoHex = data is null ? null : ToLowerHex(data.PlatformNo),
            accountType = data?.UserAccountType,
            limit = data?.SingleTransactionLimit,
            validSeconds = data is null ? null : (int?)data.ValidSeconds,
            createdAtUtc = data?.CreatedAtUtc,
            expiresAt = data is null
                ? null
                : ToIsoUtc(DateTimeOffset.FromUnixTimeSeconds(data.CreatedAtUtc + data.ValidSeconds)),
            customHex = data is null || data.CustomLength == 0 ? null : ToLowerHex(data.IssuerCustomData),
        }, JsonOptions);
    }

    // ── qr png：码值 → PNG（QRCoder PngByteQRCode，ECC M）──

    private static string QrPng(OptionSet options)
    {
        byte[] qr = ParseQrInput(options.Require("qr"), "qr");
        string outFile = options.Require("out");
        int targetSize = ParseInt(options.Optional("size") ?? "512", "size", 64, 4096);

        using var generator = new QRCodeGenerator();
        using QRCodeData qrData = generator.CreateQrCode(qr, QRCodeGenerator.ECCLevel.M);
        int modules = qrData.ModuleMatrix.Count;
        int pixelsPerModule = Math.Max(1, targetSize / modules);
        using var qrImage = new PngByteQRCode(qrData);
        byte[] png = qrImage.GetGraphic(pixelsPerModule);
        File.WriteAllBytes(outFile, png);
        return JsonSerializer.Serialize(new
        {
            path = Path.GetFullPath(outFile),
            bytes = png.Length,
        }, JsonOptions);
    }

    // ── parse：17 字段逐项（名称、长度、hex、可读值），不含证书内部字段 ──

    private static string ParseQr(OptionSet options)
    {
        byte[] qr = ParseQrInput(options.Require("qr"), "qr");
        QrCodeData data;
        try
        {
            data = QrCodeCodec.Decode(qr);
        }
        catch (QrCodeException ex)
        {
            throw new CliException($"码值解析失败：{ex.Message}");
        }

        int n = data.CustomLength;
        var fields = new List<object>(17);
        void Add(int no, string name, int offset, int length, string value)
        {
            fields.Add(new { no, name, length, hex = ToLowerHex(qr.AsSpan(offset, length)), value });
        }

        // 偏移量：docs/SPEC-QRCODE.md §2 表 2 偏移量表（自定义域 N ≤ 32，其后字段 +N）。
        Add(1, "版本号", 0, 1, $"0x{data.Version:X2} ({data.Version})");
        Add(2, "数据长度", 1, 2, data.DataLength.ToString(CultureInfo.InvariantCulture));
        Add(3, "发卡机构公钥证书", 3, IssuerCertificate.Length, CertificateSummary(data.Certificate));
        Add(4, "支付账户号", 120, 16, data.PaymentAccountNo);
        Add(5, "用户账户号", 136, 10, ToLowerHex(data.UserAccountNo));
        Add(6, "发卡机构代码", 146, 4, ToLowerHex(data.IssuerCode));
        Add(7, "发码平台编号", 150, 4, ToLowerHex(data.PlatformNo));
        Add(8, "用户账户类型", 154, 1, $"0x{data.UserAccountType:X2}");
        Add(9, "单次消费金额上限", 155, 3, data.SingleTransactionLimit.ToString(CultureInfo.InvariantCulture));
        Add(10, "支付账户用户公钥", 158, 33, ToLowerHex(data.UserPublicKey));
        Add(11, "支付账户系统授权过期时间", 191, 4, ToIsoUtc(DateTimeOffset.FromUnixTimeSeconds(data.AuthorizationExpiryUtc)));
        Add(12, "二维码有效时间", 195, 2, data.ValidSeconds.ToString(CultureInfo.InvariantCulture));
        Add(13, "自定义域长度", 197, 1, n.ToString(CultureInfo.InvariantCulture));
        Add(14, "发卡机构自定义域", 198, n, n == 0 ? string.Empty : ToLowerHex(data.IssuerCustomData));
        Add(15, "发卡机构授权签名", 198 + n, 65, ToLowerHex(data.IssuerSignature.Raw.Span));
        Add(16, "二维码生成时间", 263 + n, 4, ToIsoUtc(DateTimeOffset.FromUnixTimeSeconds(data.CreatedAtUtc)));
        Add(17, "支付账户用户私钥签名", 267 + n, 65, ToLowerHex(data.UserSignature.Raw.Span));
        return JsonSerializer.Serialize(new { qrLength = qr.Length, fields }, JsonOptions);
    }

    private static string CertificateSummary(IssuerCertificate certificate)
        => $"issuerId={ToLowerHex(certificate.IssuerId)}"
            + $" expiry={ToLowerHex(certificate.ExpiryDate)}"
            + $" serial={ToLowerHex(certificate.SerialNumber)}"
            + $" caIndex={certificate.CenterCaPublicKeyIndex}";

    // ── vectors export：复制仓库 vectors/*.json 到目标目录 ──

    private static string VectorsExport(OptionSet options)
    {
        string outDir = options.Require("out");
        string sourceDir = Path.Combine(Directory.GetCurrentDirectory(), "vectors");
        if (!Directory.Exists(sourceDir))
        {
            throw new CliException($"未找到向量目录：{sourceDir}（请在仓库根目录运行 vectors export）");
        }

        Directory.CreateDirectory(outDir);
        int count = 0;
        foreach (string file in Directory.EnumerateFiles(sourceDir, "*.json"))
        {
            File.Copy(file, Path.Combine(outDir, Path.GetFileName(file)), overwrite: true);
            count++;
        }

        return JsonSerializer.Serialize(new { count, dir = Path.GetFullPath(outDir) }, JsonOptions);
    }

    // ── keys rotate：主密钥轮换（WP6.1，事务内改写 user_keys + issuer_profile 密文）──

    private static string KeysRotate(OptionSet options)
    {
        string provider = options.Require("provider");
        string connection = options.Require("connection");
        byte[] oldMaster = MasterKeyArg(options.Require("old-master"), "old-master");
        byte[] newMaster = MasterKeyArg(options.Require("new-master"), "new-master");

        var builder = new DbContextOptionsBuilder<IssuerDbContext>();
        switch (provider)
        {
            case "Sqlite":
                builder.UseSqlite(connection);
                break;
            case "Postgres":
                builder.UseNpgsql(connection);
                break;
            default:
                throw new CliException("--provider 必须为 Sqlite 或 Postgres");
        }

        using var db = new IssuerDbContext(builder.Options);
        int rotated = KeyRotationService.RotateAsync(db, oldMaster, newMaster, CancellationToken.None)
            .GetAwaiter().GetResult();
        return JsonSerializer.Serialize(new { rotated, provider, connection }, JsonOptions);
    }

    /// <summary>主密钥参数：base64 字面量或 env:VAR（读环境变量）；解码后必须恰 16 字节。</summary>
    private static byte[] MasterKeyArg(string value, string option)
    {
        string raw = value;
        if (value.StartsWith("env:", StringComparison.Ordinal))
        {
            string name = value[4..];
            raw = Environment.GetEnvironmentVariable(name)
                ?? throw new CliException($"环境变量 {name} 未设置（--{option}）");
            if (raw.Length == 0)
            {
                throw new CliException($"环境变量 {name} 为空（--{option}）");
            }
        }

        byte[] key;
        try
        {
            key = Convert.FromBase64String(raw);
        }
        catch (FormatException)
        {
            throw new CliException($"--{option} 不是合法 base64");
        }

        if (key.Length != 16)
        {
            throw new CliException($"--{option} 解码后必须为 16 字节，实际 {key.Length}");
        }

        return key;
    }

    // ── 参数解析与格式助手 ──

    /// <summary>手工解析 --opt value 对；known 之外报错，repeatable 选项可多次出现（取列表）。</summary>
    private sealed class OptionSet
    {
        private readonly IReadOnlySet<string> _known;
        private readonly IReadOnlySet<string> _repeatable;
        private readonly Dictionary<string, string> _single = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<string>> _multi = new(StringComparer.Ordinal);

        public OptionSet(IReadOnlySet<string> known, IReadOnlySet<string> repeatable)
        {
            _known = known;
            _repeatable = repeatable;
        }

        public static OptionSet Parse(string[] args, IReadOnlySet<string> known, IReadOnlySet<string> repeatable)
        {
            var set = new OptionSet(known, repeatable);
            set.ParseInto(args);
            return set;
        }

        private void ParseInto(string[] args)
        {
            int i = 0;
            while (i < args.Length)
            {
                string token = args[i];
                if (!token.StartsWith("--", StringComparison.Ordinal))
                {
                    throw new CliException($"无法识别的参数：{token}");
                }

                string name = token[2..];
                if (!_known.Contains(name))
                {
                    throw new CliException($"未知选项：--{name}");
                }

                if (i + 1 >= args.Length)
                {
                    throw new CliException($"选项 --{name} 缺少值");
                }

                string value = args[i + 1];
                if (_repeatable.Contains(name))
                {
                    if (!_multi.TryGetValue(name, out List<string>? list))
                    {
                        list = [];
                        _multi[name] = list;
                    }

                    list.Add(value);
                }
                else if (!_single.TryAdd(name, value))
                {
                    throw new CliException($"选项 --{name} 重复");
                }

                i += 2;
            }
        }

        public string Require(string name)
            => _single.TryGetValue(name, out string? value)
                ? value
                : throw new CliException($"缺少必填选项 --{name}");

        public string? Optional(string name)
            => _single.TryGetValue(name, out string? value) ? value : null;

        public List<string> Multi(string name)
            => _multi.TryGetValue(name, out List<string>? values) ? values : [];
    }

    /// <summary>hex|base64 双格式输入：偶长全 hex 按 hex，否则按 base64，均失败报错。</summary>
    private static byte[] ParseQrInput(string value, string option)
    {
        if (value.Length % 2 == 0 && IsHex(value))
        {
            return Convert.FromHexString(value);
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(value);
            if (decoded.Length > 0)
            {
                return decoded;
            }
        }
        catch (FormatException)
        {
        }

        throw new CliException($"选项 --{option} 不是合法 hex 或 base64");
    }

    private static bool IsHex(string value) => value.All(Uri.IsHexDigit);

    private static byte[] HexToBytes(string value, string option)
    {
        if (value.Length == 0 || value.Length % 2 != 0 || !IsHex(value))
        {
            throw new CliException($"选项 --{option} 不是合法 hex");
        }

        return Convert.FromHexString(value);
    }

    private static byte[] HexBytes(string value, string option, int byteLength)
    {
        if (value.Length != byteLength * 2 || !IsHex(value))
        {
            throw new CliException($"选项 --{option} 必须为 {byteLength * 2} 个 hex 字符");
        }

        return Convert.FromHexString(value);
    }

    private static uint ParseUInt(string value, string option, uint max)
    {
        if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint parsed) || parsed > max)
        {
            throw new CliException($"选项 --{option} 必须为 0～{max} 的整数");
        }

        return parsed;
    }

    private static ushort ParseUShort(string value, string option)
    {
        if (!ushort.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ushort parsed))
        {
            throw new CliException($"选项 --{option} 必须为 0～{ushort.MaxValue} 的整数");
        }

        return parsed;
    }

    private static int ParseInt(string value, string option, int min, int max)
    {
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed < min || parsed > max)
        {
            throw new CliException($"选项 --{option} 必须为 {min}～{max} 的整数");
        }

        return parsed;
    }

    private static long ParseLong(string value, string option)
    {
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long parsed))
        {
            throw new CliException($"选项 --{option} 必须为整数");
        }

        return parsed;
    }

    private static string ToLowerHex(ReadOnlySpan<byte> bytes)
        => Convert.ToHexString(bytes).ToLowerInvariant();

    private static string ToIsoUtc(DateTimeOffset value)
        => value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
