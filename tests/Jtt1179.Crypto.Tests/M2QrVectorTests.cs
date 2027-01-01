using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

/// <summary>
/// M2 黄金向量（WP2.5）：固定密钥复用 m1-sm2-crosscheck.json case1（用户）与 m1-cert-issue.json（证书/发卡机构）。
/// 签名带随机数：非签名字节做断言，两段签名用 Sm2.Verify 断言（签名类向量规则，docs/PLAN.md §6）。
/// </summary>
public class M2QrVectorTests
{
    // 以下均为公开测试向量中的固定测试密钥，勿用于生产
    private const string UserPrivateKeyHex = "10c97d557550daec9ddf5f57a579355129a75db1dfc12c076bc34faa92f66839";
    private const string UserPublicKeyXYHex = "226bd6238a4eb3e827bceb9aff7fa31c10def47a0c061e1c496e6ba1d1f4465185f8fe31e3f29942d9c9e87cf30ed5352d4eb4673ab6fbc9dfcb4e27b91fb5b1";
    private const string IssuerPrivateKeyHex = "0e5b9c1a2f7d3e4c8a6b0d5f2e9c1a4b7d3f6e8c0a5b2d4f7e9c1a3b6d8f0e5c";

    // 固定业务字段（WP2.5 简报）
    private const uint CreatedAtUtc = 1735689600;              // 2025-01-01T00:00:00Z
    private const uint AuthorizationExpiryUtc = 1735689600 + 3600;
    private const ushort ValidSeconds = 60;
    private const uint SingleTransactionLimit = 500;
    private const string PaymentAccountNo = "1234567890123456";
    private const byte UserAccountType = UserAccountTypes.Ordinary;

    private static readonly byte[] UserAccountNo = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A];
    private static readonly byte[] PlatformNo = [0x21, 0x22, 0x23, 0x24];

    private static readonly (string Name, int Version, byte[]? Custom)[] Specs =
    [
        ("m2-qr-min.json", 0x80, null),
        ("m2-qr-max.json", 0xFF, Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()),
        ("m2-qr-mid.json", 0x9A, [0x01, 0x02, 0x03, 0x04, 0x05]),
    ];

    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    private static string ToHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static IssuerCertificate CertificateFromM1Vector()
    {
        using var doc = VectorJson.Load("m1-cert-issue.json");
        var expected = doc.RootElement.GetProperty("expected");
        return new IssuerCertificate
        {
            RecordHeader = Hex(VectorJson.GetString(expected, "record_header_hex"))[0],
            ServiceIndicator = VectorJson.GetHex(expected, "service_indicator_hex"),
            CenterCaPublicKeyIndex = Hex(VectorJson.GetString(expected, "center_ca_public_key_index_hex"))[0],
            CertificateFormat = Hex(VectorJson.GetString(expected, "certificate_format_hex"))[0],
            IssuerId = VectorJson.GetHex(expected, "issuer_id_hex"),
            ExpiryDate = VectorJson.GetHex(expected, "expiry_date_hex"),
            SerialNumber = VectorJson.GetHex(expected, "serial_number_hex"),
            SignAlgId = Hex(VectorJson.GetString(expected, "sign_alg_id_hex"))[0],
            EncAlgId = Hex(VectorJson.GetString(expected, "enc_alg_id_hex"))[0],
            KeyParamsId = Hex(VectorJson.GetString(expected, "key_params_id_hex"))[0],
            PublicKeyLength = Hex(VectorJson.GetString(expected, "public_key_length_hex"))[0],
            PublicKey = VectorJson.GetHex(expected, "public_key_hex"),
            Signature = VectorJson.GetHex(expected, "signature_hex"),
        };
    }

    // crosscheck 向量的 public_key_xy_hex 为 X||Y（64B，不含 04 前缀），补回非压缩前缀再压缩
    private static byte[] UserPublicKey33 => Sm2.CompressPublicKey([0x04, .. Hex(UserPublicKeyXYHex)]);

    private static QrCodeData BuildData(int version, byte[]? custom, IssuerCertificate certificate, Sm2Signature? issuerSignature)
        => new()
        {
            Version = (byte)version,
            Certificate = certificate,
            PaymentAccountNo = PaymentAccountNo,
            UserAccountNo = UserAccountNo,
            IssuerCode = certificate.IssuerId,
            PlatformNo = PlatformNo,
            UserAccountType = UserAccountType,
            SingleTransactionLimit = SingleTransactionLimit,
            UserPublicKey = UserPublicKey33,
            AuthorizationExpiryUtc = AuthorizationExpiryUtc,
            ValidSeconds = ValidSeconds,
            IssuerCustomData = custom ?? [],
            IssuerSignature = issuerSignature ?? default,
            CreatedAtUtc = CreatedAtUtc,
        };

    private static Sm2Signature ToSm2Signature(byte[] signature64)
    {
        var raw = new byte[65];
        raw[0] = Sm2Signature.FormatByte;
        signature64.CopyTo(raw, 1);
        return new Sm2Signature(raw);
    }

    [Fact]
    public void GenerateQrVectors_WhenEnvSet()
    {
        if (Environment.GetEnvironmentVariable(VectorJson.GenerateVectorsEnv) != "1")
        {
            Assert.Skip($"跳过：设置 {VectorJson.GenerateVectorsEnv}=1 后运行生成 vectors/m2-qr-*.json");
            return;
        }

        var certificate = CertificateFromM1Vector();
        var userPrivateKey = Hex(UserPrivateKeyHex);
        var issuerPrivateKey = Hex(IssuerPrivateKeyHex);
        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin, UnicodeRanges.CjkUnifiedIdeographs),
        };

        foreach (var (name, version, custom) in Specs)
        {
            // 两级签名：先对第 3～14 字段签发卡机构签名，再对含该签名的第 1～16 字段签用户签名
            var unsigned = BuildData(version, custom, certificate, issuerSignature: null);
            var issuerSig64 = Sm2.Sign(issuerPrivateKey, unsigned.IssuerSignedBytes().Span);
            var withIssuer = BuildData(version, custom, certificate, ToSm2Signature(issuerSig64));
            var userSig64 = Sm2.Sign(userPrivateKey, withIssuer.UserSignedBytes().Span);
            var data = withIssuer;
            data = new QrCodeData
            {
                Version = data.Version,
                Certificate = data.Certificate,
                PaymentAccountNo = data.PaymentAccountNo,
                UserAccountNo = data.UserAccountNo,
                IssuerCode = data.IssuerCode,
                PlatformNo = data.PlatformNo,
                UserAccountType = data.UserAccountType,
                SingleTransactionLimit = data.SingleTransactionLimit,
                UserPublicKey = data.UserPublicKey,
                AuthorizationExpiryUtc = data.AuthorizationExpiryUtc,
                ValidSeconds = data.ValidSeconds,
                IssuerCustomData = data.IssuerCustomData,
                IssuerSignature = data.IssuerSignature,
                CreatedAtUtc = data.CreatedAtUtc,
                UserSignature = ToSm2Signature(userSig64),
            };
            var bytes = QrCodeCodec.Encode(data);

            var document = new
            {
                name = Path.GetFileNameWithoutExtension(name),
                source = "JT/T 1179—2018 表 2 + 固定测试密钥自生成；密钥复用 m1-sm2-crosscheck.json case1（用户）与 m1-cert-issue.json（证书/发卡机构）；两级签名 Sm2.Sign（先 3～14 后 1～16），签名带随机数只记录（签名类向量规则）",
                created = "2027-01-01",
                inputs = new Dictionary<string, object?>
                {
                    ["version"] = version,
                    ["payment_account_no"] = PaymentAccountNo,
                    ["user_account_no_hex"] = ToHex(UserAccountNo),
                    ["issuer_code_hex"] = ToHex(certificate.IssuerId),
                    ["platform_no_hex"] = ToHex(PlatformNo),
                    ["user_account_type"] = (int)UserAccountType,
                    ["single_transaction_limit"] = SingleTransactionLimit,
                    ["authorization_expiry_utc"] = AuthorizationExpiryUtc,
                    ["valid_seconds"] = ValidSeconds,
                    ["created_at_utc"] = CreatedAtUtc,
                    ["issuer_custom_data_hex"] = ToHex(custom ?? []),
                    ["certificate_hex"] = ToHex(certificate.ToBytes()),
                    ["user_public_key_compressed_hex"] = ToHex(UserPublicKey33),
                    ["user_private_key_hex"] = UserPrivateKeyHex,
                    ["issuer_private_key_hex"] = IssuerPrivateKeyHex,
                },
                expected = new Dictionary<string, object?>
                {
                    ["length"] = bytes.Length,
                    ["qr_bytes_hex"] = ToHex(bytes),
                    ["issuer_signed_bytes_hex"] = ToHex(data.IssuerSignedBytes().ToArray()),
                    ["user_signed_bytes_hex"] = ToHex(data.UserSignedBytes().ToArray()),
                    ["issuer_signature_hex"] = ToHex(data.IssuerSignature.Raw.ToArray()),
                    ["user_signature_hex"] = ToHex(data.UserSignature.Raw.ToArray()),
                },
            };

            File.WriteAllText(VectorJson.VectorPath(name), JsonSerializer.Serialize(document, options));
        }
    }

    /// <summary>非签名区间逐一相等 + 两段签名 Verify（发卡机构用证书公钥、用户用码内用户公钥）。</summary>
    internal static void VerifyVector(string name)
    {
        using var doc = VectorJson.Load(name);
        var inputs = doc.RootElement.GetProperty("inputs");
        var expected = doc.RootElement.GetProperty("expected");
        var qrBytes = VectorJson.GetHex(expected, "qr_bytes_hex");
        int n = qrBytes.Length - 332;
        Assert.Equal(expected.GetProperty("length").GetInt32(), qrBytes.Length);

        var certificate = IssuerCertificate.Parse(VectorJson.GetHex(inputs, "certificate_hex"));
        var expectedData = new QrCodeData
        {
            Version = (byte)inputs.GetProperty("version").GetInt32(),
            Certificate = certificate,
            PaymentAccountNo = VectorJson.GetString(inputs, "payment_account_no"),
            UserAccountNo = VectorJson.GetHex(inputs, "user_account_no_hex"),
            IssuerCode = VectorJson.GetHex(inputs, "issuer_code_hex"),
            PlatformNo = VectorJson.GetHex(inputs, "platform_no_hex"),
            UserAccountType = (byte)inputs.GetProperty("user_account_type").GetInt32(),
            SingleTransactionLimit = (uint)inputs.GetProperty("single_transaction_limit").GetInt64(),
            UserPublicKey = VectorJson.GetHex(inputs, "user_public_key_compressed_hex"),
            AuthorizationExpiryUtc = (uint)inputs.GetProperty("authorization_expiry_utc").GetInt64(),
            ValidSeconds = (ushort)inputs.GetProperty("valid_seconds").GetInt32(),
            IssuerCustomData = VectorJson.GetHex(inputs, "issuer_custom_data_hex"),
            IssuerSignature = new Sm2Signature(VectorJson.GetHex(expected, "issuer_signature_hex")),
            CreatedAtUtc = (uint)inputs.GetProperty("created_at_utc").GetInt64(),
            UserSignature = new Sm2Signature(VectorJson.GetHex(expected, "user_signature_hex")),
        };

        // 非签名字节逐一相等：跳过发卡机构签名 [198+N, 263+N) 与用户签名 [267+N, 332+N)
        var recorded = (byte[])qrBytes.Clone();
        var rebuilt = QrCodeCodec.Encode(expectedData);
        Assert.Equal(rebuilt.Length, recorded.Length);
        Array.Clear(recorded, 198 + n, 65);
        Array.Clear(rebuilt, 198 + n, 65);
        Array.Clear(recorded, 267 + n, 65);
        Array.Clear(rebuilt, 267 + n, 65);
        Assert.Equal(rebuilt, recorded);

        var decoded = QrCodeCodec.Decode(qrBytes);
        Assert.Equal(expectedData.Version, decoded.Version);
        Assert.Equal(expectedData.DataLength, decoded.DataLength);
        Assert.Equal(expectedData.PaymentAccountNo, decoded.PaymentAccountNo);
        Assert.Equal(expectedData.IssuerCustomData, decoded.IssuerCustomData);
        Assert.Equal(expectedData.CreatedAtUtc, decoded.CreatedAtUtc);

        // 签名验证：发卡机构签名覆盖第 3～14 字段（证书公钥），用户签名覆盖第 1～16 字段（码内用户公钥）
        var issuerSig64 = decoded.IssuerSignature.Raw.Span[1..];
        Assert.True(Sm2.Verify(certificate.PublicKey, decoded.IssuerSignedBytes().Span, issuerSig64), "发卡机构授权签名验证失败");
        var userSig64 = decoded.UserSignature.Raw.Span[1..];
        Assert.True(Sm2.Verify(decoded.UserPublicKey, decoded.UserSignedBytes().Span, userSig64), "用户私钥签名验证失败");

        // 发卡机构签名字节（第 3～14 字段，不含签名，确定性）与向量记录一致
        Assert.Equal(VectorJson.GetHex(expected, "issuer_signed_bytes_hex"), decoded.IssuerSignedBytes().ToArray());
    }

    [Fact]
    public void Vector_Min_Roundtrip() => VerifyVector("m2-qr-min.json");

    [Fact]
    public void Vector_Max_Roundtrip() => VerifyVector("m2-qr-max.json");

    [Fact]
    public void Vector_Mid_Roundtrip() => VerifyVector("m2-qr-mid.json");
}
