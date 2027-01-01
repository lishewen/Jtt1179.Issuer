using System.Text.Json;
using Jtt1179.Core;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

/// <summary>表 17/表 18 签发与验证；向量按"签名类向量规则"：非签名字段做字节断言，签名只记录并用 Verify 断言。</summary>
public class CertificateAuthorityTests
{
    // 测试密钥，勿用于生产
    private const string IssuerPrivateKeyHex = "0e5b9c1a2f7d3e4c8a6b0d5f2e9c1a4b7d3f6e8c0a5b2d4f7e9c1a3b6d8f0e5c";
    private const string CenterPrivateKeyHex = "3a7f1c5e9b2d48a6c0e4f7b1d5a8c3e69f2b4d7a0c5e8f1b3d6a9c2e5f8b4d70";

    private const string IssuerCodeHex = "11010800";
    private const string ExpiryMmYYHex = "1299";
    private const string RecordNoHex = "000001";
    private const string CenterCaKeyIndexHex = "01";
    private const string SerialNumberHex = "00a1b2";

    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    private static (IssuerCertificateRequest Request, Sm2KeyPair IssuerKeys) BuildSignedRequest()
    {
        var issuerKeys = Sm2.FromPrivateKey(Hex(IssuerPrivateKeyHex));
        var request = CertificateAuthority.CreateRequest(Hex(IssuerCodeHex), Hex(ExpiryMmYYHex), Hex(RecordNoHex), issuerKeys);
        return (CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32), issuerKeys);
    }

    [Fact]
    public void CreateRequest_Produces116BytesWithZeroSignature()
    {
        var issuerKeys = Sm2.FromPrivateKey(Hex(IssuerPrivateKeyHex));

        var request = CertificateAuthority.CreateRequest(Hex(IssuerCodeHex), Hex(ExpiryMmYYHex), Hex(RecordNoHex), issuerKeys);

        var bytes = request.ToBytes();
        Assert.Equal(116, bytes.Length);
        Assert.Equal(0x23, bytes[0]);
        Assert.Equal(new byte[64], request.Signature);
    }

    [Fact]
    public void CreateRequest_WrongArrayLengths_ThrowArgumentException()
    {
        var issuerKeys = Sm2.FromPrivateKey(Hex(IssuerPrivateKeyHex));

        Assert.Throws<ArgumentException>(() => CertificateAuthority.CreateRequest(new byte[3], Hex(ExpiryMmYYHex), Hex(RecordNoHex), issuerKeys));
        Assert.Throws<ArgumentException>(() => CertificateAuthority.CreateRequest(Hex(IssuerCodeHex), new byte[1], Hex(RecordNoHex), issuerKeys));
        Assert.Throws<ArgumentException>(() => CertificateAuthority.CreateRequest(Hex(IssuerCodeHex), Hex(ExpiryMmYYHex), new byte[2], issuerKeys));
    }

    [Fact]
    public void SignRequest_VerifiesWithIssuerPublicKeyOverSignedBytes()
    {
        var (signed, issuerKeys) = BuildSignedRequest();

        Assert.Equal(64, signed.Signature.Length);
        Assert.True(Sm2.Verify(issuerKeys.PublicKeyCompressed33, signed.SignedBytes().Span, signed.Signature));
    }

    [Fact]
    public void Issue_Produces117BytesMatchingTable18Offsets()
    {
        var (signed, _) = BuildSignedRequest();
        var issuerKeys = Sm2.FromPrivateKey(Hex(IssuerPrivateKeyHex));

        var cert = CertificateAuthority.Issue(signed, 0x01, Hex(SerialNumberHex), Hex(ExpiryMmYYHex), Hex(CenterPrivateKeyHex));
        var bytes = cert.ToBytes();

        Assert.Equal(117, bytes.Length);
        Assert.Equal(0x24, bytes[0]);
        Assert.Equal(0x01, bytes[5]);               // 中心 CA 公钥索引
        Assert.Equal(0x12, bytes[6]);               // 证书格式
        Assert.Equal(Hex(IssuerCodeHex), bytes[7..11]);
        Assert.Equal(Hex(ExpiryMmYYHex), bytes[11..13]);
        Assert.Equal(Hex(SerialNumberHex), bytes[13..16]);
        Assert.Equal(0x04, bytes[16]);
        Assert.Equal(0x04, bytes[17]);
        Assert.Equal(0x00, bytes[18]);
        Assert.Equal(0x21, bytes[19]);
        Assert.Equal(issuerKeys.PublicKeyCompressed33, bytes[20..53]);
    }

    [Fact]
    public void VerifyCertificate_ValidTamperedAndOutsideRange()
    {
        var (signed, _) = BuildSignedRequest();
        var centerKeys = Sm2.FromPrivateKey(Hex(CenterPrivateKeyHex));

        var cert = CertificateAuthority.Issue(signed, 0x01, Hex(SerialNumberHex), Hex(ExpiryMmYYHex), Hex(CenterPrivateKeyHex));
        Assert.True(CertificateAuthority.VerifyCertificate(cert, centerKeys.PublicKeyCompressed33));

        // 篡改签名范围内字节（偏移 7，字段 5 发卡机构标识）
        var bytes = cert.ToBytes();
        bytes[7] ^= 0x01;
        Assert.False(CertificateAuthority.VerifyCertificate(IssuerCertificate.Parse(bytes), centerKeys.PublicKeyCompressed33));

        // 篡改签名本身
        bytes = cert.ToBytes();
        bytes[60] ^= 0x01;
        Assert.False(CertificateAuthority.VerifyCertificate(IssuerCertificate.Parse(bytes), centerKeys.PublicKeyCompressed33));

        // 篡改偏移 1～5（签名范围第 4～12 字段=偏移 6..52 之外）→ 仍真，证明签名只覆盖 4～12 字段
        bytes = cert.ToBytes();
        bytes[3] ^= 0x01;
        Assert.True(CertificateAuthority.VerifyCertificate(IssuerCertificate.Parse(bytes), centerKeys.PublicKeyCompressed33));
    }

    // ===== 向量（m1-cert-request.json / m1-cert-issue.json）=====

    [Fact]
    public void CertRequest_Vector_NonSignatureFieldsByteEqual()
    {
        using var doc = VectorJson.Load("m1-cert-request.json");
        var inputs = doc.RootElement.GetProperty("inputs");
        var expected = doc.RootElement.GetProperty("expected");

        var issuerKeys = Sm2.FromPrivateKey(Hex(VectorJson.GetString(inputs, "issuer_private_key_hex")));
        var request = CertificateAuthority.CreateRequest(
            Hex(VectorJson.GetString(inputs, "issuer_code_hex")),
            Hex(VectorJson.GetString(inputs, "expiry_mmyy_hex")),
            Hex(VectorJson.GetString(inputs, "record_no_hex")),
            issuerKeys);
        var bytes = request.ToBytes();

        Assert.Equal(expected.GetProperty("length").GetInt32(), bytes.Length);
        Assert.Equal(VectorJson.GetString(expected, "record_header_hex"), ToHex(bytes, 0, 1));
        Assert.Equal(VectorJson.GetString(expected, "service_indicator_hex"), ToHex(bytes, 1, 4));
        Assert.Equal(VectorJson.GetString(expected, "certificate_format_hex"), ToHex(bytes, 5, 1));
        Assert.Equal(VectorJson.GetString(expected, "issuer_code_hex"), ToHex(bytes, 6, 4));
        Assert.Equal(VectorJson.GetString(expected, "expiry_date_hex"), ToHex(bytes, 10, 2));
        Assert.Equal(VectorJson.GetString(expected, "record_no_hex"), ToHex(bytes, 12, 3));
        Assert.Equal(VectorJson.GetString(expected, "sign_alg_id_hex"), ToHex(bytes, 15, 1));
        Assert.Equal(VectorJson.GetString(expected, "enc_alg_id_hex"), ToHex(bytes, 16, 1));
        Assert.Equal(VectorJson.GetString(expected, "key_params_id_hex"), ToHex(bytes, 17, 1));
        Assert.Equal(VectorJson.GetString(expected, "public_key_length_hex"), ToHex(bytes, 18, 1));
        Assert.Equal(VectorJson.GetString(expected, "public_key_hex"), ToHex(bytes, 19, 33));
        Assert.Equal(expected.GetProperty("signed_bytes_length").GetInt32(), request.SignedBytes().Length);

        // 签名只记录，不字节回归；用 Verify 断言为真（签名类向量规则）
        var recordedSignature = Hex(VectorJson.GetString(expected, "signature_hex"));
        Assert.True(Sm2.Verify(issuerKeys.PublicKeyCompressed33, request.SignedBytes().Span, recordedSignature));
    }

    [Fact]
    public void CertIssue_Vector_NonSignatureFieldsByteEqualAndVerify()
    {
        using var doc = VectorJson.Load("m1-cert-issue.json");
        var inputs = doc.RootElement.GetProperty("inputs");
        var expected = doc.RootElement.GetProperty("expected");

        var issuerKeys = Sm2.FromPrivateKey(Hex(VectorJson.GetString(inputs, "issuer_private_key_hex")));
        var centerKeys = Sm2.FromPrivateKey(Hex(VectorJson.GetString(inputs, "center_private_key_hex")));
        var request = CertificateAuthority.CreateRequest(
            Hex(VectorJson.GetString(inputs, "issuer_code_hex")),
            Hex(VectorJson.GetString(inputs, "expiry_mmyy_hex")),
            Hex(VectorJson.GetString(inputs, "record_no_hex")),
            issuerKeys);
        var cert = CertificateAuthority.Issue(
            CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32),
            Hex(VectorJson.GetString(inputs, "center_ca_key_index_hex"))[0],
            Hex(VectorJson.GetString(inputs, "serial_number_hex")),
            Hex(VectorJson.GetString(inputs, "cert_expiry_mmyy_hex")),
            centerKeys.PrivateKey32);
        var bytes = cert.ToBytes();

        Assert.Equal(expected.GetProperty("length").GetInt32(), bytes.Length);
        Assert.Equal(VectorJson.GetString(expected, "record_header_hex"), ToHex(bytes, 0, 1));
        Assert.Equal(VectorJson.GetString(expected, "service_indicator_hex"), ToHex(bytes, 1, 4));
        Assert.Equal(VectorJson.GetString(expected, "center_ca_public_key_index_hex"), ToHex(bytes, 5, 1));
        Assert.Equal(VectorJson.GetString(expected, "certificate_format_hex"), ToHex(bytes, 6, 1));
        Assert.Equal(VectorJson.GetString(expected, "issuer_id_hex"), ToHex(bytes, 7, 4));
        Assert.Equal(VectorJson.GetString(expected, "expiry_date_hex"), ToHex(bytes, 11, 2));
        Assert.Equal(VectorJson.GetString(expected, "serial_number_hex"), ToHex(bytes, 13, 3));
        Assert.Equal(VectorJson.GetString(expected, "sign_alg_id_hex"), ToHex(bytes, 16, 1));
        Assert.Equal(VectorJson.GetString(expected, "enc_alg_id_hex"), ToHex(bytes, 17, 1));
        Assert.Equal(VectorJson.GetString(expected, "key_params_id_hex"), ToHex(bytes, 18, 1));
        Assert.Equal(VectorJson.GetString(expected, "public_key_length_hex"), ToHex(bytes, 19, 1));
        Assert.Equal(VectorJson.GetString(expected, "public_key_hex"), ToHex(bytes, 20, 33));

        Assert.True(CertificateAuthority.VerifyCertificate(cert, centerKeys.PublicKeyCompressed33));

        // 记录的中心签名对相同输入可重复验证
        var recordedSignature = Hex(VectorJson.GetString(expected, "signature_hex"));
        Assert.True(Sm2.Verify(centerKeys.PublicKeyCompressed33, cert.SignedBytes().Span, recordedSignature));
    }

    [Fact]
    public void GenerateCertificateVectors_WhenEnvSet()
    {
        if (Environment.GetEnvironmentVariable(VectorJson.GenerateVectorsEnv) != "1")
        {
            Assert.Skip($"跳过：设置 {VectorJson.GenerateVectorsEnv}=1 后运行生成 vectors/m1-cert-*.json");
            return;
        }

        var issuerKeys = Sm2.FromPrivateKey(Hex(IssuerPrivateKeyHex));
        var centerKeys = Sm2.FromPrivateKey(Hex(CenterPrivateKeyHex));

        var request = CertificateAuthority.CreateRequest(Hex(IssuerCodeHex), Hex(ExpiryMmYYHex), Hex(RecordNoHex), issuerKeys);
        var signed = CertificateAuthority.SignRequest(request, issuerKeys.PrivateKey32);
        var cert = CertificateAuthority.Issue(signed, 0x01, Hex(SerialNumberHex), Hex(ExpiryMmYYHex), centerKeys.PrivateKey32);
        Assert.True(CertificateAuthority.VerifyCertificate(cert, centerKeys.PublicKeyCompressed33));

        var options = new JsonSerializerOptions { WriteIndented = true };
        File.WriteAllText(VectorJson.VectorPath("m1-cert-request.json"), JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["name"] = "m1-cert-request",
            ["source"] = "JT/T 1179—2018 表 17（L853–L879）+ 固定测试密钥自生成；签名只记录（签名类向量规则）",
            ["created"] = DateTime.UtcNow.ToString("yyyy-MM-dd"),
            ["inputs"] = new Dictionary<string, string>
            {
                ["issuer_private_key_hex"] = IssuerPrivateKeyHex,
                ["issuer_code_hex"] = IssuerCodeHex,
                ["expiry_mmyy_hex"] = ExpiryMmYYHex,
                ["record_no_hex"] = RecordNoHex,
            },
            ["expected"] = new Dictionary<string, object>
            {
                ["length"] = signed.ToBytes().Length,
                ["record_header_hex"] = "23",
                ["service_indicator_hex"] = "01010000",
                ["certificate_format_hex"] = "02",
                ["issuer_code_hex"] = IssuerCodeHex,
                ["expiry_date_hex"] = ExpiryMmYYHex,
                ["record_no_hex"] = RecordNoHex,
                ["sign_alg_id_hex"] = "04",
                ["enc_alg_id_hex"] = "04",
                ["key_params_id_hex"] = "00",
                ["public_key_length_hex"] = "21",
                ["public_key_hex"] = ToHex(issuerKeys.PublicKeyCompressed33),
                ["signed_bytes_length"] = signed.SignedBytes().Length,
                ["signature_hex"] = ToHex(signed.Signature),
            },
        }, options));

        File.WriteAllText(VectorJson.VectorPath("m1-cert-issue.json"), JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["name"] = "m1-cert-issue",
            ["source"] = "JT/T 1179—2018 表 18（L880–L905）+ 固定测试密钥自生成；签名只记录（签名类向量规则）",
            ["created"] = DateTime.UtcNow.ToString("yyyy-MM-dd"),
            ["inputs"] = new Dictionary<string, string>
            {
                ["issuer_private_key_hex"] = IssuerPrivateKeyHex,
                ["center_private_key_hex"] = CenterPrivateKeyHex,
                ["issuer_code_hex"] = IssuerCodeHex,
                ["expiry_mmyy_hex"] = ExpiryMmYYHex,
                ["record_no_hex"] = RecordNoHex,
                ["center_ca_key_index_hex"] = CenterCaKeyIndexHex,
                ["serial_number_hex"] = SerialNumberHex,
                ["cert_expiry_mmyy_hex"] = ExpiryMmYYHex,
            },
            ["expected"] = new Dictionary<string, object>
            {
                ["length"] = cert.ToBytes().Length,
                ["record_header_hex"] = "24",
                ["service_indicator_hex"] = "01010000",
                ["center_ca_public_key_index_hex"] = CenterCaKeyIndexHex,
                ["certificate_format_hex"] = "12",
                ["issuer_id_hex"] = IssuerCodeHex,
                ["expiry_date_hex"] = ExpiryMmYYHex,
                ["serial_number_hex"] = SerialNumberHex,
                ["sign_alg_id_hex"] = "04",
                ["enc_alg_id_hex"] = "04",
                ["key_params_id_hex"] = "00",
                ["public_key_length_hex"] = "21",
                ["public_key_hex"] = ToHex(issuerKeys.PublicKeyCompressed33),
                ["signature_hex"] = ToHex(cert.Signature),
            },
        }, options));
    }

    private static string ToHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static string ToHex(byte[] bytes, int offset, int length) => Convert.ToHexString(bytes.AsSpan(offset, length)).ToLowerInvariant();
}
