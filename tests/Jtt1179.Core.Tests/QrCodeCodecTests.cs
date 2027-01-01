using Jtt1179.Core;
using Xunit;

namespace Jtt1179.Core.Tests;

/// <summary>QrCodeCodec（表 2 编解码）：Encode/Decode/TryDecode、错误码矩阵与手工向量（WP2.3）。</summary>
public class QrCodeCodecTests
{
    internal static QrCodeData Minimal(byte version = 0x80, byte[]? custom = null) => QrCodeDataTests.MakeMinimal(version, custom);

    private static void AssertFieldsEqual(QrCodeData expected, QrCodeData actual)
    {
        Assert.Equal(expected.Version, actual.Version);
        Assert.Equal(expected.Certificate.ToBytes(), actual.Certificate.ToBytes());
        Assert.Equal(expected.PaymentAccountNo, actual.PaymentAccountNo);
        Assert.Equal(expected.UserAccountNo, actual.UserAccountNo);
        Assert.Equal(expected.IssuerCode, actual.IssuerCode);
        Assert.Equal(expected.PlatformNo, actual.PlatformNo);
        Assert.Equal(expected.UserAccountType, actual.UserAccountType);
        Assert.Equal(expected.SingleTransactionLimit, actual.SingleTransactionLimit);
        Assert.Equal(expected.UserPublicKey, actual.UserPublicKey);
        Assert.Equal(expected.AuthorizationExpiryUtc, actual.AuthorizationExpiryUtc);
        Assert.Equal(expected.ValidSeconds, actual.ValidSeconds);
        Assert.Equal(expected.IssuerCustomData, actual.IssuerCustomData);
        Assert.Equal(expected.IssuerSignature.Raw.ToArray(), actual.IssuerSignature.Raw.ToArray());
        Assert.Equal(expected.CreatedAtUtc, actual.CreatedAtUtc);
        Assert.Equal(expected.UserSignature.Raw.ToArray(), actual.UserSignature.Raw.ToArray());
        Assert.Equal(expected.DataLength, actual.DataLength);
    }

    [Fact]
    public void Encode_Minimal_NoCustomVersion80_Is332BytesWithHeader800149()
    {
        var data = Minimal();

        var bytes = QrCodeCodec.Encode(data);

        Assert.Equal(332, bytes.Length);
        Assert.Equal(0x80, bytes[0]);
        Assert.Equal(0x01, bytes[1]);
        Assert.Equal(0x49, bytes[2]);                    // 0x149 = 329
        Assert.Equal(0x00, bytes[197]);                  // 字段 13 自定义域长度
        Assert.Equal(329u, data.DataLength);

        var decoded = QrCodeCodec.Decode(bytes);
        AssertFieldsEqual(data, decoded);
        Assert.Equal(329, decoded.DataLength);
    }

    [Fact]
    public void Encode_Maximal_32ByteCustomVersionFF_Is364BytesWithHeaderFF0169()
    {
        var custom = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var data = Minimal(0xFF, custom);

        var bytes = QrCodeCodec.Encode(data);

        Assert.Equal(364, bytes.Length);
        Assert.Equal(0xFF, bytes[0]);
        Assert.Equal(0x01, bytes[1]);
        Assert.Equal(0x69, bytes[2]);                    // 0x169 = 361

        var decoded = QrCodeCodec.Decode(bytes);
        AssertFieldsEqual(data, decoded);
    }

    [Fact]
    public void SignedBytes_MatchEncodeRanges()
    {
        var data = Minimal(custom: [0x01, 0x02, 0x03, 0x04, 0x05]);
        int n = data.CustomLength;
        var bytes = QrCodeCodec.Encode(data);

        var issuerSigned = data.IssuerSignedBytes();
        Assert.Equal(195 + n, issuerSigned.Length);
        Assert.Equal(bytes[3..(198 + n)], issuerSigned.ToArray());

        var userSigned = data.UserSignedBytes();
        Assert.Equal(267 + n, userSigned.Length);
        Assert.Equal(bytes[..(267 + n)], userSigned.ToArray());
    }

    [Fact]
    public void PaymentAccountNo_AnsPaddedRightWithSpaces_TrimmedOnDecode()
    {
        var data = Minimal();

        var bytes = QrCodeCodec.Encode(data);

        Assert.Equal("ABC123", System.Text.Encoding.ASCII.GetString(bytes[120..126]));
        for (int i = 126; i < 136; i++)
        {
            Assert.Equal(0x20, bytes[i]);
        }

        Assert.Equal("ABC123", QrCodeCodec.Decode(bytes).PaymentAccountNo);
    }

    // ---- Decode 负例：每个 QrCodeError 至少一个用例 ----

    private static byte[] Valid332() => QrCodeCodec.Encode(Minimal());

    [Fact]
    public void Decode_TooShort_331Bytes()
    {
        var bytes = Valid332()[..331];
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes));
        Assert.Equal(QrCodeError.TooShort, ex.Error);
        Assert.False(QrCodeCodec.TryDecode(bytes, out _, out var error));
        Assert.Equal(QrCodeError.TooShort, error);
    }

    [Fact]
    public void Decode_TooLong_365Bytes()
    {
        var bytes = new byte[365];
        Valid332().CopyTo(bytes, 0);
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes));
        Assert.Equal(QrCodeError.TooLong, ex.Error);
    }

    [Fact]
    public void Decode_BadVersion_FirstByte7F()
    {
        var bytes = Valid332();
        bytes[0] = 0x7F;
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes));
        Assert.Equal(QrCodeError.BadVersion, ex.Error);
    }

    [Fact]
    public void Decode_BadDataLength_LengthFieldMismatch()
    {
        var bytes = Valid332();
        bytes[2] = 0x48;                                  // 0x148 ≠ 329
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes));
        Assert.Equal(QrCodeError.BadDataLength, ex.Error);
    }

    [Fact]
    public void Decode_BadCustomDataLength_LengthByteNotZero()
    {
        var bytes = Valid332();
        bytes[197] = 0x01;                                // ≠ 0 且 ≠ 332-332
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes));
        Assert.Equal(QrCodeError.BadCustomDataLength, ex.Error);
    }

    [Fact]
    public void Decode_BadCustomDataLength_Over32()
    {
        var bytes = Valid332();
        bytes[197] = 33;                                  // > 32
        Assert.Equal(QrCodeError.BadCustomDataLength, Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes)).Error);
    }

    [Fact]
    public void Decode_BadSignatureFormat_IssuerFormatByte()
    {
        var bytes = Valid332();
        bytes[198] = 0x16;                                // 发卡机构签名首字节 ≠ 0x15
        Assert.Equal(QrCodeError.BadSignatureFormat, Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes)).Error);
    }

    [Fact]
    public void Decode_BadSignatureFormat_UserFormatByte()
    {
        var bytes = Valid332();
        bytes[267] = 0x00;                                // 用户签名首字节 ≠ 0x15
        Assert.Equal(QrCodeError.BadSignatureFormat, Assert.Throws<QrCodeException>(() => QrCodeCodec.Decode(bytes)).Error);
    }

    [Fact]
    public void IssuerCertificate_Parse_WrongLength_ThrowsBadCertificateLength()
    {
        // 解码路径的证书切片恒为 117B（Parse 长度校验是唯一失败点），此处直接覆盖错误码
        var ex = Assert.Throws<QrCodeException>(() => IssuerCertificate.Parse(new byte[116]));
        Assert.Equal(QrCodeError.BadCertificateLength, ex.Error);
    }

    // ---- Encode 负例 ----

    [Fact]
    public void Encode_BadCustomDataLength_33Bytes()
    {
        var data = Minimal(custom: new byte[33]);
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Encode(data));
        Assert.Equal(QrCodeError.BadCustomDataLength, ex.Error);
    }

    [Fact]
    public void Encode_BadFieldLength_Matrix()
    {
        var baseData = Minimal();
        var cases = new Func<QrCodeData>[]
        {
            () => QrCodeDataTests.CloneWith(baseData, paymentAccountNo: new string('A', 17)),
            () => QrCodeDataTests.CloneWith(baseData, userAccountType: 0xA0),                    // 保留区 0x97～0xC8
        };
        foreach (var make in cases)
        {
            Assert.Equal(QrCodeError.BadFieldLength, Assert.Throws<QrCodeException>(() => QrCodeCodec.Encode(make())).Error);
        }
    }

    [Fact]
    public void Encode_BadVersion_7F()
    {
        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Encode(Minimal(0x7F)));
        Assert.Equal(QrCodeError.BadVersion, ex.Error);
    }

    [Fact]
    public void Encode_BadSignatureFormat_MissingUserSignature()
    {
        var data = Minimal();
        var unsigned = new QrCodeData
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
            UserSignature = default,
        };

        var ex = Assert.Throws<QrCodeException>(() => QrCodeCodec.Encode(unsigned));
        Assert.Equal(QrCodeError.BadSignatureFormat, ex.Error);
    }

    [Fact]
    public void TryDecode_NeverThrows_OnArbitraryBytes()
    {
        var random = new Random(20270101);
        var buffer = new byte[400];
        for (int trial = 0; trial < 200; trial++)
        {
            int length = random.Next(0, 401);
            random.NextBytes(buffer.AsSpan(0, length));
            var ok = QrCodeCodec.TryDecode(buffer.AsSpan(0, length), out _, out _);
            Assert.True(ok || !ok);
        }
    }

    [Fact]
    public void Decode_ManualVector_332Bytes_All17FieldsMatch()
    {
        using var doc = VectorJson.Load("m2-qr-decode-332b.json");
        var expected = doc.RootElement.GetProperty("expected");
        var qrBytes = VectorJson.GetHex(expected, "qr_bytes_hex");
        Assert.Equal(332, qrBytes.Length);

        var decoded = QrCodeCodec.Decode(qrBytes);

        Assert.Equal(expected.GetProperty("version").GetInt32(), decoded.Version);
        Assert.Equal(expected.GetProperty("data_length").GetInt32(), decoded.DataLength);
        Assert.Equal(VectorJson.GetHex(expected, "certificate_hex"), decoded.Certificate.ToBytes());
        Assert.Equal(expected.GetProperty("payment_account_no").GetString(), decoded.PaymentAccountNo);
        Assert.Equal(VectorJson.GetHex(expected, "user_account_no_hex"), decoded.UserAccountNo);
        Assert.Equal(VectorJson.GetHex(expected, "issuer_code_hex"), decoded.IssuerCode);
        Assert.Equal(VectorJson.GetHex(expected, "platform_no_hex"), decoded.PlatformNo);
        Assert.Equal(expected.GetProperty("user_account_type").GetInt32(), decoded.UserAccountType);
        Assert.Equal((uint)expected.GetProperty("single_transaction_limit").GetInt64(), decoded.SingleTransactionLimit);
        Assert.Equal(VectorJson.GetHex(expected, "user_public_key_hex"), decoded.UserPublicKey);
        Assert.Equal((uint)expected.GetProperty("authorization_expiry_utc").GetInt64(), decoded.AuthorizationExpiryUtc);
        Assert.Equal(expected.GetProperty("valid_seconds").GetInt32(), decoded.ValidSeconds);
        Assert.Equal(VectorJson.GetHex(expected, "issuer_custom_data_hex"), decoded.IssuerCustomData);
        Assert.Equal((uint)expected.GetProperty("created_at_utc").GetInt64(), decoded.CreatedAtUtc);

        // 签名字段：只断言长度 65 与首字节 0x15（Q3 假设）
        var issuerSig = VectorJson.GetHex(expected, "issuer_signature_hex");
        var userSig = VectorJson.GetHex(expected, "user_signature_hex");
        Assert.Equal(65, decoded.IssuerSignature.Raw.Length);
        Assert.Equal(0x15, decoded.IssuerSignature.Raw.Span[0]);
        Assert.Equal(65, decoded.UserSignature.Raw.Length);
        Assert.Equal(0x15, decoded.UserSignature.Raw.Span[0]);
        Assert.Equal(issuerSig, decoded.IssuerSignature.Raw.ToArray());
        Assert.Equal(userSig, decoded.UserSignature.Raw.ToArray());

        // 手工向量与实现互证：对解码结果重新编码应逐字节还原
        Assert.Equal(qrBytes, QrCodeCodec.Encode(decoded));
    }
}
