using System.Security.Cryptography;
using System.Text.Json;
using Jtt1179.Crypto;
using Xunit;

namespace Jtt1179.Crypto.Tests;

public class Sm2SignTests
{
    private static byte[] RandomBytes(int length) => RandomNumberGenerator.GetBytes(length);

    private static string ToHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    [Fact]
    public void SignVerify_100Random_TrueAndAllTamperFalse()
    {
        for (var i = 0; i < 100; i++)
        {
            var keys = Sm2.GenerateKeyPair();
            var data = RandomBytes(8 + (i % 100));

            var sig = Sm2.Sign(keys.PrivateKey32, data);
            Assert.Equal(64, sig.Length);
            Assert.True(Sm2.Verify(keys.PublicKeyCompressed33, data, sig));

            var badData = (byte[])data.Clone();
            badData[0] ^= 0xFF;
            Assert.False(Sm2.Verify(keys.PublicKeyCompressed33, badData, sig));

            var badSig = (byte[])sig.Clone();
            badSig[10] ^= 0x01;
            Assert.False(Sm2.Verify(keys.PublicKeyCompressed33, data, badSig));

            var badPub = (byte[])keys.PublicKeyCompressed33.Clone();
            badPub[5] ^= 0x01;
            Assert.False(Sm2.Verify(badPub, data, sig));

            // userId 改变后验证必须失败
            Assert.False(Sm2.Verify(keys.PublicKeyCompressed33, data, sig, "0102030405060708"));

            // userId 两端一致则通过
            var sigWithId = Sm2.Sign(keys.PrivateKey32, data, "0102030405060708");
            Assert.True(Sm2.Verify(keys.PublicKeyCompressed33, data, sigWithId, "0102030405060708"));
        }
    }

    [Fact]
    public void Verify_AcceptsCompressedAndUncompressedPublicKey()
    {
        var keys = Sm2.GenerateKeyPair();
        var data = RandomBytes(32);
        var sig = Sm2.Sign(keys.PrivateKey32, data);
        var uncompressed = Sm2.DecompressPublicKey(keys.PublicKeyCompressed33);

        Assert.True(Sm2.Verify(keys.PublicKeyCompressed33, data, sig));
        Assert.True(Sm2.Verify(uncompressed, data, sig));
    }

    [Fact]
    public void Verify_WrongSignatureLength_ReturnsFalse()
    {
        var keys = Sm2.GenerateKeyPair();
        var data = RandomBytes(8);
        var sig = Sm2.Sign(keys.PrivateKey32, data);

        Assert.False(Sm2.Verify(keys.PublicKeyCompressed33, data, sig.AsSpan(0, 63).ToArray()));
        var longSig = new byte[65];
        sig.CopyTo(longSig, 0);
        Assert.False(Sm2.Verify(keys.PublicKeyCompressed33, data, longSig));
    }

    [Fact]
    public void Sign_WrongPrivateKeyLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Sm2.Sign(new byte[31], [0x01]));
    }

    // ===== m1-sm2-crosscheck.json 交叉验证（python gmssl，见 docs/REVIEW.md）=====

    [Fact]
    public void CrossCheck_CSharpSignatures_Verify()
    {
        using var doc = VectorJson.Load("m1-sm2-crosscheck.json");
        foreach (var c in doc.RootElement.GetProperty("inputs").GetProperty("cases").EnumerateArray())
        {
            var keys = Sm2.FromPrivateKey(Convert.FromHexString(VectorJson.GetString(c, "private_key_hex")));
            var data = Convert.FromHexString(VectorJson.GetString(c, "data_hex"));
            var sig = Convert.FromHexString(VectorJson.GetString(c, "sig_hex"));

            Assert.True(Sm2.Verify(keys.PublicKeyCompressed33, data, sig), $"case {VectorJson.GetString(c, "private_key_hex")[..8]}… C# 签名自验失败");
        }
    }

    [Fact]
    public void CrossCheck_PythonSignatures_VerifyWithCSharp()
    {
        using var doc = VectorJson.Load("m1-sm2-crosscheck.json");
        var cases = doc.RootElement.GetProperty("inputs").GetProperty("cases").EnumerateArray().ToArray();
        var expected = doc.RootElement.GetProperty("expected").GetProperty("cases").EnumerateArray().ToArray();
        Assert.Equal(cases.Length, expected.Length);

        for (var i = 0; i < cases.Length; i++)
        {
            var xy = Convert.FromHexString(VectorJson.GetString(cases[i], "public_key_xy_hex"));
            var pub65 = new byte[65];
            pub65[0] = 0x04;
            xy.CopyTo(pub65, 1);
            var data = Convert.FromHexString(VectorJson.GetString(cases[i], "data_hex"));
            var pythonSig = Convert.FromHexString(VectorJson.GetString(expected[i], "python_sig_hex"));

            Assert.True(Sm2.Verify(pub65, data, pythonSig), $"第 {i + 1} 组 gmssl 签名 C# 验签失败");
        }
    }

    [Fact]
    public void GenerateCrossCheckVectors_WhenEnvSet()
    {
        if (Environment.GetEnvironmentVariable(VectorJson.GenerateVectorsEnv) != "1")
        {
            Assert.Skip($"跳过：设置 {VectorJson.GenerateVectorsEnv}=1 后运行生成 vectors/m1-sm2-crosscheck.json");
            return;
        }

        var cases = new List<Dictionary<string, string>>();
        for (var i = 0; i < 3; i++)
        {
            var keys = Sm2.GenerateKeyPair();
            var uncompressed = Sm2.DecompressPublicKey(keys.PublicKeyCompressed33);
            var xy = uncompressed.AsSpan(1).ToArray();
            var data = RandomBytes(16 + (i * 8));
            var sig = Sm2.Sign(keys.PrivateKey32, data);
            cases.Add(new Dictionary<string, string>
            {
                ["private_key_hex"] = ToHex(keys.PrivateKey32),
                ["public_key_xy_hex"] = ToHex(xy),
                ["data_hex"] = ToHex(data),
                ["sig_hex"] = ToHex(sig),
            });
        }

        var payload = new Dictionary<string, object>
        {
            ["name"] = "m1-sm2-crosscheck",
            ["source"] = "C# BouncyCastle SM2Signer(PlainDSAEncoding) 生成；python gmssl 独立验签，流程见 docs/REVIEW.md",
            ["created"] = DateTime.UtcNow.ToString("yyyy-MM-dd"),
            ["inputs"] = new Dictionary<string, object> { ["cases"] = cases },
        };

        File.WriteAllText(
            VectorJson.VectorPath("m1-sm2-crosscheck.json"),
            JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
    }
}
