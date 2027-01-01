#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenSSL 独立交叉验签（M6a WP6.3）。

对 vectors/ 中的 SM2 签名（C# BouncyCastle 生成）用本机 openssl 独立验证，
不依赖任何 C# / gmssl 代码。用例：
  - m1-sm2-crosscheck.json 全部 case（public_key_xy_hex 非压缩 65B、data_hex、sig_hex 64B r||s）；
  - m2-qr-min/mid/max 的发卡机构签名（证书公钥 = cert[20:53] 压缩，解压成 65B；
    签名 = 码第 15 字段去 0x15 后的 r||s，数据 = 第 3～14 字段）
    与用户签名（码内第 10 字段用户公钥压缩；签名 = 码第 17 字段去 0x15 后的 r||s，
    数据 = 第 1～16 字段）；
  - m4-roundtrip.json 的两段签名（公钥按 inputs 记录的私钥推导，纯 Python 曲线
    数量乘推导后与码内证书/公钥字段比对自检）。

SPKI DER 构造：openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 导出
公钥 SPKI DER，取 BIT STRING 内容（unused-bits 字节）之前的算法前缀，拼 04||x||y。
签名：64B r||s → DER ECDSA-Sig-Value（30 len 02 lenR r 02 lenS s，高位补 0x00）。

验签命令：
  openssl pkeyutl -verify -pubin -keyform DER -inkey pub.der -rawin -digest sm3 \\
      -pkeyopt distid:1234567812345678 -sigfile sig.der -in data.bin
期望输出 Signature Verified Successfully。distid 与向量签名时的用户 ID 一致
（Sm2.DefaultUserId = 1234567812345678，GB/T 32918 默认）。

临时目录在 /tmp，跑完删除。仅用 python3 标准库。
"""

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
VECTORS = REPO / "vectors"
DISTID = "1234567812345678"  # Sm2.DefaultUserId（GB/T 32918 默认用户 ID）

# SM2 椭圆曲线 sm2p256v1（GB/T 32918.5—2017 / GM/T 0003.5—2012）
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0


def on_curve(x, y):
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _inv(x):
    return pow(x, P - 2, P)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv((x2 - x1) % P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return x3, y3


def _mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def pub_from_priv(priv32):
    """32B 私钥 → 65B 非压缩公钥（纯 Python 曲线数量乘）。"""
    x, y = _mul(int.from_bytes(priv32, "big"), (GX, GY))
    return bytes([0x04]) + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def compressed_from_priv(priv32):
    """32B 私钥 → 33B 压缩公钥（02/03 || x）。"""
    x, y = _mul(int.from_bytes(priv32, "big"), (GX, GY))
    return bytes([0x02 + (y & 1)]) + x.to_bytes(32, "big")


def decompress33(c33):
    """33B 压缩公钥 → 65B 非压缩（p ≡ 3 mod 4，直接开方）。"""
    x = int.from_bytes(c33[1:33], "big")
    v = (x * x * x + A * x + B) % P
    y = pow(v, (P + 1) // 4, P)
    if (y * y - v) % P != 0:
        raise ValueError("SM2 点解压失败：x 不在曲线上")
    if (y & 1) != (c33[0] & 1):
        y = P - y
    return bytes([0x04]) + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _der_read_tlv(buf, off):
    tag = buf[off]
    i = off + 1
    ln = buf[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def spki_prefix(workdir):
    """生成一把 SM2 密钥，从其公钥 SPKI DER 提取 BIT STRING 点之前的算法前缀。"""
    key_pem = workdir / "template-key.pem"
    pub_der = workdir / "template-pub.der"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC",
         "-pkeyopt", "ec_paramgen_curve:SM2", "-out", str(key_pem)],
        check=True, capture_output=True)
    subprocess.run(
        ["openssl", "pkey", "-in", str(key_pem), "-pubout",
         "-outform", "DER", "-out", str(pub_der)],
        check=True, capture_output=True)
    der = pub_der.read_bytes()
    t_outer, c_outer, _ = _der_read_tlv(der, 0)
    assert t_outer == 0x30, "SPKI 外层应为 SEQUENCE"
    t_alg, _, next_off = _der_read_tlv(c_outer, 0)
    assert t_alg == 0x30, "算法标识应为 SEQUENCE"
    t_bits, c_bits, _ = _der_read_tlv(c_outer, next_off)
    assert t_bits == 0x03, "公钥应为 BIT STRING"
    assert c_bits[0] == 0, "BIT STRING unused bits 应为 0"
    assert c_bits[1] == 0x04 and len(c_bits) == 66, "SM2 公钥点应为 04||x||y 65B"
    # 前缀 = SPKI 头部起至 BIT STRING 内容首字节（unused-bits）为止
    return der[: len(der) - len(c_bits) + 1]


def build_spki(prefix, pub65):
    return prefix + pub65


def _der_int(b):
    b = bytes(b).lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def rs_to_der_sig(rs64):
    """64B r||s → DER ECDSA-Sig-Value。"""
    body = _der_int(rs64[:32]) + _der_int(rs64[32:])
    return b"\x30" + bytes([len(body)]) + body


def openssl_verify(workdir, prefix, pub65, data, rs64):
    pub_der = workdir / "pub.der"
    data_bin = workdir / "data.bin"
    sig_der = workdir / "sig.der"
    pub_der.write_bytes(build_spki(prefix, pub65))
    data_bin.write_bytes(data)
    sig_der.write_bytes(rs_to_der_sig(rs64))
    cmd = [
        "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
        "-inkey", str(pub_der), "-rawin", "-digest", "sm3",
        "-pkeyopt", "distid:" + DISTID, "-sigfile", str(sig_der),
        "-in", str(data_bin),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    output = (proc.stdout + proc.stderr).strip()
    ok = proc.returncode == 0 and "Signature Verified Successfully" in output
    return ok, output, cmd


def parse_qr_sigs(qr):
    """按 docs/SPEC-QRCODE.md §2 偏移量从码值取两段签名与被签数据。

    偏移：字段 3 证书 [3,120)、字段 10 用户公钥 [158,191)、字段 14 自定义域
    [198,198+N)、字段 15 机构签名 [198+N,263+N)、字段 17 用户签名 [267+N,332+N)。
    N = 总长 - 332。
    """
    n = len(qr) - 332
    cert = qr[3:120]
    issuer_sig = qr[198 + n:263 + n]
    user_sig = qr[267 + n:332 + n]
    assert issuer_sig[0] == 0x15, "机构签名格式字节应为 0x15"
    assert user_sig[0] == 0x15, "用户签名格式字节应为 0x15"
    issuer_data = qr[3:198 + n]
    user_data = qr[0:267 + n]
    return cert, qr[158:191], issuer_sig[1:], issuer_data, user_sig[1:], user_data


def load_cases():
    cases = []

    m1 = json.loads((VECTORS / "m1-sm2-crosscheck.json").read_text())
    for i, c in enumerate(m1["inputs"]["cases"], 1):
        priv = bytes.fromhex(c["private_key_hex"])
        xy = bytes.fromhex(c["public_key_xy_hex"])
        derived = pub_from_priv(priv)
        assert derived == bytes([0x04]) + xy, (
            f"m1 case{i} 私钥推导公钥与记录值不一致（纯 Python 曲线数学自检失败）")
        cases.append((f"m1-sm2-crosscheck case{i}",
                      bytes([0x04]) + xy,
                      bytes.fromhex(c["data_hex"]),
                      bytes.fromhex(c["sig_hex"])))

    for stem in ("m2-qr-min", "m2-qr-mid", "m2-qr-max"):
        v = json.loads((VECTORS / (stem + ".json")).read_text())
        qr = bytes.fromhex(v["expected"]["qr_bytes_hex"])
        cert, user_c, issuer_rs, issuer_data, user_rs, user_data = parse_qr_sigs(qr)
        issuer_pub65 = decompress33(cert[20:53])
        assert user_c.hex() == v["inputs"]["user_public_key_compressed_hex"], (
            stem + " 码内用户公钥与 inputs 记录不一致")
        user_pub65 = decompress33(user_c)
        assert issuer_data.hex() == v["expected"]["issuer_signed_bytes_hex"], (
            stem + " 机构签名数据与 expected.issuer_signed_bytes_hex 不一致")
        assert user_data.hex() == v["expected"]["user_signed_bytes_hex"], (
            stem + " 用户签名数据与 expected.user_signed_bytes_hex 不一致")
        cases.append((stem + " issuer-sig", issuer_pub65, issuer_data, issuer_rs))
        cases.append((stem + " user-sig", user_pub65, user_data, user_rs))

    m4 = json.loads((VECTORS / "m4-roundtrip.json").read_text())
    qr = bytes.fromhex(m4["expected"]["qr_bytes_hex"])
    cert, _, issuer_rs, issuer_data, user_rs, user_data = parse_qr_sigs(qr)
    assert compressed_from_priv(bytes.fromhex(m4["inputs"]["issuer_private_key_hex"])) == cert[20:53],         "m4 机构私钥推导公钥与证书公钥不一致"
    assert compressed_from_priv(bytes.fromhex(m4["inputs"]["user_private_key_hex"])) == \
        bytes.fromhex(m4["inputs"]["user_public_key_compressed_hex"]), \
        "m4 用户私钥推导公钥与记录公钥不一致"
    issuer_pub65 = decompress33(cert[20:53])
    user_pub65 = decompress33(bytes.fromhex(m4["inputs"]["user_public_key_compressed_hex"]))
    cases.append(("m4-roundtrip issuer-sig", issuer_pub65, issuer_data, issuer_rs))
    cases.append(("m4-roundtrip user-sig", user_pub65, user_data, user_rs))

    return cases


def main():
    ver = subprocess.run(["openssl", "version"], capture_output=True, text=True)
    print("openssl:", ver.stdout.strip())
    algos = subprocess.run(["openssl", "list", "-public-key-algorithms"],
                           capture_output=True, text=True).stdout
    if "SM2" not in algos:
        print("本机 openssl 不支持 SM2（简报备选方案为 docker alpine:3.20），退出。")
        return 2

    # 曲线自检：基点必须在曲线上，数量乘与点加自洽
    assert on_curve(GX, GY), "SM2 基点不在曲线上（常量录入错误）"
    g = (GX, GY)
    assert _add(g, g) == _mul(2, g), "曲线点加与数量乘不自洽"

    cases = load_cases()
    # 简报要求临时目录固定在 /tmp（不依赖 TMPDIR 环境变量）
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="jtt1179-openssl-", dir="/tmp"))
    try:
        prefix = spki_prefix(workdir)
        passed, failed = 0, []
        for name, pub65, data, rs64 in cases:
            ok, output, cmd = openssl_verify(workdir, prefix, pub65, data, rs64)
            if ok:
                passed += 1
                print("  PASS " + name)
            else:
                failed.append((name, output, cmd))
                print("  FAIL " + name)
        total = len(cases)
        if failed:
            print("")
            print(f"失败用例细节（{len(failed)}/{total}）：")
            for name, output, cmd in failed:
                print("--- " + name + " ---")
                print("cmd:", " ".join(cmd))
                print("openssl 输出:", output)
            print(f"openssl cross-check FAILED: {passed}/{total}")
            return 1
        print(f"openssl cross-check OK: {passed}/{total}")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
