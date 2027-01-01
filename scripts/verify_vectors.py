import json, sys
from gmssl import sm2
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
def decompress(c):
    assert len(c) == 66 and c[:2] in ("02","03"), c[:2]
    x = int(c[2:], 16)
    y = pow((pow(x,3,P) + A*x + B) % P, (P+1)//4, P)
    assert (y*y) % P == (pow(x,3,P) + A*x + B) % P, "not on curve"
    if y % 2 != int(c[:2],16) % 2: y = P - y
    return format(x, "064x") + format(y, "064x")
def verify(pub_xy, sig_hex, data):
    c = sm2.CryptSM2(public_key=pub_xy, private_key="", mode=0, asn1=False)
    return c.verify_with_sm3(sig_hex, data)
def parse(qr):
    b = bytes.fromhex(qr); n = len(b) - 332
    f = {"version": b[0], "data_length": int.from_bytes(b[1:3],"big"), "cert": b[3:120].hex(),
         "account": b[120:136].decode("ascii").rstrip(" "), "user_account_no": b[136:146].hex(),
         "issuer_code": b[146:150].hex(), "platform_no": b[150:154].hex(), "acct_type": b[154],
         "limit": int.from_bytes(b[155:158],"big"), "user_pub": b[158:191].hex(),
         "auth_expiry": int.from_bytes(b[191:195],"big"), "valid": int.from_bytes(b[195:197],"big"),
         "custom_len": b[197], "custom": b[198:198+n].hex()}
    f["issuer_sig"] = b[198+n:263+n]; f["created"] = int.from_bytes(b[263+n:267+n],"big"); f["user_sig"] = b[267+n:332+n]
    f["issuer_signed"] = b[3:198+n]; f["user_signed"] = b[0:267+n]
    return f
ok = True
for name in ["m2-qr-min","m2-qr-mid","m2-qr-max"]:
    v = json.load(open(f"vectors/{name}.json"))
    i, e = v["inputs"], v["expected"]
    f = parse(e["qr_bytes_hex"])
    cert = bytes.fromhex(f["cert"])
    checks = {
      "version": f["version"] == i["version"], "data_length": f["data_length"] == len(bytes.fromhex(e["qr_bytes_hex"])) - 3,
      "cert_matches_input": f["cert"] == i["certificate_hex"], "account": f["account"] == i["payment_account_no"],
      "user_account_no": f["user_account_no"] == i["user_account_no_hex"], "issuer_code": f["issuer_code"] == i["issuer_code_hex"],
      "platform_no": f["platform_no"] == i["platform_no_hex"], "acct_type": f["acct_type"] == i["user_account_type"],
      "limit": f["limit"] == i["single_transaction_limit"], "user_pub": f["user_pub"] == i["user_public_key_compressed_hex"],
      "auth_expiry": f["auth_expiry"] == i["authorization_expiry_utc"], "valid": f["valid"] == i["valid_seconds"],
      "custom": f["custom"] == i["issuer_custom_data_hex"], "created": f["created"] == i["created_at_utc"],
      "sig_fmt_15": f["issuer_sig"][0] == 0x15 and f["user_sig"][0] == 0x15,
      "issuer_sig_range": f["issuer_signed"].hex() == e["issuer_signed_bytes_hex"],
      "user_sig_range": f["user_signed"].hex() == e["user_signed_bytes_hex"],
    }
    issuer_pub = decompress(cert[20:53].hex())
    user_pub = decompress(f["user_pub"])
    checks["ISSUER_SIG_VERIFY"] = verify(issuer_pub, f["issuer_sig"][1:].hex(), f["issuer_signed"])
    checks["USER_SIG_VERIFY"] = verify(user_pub, f["user_sig"][1:].hex(), f["user_signed"])
    # certificate chain: center public key derived from center private key (m1-cert-issue)
    m1 = json.load(open("vectors/m1-cert-issue.json"))["inputs"]
    try:
        c = sm2.CryptSM2(public_key="", private_key=m1["center_private_key_hex"], mode=0, asn1=False)
        g = c._kg(int(m1["center_private_key_hex"],16), c.ecc_table["g"])
        center_pub = g
        checks["CENTER_SIG_OVER_CERT_4_12"] = verify(center_pub, cert[53:117].hex(), cert[6:53])
    except Exception as ex:
        checks["CENTER_SIG_OVER_CERT_4_12"] = f"skipped: {ex}"
    bad = {k:v2 for k,v2 in checks.items() if v2 is not True}
    print(name, "ALL OK" if not bad else f"FAIL {bad}")
    ok = ok and not bad
print("RESULT:", "ALL VECTORS OK" if ok else "SOME FAILED")

