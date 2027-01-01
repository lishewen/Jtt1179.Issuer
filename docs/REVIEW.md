# M1 SM2 独立交叉验证

日期：2027-01-01（Asia/Shanghai）。执行者：GLM-5.3-Flash（任务链 M1）。

## c) gmssl（Python）独立交叉验签（必做，已完成）

环境：/tmp/jtt1179-venv，`/tmp/jtt1179-venv/bin/pip install gmssl` 安装 gmssl 3.2.2。
gmssl 3.2.2 的 `CryptSM2.verify_with_sm3 / sign_with_sm3` 内部固定使用默认用户 ID
`1234567812345678`（`_sm3_z` 硬编码 `31323334353637383132333435363738`），与本实现
`Sm2.DefaultUserId` 一致，双方可直接互验。

### ① C# 生成向量

```
$ JTT1179_GENERATE_VECTORS=1 dotnet test tests/Jtt1179.Crypto.Tests --filter GenerateCrossCheckVectors
通过: 1  失败: 0  （测试 GenerateCrossCheckVectors_WhenEnvSet）
```

生成 `vectors/m1-sm2-crosscheck.json`：3 组 private_key_hex、public_key_xy_hex（128 字符，
不含 04 前缀）、data_hex、sig_hex（C# BouncyCastle SM2Signer + PlainDsaEncoding 签名）。

### ② python gmssl 验证 C# 签名 + 生成 python 签名

命令与输出原文（脚本 /tmp/sm2cross.py，关键行如下）：

```python
from gmssl import sm2
crypt = sm2.CryptSM2(public_key=c['public_key_xy_hex'], private_key=c['private_key_hex'])
ok = crypt.verify_with_sm3(c['sig_hex'], bytes.fromhex(c['data_hex']))
py_sig = crypt.sign_with_sm3(data)
```

```
$ /tmp/jtt1179-venv/bin/python3 /tmp/sm2cross.py
case1: gmssl.verify_with_sm3(csharp_sig) = True
case2: gmssl.verify_with_sm3(csharp_sig) = True
case3: gmssl.verify_with_sm3(csharp_sig) = True
written: vectors/m1-sm2-crosscheck.json
```

python 侧签名（sign_with_sm3，随机 k）已写入 `vectors/m1-sm2-crosscheck.json`
的 `expected.cases[*].python_sig_hex`：

| case | python_sig_hex |
|---|---|
| 1 | cfc6330a1c0152f65c05ec6ef8bdc212439938d2178564e6ec2e012b18a566c0d8c90a15a4b386b7bdfdefb9f5b484c447685618dbc0c0094abc95b076079c56 |
| 2 | bef1bdee9db6ef3dea2e3ef71316f9e4b7bcd0865923b2472f929dcb7c81e7ad17ed028bacf6fdcbcc1127f1c9be66ffa76b4eb54b80351f4a6fe426d175c43b |
| 3 | fe5a46772e2d93fa3b9f76e4a39e3143f2240e148453b53bb8cb7c20e12d84a2ac02a60404c157314892d5578053bebfde6802a345212c5395e381deaff28f74 |

### ③ C# 验证 python 签名（正常模式测试）

```
$ dotnet test tests/Jtt1179.Crypto.Tests --filter "FullyQualifiedName~Sm2SignTests"
已通过! （含 CrossCheck_CSharpSignatures_Verify、CrossCheck_PythonSignatures_VerifyWithCSharp）
```

结论：BouncyCastle SM2Signer(PlainDsaEncoding) 与 gmssl 3.2.2 双向互验通过（3 组 × 双向）。

## d) GM/T 0003.2—2012 附录 A 向量（未完成，记 OPEN-QUESTIONS Q15）

尝试方式（2027-01-01）：

```
$ curl https://raw.githubusercontent.com/guanzhi/GmSSL/master/tests/sm2signtest.c
→ 404；develop 分支、GmSSL/GmSSL、test/、tests/sm2test.c 等路径变体均 404；
  web_fetch（Firecrawl）与 exa 抓取亦不可达；同主机 novotnyllc/bc-csharp 镜像返回 200，
  说明 raw.githubusercontent.com 主机可达，疑为该仓库/路径在代理层被拦截。
```

按简报"一次尝试不成功即记入 OPEN-QUESTIONS（写明尝试方式）并跳过，不要反复调试"：
未实现 FixedKSecureRandom 复现，也未凭记忆拼凑附录 A 期望值。
SM2 语义正确性由 c) 双向交叉验证覆盖。

## 附：BouncyCastle 实际 API 与简报描述的差异（已按实际 API 实现同等语义）

- BouncyCastle.Cryptography 2.7.0 的 `SM2Signer` **没有** `WithId(byte[])` 方法；用户 ID 通过
  `new ParametersWithID(ICipherParameters parameters, byte[] id)` 包裹参数传入（bc-csharp 源码确认：
  `Init` 中 `parameters is ParametersWithID` 取出 ID，否则使用内置默认 ID "1234567812345678"，
  与 GB/T 32918 默认一致）。本实现 `Sm2.Sign/Verify` 均显式传 `ParametersWithID`。
- 平铺 r||s 编码类的实际类型名为 `Org.BouncyCastle.Crypto.Signers.PlainDsaEncoding`
  （非简报所写 `PlainDSAEncoding`），用法不变：`new SM2Signer(PlainDsaEncoding.Instance)`。
- `Org.BouncyCastle.Security.SecureRandom` 继承自 `System.Random`（非
  `System.Security.Cryptography.RandomNumberGenerator`），存在可重写的
  `NextBytes(byte[])` 与 `NextBytes(byte[], int, int)`。

## M1 收尾备注（2027-01-01）

- 提交链：WP2.1 → WP1.1 → WP1.2 → WP1.3 → WP1.4 → WP1.5 → WP1.6，每 WP 均 dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（未 push）。
- 最终全量：dotnet test 成功 86、失败 0、跳过 3（Q14 简报向量用例 + 两个 JTT1179_GENERATE_VECTORS=1 门控的向量生成用例）。
- 偏离与问题：Q13（服务标识 01 01 00 00 待中心确认）、Q14（简报 SM3 64B 期望值与 GB/T 32905 示例二不符，测试保留简报值 Skip、另以标准值用例全绿）、Q15（GmSSL 附录 A 向量文件不可达，未做固定 k 复现）。
- BouncyCastle API 差异见上文"附"节：SM2Signer 无 WithId（用 ParametersWithID）；PlainDsaEncoding 命名大小写。
