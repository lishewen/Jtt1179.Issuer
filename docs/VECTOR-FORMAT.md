# VECTOR-FORMAT：黄金向量文件约定

## 用途

vectors/*.json 存放项目的黄金测试向量（golden vectors）：输入与期望输出成对出现，供 M1～M4 的单元/集成测试与 M5 的 vectors 子命令共用。没有官方测试向量（OPEN-QUESTIONS Q11），入网拿到官方向量后按同一格式追加。

## JSON 结构

顶层固定 5 个键，示例见 vectors/_template.json：

~~~json
{
  "name": "m2-qr-min-length",
  "source": "JT/T 1179—2018 表 2（L376–L408）+ 实现自生成",
  "created": "2027-01-01",
  "inputs": { },
  "expected": { }
}
~~~

- **name**：用例名，与文件名（去掉 .json）一致。
- **source**：来源说明（原文行段，或"自生成"及生成方式）。
- **created**：创建日期，UTC，格式 YYYY-MM-DD。
- **inputs / expected**：输入与期望输出。键名小写下划线；**字节串**一律小写十六进制、无分隔符，键名以 `_hex` 结尾；**base64**（标准 alphabet、含填充）以 `_b64` 结尾；**多字节整数**直接用十进制数值，按大端序列化为字节；**时间戳**为 UTC 秒（1970-01-01T00:00:00Z 起的整数秒）。

## 命名与编码规则

- 命名：`vectors/{milestone}-{case}.json`，如 `m1-sm2-sign-rs.json`、`m2-qr-decode-332b.json`、`m3-verify-bad-signature.json`。milestone 为 m1…m7，case 用小写连字符分隔的短描述。
- 字节十六进制：小写 a-f，无 0x 前缀、无空格或分隔符，长度为偶数。
- 多字节整数（长度域、上限、时间戳等）：大端序（OPEN-QUESTIONS Q2）。
- base64：RFC 4648 标准 alphabet（+/=）。
- 每个文件一个用例；expected 只放可判定期望值，不写解释性文字。
