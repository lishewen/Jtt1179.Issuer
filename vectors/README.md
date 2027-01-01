# vectors/

## 用途

存放黄金测试向量（golden vectors），格式见 docs/VECTOR-FORMAT.md。每个文件一个用例：inputs 为输入，expected 为期望输出；字节用小写 hex 无分隔（键名 `_hex` 结尾），base64 用 `_b64` 结尾，整数大端，时间戳 UTC 秒。测试代码直接加载这些 JSON 断言，不入库任何密钥明文。

## 命名

`{milestone}-{case}.json`，如 `m1-sm2-sign-rs.json`、`m2-qr-decode-332b.json`。milestone 对应任务链（m1…m7），case 为小写短描述；模板见 _template.json。
