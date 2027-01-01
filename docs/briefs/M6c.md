# 任务链 M6c：渗透测试修复（WP6.5 整改）

执行者：GLM-5.3-Flash。仓库根 /Volumes/SSD/Source/Jtt1179.Issuer（git main；不要 push）。

背景：kali agent 在 kali 节点做了黑盒+灰盒渗透测试（报告已复制到 docs/PENTEST-REPORT.md，请先读）。需按下面的决定修复代码/配置/文档。

先读：docs/PENTEST-REPORT.md（全文）、docs/REVIEW.md（M5a/M5b/M6a 小节）、docs/OPEN-QUESTIONS.md（Q17）、src/Jtt1179.Host/Auth/OtpStore.cs、AuthEndpoints.cs、QrCode/IssueEndpoints.cs、Auth/RefreshThrottle.cs、Auth/SessionValidator.cs、Program.cs、Data/Entities.cs、tests/Jtt1179.Host.IntegrationTests/*（了解现有测试写法）。

顺序：WP6.9a（认证/OTP/reverify/login）→ WP6.9b（发码策略/私钥/key）→ WP6.9c（健壮性/日志/头）→ WP6.9d（测试）→ WP6.9e（文档与收尾）。每个 WP 结束：dotnet build 0 警告 0 错误、dotnet test 全绿、git commit（M6c WP6.9x: 摘要）。

## 决定（不要自行扩大范围，但按下面全部落细）
先在仓库根把 /tmp/PENTEST-REPORT.md 拷到 docs/PENTEST-REPORT.md（若已存在则跳过）。

### WP6.9a 认证加固（对应 H-3、H-4、M-1）
1) OtpStore 重写：
   - OTP 改为 RandomNumberGenerator 生成 6 位数字（100000–999999），不再用 HMAC(SigningKey) 派生；
   - 每条记录 { code, expiresAt, attemptsLeft=5 }；每次 POST /auth/otp 重新生成并覆盖（旧码作废）；
   - Verify(userId, code)：过期或有误则 attemptsLeft--；attemptsLeft 到 0 立即删除该条（需重新请求 OTP）；正确则删除（一次性）；
   - 每次 Request/Verify 顺带清理过期条目（扫一遍字典）。
   - 对外行为不变（接口签名不变）；ExposeInResponse 仅测试用。
2) reverify 语义（H-3）：
   - method=password 成功：只设 IdentityVerifiedAt=now，不重置 ConsecutiveIssues；
   - method=otp 成功：设 IdentityVerifiedAt=now 且 ConsecutiveIssues=0（继续满足 9.5 c 的“验证身份后放行”）；
   - 新增 ReverifyThrottle（内存，按 userId）：连续失败 5 次 → 锁 15 分钟，期间 reverify 返回 429 {error:"reverify-locked", retryAfterSeconds}；成功清零；条目按过期清理。
3) 登录加固（M-1）：
   - 新增 LoginThrottle（内存，按 phone）：连续失败 5 次 → 锁 15 分钟 → 429 {error:"login-locked", retryAfterSeconds}；成功清零；过期清理。
   - 时序：手机号不存在时也执行一次 PBKDF2（用常量哑哈希串，pbkdf2-sha256$100000$<16B base64>$<32B base64> 固定值），再返回 401 invalid-credentials。
   - 冻结/关闭账号检查保持在密码校验之后（不扩大枚举面）。

### WP6.9b 发码策略与私钥（对应 M-2、H-2、M-3）
1) RefreshThrottle 改为按 userId（string）键控（不再按 jti）——重登录后仍受限；进程内字典加过期清理（超过窗口的条目移除）。
2) /api/v1/qrcode/key（H-2 缓解）：
   - 要求 IdentityVerifiedAt 在最近 5 分钟内（配置键 Issuer:KeyDeliveryVerifyMinutes，默认 5）：否则 403 {error:"reverify-required"}；
   - 一次性交付：user_keys 加列 DeliveredAt (DateTimeOffset?)（EF 迁移 AddKeyDeliveredAt）；首次成功返回后置 DeliveredAt=now；之后调用返回 409 {error:"key-already-delivered"}。
   - 响应字段不变（publicKeyBase64/privateKeyBase64）。
3) IssueEndpoints 输入校验（M-3）：
   - mode 必须精确为 "online" 或 "offline"（区分大小写）：否则 400 {error:"invalid-mode"}；
   - issuer_profile 不存在 → 409 {error:"no-profile"}；存在但 Certificate 为空 → 409 {error:"no-certificate"}；
   - QrCodeException 等可预期异常映射为 400 {error:"invalid-request"}（不落 500）；其余异常由全局处理器兜底（见 WP6.9c）。

### WP6.9c 健壮性 / 信息面（对应 L-2、L-3）
1) Program.cs：Kestrel 关闭 Server 头（builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false)）；
2) 全局异常中间件：捕获未处理异常 → 记日志（含 traceId）→ 返回 500 空体（不返回堆栈）；
3) Host csproj：Release 不生成 PDB（<DebugType>none</DebugType> 条件 Release；或 DebugSymbols=false），发布命令加 -p:DebugType=None；Xunit 测试项目不受影响；
4) OtpStore / RefreshThrottle / LoginThrottle / ReverifyThrottle 均加过期清理（在上述 WP 内实现）。

### WP6.9d 测试（tests/Jtt1179.Host.IntegrationTests 新增 PentestRegressionTests）
至少 12 个用例，逐条对应：
1) 5 次错误 OTP → OTP 作废（第 6 次即使给正确码也 401，需重新请求）；且重新请求的 OTP 与上次不同（概率断言，可接受）；
2) OTP 可用：请求 → ExposeInResponse 取码 → reverify → 204；
3) password reverify 不重置 ConsecutiveIssues（造到限额 → password reverify → 再 apply 仍 429）；
4) otp reverify 重置 ConsecutiveIssues（→ 再 apply 200）；
5) reverify 连续失败 5 次 → 429 reverify-locked；
6) 登录错误 5 次 → 429 login-locked；正确口令在锁定期内也 429；
7) 手机号不存在与存在返回相同错误码（401 invalid-credentials）；
8) 重登录后 refresh 仍 429（按 userId 节流）；
9) apply {"mode":"ONLINE"} 与 {"mode":"bogus"} 与 {} → 400 invalid-mode；
10) 未装 profile → 409 no-profile；装 profile 未装证书 → 409 no-certificate；
11) /qrcode/key：未复核 → 403 reverify-required；复核后 → 200 一次；再调 → 409 key-already-delivered；
12) 响应无 Server 头；未处理异常路径返回 500 且响应体为空（可用一个大 body/坏 JSON 触发，或直接断言 400/415 路径之外无 500 场景即可）。
测试基建：TestHost 需要提供 Otp Expose 配置（现有已有）、时钟 FakeTimeProvider、以及新列迁移（EnsureCreated 用模型即可）。

### WP6.9e 文档与收尾
- docs/REVIEW.md 追加 M6c 小结：每个发现 → 处理（H-1 部署整改：env 文件 600 + 轮换；H-2 缓解；H-3/H-4/M-1/M-2/M-3/L-2/L-3 修复）→ 对应测试名 → 未修/接受项）；
- docs/OPEN-QUESTIONS.md：Q17 更新（限时复核 + 一次性交付为缓解，长期仍建议端侧生成）；新增（如有，Q21 起）——例如 L-1 种子 ASCII 大小写问题（属部署/种子脚本问题，改由迁移/文档说明）；
- docs/OPERATIONS.md、docs/DEPLOYMENT.md：补一句密钥注入方式（EnvironmentFile 0600 / LoadCredential，别用 --setenv 明文）、服务器头/PDB 说明（如相关）；
- 最终报告：改动文件、build/test 摘要（总用例数）、每个发现编号→修复/测试名映射、偏离项。

## 约束
- 允许修改：src/Jtt1179.Host/**、tests/Jtt1179.Host.IntegrationTests/**、docs/**（含新建 docs/PENTEST-REPORT.md）、src/Jtt1179.Host/Migrations/**（新迁移）。
- 允许命令：dotnet（含 ef migrations add/update）、git add/commit（不 push）、python3。
- 不改 Core/Crypto/Issuer/Verifier 公共 API（如需微调先记 OPEN-QUESTIONS 并停下）；不写真实密钥到仓库。
