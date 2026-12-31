# 协议契约与向量

本文件是 pay-kit 各原子包的协议契约索引；实现与测试以冻结向量为准。

## sign — 原生 API 请求签名（PERPAY-HMAC-SHA256 v1）

- 头：`X-PerPay-Client-Id`、`X-PerPay-Timestamp`（Unix 秒，±5 分钟）、`X-PerPay-Nonce`
  （32 字节 base64url，43 字符）、`X-PerPay-Signature-Version: v1`、`X-PerPay-Signature`
  （64 位小写 hex）。
- 原文（8 行，`\n` 连接、末尾无换行）：
  ```
  PERPAY-HMAC-SHA256
  v1
  <大写 HTTP 方法>
  <规范化 target：路径 + 排序后的 query>
  <Unix 秒时间戳>
  <base64url nonce>
  <clientId>
  <原始 body 的小写 sha256；空 body=e3b0c442...b855>
  ```
- 规范化 target：百分号解码为严格 UTF-8 且 NFC、大写 hex 输出；拒绝编码 ASCII 保留字符、
  原始 Unicode、`+`、`.`/`..` 段、编码分隔符、重复 query 名。

## webhook — 通知签名（perpay:webhook:v1）

- 头：`X-PerPay-Webhook-Version: 1`、`-Key-Id`、`-Timestamp`（Unix 毫秒）、`-Delivery-Id`、
  `-Event-Id`、`-Attempt`、`-Signature`（`v1=<64 hex>`）。
- 原文（7 行，`\n` 连接、末尾无换行）：`perpay:webhook:v1`、keyId、timestamp、deliveryId、
  eventId、attempt、body sha256（小写 hex）。
- ACK：HTTP 200、`application/json`、4 字段 `{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"...","delivery_id":"..."}`。
- 事件：`PAYMENT_CONFIRMED`、`PAYMENT_DISPUTED`（历史 `REFUND_UPDATED` 兼容、新退款不通知）。

## epay — 易支付 V1/V2

- V1：MD5 签名（参数按 ASCII 键排序拼接 `k=v&...` + 密钥，空值跳过）；表单 UTF-8；
  `code=1` 成功，回调返回纯文本 `success`。
- V2：RSA-SHA256，`sign_type=RSA`，时间戳窗口与防重放；`code=0` 成功。
- 金额：下单 `money` 为元、两位小数字符串（表示**原价**，不含尾数）；平台内部一律整数分。

## amount — 金额槽位与渠道选择

- 尾数槽位：有符号 `-0.10..+0.10` 元（`-10..+10` 分，负值为幸运红包折扣、正值为手续费），按渠道共享冷却；占用集合与当前时间传入纯函数。
- 渠道分配模式：`fixed` / `random` / `weighted`；权重 0 不参与。

## channel — 渠道适配器契约

- 统一接口：`CreatePayment` / `QueryPayment` / `ClosePayment` / `CallbackVerifier` /
  `Capabilities` / `ConfigFields`。
- 两类渠道：
  - `StaticQRReconciler`：静态收款码 + 服务端查账（支付宝 `alipay.data.bill.accountlog.query`），
    以金额尾数 + 时间窗推断匹配；
  - `MerchantTradeGateway`：企业支付宝动态下单（如 `alipay.trade.precreate`）+ 异步通知。
- 上层应用协议不感知渠道类型；能力矩阵声明 create/query/close/refund/notify 支持度。

## 实现说明（pay-kit v0.1.0）

本节记录实现细节与规则补充，不改变上文边界。

### sign 实现细节

- secret 少于 32 字节返回 `INVALID_SECRET`；方法必须为 RFC 9110 token（最多 32 字符），大写后参与签名。
- clientId 规则：`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`。
- 时间戳须为 10–12 位十进制且首位非 0（`INVALID_TIMESTAMP`）；验签窗口默认 ±300 秒，最大 300 秒。
- `Verify` 可传 `WithVerificationTime` 与 `RequireClockSkew`（整秒 0..300）。
- 验签顺序：格式校验 → HMAC 常量时间比较 → 时间窗口；篡改时间戳报 `INVALID_SIGNATURE`，窗口外报
  `TIMESTAMP_OUT_OF_RANGE`；版本非 `v1` 报 `UNSUPPORTED_VERSION`。
- 重放：包内无状态；调用方检测到 nonce 重复时可返回哨兵 `sign.ErrNonceReplayed`（`NONCE_REPLAYED`）。
- 规范化 target：
  - 路径段允许 RFC 3986 path segment 集合（unreserved + `!$&'()*+,;=:@%`）；百分号编码的 ASCII 保留字符
    一律拒绝（报 `INVALID_TARGET`），仅允许 `%XX` 形式的字节 >= 0x80 或 unreserved；
  - 解码后拒绝控制字符（<= 0x1F、0x7F）、非 NFC、`.`/`..` 段、`/` 与 `\`；
  - query 每项恰好一个 `=`，名称非空且唯一（按规范化后编码名判重），名称/值只允许 unreserved 或 `%XX`，
    最多 128 项；按规范化后的名字 UTF-8 字节序排序，值用于同名的次级排序（名字唯一所以无影响）；
  - 原始 target 必须为 ASCII origin-form，单前导 `/`，不超过 8192 字节，拒绝 `#` 与空 query `?`。
- NFC 使用 `golang.org/x/text/unicode/norm` 的 `NFC.IsNormalString` 严格校验，不做静默规范化。

### webhook 实现细节

- keyId / deliveryId / eventId 必须是小写 UUID v4；timestamp 为 1–19 位十进制 Unix 毫秒、首位非 0、
  取值 1..`MaxTimestampMs`（9999-12-31T23:59:59.999Z，`Sign` 拒绝 0）；attempt 为 1..999999999 的
  canonical 十进制；签名必须 `v1=` + 64 位小写 hex。secret 至少 32 字节，`Sign`、`Verify` 与
  `Verifier.Verify` 一致校验。
- 验签顺序：版本/头格式 → HMAC 常量时间比较 → ±300 秒窗口（可 `WithVerificationTime` / `RequireClockSkew`）。
  窗口比较用无溢出范围比较；验证时钟为负或超过 `MaxTimestampMs/1000` 秒返回 `INVALID_VERIFICATION_CLOCK`。
- `Verifier` 支持按 `key-id` 多密钥轮换；未知 key-id 返回 `UNKNOWN_KEY_ID`；secret 少于 32 字节返回
  `INVALID_SECRET`。
- ACK 严格解析：单 UTF-8 JSON 对象、无重复键、无尾随数据、恰好 4 字段、schema/ack 精确值、UUID v4；
  非法 UUID 统一报 `INVALID_ACK`。编码固定字段顺序：`schema, ack, event_id, delivery_id`。
- 事件解析 `ParseEvent`：要求 `schema=perpay:outbox-event:v2`、`event_type` 非空、`currency=CNY`、
  金额/版本边界（`requested_amount_cents >= 1`、`payable_amount_cents >= 1`（允许负尾数 `payable < requested`）、`received >= 0`、`order_version >= 1`）；
  嵌套对象（含 `event_details`）重复键在任意深度均拒绝；除 `note` 外已知字段不得为 `null`；
  `requested_amount_cents`、`payable_amount_cents`、`received_amount_cents`、`order_version`、`occurred_at`
  必须存在；未知扩展字段收集到 `Event.Unknown`；未知事件类型可解析并通过 `IsKnownEventType` 判断。

### epay 实现细节

- `Parse(query, body, allowCallbackURLs)`：query 允许带前导 `?`；query 与 body 各自解码一次后合并，
  同名跨源拒绝；单源内重复 key 拒绝；key 非空且不含 `[]&= \x00-\x20\x7f` 与 Unicode Cc 控制字符
  （含 C1 U+0080–U+009F），并须为合法 UTF-8；值不得含 C1 控制字符；解码 `+` → 空格，百分号解码一次并严格校验 UTF-8。
  表单总上限 `MaxFormBytes = 16 KiB`（query + body，对齐 PerPay 的 16 KiB 表单上限）；`notify_url`/`return_url`
  解码后各不超过 `MaxURLBytes = 4096` 字节。
- 回调 URL 值内部（含 ASCII/Unicode 空白）不允许任何空白字符，也不允许 userinfo（`user@host`）；超长检查在
  所有解码路径（含 `allowCallbackURLs=false`）生效。
- 值中出现字面量 `&` 默认拒绝；仅当 `allowCallbackURLs=true` 且 key 为 `notify_url`/`return_url` 时，
  按回调 URL 规则校验（绝对 http/https、无 fragment、路径不含 `&`（不论是否带 query）、query 非空且无空段且不以 `&` 开头、
  query 参数名不含点号、不含易支付保留字段名）。`return_url` 可携带与顶层 `out_trade_no` 一致的 `out_trade_no`
  参数（否则拒绝）。`ParseForm` 提供单源解析；`ValidateCallbackURL` 与 `Parse` 使用同一目标校验并接受与订单一致的
  `out_trade_no`。
- `Encoding`：按 key 字节序输出 `application/x-www-form-urlencoded`；字面量 `+` → `%2B`，空格 → `+`。
- 签名原文（V1 与 V2 共用排序规则）：按 key 的 UTF-8 字节序升序，拼接 `k=v` 以 `&` 连接（值不做二次
  URL 编码），始终排除 `sign` 与 `sign_type`；所有 key 必须通过 `ValidParamKey`（含合法 UTF-8），否则报错。
  - V1（MD5）：仅跳过精确空字符串 `""`，保留 `" "` 与 `"0"`；原文直接拼 merchant key 后 MD5，32 位小写
    hex；`sign_type=MD5`；`VerifyV1` 常量时间比较并校验 `sign_type`（若存在）为 `MD5`。
  - V2（RSA-SHA256）：跳过仅由 PHP trim 字符 `\x00 \x09 \x0a \x0b \x0d \x20` 组成的值，保留 `"0"`；
    使用 RSA PKCS#1 v1.5 + SHA-256（密钥至少 2048 位），签名输出标准 base64（`+/`，含 `=` 填充）；
    `sign_type=RSA`；`timestamp` 为 10 位 Unix 秒，`AssertTimestamp` 允许 ±300 秒（含边界）。
    `VerifyV2` 要求 base64 规范编码（解码再编码一致）。
  - 响应/混合类型签名：`SigningContentValues` 跳过 nil、对象与数组（如列表响应 `data`）；布尔 true→`"1"`、
    false→`""`（按协议空值规则处理）；所有 Go 整数/无符号整数按十进制输出（`int64` 最小值正确）、
    `json.Number` 校验为合法 JSON 数字后原样输出、float64/float32 按 ECMAScript `String(number)` 规则输出
    （最短往返位数；[1e-6, 1e21) 用定点，否则 `e±` 指数；-0 → `0`），NaN/±Inf 与非法 `json.Number` 报错。
    `SignV1`/`PrependKeyMD5` 要求 key 为合法 UTF-8。
- 金额：`MoneyToCents` 接受 `^(0|[1-9][0-9]*)(\.[0-9]{1,2})?$`，拒绝 `0`、`0.00`（小于 1 分）、负数、
  >2 位小数、前导 0、符号/空白/指数/逗号；上限 `9_999_999_998` 分；溢出返回 `invalid_money`。
  `MoneyFromCents` 输出两位小数，负值报错。`MoneyToCents("0")` 解析为 0 分但按最小 1 分规则报错。
- `TruncateName` 按完整 UTF-8 码点截断至 127 字节（不会截半字符）；非法 UTF-8 字节按 U+FFFD 替换（结果始终合法 UTF-8）；
  `ValidateCreate` 要求 `name` 非空且非全空白（Unicode 空白）、合法 UTF-8、无 Cc 控制字符（C0/DEL/C1）；`ValidateOutTradeNo` 1–64 位，
  首字符为 ASCII 字母/数字，后续允许字母/数字/`._-`；`ValidateParam` 须为合法 UTF-8、<= 4096 字节且无
  Cc 控制字符（C0/DEL/C1）。
- 通知字段白名单：`pid trade_no out_trade_no api_trade_no type trade_status addtime endtime name money
  param buyer timestamp sign sign_type`（`NotificationFields`）；`CallbackReservedFields` 额外包含
  `notify_url return_url sitename sub_appid sub_openid`。
- `BuildNotification` 生成字段：pid/trade_no/out_trade_no/type=alipay/trade_status=TRADE_SUCCESS/name/money
  （原价）/可选 param；V2 另含 api_trade_no、buyer、addtime、endtime（非空时）、timestamp、
  sign_type=RSA；V1 sign_type=MD5；随后按协议签名。
- `VerifyNotify`：先校验白名单，再验签（V2 先校验时间戳窗口），再要求 pid/trade_no/out_trade_no 非空、
  type=alipay、trade_status=TRADE_SUCCESS、money 合法；可选 `NotifyExpectation` 校验 pid/out_trade_no/money。
- 回调 ACK：`SuccessAck(status, body)` 要求 2xx 且 UTF-8 正文 trim 后恰为小写 `success`。

### amount 实现细节

- 槽位 `Slot` 取值 -10..+10（分）；`AssignCandidate` 的 `MaxOffset` 为范围幅度（1..10，零值默认 10），
  扫描顺序：负向 `-1..-MaxOffset`（先给最大折扣，即幸运红包），随后槽位 0（仅 `AllowZeroOffset`），随后
  正向 `+1..+MaxOffset`；`base + offset` 必须落在 `1..MaxPayableCents(9_999_999_999)`，越界槽位跳过并自动
  收窄有效范围。零偏移范围可用 `MaxOffset=MaxOffsetZeroOnly(-1000)` + `AllowZeroOffset=true` 表达（仅扫描槽位 0）。
- `OccupiedSet` 中缺失的槽位视为空闲（包括槽位 0）；`InUse=true` 一律跳过；`InUse=false` 且
  `CooldownUntil > Now` 跳过；槽位 0 与其它槽位遵守同一占用/冷却规则。
- 槽位耗尽返回 `*Error{Code: NO_SLOT}`，`errors.Is(err, ErrNoSlot)` 成立；若存在冷却中的跳过槽位，
  `RetryAfter` 为最早冷却结束时间；纯 `InUse` 耗尽时 `RetryAfter` 为零值。
- `CooldownUntil(endedAt, cooldown)` = endedAt + cooldown，cooldown 允许 0..3600 秒；`ReleaseState` 返回
  释放后的 `SlotState{CooldownUntil: ...}`；`ValidateCooldown` 按 60..3600 秒校验配置值。
- `SelectChannel`：权重 0 不参与且不报错，负权重报 `INVALID_WEIGHT`；空 code 或重复 code 报
  `INVALID_CHANNEL`；无可用渠道（含全 0 权重）返回 `ErrNoChannel`；`fixed` 取输入顺序首个可用渠道；
  `random` 在可用渠道间均匀抽取；`weighted` 按累计权重抽取（`rng.Int63n(total)`）；仅 1 个可用渠道时
  `random`/`weighted` 仍要求非 nil `rng` 但不会调用它；总权重 int64 溢出报 `INVALID_WEIGHT`；
  `rng` 为 nil 或返回越界值报 `INVALID_RANDOM_SOURCE`。随机源接口 `Rand{Int63n(n) (int64, error)}` 可注入。
  `ChannelOrder` 返回可用渠道 code 的输入顺序（与 `ModeFixed` 选择顺序一致）。

### qr 实现细节

- 编码：完整 ISO/IEC 18004 byte mode，版本 1..40，ECC L/M/Q/H（常量值 `ECCLow=1`..`ECCHigh=4`，
  零值 `ECCLevel(0)` 表示未设置并按 M 处理），RS 纠错与 8 种 mask 惩罚自动选择；
  `EncodeOptions.Mask=0` 表示自动（Go 零值），显式 mask 0 需 `MaskSet=true`；`AutoMask` 强制自动。
  零值 `EncodeOptions{}` 与显式 `ECCMedium` 输出一致。
  单测含 golden 向量（版本 1/3，固定 mask）与自建 decoder 回读；固定 mask 矩阵与外部参考实现逐模块一致，
  自动 mask 由惩罚规则决定（可能与其它实现选择不同 pattern，但编码结果均可正常解码）。
- `Payload` 校验：`https?://qr.alipay.com/<[A-Za-z0-9_-]+>(?:\?[^#]*)?`（scheme/host 大小写不敏感，
  原值逐字节保留，`?` 后 query 须非空且不含 `#`），以及 `alipays://platformapi/startapp?saId=10000007&qrcode=<qr.alipay.com link>`；
  其它 URL/自定义 scheme 拒绝。payload 上限 2331 UTF-8 字节，拒绝控制字符（C0/DEL/C1）、反斜杠与
  `\s` 类空白（ASCII 空白、NBSP、Unicode Zs 分隔符、U+2028/U+2029/U+FEFF）及非法 UTF-8。
  `LaunchURLForPayload` 要求 query 恰为 `saId` 与 `qrcode` 两项（各一次），输出规范化的
  `alipays://platformapi/startapp?saId=10000007&qrcode=<encoded link>`。
- `RenderSVG`：零值 ECC 为 M（`SVGOptions{}` 与显式 `ECCMedium` 输出相同），`Border=0` 采用默认 4（负值表示 0 边距），`PixelSize=8`，
  前景 `#000000`、背景 `#ffffff`；颜色只接受 `#RGB`/`#RRGGBB` 防止属性注入；输出确定性 `<svg>`，
  viewBox = (size + 2*border) * pixelSize，模块采用 `M x,y h s v s h -s z` 路径。

### channel 实现细节

- code 规则 `^[a-z][a-z0-9_-]{1,63}$`；注册拒绝非法 code、重复 code、空能力（`Capabilities.Empty()`）、
  能力详情对应未声明操作且文本非空（空串详情允许）、未知能力详情 key、既无 Gateway 也无 Reconciler 的适配器、
  声明 create 但无 Gateway、声明 notify 的 Gateway 无 Acker。`Registry` 零值可用（`Register` 惰性初始化 map）；
  非并发安全；存储顺序稳定。
- 契约：`Channel`（Code/Name/Capabilities/ConfigFields/CallbackVerifier）、`PaymentGateway`
  （CreatePayment/QueryPayment/ClosePayment）、`StaticQRReconciler`（QueryLedgerPage/Reconcile）、
  `MerchantTradeGateway`（Channel+PaymentGateway+Ack）。DTO 金额均为整数分。

### ledger 实现细节

- `Entry` 校验：账户 trim 后非空；debit/credit 不得为负且不得同时为正（零值条目允许在条目级通过但在
  `ValidateJournal` 中拒绝）；`Journal` 要求非空、逐条合法、debit 和 == credit 和且各自求和不得溢出 int64。
- 不平衡返回 `*Error{Code: UNBALANCED_JOURNAL, Delta: debits-credits}`。
- `IdempotencyKey`：1–256 UTF-8 字节、无首尾空白、无控制字符；`IdempotencySet` 内存去重（nil set 安全）；
  `Dedupe` / `DedupeEntries` 保留首个出现并按输入顺序返回重复项。
- `FormatCents(cents)` 非负两位小数；`FormatCentsSigned` 支持负数与 `math.MinInt64`。

### testkit 实现细节

- `docs/vectors/perpay-signature-vectors.json` 与自产 `docs/vectors/qr-vectors.json`（3 条 QR 编码
  golden matrix：`HELLO WORLD` Q/v1、`https://qr.alipay.com/fkx-test-code-2026` M/v3、
  `https://qr.alipay.com/allowlist?source=shop` L/v3）同名嵌入 `internal/vectors/`（`go:embed`），
  `testkit` 测试校验两份字节一致。
- `Vectors()` 导出 `Bundle`/`APIVector`/`WebhookVector`，并提供 `DecodeSecret`、`APICanonicalText`、
  `WebhookCanonicalText`、`RequireEqual`、`RequireBytesEqual`、`RequireError`。
