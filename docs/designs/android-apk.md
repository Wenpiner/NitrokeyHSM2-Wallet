# NitrokeyHSM2-Wallet Android APK

* **Author:** Wenpiner
* **Date:** 2026-12-06

## Overview

为 NitrokeyHSM2-Wallet 构建一个开源的原生 Android 客户端（原生 Kotlin / Jetpack Compose 界面 + USB-C OTG 传输层 + 复用现有离线 Rust 核心库），不使用 WebView，以源码加编译文档形式交付，并在运行 GrapheneOS 的 Pixel 10 Pro XL 真机上通过 USB-C OTG 连接 Nitrokey HSM 2 完成验证。

核心定位是桌面端的移动端配套客户端（**只做读取导入与硬件签名，不在手机端新建密钥**）：
1. **日常只读查看（Watch-Only）**：插入 Nitrokey HSM 2 导入已在桌面端创建好的密钥后即可拔出硬件，随时在手机上查看 ETH / BSC / TRON 及各自 USDT 的余额与交易记录，并为账户维护可离线编辑的本地备注名（`账户备注名`）。
2. **外出临时转账签名**：插入 Nitrokey HSM 2，核对交易详情后输入 HSM `CKA_LABEL` 与 `PIN` 完成片上签名，会话立即断电关闭并提示拔出硬件，由用户手动确认广播或复制原始交易十六进制。

Android 端与 macOS 桌面端（OpenSC PKCS#11）共享同一套 `CKA_ID`（0–254）+ `CKA_LABEL` + `PIN` 密钥定位模型，强制先通过 `PIN` 校验再读取卡内密钥对象，且手机本地绝不保存任何 `PIN` 或 `CKA_LABEL`。

---

## Analysis

以下分析汇总并去重了 7 个独立 Goldfish 评审视角（架构设计、代码细节、极简/YAGNI、可读性与交互、实现就绪度、结构架构、创新催化）的审查结论，并已吸收作者在迭代环节敲定的全部架构取舍。

### Ideal Final Result (IFR)

一个零网络依赖、零 C 中间件的纯 Rust 核心库（`wallet-core`）同时驱动 macOS 桌面端和 Android 原生 Kotlin 端。Android 端不含 WebView 与 OpenSC C 依赖，对 Nitrokey HSM 2 闪存严格保持只读（无写卡操作），在启用 MTE 与 `hardened_malloc` 的 GrapheneOS（Pixel 10 Pro XL）上经 USB-C OTG 直连硬件，先校验 User PIN 再按 `CKA_ID` + `CKA_LABEL` 定位并签名与 macOS OpenSC 100% 互通的 secp256k1 密钥；每次操作结束后立即执行 `IccPowerOff` 关闭硬件认证状态，拔出设备即回到纯 watch-only 模式。

### 现有代码基线缺陷（必须先于开发修复）

1. **Rust 核心与桌面强耦合，且业务编排未下沉至库层**
   * `rust/Cargo.toml`（L28–30）将桌面专属依赖 `wry`、`tao`、`cryptoki` 写在无条件 `[dependencies]` 中，`rust/src/lib.rs`（L8）无条件导出 `pub mod pkcs11`，当前无法交叉编译到 `aarch64-linux-android`。
   * 关键安全与业务编排（`import_account`、`sign_tx`、重复公钥跨 ID 拦截、`validate_tron_ref_block`、ETH/BSC 手续费上限 `gas_limit <= 10,000,000` / `gas_price <= 500 Gwei`、TRON `fee_limit = 50 TRX` 与 10 分钟过期校验、`WalletView`）滞留在桌面二进制 `rust/src/main.rs`（L122–383），需抽离至共享库 `wallet-core` 并以统一 `HsmBackend` trait 解耦。
   * `rust/src/lib.rs`（L14）仍导出旧版非 RLP / 非 Protobuf 占位函数（`chains/eth.rs:25-70`、`chains/tron.rs:80-121`），须移除或限制于 `#[cfg(test)]`，避免被 Android FFI 误调。
2. **现有 `schsm` APDU 客户端与 `MockTransport` 是不可用于真机的占位代码**
   * `rust/src/schsm/client.rs` 使用了错误或虚构的指令：`select_applet` 用 `P2=0x00` 而非 `0x0C`；`get_device_id` 发送虚构的 `00 CA 01 01 00`（真实 OpenSC 序列号如 `DENK010xxxx` 来自 `EF.C_DevAut` FID `2F 02` 的 CVC `5F 20`）；`get_pin_retry_counter` 发送 5 字节 `00 20 00 81 00`（ISO 7816-4 Case 1 为 4 字节，且将 `90 00` 误判为剩余 3 次，实为已登录态）；`get_slot_public_key` 发送不存在的 `INS 0xB6`；`compute_digital_signature` 发送 `00 2A 9E 9A` 且完全忽略 `slot_id`（真实 SmartCard-HSM 预哈希 ECDSA 签名使用 `80 68 <key_ref> 70`）。
   * 缺少只读密钥发现所需的 `ENUMERATE OBJECTS`（`80 58`）、奇数 INS `READ BINARY`（`00 B1` + TLV `54` 偏移分块）以及 PKCS#15 `EF.PRKD`（`C4xx`）与 `EF.CExx`（CVC 未压缩公钥）解析。
   * **关键映射陷阱**：在 SmartCard-HSM 上，卡内 1 字节密钥引用 `key_ref`（`1..=254`，`0` 保留）**不等于** PKCS#11 的 `CKA_ID`（`0..=254`）。桌面 `pkcs11-tool --id 14` 生成的密钥往往位于 `CC01`/`C401`/`CE01`，而 `CKA_ID=0x14` 存在 `EF.C401` 的 `CommonKeyAttributes.id` 中。Android 端必须通过解析 `EF.C4xx` 将 `(CKA_LABEL, CKA_ID)` 映射到真实 `key_ref`，并安全跳过卡上已有的非 secp256k1 对象（如 RSA/P-256）。
   * `rust/src/transport/mock.rs` 仅模拟虚构 APDU 且硬编码 Slot 1，需升级为真实 SmartCard-HSM 只读+签名协议模拟。
3. **现有 `UsbCcidPlugin.kt` 在 Pixel 10 Pro XL（Android 15/16 + GrapheneOS）上会崩溃或通信失败**
   * Android 14+ 崩溃点：`registerReceiver`（L47）缺少 `RECEIVER_NOT_EXPORTED` 会抛出 `SecurityException`；`PendingIntent.FLAG_IMMUTABLE`（L85）搭配隐式 `Intent` 会导致 `UsbManager.requestPermission` 丢弃 `EXTRA_DEVICE` 和 `EXTRA_PERMISSION_GRANTED`（需改为显式包名 `Intent` + `FLAG_MUTABLE`）；异步授权完成后从未回调 `onReady`（L69–89）。
   * CCID 协议缺失：未执行 `PC_to_RDR_IccPowerOn`（`0x62`）与 ATR/描述符 `dwFeatures` 检测（区分 TPDU/T=1 与 Short/Extended APDU）；未处理 CCID 时间扩展帧（WTX，`bStatus & 0xC0 == 0x80`）；未实现多包 USB Bulk-IN 拼装、4 字节 `dwLength` 边界检查与 `61 XX`/`6C XX` 响应分片；未在结束时发送 `PC_to_RDR_IccPowerOff`（`0x63`）；未按 Nitrokey HSM 2 VID/PID（`0x20A0:0x4230`）过滤，也未监听 `ACTION_USB_DEVICE_DETACHED`。
4. **本地缓存与备注名缺陷**
   * `rust/src/storage.rs` 的 `default_path()` 依赖 `$HOME`/`$XDG_DATA_HOME`（Android 不可用，必须传入 `context.filesDir`）；`save()` 缺少 `sync_all()`（`fsync`）；`main.rs:515-518` 在解析失败时静默回退为空库，下次写入会覆盖丢失全部账户（应改为隔离为 `wallet_cache.json.corrupt.<ts>` 并提示用户）。
   * `upsert_account()`（`storage.rs:115-123`）在重新导入时会保留 `tags`/`chain_tags`，但会**覆盖 `account_name`**，导致用户自定义的本地 `账户备注名` 丢失；需修复为保留已有自定义名称并新增 `set_account_name(key_id, name)`。

### 核心创新矛盾、解决模式与次生权衡

#### 矛盾 1：与 macOS OpenSC PKCS#11 100% 互通 vs. 零 C 中间件、The Unlicense 协议兼容与 GrapheneOS MTE 安全
* **张力**：交叉编译 OpenSC（`libopensc` + OpenSSL）会引入 **LGPL-2.1 与本仓库 The Unlicense 公有领域的许可证冲突**，并引入约 20 万行 C 代码，增加 GrapheneOS ARM64 MTE（`SEGV_MTESERR`）崩溃面、16 KB 页对齐排查和源码自编译负担。纯 Rust 零 C 依赖且许可证干净，但必须与 OpenSC 的片上对象布局字节级一致。
* **模式（提取 + 预先行动 / 黄金向量对照）**：由于手机端已裁掉 `create_account`，纯 Rust `schsm` 只需实现**只读 PKCS#15 解析 + 预哈希 ECDSA 签名**（`SELECT`、`VERIFY`、`ENUMERATE OBJECTS`、`READ BINARY`、`SIGN`），完全不触碰卡内闪存写入，彻底消除了非原子写卡与孤儿槽位风险。先在 macOS 真机抓取 `OPENSC_DEBUG=9` 真实 APDU 轨迹和 `EF.2F02`/`EF.C4xx`/`EF.CExx` 脱敏字节转储作为 `wallet-core` 黄金向量单测，并在真机验证 macOS 建钥（覆盖 `CKA_ID=0`、`CKA_ID=20`、非 ASCII UTF-8 `CKA_LABEL`、`key_ref != CKA_ID`）→ Android 导入与三链签名闭环。
* **次生权衡**：新密钥的生成与 DKEK 备份全部保留在桌面端完成，外出时无法临时在手机上凭空生成新账户；且纯 Rust 解析器必须安全忽略卡上存在的非 secp256k1 密钥对象。

#### 矛盾 2：可靠处理 CCID（WTX、分包、T=1/APDU、断连）vs. 保持 Kotlin USB 层极简且可离线单测
* **张力**：若将 CCID 帧解析、WTX 轮询与 ISO 7816 `61 XX` 拼装放在 Kotlin 层，协议状态会分散在双语言中且无法用 `cargo test` 验证。
* **模式（提取 + 预先缓冲）**：将完整 CCID 状态机（`IccPowerOn`、ATR/T=1 或 APDU 模式处理、`bSeq`、WTX 轮询、多包重组、`61 XX`/`6C XX` 分片、`IccPowerOff`）下沉至纯 Rust `transport/ccid.rs`；Kotlin 层缩减为约 80–120 行的 USB 权限申请 + 原始 Bulk IN/OUT 字节管道 + `ACTION_USB_DEVICE_DETACHED` 监听器。每次 HSM 操作在单线程后台 `Dispatchers.IO` 执行器中以短生命周期 `open → IccPowerOn → op → IccPowerOff → close` 事务执行。
* **次生权衡**：每个 USB Bulk 包多一次 JNI 往返（< 1 ms，相对 HSM 签名耗时可忽略），需先在 Pixel 10 Pro XL 上实测 Nitrokey HSM 2 的 CCID 描述符 `dwFeatures` 确认硬件交换级别。

#### 矛盾 3：强制先验 PIN 防遍历 + 零持久化凭据 vs. 移动端 3 次输错硬件锁卡与输入法/内存泄露
* **张力**：客户端必须先通过 User PIN 校验再枚举/读取卡内密钥，以防应用界面被轻易遍历钱包；但手机触屏输错 3 次 PIN 会锁死 HSM（外出无电脑和 SO-PIN 无法解锁），且 Android 默认输入法与 JVM 字符串存在泄露风险。
* **模式（严禁自动重试 + 敏感输入隔离）**：
  * **严格执行先验 PIN 流程**：`IccPowerOn` → `SELECT` → `get_pin_retry_counter`（0 次硬拦截并提示桌面 SO-PIN 解锁，1 次红色强警告）→ **`VERIFY PIN`** → 校验通过后才读取 `EF.2F02` / `EF.C4xx` / `EF.CExx` 按 `CKA_ID` + `CKA_LABEL` 定位密钥并完成导入或签名 → `finally` 强制 `IccPowerOff`。
  * **严禁 `INS_VERIFY` 自动重试**：每次用户明确点击最多发送 1 次 `VERIFY` APDU，防止 USB 超时或瞬态错误触发隐式重发把 3 次机会耗尽。
  * **降低触屏误输与输入法泄露**：`PIN` 和 `CKA_LABEL` 输入框提供临时明文核对开关（提交前可肉眼确认无拼写错误），可选为纯数字 PIN 提供内置数字小键盘；开启 `IME_FLAG_NO_PERSONALIZED_LEARNING`、关闭自动补全与 `Autofill`；跨 JNI 使用 `CharArray`/`ByteArray` 并在 Kotlin `finally` 中 `.fill(0)`；启用 `FLAG_SECURE`、`filterTouchesWhenObscured` 与 `android:allowBackup="false"`（含 `dataExtractionRules` 排除 `wallet_cache.json`）。
* **次生权衡**：
  * 诚实边界说明：在原始 SmartCard-HSM 硬件协议层，物理持有设备者仍可使用桌面 `pkcs11-tool -O` 免 PIN 读出 `EF.C4xx`/`EF.CExx`；客户端强制先验 PIN 防止的是通过本 App 便捷遍历钱包，并与 macOS 桌面端认证顺序保持完全一致。
  * 诚实内存限制：Compose/ART 文本输入控件在 GC 前仍可能短暂留存堆快照，不对外宣称“JVM 绝对零残留”。

#### 矛盾 4：Rust 零网络依赖 + 无 WebView vs. 三链 RPC 维护与移动网络 429 限流
* **张力**：完全移除 WebView 后，桌面 `rust/src/ui/index.html` 中的三链 RPC/浏览器请求需在 Kotlin 侧实现；同时 GrapheneOS VPN 或蜂窝 CGNAT 下 `api.trongrid.io` 容易返回 429 限流，桌面 2 分钟 `refreshAll()` 定时轮询在移动端会加剧限流和耗电。
* **模式（无 I/O 核心下沉 + 移动端按需刷新）**：保持 `wallet-core` 零 HTTP 依赖，将全部确定性金融计算与校验（金额解析、地址校验、Gas 上限、TRON 能量/带宽燃烧估算、参考区块校验、交易编码与 txid 校验）收口到 Rust；Kotlin 使用 OkHttp 做薄 HTTP JSON 适配，改用下拉/按需刷新，保留 TRON 串行限速队列与 BSC `eth_getLogs` 回退，并提供可配置的自定义 RPC 端点与可选 TronGrid API Key。
* **次生权衡**：桌面 JS 与 Android Kotlin 需维护两份外部 API JSON 适配代码，通过共享 JSON 测试夹具降低字段漂移风险。

### GrapheneOS、Pixel 10 Pro XL、可观测性与术语边界

* **GrapheneOS USB-C 端口策略与网络权限**：未检测到 CCID 设备时给出明确排查提示（`设置 → 安全 → USB-C 端口` 以及“先解锁手机再插拔 USB”）；区分 GrapheneOS 应用级 `Network` 权限被关闭与上游 HTTP 429/5xx 错误。
* **Pixel 10 Pro XL（Tensor G5 / Android 15–16）二进制规范**：默认仅构建 `arm64-v8a`（提供多 ABI 可选开关）；使用 NDK r27+ 与 `-C link-arg=-Wl,-z,max-page-size=16384` 满足 16 KB 页对齐，设置 `android:extractNativeLibs="false"` 并由构建脚本执行 `llvm-readelf -l` 校验；在真机开启 MTE 且关闭 Exploit Protection Compatibility Mode 下验证，同时保留未 strip 调试符号以支持 `ndk-stack` 符号化排查。
* **可观测性与脱敏**：在 `Transport` 层强制实施 APDU 日志脱敏（仅记录 `CLA INS P1 P2 Lc`、`SW1 SW2`、耗时与阶段错误码，严禁输出 `INS 0x20` PIN 字节与 `CKA_LABEL`）；JNI 边界统一 `panic::catch_unwind`；提供只读“HSM 硬件诊断”页（仅显示 USB 枚举、VID/PID、ATR、Applet 选中状态与剩余 PIN 次数，**不免 PIN 枚举钱包密钥或标签**）；广播超时后在 `ViewModel` 中持久保留 `tx_id`、`raw_tx_hex` 与一键复制/查链状态恢复入口。
* **术语与 UX 防混淆**：严格区分三类名称——**HSM 密钥标签（`CKA_LABEL`，不落盘、密码遮罩输入）**、**本地账户备注名（`account_name`，仅本地展示、离线可编辑、重导入不覆盖）**、**HSM 编号（`CKA_ID`，始终以 `20 (0x14)` 双格式展示，输入控件不得限制为纯数字键盘以免无法输入 `0x14`）**。
* **开源威胁模型声明**：开源后普通用户可能运行在常规 Android 上，且无论何种手机系统，Nitrokey HSM 2 均无屏幕与物理按键，手机被攻陷时仍存在盲签与 PIN 截获风险；文档与首次使用提示须与 `README.zh-CN.md` 保持一致的风险披露。

---

## Goals vs. Non-Goals

* **In-Scope Goals:**
  * 将 `rust/` 重构为跨平台核心（`wallet-core`）与平台适配层（桌面 `wallet-desktop`、Android `wallet-android-ffi`），保持桌面端编译与 `cargo test` 零破坏。
  * 在纯 Rust `wallet-core` 中实现 SmartCard-HSM 只读 PKCS#15（`EF.2F02` / `EF.C4xx` / `EF.CExx`）解析、ECDSA 签名与 CCID 状态机；Kotlin 提供最小 USB-C OTG Bulk 传输管道与权限/热插拔管理。
  * 全原生 Kotlin（Jetpack Compose + OkHttp）移动端界面，覆盖 ETH / USDT (ERC-20)、BSC / USDT (BEP-20)、TRON / USDT (TRC-20) 的 watch-only 余额与交易记录查询、导入已有 HSM 密钥、硬件签名与手动广播（含原始交易复制）。
  * 与 macOS OpenSC PKCS#11 保持 `CKA_ID`（0–254）+ `CKA_LABEL` + `PIN` 双端互通，严格执行**先验 PIN 再读取对象**，严禁自动重试 `VERIFY`，本地绝不持久化 `PIN` 或 `CKA_LABEL`。
  * 复用 `WalletStore`（`wallet_cache.json`，存入 `context.filesDir`，加 `fsync` 与损坏文件隔离），支持离线编辑本地 `账户备注名`（`account_name`）且重导入不覆盖；对桌面已有 `tags`/`chain_tags` 字段做静默透传保留。
  * 提供可配置的自定义 RPC 端点与可选 TronGrid API Key（应对移动网络 / VPN 429 限流），以及无需相机权限的收款地址二维码展示。
  * 在 Pixel 10 Pro XL（GrapheneOS）+ Nitrokey HSM 2 真机上完成 macOS 建钥 → Android 导入/签名及断连异常测试，并提供固定工具链版本的源码构建脚本与编译文档。

* **Out-of-Scope Non-Goals:**
  * 不在 Android 端提供新建 HSM 密钥（`create_account`）或设备初始化/DKEK 管理功能（统一在桌面端结合 `sc-hsm-tool` / 桌面客户端完成）。
  * 不使用 WebView、Flutter/Dart 或打包交叉编译版 OpenSC（避免 LGPL-2.1 冲突与 C/Chromium 攻击面）。
  * 不支持 NFC 智能卡、蓝牙或其他非 Nitrokey HSM 2 / 非 secp256k1 硬件设备。
  * 不支持新增公链或自定义代币，不引入 EIP-1559、WalletConnect、dApp 浏览器、地址簿或 `tags`/`chain_tags` 移动端编辑 UI。
  * 不引入相机扫码（避免申请 `CAMERA` 权限）。
  * 不发布预编译签名 APK（仅交付开源源码与编译文档，保持 The Unlicense 协议）。
  * 不支持同时插入多个 Nitrokey HSM 2 的多卡选择器界面（检测到多台时报错提示仅保留一台）。

---

## Alternatives Weighed

1. **使用 Flutter（Dart + Rust + Kotlin 三层栈）构建跨平台移动 UI**
   * *Rejected by author & review*: iOS 对非 MFi USB CCID 存在系统限制，无法兑现双端复用收益；引入 Dart 形成三语言桥接与沉重工具链，抬高开源自编译和审计门槛。
2. **交叉编译并打包 OpenSC（`libopensc` / `opensc-pkcs11.so` + OpenSSL）到 Android APK**
   * *Rejected (technical & licensing)*: OpenSC 为 LGPL-2.1 协议，与本仓库 The Unlicense 公有领域发布冲突；引入约 20 万行 C 代码与 OpenSSL 增加 GrapheneOS MTE 风险、16 KB 页对齐排查难度及 NDK 构建脆弱性。
3. **Android `WebView` 直接复用桌面 `rust/src/ui/index.html`（含 WebView + 原生 Kotlin PIN 弹窗混合方案）**
   * *Rejected by author*: 不引入 WebView，避免在钱包进程内暴露 Chromium/V8 攻击面与桌面布局妥协，采用全原生 Kotlin（Jetpack Compose + OkHttp）。
4. **在 Android 端支持新建 HSM 密钥（`create_account`）**
   * *Rejected by author*: 手机端收敛为仅做读取导入和硬件签名。取消写卡操作后，彻底消除 3 步非原子写卡（`00 46` + `EF.CExx` + `EF.C4xx`）导致的孤儿槽位风险、OpenSC 写入格式漂移以及无 DKEK 建钥无法备份的问题；密钥统一在桌面端创建。
5. **在发送 `VERIFY PIN` 前免 PIN 预读 `EF.C4xx`/`EF.CExx` 校验 `CKA_LABEL` + `CKA_ID`**
   * *Rejected by author*: 即使 SmartCard-HSM 允许免 PIN 读元数据，客户端仍坚持必须先通过 PIN 校验再读取卡内密钥对象，防止通过应用便捷遍历钱包，并与桌面端认证顺序保持一致。改用“提交前明文核对开关 + 严禁 `INS_VERIFY` 自动重试 + 剩余次数强警告”降低误锁风险。
6. **将 HTTP / RPC 客户端放入 Rust 核心库**
   * *Rejected (security boundary)*: 破坏 `docs/ARCHITECTURE.md` 确立的“Rust 核心零网络依赖”信任边界，且引入交叉编译 TLS 与异步运行时，扩大 `.so` 攻击面与体积。
7. **在 Android 侧另建 Room / SQLite 本地存储**
   * *Rejected (duplication & drift)*: 直接复用 Rust `WalletStore`（传入 `context.filesDir`），避免双端 watch-only 缓存结构、去重规则与零凭据落盘不变量分叉。

---

## Key Decisions & Staging for Next Steps

全部架构与范围决策已收敛，可直接带入 `/egm-draft` 编写正式设计文档与实现规划：

1. **总体架构与仓库拆分**：将 `rust/` 拆分为 Cargo Workspace（纯离线 `wallet-core` + 桌面 `wallet-desktop` + Android `wallet-android-ffi`），经 UniFFI 或窄接口 JNI 桥接至 `android/` 原生 Kotlin（Jetpack Compose + OkHttp）应用；默认编译 `arm64-v8a` 且满足 Android 15/16 16 KB 页对齐。
2. **只读+签名协议栈**：纯 Rust 实现 SmartCard-HSM 只读 PKCS#15（`EF.2F02` / `EF.C4xx` / `EF.CExx`，完整支持 `key_ref != CKA_ID` 映射与非 secp256k1 跳过）、预哈希 ECDSA `SIGN`（`80 68 <key_ref> 70`）及完整 CCID 状态机；Kotlin 仅负责 Android 14–16 合规的 `UsbManager` 权限/热插拔与原始 Bulk IN/OUT 传输；以 macOS `OPENSC_DEBUG=9` 黄金向量做单测校验。
3. **安全与认证不变量**：严格先验 PIN 再读取卡内密钥；`INS_VERIFY` 严禁自动重试；每次操作结束 `finally` 强制 `IccPowerOff`；`CKA_LABEL` 与 `PIN` 永不落盘、永不写日志，跨 JNI 使用可擦除 `ByteArray`；启用 `FLAG_SECURE`、`filterTouchesWhenObscured`、`allowBackup="false"` 与非学习输入法标志；提供不含钱包遍历能力的只读硬件诊断页。
4. **存储与网络细节**：复用 `WalletStore`（`context.filesDir` + `fsync` + 损坏文件隔离 + `set_account_name` + 修复重导入覆盖 `account_name` + 静默保留 `tags`/`chain_tags`）；Kotlin 网络层实现三链按需刷新、TRON 串行限速、BSC 日志回退、自定义 RPC / 可选 TronGrid API Key、广播超时恢复，以及免相机权限的收款地址二维码展示。
5. **真机与开源交付门禁**：升级 `MockTransport` 覆盖真实 APDU / WTX / PIN 错误码；真机在 Pixel 10 Pro XL（GrapheneOS，开启 MTE）与 macOS OpenSC 间跑通建钥 → 导入 → 三链签名及断连/限流测试；提供固定工具链版本的 `scripts/build-android.sh` 与编译文档（The Unlicense）。