# NitrokeyHSM2-Wallet Android APK

* **Author:** Wenpiner
* **Status:** Proposed
* **Date:** 2026-12-06

---

## Overview

本文档定义 NitrokeyHSM2-Wallet 开源原生 Android 客户端（APK）的技术设计。该应用作为现有 macOS 桌面客户端的移动端配套工具，拟采用原生 Kotlin（Jetpack Compose + OkHttp）构建界面与网络层，复用离线 Rust 核心库（`wallet-core`），经由 USB-C OTG 直连 Nitrokey HSM 2，目标在运行 GrapheneOS 的 Pixel 10 Pro XL 真机上完成全流程验证。

移动端收敛为**只读导入与硬件签名**模型（不在手机端向 HSM 闪存写入新密钥）：用户在桌面端完成密钥创建与 DKEK 备份后，可在手机上通过 `CKA_ID` + `CKA_LABEL` + `PIN` 导入账户并在拔卡后随时查看 ETH / BSC / TRON 链上原生资产（ETH / BNB / TRX）及各自 USDT 的余额与交易记录；外出需要转账时再插入硬件完成片上签名并手动确认广播。项目以 The Unlicense 协议开源，仅交付源码与编译文档，不发布预编译 APK。

## The Problem

1. **桌面独占限制外出场景**：当前 NitrokeyHSM2-Wallet 仅在 macOS 上可用，用户外出时既无法随时查看 HSM 对应地址的链上余额与交易记录，也无法在临时需要转账时使用随身携带的 Nitrokey HSM 2 签名。
2. **手机热钱包不满足私钥隔离前提**：普通手机钱包的助记词或私钥会驻留在手机内存或系统存储中。即便使用 GrapheneOS 降低了移动系统攻击面，用户依然希望私钥严格留在 Nitrokey HSM 2 芯片内部、绝不进入手机内存。
3. **现有 Android 原型与协议层无法在真机工作**：
   * 桌面端依赖 macOS 上的 OpenSC（`opensc-pkcs11.so`）处理 CCID 通信、SmartCard-HSM APDU 以及 PKCS#15 元数据映射；Android 上没有系统级 PC/SC 守护进程或 OpenSC，且直接打包 OpenSC 会与本仓库的 The Unlicense 协议产生 LGPL-2.1 许可证冲突并引入大量 C 代码攻击面。
   * 仓库现有的 `android/app/src/main/kotlin/com/nitrokey/wallet/UsbCcidPlugin.kt` 缺少卡片上电/断电（`IccPowerOn`/`IccPowerOff`）、ATR 与交换级别检测、WTX 超时扩展、多包拼装、`ACTION_USB_DEVICE_DETACHED` 热拔出监听及异常断连清理，且在 Android 14–16 上会因 `registerReceiver` 与 `PendingIntent` 标志问题直接失败。
   * 仓库现有的 `rust/src/schsm/client.rs` 使用的是未经真机验证的占位 APDU，既不解析 OpenSC 写入的 PKCS#15 `EF.PRKD`（`C4xx`）与 `EF.CExx` 公钥文件，也没有处理 SmartCard-HSM 内部 `key_ref` 与 PKCS#11 `CKA_ID` 不相等的映射关系；同时 `rust/Cargo.toml` 无条件依赖 `wry`/`tao`/`cryptoki`，无法交叉编译到 Android。
4. **移动端无屏硬件的威胁模型边界**：Nitrokey HSM 2 没有独立屏幕和物理确认按键。无论运行在 GrapheneOS 还是常规 Android 上，手机端都承担交易内容显示和 PIN 输入职责；一旦手机被攻陷，私钥仍无法从芯片导出，但攻击者可以篡改展示内容诱骗盲签或在插卡期间截获 PIN。设计必须在应用内及编译文档中明确披露该边界，并尽量收窄暴露窗口（无 WebView、先验 PIN、零凭据落盘、签完立即断电并提示拔卡）。

## Goals

* **桌面端与移动端 Rust 核心复用且保持兼容**：将现有 `rust/` 抽离为平台无关、零网络依赖的核心库（`wallet-core`）及桌面/Android 适配层，保持现有 macOS 桌面打包与测试全部通过。
* **与 macOS OpenSC PKCS#11 实现 secp256k1 密钥只读导入与签名互通**：纯 Rust 实现 SmartCard-HSM 只读 PKCS#15 解析（`EF.2F02` / `EF.C4xx` / `EF.CExx`）、ECDSA 签名（`80 68 <key_ref> 70`）与 CCID 状态机；支持 `CKA_ID`（0–254）+ `CKA_LABEL` + `PIN` 定位桌面端已创建的 secp256k1 密钥（含 `key_ref != CKA_ID`、`CKA_ID = 0`、UTF-8 标签及卡上混存非 secp256k1 对象的场景），对 HSM 闪存零写入。
* **三链六资产对齐桌面端**：支持 ETH / USDT (ERC-20)、BNB / USDT (BEP-20)、TRX / USDT (TRC-20) 的 watch-only 余额与交易记录查询、手续费与 TRON 能量/带宽燃烧估算、硬件签名以及手动确认广播（含原始交易十六进制复制与广播超时查链）。
* **严格的安全与认证不变量**：
  * 每次密钥导入或签名操作均先执行硬件 `VERIFY PIN`，通过后才读取卡内密钥对象，防止通过应用便捷遍历钱包（仅只读连接诊断除外，见 CUJ 4）。
  * 严禁对 `INS_VERIFY` 做任何自动重试；剩余 1 次 PIN 机会时先断电并清零输入缓冲，经用户红色弹窗确认并重新输入 PIN 后再发起校验；操作结束（无论成功、报错或中断）立即执行 `IccPowerOff` 并释放 USB 接口。
  * 手机本地绝不保存 `PIN` 或 `CKA_LABEL`，APDU 日志强制脱敏；启用 `FLAG_SECURE`、`filterTouchesWhenObscured`、`android:allowBackup="false"` 与非学习输入法标志。
* **移动端 watch-only 体验与可配置节点**：复用 `WalletStore`（写入 `context.filesDir`，加 POSIX `fsync` 与损坏文件隔离），支持离线编辑本地「账户备注名」（`account_name`）且重新导入不覆盖、原样保留桌面 `tags`/`chain_tags`；提供可配置自定义 HTTPS RPC 端点与可选 TronGrid API Key（应对移动网络 / VPN 429 限流），以及无需相机权限的收款地址二维码展示。
* **GrapheneOS / Pixel 10 Pro XL 真机与开源源码交付**：默认编译 `arm64-v8a` 且满足 Android 15/16 16 KB ELF 页对齐（含 `libnitrokey_wallet_core.so` 与 `libjnidispatch.so`），须在开启 MTE 且关闭 Exploit Protection Compatibility Mode 的 Pixel 10 Pro XL（GrapheneOS）真机上，连接真实 Nitrokey HSM 2 完成全流程验证；提供固定工具链版本的源码构建脚本与编译文档。

## Non-Goals

* **不在手机端新建 HSM 密钥（`create_account`）或初始化/管理 DKEK**：所有密钥创建与 DKEK 备份统一在桌面端完成，手机端对 HSM 闪存不执行任何写入操作。
* **不使用 WebView、Flutter/Dart 或交叉编译版 OpenSC**：不引入 Chromium/V8 攻击面、不引入三语言栈、不引入 LGPL-2.1 许可证冲突与 C 中间件。
* **不扩展硬件范围**：不支持 NFC 智能卡、蓝牙硬件或非 Nitrokey HSM 2 / 非 secp256k1 密钥。
* **不扩展链与高级钱包功能**：不新增公链或自定义代币，不支持 EIP-1559、WalletConnect、dApp 浏览器、地址簿，也不在 Android v1 提供 `tags`/`chain_tags` 编辑界面。
* **不引入相机扫码**：不申请 `CAMERA` 权限，转账收款地址通过粘贴与地址校验和检查输入。
* **不发布预编译签名 APK**：仅提供开源源码与编译文档（The Unlicense）。
* **不支持多台 HSM 同时选择界面**：检测到接入多台 CCID 设备时直接报错并提示仅保留一台。

## Open Questions

* **Question 1（[Phase 0](#分阶段执行计划) 硬件采集前置门禁）**：真实 Nitrokey HSM 2 设备的 USB CCID 类描述符（`0x21`）中 `dwFeatures` 声明的是 TPDU 级交换（`0x00010000`）还是 Short/Extended APDU 级交换（`0x00020000` / `0x00040000`）？在进入 Phase 2（纯 Rust CCID 与协议层实现）编写 CCID 传输代码前，必须通过 Phase 0（真实 HSM 硬件 CCID 描述符与黄金向量采集门禁）记录真实设备的 `dwFeatures`、`dwMaxCCIDMessageLength` 与 `ATR`，随后**仅实现硬件实际声明的单一交换模式**（遇到未支持模式返回 `WalletError::UnsupportedCcidExchangeMode`），不预先编写未使用的双链路层代码。

## Critical User Journeys (CUJs)

### CUJ 1: 首次导入桌面端已创建的 HSM 密钥

* **Given**：用户已在 macOS 桌面端（OpenSC）在 Nitrokey HSM 2 上创建了 secp256k1 密钥（已知 `CKA_ID` 如 `20`/`0x14`、`CKA_LABEL` 与 `PIN`）；Pixel 10 Pro XL（GrapheneOS）已解锁，USB-C 端口策略允许数据连接，App 处于冷启动状态（本地缓存为空，或已存有其他历史设备的缓存）。
* **When**：用户点击「导入账户」，按提示通过 USB-C OTG 插入 Nitrokey HSM 2 并同意 Android USB 权限弹窗；在全屏导入界面输入 `CKA_ID`（十进制或 `0x` 十六进制）、`CKA_LABEL`、`PIN` 以及可选的本地「账户备注名」后提交。
* **Then**：
  1. 应用先完成硬件 PIN 校验，再定位卡内匹配 `(CKA_LABEL, CKA_ID)` 的唯一 secp256k1 公钥并派生与桌面端一致的 ETH / BSC（EIP-55）及 TRON（Base58Check）地址。
  2. 新账户写入本机应用私有缓存（保留历史设备缓存不删除，仅切换当前活跃设备视图，不包含 `PIN` 或 `CKA_LABEL`）；若当前设备下同一公钥已以其他 `CKA_ID` 存在于缓存则阻断操作并提示冲突；若本地已有其他历史设备缓存且导入后活跃设备序列号发生变更，界面给出非阻断提示并说明 DKEK 备卡签名无需重导。
  3. 硬件会话立即关闭并清除内存中的 `PIN`/`CKA_LABEL` 缓冲，界面提示「导入完成，可以拔出 Nitrokey HSM 2」并展示新账户。

### CUJ 2: 拔卡后的日常只读查账、编辑备注、移除缓存与收款

* **Given**：本地缓存中已有至少一个导入账户；Nitrokey HSM 2 未插入手机。
* **When**：用户打开 App，下拉刷新余额与交易记录，修改某账户的本地「账户备注名」（或仅从本地缓存移除某账户），并打开该账户的 ETH / BSC / TRON 收款页。
* **Then**：
  1. App 不触发任何 USB 权限弹窗，直接进入 watch-only 视图；网络层按需查询所选链的余额与交易历史（支持默认公共节点或用户在设置中配置的自定义 HTTPS RPC 与可选 TronGrid API Key）。
  2. 本地「账户备注名」修改与账户缓存移除仅操作本机缓存，不影响卡内任何数据；后续重新导入同一 `CKA_ID` 时保留未移除账户的自定义备注，并原样保留桌面端写入的标签元数据。
  3. 收款页在不申请相机权限的前提下本地渲染对应链地址二维码并提供复制按钮，同时标注「地址来自本机缓存，大额收款前建议独立核验」。

### CUJ 3: 外出插卡发起转账、硬件签名与手动广播

* **Given**：用户已导入账户且有足够余额与手续费；设备已联网（或用户计划签名后复制原始交易离线广播）。
* **When**：用户选择网络与资产（如 TRON USDT），粘贴收款地址并输入金额，预览手续费与 TRON 能量/带宽燃烧估算后进入全屏签名认证页；插入 Nitrokey HSM 2，核对完整收款地址、金额与手续费后输入 `CKA_LABEL` 与 `PIN` 提交签名；签名完成后拔出硬件，再点击「广播交易」（或「复制原始交易」）。
* **Then**：
  1. 应用先离线校验收款地址、金额精度与链上手续费约束，再开启硬件会话执行 PIN 校验、公钥一致性核对、片上签名与签名结果发送方地址回验。
  2. 硬件会话在签完后立即关闭并清除内存凭据；已签名的原始交易与交易哈希持久保存在页面状态中（拔卡、旋转屏幕或系统回收重建均不丢失），界面提示「设备会话已关闭，请拔出 Nitrokey 后再确认广播」（TRON 交易同时展示 10 分钟交易有效期倒计时）。
  3. 签名后绝不自动广播；用户点击「广播交易」后若成功则校验节点返回的交易哈希是否一致，若遇网络超时则在界面保留交易哈希与原始交易，提供「查询链上状态」与「复制原始交易」操作。

### CUJ 4: 异常保护与硬件连接测试路径

* **Given**：发生以下任一异常：GrapheneOS USB-C 端口处于「锁屏时仅充电」且锁屏前已插卡、输错 PIN（包括剩余 1 次或 0 次）、中途拔出 USB、同时接入多台 HSM 设备、或 GrapheneOS 关闭了应用 `Network` 权限。
* **When**：用户触发导入/签名/刷新，或进入「设置」页点击「测试 HSM 连接」。
* **Then**：
  1. 未检测到 Nitrokey HSM 2 时给出 GrapheneOS 排查提示（「请先解锁手机再重新插拔 USB，并检查设置 → 安全 → USB-C 端口」）；同时接入多台设备时直接报错并提示仅保留一台。
  2. 剩余 PIN 次数为 1 时先关闭卡片电源并清零输入缓冲，弹出红色高危二次确认弹窗，经用户勾选确认并重新输入 PIN 后再发起校验；剩余 0 次时阻断操作并说明需在桌面使用 `sc-hsm-tool` 与 SO-PIN 解锁；任何异常路径均不对 PIN 校验做自动重试。
  3. USB 中途断开立即中止当前操作、释放连接句柄并清除内存凭据；网络权限被拒时明确区分系统权限关闭与上游 RPC 429/5xx 故障。
  4. 「设置 → 测试 HSM 连接」免 PIN 仅展示 USB VID/PID、ATR、CCID 交换模式、Applet 选中状态与剩余 PIN 次数（不枚举任何卡内密钥或标签），并支持复制脱敏诊断文本。

---

## Technical Plan (Architecture)

### 术语与标识映射表

| 术语 / 标识 | 含义与来源 |
|---|---|
| `CKA_ID` / `key_id` | PKCS#11 密钥对象 ID，本钱包约束为单字节 `0..=254`（界面支持十进制 `20` 与十六进制 `0x14` 输入）。 |
| `slot_id` | 桌面端早期缓存 JSON 中的历史字段名，在 `AccountSlot` 中通过 `#[serde(alias = "slot_id")]` 向后兼容映射至 `key_id`。 |
| `key_ref` | SmartCard-HSM 芯片内部文件引用号（`1..=254`），用于定位 `CC<ref>` / `C4<ref>` / `CE<ref>` 及签名指令 `P1`；卡内 `key_ref` 可能不等于 `CKA_ID`。 |
| `CCxx` / `EF.C4xx` / `EF.CExx` | SmartCard-HSM 内部密钥三元组文件：`CC<ref>` 为私钥本体、`C4<ref>` 为 PKCS#15 PRKD（私钥描述，含 `CKA_LABEL` 与 `CKA_ID`）、`CE<ref>` 为 EE CVC（端实体证书，含未压缩公钥与域参数）。 |
| `EF.2F02`（`EF.C_DevAut`） | SmartCard-HSM 设备认证证书文件，包含拼接的 Device EE CVC 与设备发行者 CA（DICA）CVC；首个 CVC 的 Tag `5F 20` 去掉末尾 5 字节即桌面端 OpenSC 的 `device_id`。 |
| `SO-PIN` / `DKEK` / `sc-hsm-tool` | `SO-PIN` 为解锁被锁 User PIN 所需的管理员 PIN；`DKEK` 为多卡密钥备份加密密钥；`sc-hsm-tool` 为桌面 OpenSC 管理工具；三者均仅在桌面端使用。 |
| `SUN` | TRON 网络最小计价单位：`1 TRX = 1,000,000 SUN`。 |
| `tags` / `chain_tags` | 桌面端缓存中用于分类账户与链标签的字段；Android v1 不提供编辑界面，但在读写缓存时原样保留。 |
| BSC 45,000 区块回退 | 当 Routescan 浏览器 API 请求失败或返回 HTTP 429/5xx 时，Kotlin 网络层回退调用 BSC RPC `eth_blockNumber` + `eth_getLogs` 扫描最近 45,000 个区块的 USDT Transfer 日志。 |

---

### 1. 总体分层与仓库重构

将 `rust/` 拆分为 Cargo Workspace，把可跨平台复用的离线业务逻辑从桌面入口抽离至纯 Rust 核心库 `wallet-core`，由 UniFFI 暴露给原生 Android Kotlin（Jetpack Compose + OkHttp），保持“Rust 核心零网络依赖”既有边界，并使 `wallet-core` 同时保持零 C 中间件依赖。

```text
┌────────────────────────── Android App (Kotlin / Compose) ──────────────────────────┐
│                                                                                    │
│  [Jetpack Compose UI] ──▶ [ChainRpcClient.kt (OkHttp HTTPS)] ──────────────────────┼──▶ 公共/自定义 HTTPS RPC
│   · 4 个核心屏 + 全屏认证路由                                                      │    (ETH/BSC/Blockscout/
│   · 标准隐私密码框 (+ 按住明文核对)                                                │     Routescan/TronGrid)
│   · Watch-Only / 备注名 / 二维码 / 手动广播与查链                                  │
│            │                                                                       │
│            ▼ UniFFI (ByteArray PIN/Label)                                          │
│  ┌─────────┴────────────────────────────────────────────────────────────────────┐  │
│  │               wallet-android-ffi (libnitrokey_wallet_core.so)                │  │
│  │  ┌────────────────────────── wallet-core (纯 Rust 离线) ──────────────────┐  │  │
│  │  │ · WalletService (硬件 import_account / sign_tx) & WalletStore (缓存)   │  │  │
│  │  │ · chains/{eth,tron} (RLP/EIP-155, Protobuf, u64 SUN TRON 费用计算)     │  │  │
│  │  │ · schsm (SELECT, VERIFY, ENUMERATE 80 58, READ 00 B1, EF.2F02/C4/CE,   │  │  │
│  │  │          SIGN 80 68 <key_ref> 70; 严格先验 PIN)                        │  │  │
│  │  │ · transport/ccid (IccPowerOn, 单一交换模式, WTX, 分片重组, PowerOff)   │  │  │
│  │  └──────────────────────────────────┬─────────────────────────────────────┘  │  │
│  └─────────────────────────────────────┼────────────────────────────────────────┘  │
│                                        │ UniFFI 回调 (UsbBulkTransport:            │
│                                        │ descriptors / bulk_out / bulk_in /        │
│                                        │ is_cancelled / close)                     │
│                                        ▼                                           │
│  [UsbCcidBridge.kt] (Android UsbManager 严格 VID/PID 过滤 + bulkTransfer 原始收发) │
└────────────────────────────────────────┼───────────────────────────────────────────┘
                                         │ USB-C OTG (VID 0x20A0 PID 0x4230)
                                 ┌───────▼────────┐
                                 │ Nitrokey HSM 2 │
                                 └────────────────┘
```

#### Cargo Workspace 结构
* `rust/crates/wallet-core`：纯 Rust 离线核心库（默认 `rlib`），**零** `wry` / `tao` / `cryptoki` / `objc2` / `pcsc` / `secrecy` / HTTP 依赖。包含 `types`、`crypto`、`chains`、`storage`、`transport`（纯 Rust CCID 状态机与协议级 `MockTransport`）、`schsm`、`backend`（`HsmBackend` trait 与 `SchsmReadSignBackend`）、`service`（`WalletService`），以及双端共享的视图模型（`WalletView` / `AccountView`）、密钥 ID 格式化/解析、secp256k1 OID、数值解析与时间戳辅助函数。
* `rust/crates/wallet-desktop`：原 macOS 桌面端入口（`[[bin]] name = "nitrokey-wallet"`，`wry` + `tao` + `objc2` + `cryptoki` + `ui/index.html`），通过 `Pkcs11Backend` 实现 `HsmBackend` 并调用 `wallet-core`；删除未在真机完整验证的实验性 `rust/src/session.rs`、`rust/src/transport/pcsc.rs` 及 `macos-pcsc` 回退路径，桌面端统一使用 OpenSC PKCS#11，保持 `create_account`、IPC 协议、macOS 打包脚本 `rust/scripts/bundle-macos.sh` 与现有测试兼容。
* `rust/crates/wallet-android-ffi`：`[lib] name = "nitrokey_wallet_core"`、`crate-type = ["cdylib"]`，附带 `[[bin]] name = "uniffi-bindgen"`；通过 UniFFI `proc-macro` 导出强类型 Kotlin 绑定与 `UsbBulkTransport` 回调接口。

---

### 2. UniFFI 跨语言契约与内存生命周期

采用 **UniFFI `0.28.3`（`proc-macro` 模式 + `uniffi-bindgen`）** 生成 Kotlin 绑定，搭配 **`net.java.dev.jna:jna:5.16.0@aar`**（`>= 5.15.0` 确保打包的 `libjnidispatch.so` 满足 Android 15/16 16 KB 页对齐）。通过以下约束收窄凭据在跨语言边界的内存生命周期：

1. **独立 `ByteArray` 凭据参数与披露边界**：
   * 凡涉及 `PIN` 或 `CKA_LABEL` 的 UniFFI 接口（`import_account`、`sign_tx`）均将 `pin: Vec<u8>` 与 `key_label: Vec<u8>`（UTF-8）声明为独立参数，不放入结构体或 `String`。
   * Kotlin 侧统一使用标准 Compose 隐私密码输入控件（`KeyboardType.Password` + `IME_FLAG_NO_PERSONALIZED_LEARNING` + 禁自动填充 + 提交前按住明文核对开关）；点击提交时将 `PIN` 与 `CKA_LABEL` 转为临时 `ByteArray` 传入 UniFFI，并在调用返回后的 `finally` 块中无条件执行 `.fill(0)`。若触发剩余 1 次确认（`FinalTryConfirmationRequired`），界面清零缓冲后弹出红色警示要求用户勾选确认并**重新输入 PIN**（附带 `allow_final_try = true`）提交，严禁复用已清零缓冲重发。
   * Rust 侧入口立刻移入 `SafePin`（私有 `bytes: Vec<u8>`，`Zeroize` + `ZeroizeOnDrop`，构造时拒绝空字节及 `> 64` 字节超长输入）与 `ZeroizingLabel`（包装 `Zeroizing<Vec<u8>>`，与桌面端一致执行 UTF-8 首尾空白裁剪及非空校验）。
   * *边界披露*：UniFFI 跨边界传输 `Vec<u8>` 时会短暂经过 JNA / `RustBuffer` 临时分配（在普通 Android 上释放内存时不保证立即逐字节归零，在 GrapheneOS 上则由 `hardened_malloc` 在释放时立即置零）；Compose 密码输入状态在 GC 前亦可能短暂存在 ART 堆字符串快照。

2. **完整 UniFFI 回调与数据类型契约**（所有 `u128` 数值以十进制/十六进制 `String` 跨边界，`BTreeMap` 映射为 `HashMap`；各链资产小数位精度契约为：`ETH` = `18`、`ETH USDT` = `6`、`BNB` = `18`、`BSC USDT` = `18`、`TRX` = `6`、`TRON USDT` = `6`）：
   * **USB 回调接口 `UsbBulkTransport`**（由 Kotlin `UsbCcidBridge` 实现）：
     * `descriptors() -> Result<CcidDescriptorInfo, UsbIoError>`
     * `bulk_out(data: Vec<u8>, timeout_ms: u32) -> Result<(), UsbIoError>`
     * `bulk_in(max_len: u32, timeout_ms: u32) -> Result<Vec<u8>, UsbIoError>`（单次 USB Bulk-IN 传输，仅在物理拔卡 `isDetached` 时中止，不检查用户业务取消标志）
     * `is_cancelled() -> bool`（由 Kotlin `AtomicBoolean` 驱动，供 Rust CCID 轮询及时退出正常交换循环）
     * `close()`
   * **数据结构**：
     * `CcidDescriptorInfo { usb_vid: u16, usb_pid: u16, dw_features: u32, dw_max_ccid_message_length: u32, w_max_packet_size: u16 }`
     * `UsbIoError`：`NoDevice` | `MultipleDevices` | `PermissionDenied` | `Disconnected` | `Timeout` | `Cancelled` | `IoFailure { message: String }`
     * `ChainKind`：`Eth` | `Bsc` | `Tron`；`AssetKind`：`Native` | `Usdt`
     * `SignTxRequest`（`amount` 统一传入人类可读十进制字符串如 `"1.5"`，由 `wallet-core` 按链与资产小数位解析校验；TRON `TRON_FEE_LIMIT_SUN = 50_000_000` 固定内置于 `wallet-core`）：
       * `Eth { chain_id: u64, key_id: u8, to: String, asset: AssetKind, amount: String, nonce: u64, gas_price_wei: String, gas_limit: u64 }`
       * `Tron { key_id: u8, to: String, asset: AssetKind, amount: String, block_number: u64, block_id_hex: String, block_timestamp_ms: u64 }`
     * `SignedTxResult { raw_tx_hex: String, tx_id: String, from: String, device_sn_mismatch_warning: Option<String>, tron_expiration_ms: Option<u64> }`（TRON 交易写入 `TronTx` 实际编码的 10 分钟交易过期时间戳）
     * `AccountView { key_id: u8, account_name: String, eth_address: String, tron_address: String, tags: Vec<String>, chain_tags: HashMap<String, Vec<String>> }`（复用桌面视图模型；BSC 复用 `eth_address`）
     * `WalletView { device_id: Option<String>, device_name: Option<String>, accounts: Vec<AccountView>, last_sync_timestamp: u64, quarantined_corrupt_file: Option<String> }`（复用桌面 `WalletView`，仅扩展可选损坏隔离字段）
     * `HsmDiagnostics { usb_vid: u16, usb_pid: u16, atr_hex: String, ccid_exchange_mode: String, applet_selected: bool, pin_retries_remaining: Option<u8> }`
     * `TronFeeInput { sim_energy_used: u64, account_energy_remaining: u64, energy_fee_sun: u64, net_fee_sun: u64, free_net_remaining: u64, staked_net_remaining: u64, trx_balance_sun: u64, transfer_amount_sun: u64, to_activated: bool, is_usdt: bool }`
     * `TronFeeEstimate { estimated_bandwidth: u64, bandwidth_burn_sun: u64, energy_burn_sun: u64, activation_fee_sun: u64, total_fee_sun: u64, exceeds_fee_limit_block: bool, insufficient_trx_for_fee: bool }`
     * `WalletError`（完整穷举，绝不包含 `PIN` 或 `CKA_LABEL`）：`NoDevice`、`MultipleDevices`、`UsbPermissionDenied`、`UsbDisconnected`、`UsbCancelled`、`UsbTimeout`、`UnsupportedCcidExchangeMode { dw_features: u32 }`、`AppletNotFound`、`PinNotInitialized`、`PinLocked`、`FinalTryConfirmationRequired`、`InvalidPin { retries_remaining: u8 }`、`KeyNotFound`、`AmbiguousKeyMatch`、`PublicKeyMismatch`、`DuplicatePublicKey { existing_key_id: u8 }`、`InvalidInput { message: String }`、`ProtocolError { stage: String, sw: Option<u16>, message: String }`、`StorageError { message: String }`。

3. **UniFFI 顶层无状态工具函数与有状态会话接口**：
   * *UniFFI 顶层无状态函数（不绑定 `WalletCoreSession` 锁，直接调用 `chains` / `crypto` / `types`）*：
     * `parse_key_id(input: String) -> Result<u8, WalletError>`
     * `validate_address(chain: ChainKind, addr: String) -> Result<String, WalletError>`
     * `parse_and_validate_amount(amount: String, decimals: u8) -> Result<String, WalletError>`（校验合法性并返回最小整数单位十进制字符串，如 wei / sun）
     * `estimate_tron_fee(input: TronFeeInput) -> Result<TronFeeEstimate, WalletError>`
     * `tron_address_to_hex(base58: String) -> Result<String, WalletError>`
     * `tron_hex_to_address(hex_41: String) -> Result<String, WalletError>`
   * *`WalletCoreSession`（内部以 `Mutex<WalletStore>` 保护缓存状态，绑定 `context.filesDir + "/wallet_cache.json"`；**绝不在持有 `Mutex<WalletStore>` 期间执行任何 USB I/O**）*：
     * `WalletCoreSession::new(cache_path: String) -> Result<Self, WalletError>`：若原缓存 JSON 损坏，重命名为 `wallet_cache.json.corrupt.<unix_ts>` 并以空缓存成功初始化，记录 `quarantined_corrupt_file` 供 `load_wallet()` 返回给 UI 告警。
     * *Watch-only 缓存接口（微秒级加锁，不被硬件操作阻塞）*：`load_wallet() -> Result<WalletView, WalletError>`、`rename_account(key_id: u8, nickname: String) -> Result<AccountView, WalletError>`、`remove_account(key_id: u8) -> Result<WalletView, WalletError>`。
     * *硬件接口（接收 `Arc<dyn UsbBulkTransport>`，经单线程 USB 调度器串行调用，锁外执行 I/O）*：
       * `probe_hsm_diagnostics(usb: Arc<dyn UsbBulkTransport>) -> Result<HsmDiagnostics, WalletError>`（只读设备连接、ATR、Applet 选中状态与剩余 PIN 次数，绝不枚举密钥或标签；遇到 `6A 82` 返回 `Ok(HsmDiagnostics { applet_selected: false, pin_retries_remaining: None, .. })`，遇到 `69 83` 返回 `pin_retries_remaining: Some(0)`，遇到 `69 84`/`6A 88` 返回 `None`，遇到上电即 `90 00` 返回 `Err(ProtocolError)`）。
       * `import_account(usb: Arc<dyn UsbBulkTransport>, key_id: u8, key_label: Vec<u8>, pin: Vec<u8>, nickname: Option<String>, allow_final_try: bool) -> Result<WalletView, WalletError>`（先离线校验参数并在无锁状态下完成硬件读取 `(device_id, pubkey)` 后立即关闭硬件会话，再短锁 `Mutex<WalletStore>` 完成查重、写入与 `save`）。
       * `sign_tx(usb: Arc<dyn UsbBulkTransport>, params: SignTxRequest, key_label: Vec<u8>, pin: Vec<u8>, allow_final_try: bool) -> Result<SignedTxResult, WalletError>`（先短锁读取目标 `AccountSlot` 与预期 `device_id` 快照后立即解锁，在无锁状态下先完成全部离线参数校验与摘要构造，通过后才打开硬件会话 `open()` 鉴权并片上签名）。

4. **单线程 USB 执行器**：Kotlin 侧用单线程后台协程调度器（`Executors.newSingleThreadExecutor().asCoroutineDispatcher()`）串行执行所有硬件 UniFFI 调用，保证 `UsbDeviceConnection` 始终单一持有者（无跨线程 MTE 竞争）。

---

### 3. 纯 Rust CCID 状态机与 Kotlin USB-C OTG 管道

#### Kotlin 侧 `UsbCcidBridge.kt`（无 APDU 与 CCID 帧状态机语义）
1. **严格设备过滤与多设备拦截**：扫描 `UsbManager.deviceList` 时严格匹配 Nitrokey HSM 2 的 VID/PID（`0x20A0:0x4230`）且包含 CCID 接口类（`0x0B`）的设备；匹配超过 1 台时返回 `UsbIoError.MultipleDevices`；为 0 台时返回 `UsbIoError.NoDevice`（触发 GrapheneOS `USB-C 端口` 解锁后重插提示）。每次硬件操作创建独立 `UsbCcidBridge` 实例，避免历史取消状态污染后续排队请求。
2. **Android 14–16 API 合规**：
   * 使用 `ContextCompat.registerReceiver(..., ContextCompat.RECEIVER_NOT_EXPORTED)`（兼容 `minSdk = 29`），同时监听自定义权限广播与 `UsbManager.ACTION_USB_DEVICE_DETACHED`。
   * `PendingIntent` 使用显式包名 `Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)` 搭配 `PendingIntent.FLAG_MUTABLE`，通过协程 `CompletableDeferred<Boolean>` 回传授权结果；授权等待设置 30 秒超时，并在收到 `ACTION_USB_DEVICE_DETACHED` 或用户取消时立即 `complete(false)` 返回 `PermissionDenied` / `Cancelled`，防止单线程 USB 执行器永久挂起。
3. **原生 CCID 类描述符 `0x21` 解析**：调用 `UsbDeviceConnection.rawDescriptors` 后按 USB 标准 `[bLength, bDescriptorType, ...]` 顺序遍历已声明的 CCID 接口段落，定位 `bDescriptorType == 0x21`（长度至少 54 字节），以小端字节序读取偏移 `40..44`（`dwFeatures`）与 `44..48`（`dwMaxCCIDMessageLength`），连同 `device.vendorId`、`device.productId` 与 Bulk 端点 `maxPacketSize` 返回 `CcidDescriptorInfo`。
4. **物理拔卡与透传封装**：
   * 分别维护物理拔卡标志（`isDetached`）与事务取消标志（`isCancelled`，由用户点击取消置位），通过 `is_cancelled()` 暴露给 Rust。
   * 将业务取消轮询与超时分片统一收口至 Rust 侧：`Kotlin` `bulkIn(maxLen, timeoutMs)` 仅为单次 `UsbDeviceConnection.bulkTransfer(..., timeoutMs)` 调用，**仅**在 `isDetached == true` 时中止并返回 `Disconnected`（不检查 `isCancelled`），确保 Rust `Drop` 发送 `IccPowerOff` 时不被拦截；绝不在超时后自动重发 `bulkOut`；资源仅在单一 USB 线程的 `finally` 块中释放并关闭连接，避免跨线程调用 `close()` 引发 MTE 竞态。

#### Rust 侧 `transport/ccid.rs`（纯 Rust，全离线单测覆盖）
1. **会期电源管控**：每次硬件操作必须执行 `PC_to_RDR_IccPowerOn (0x62)`（`bPowerSelect = 0x00` 自动电压选择）→ 读取 ATR → 数据交换 →（`Drop` / 退出路径无论成功失败）发送 `PC_to_RDR_IccPowerOff (0x63)`。`Drop` 发送 `IccPowerOff` 时直接调用 `bulk_out(..., 500)` 与 `bulk_in(..., 500)` 而不检查 `pipe.is_cancelled()`（仅在收到 `UsbIoError::Disconnected` / 物理拔卡时跳过），确保用户点击取消后卡片可靠退出已验证态。
2. **Phase 0 门禁决定的单一交换模式**：根据 Phase 0 对真实 Nitrokey HSM 2 采集的 `dwFeatures`，仅实现硬件实际声明的单一交换模式（APDU 级 `XfrBlock 0x6F` 或 TPDU 级 T=1 帧封包）；遇到未声明/不匹配的交换模式立即返回 `WalletError::UnsupportedCcidExchangeMode`。
3. **CCID 响应解析与 WTX 状态机**：
   * 正常读取循环在 Rust 侧以 `500 ms` 分片超时调用 `pipe.bulk_in` 并检查 `pipe.is_cancelled()`（受 `10 秒` 总预算与最多 `20` 个 WTX 帧限制）：
     * 首包至少 10 字节头（在 Phase 0 构造 64 字节整倍数 APDU 响应实测固件是否发送 0 字节 ZLP，若存在则于首包读取按需跳过 0 字节包），校验 `bMessageType == 0x80`、`bSeq` 一致以及 `dwLength <= dwMaxCCIDMessageLength`。
     * 循环读取后续 Bulk-IN 数据，当累计字节数达到精确的 `10 + dwLength` 时立即停止读取（防止 64 字节整数倍响应触发多余等待挂死）。
   * **先解码 `bmCommandStatus = bStatus & 0xC0`**（严禁在解码状态前无条件检查 `bError == 0`）：
     * `0x80`（WTX 时间扩展）：此时第 8 字节 `bError` 为非零等待倍率（不是错误码）；不重发命令，继续等待下一响应帧，受最大 20 个 WTX 帧与 10 秒总超时预算限制。
     * `0x40`（命令失败）：返回携带 `bError` 与 `bStatus` 的协议错误。
     * `0x00`（成功）：校验 `bStatus & 0x03 == 0x00`（ICC 活跃）且 `bError == 0x00`。
   * 在 APDU 层处理 ISO 7816 `61 XX`（含 `61 00` → `00 C0 00 00 00` 取 256 字节）与 `6C XX`（仅对只读 APDU 重发正确 `Le`，严禁对 `INS_VERIFY` 重试）。

---

### 4. SmartCard-HSM 只读 PKCS#15 与签名协议（`schsm`）

移除现有 `rust/src/schsm/client.rs` 中的占位指令（`00 CA 01 01`、`00 B6`、无 `slot_id` 的 `00 2A 9E 9A`），实现在只读 PKCS#15（`EF.2F02` / `EF.C4xx` / `EF.CExx`）与预哈希 ECDSA 签名子集上与 macOS OpenSC（`card-sc-hsm.c` / `pkcs15-sc-hsm.c`）字节级一致的引擎：

1. **构造即鉴权的 `SchsmReadSignBackend::open(transport, pin, allow_final_try)`**：
   * `WalletService::sign_tx` 必须先在锁外完成全部离线参数校验（地址、金额、EVM gas 上限、TRON 参考区块时间窗口 `block_timestamp + 5 分钟 >= now && block_timestamp <= now + 60 秒` 与 `block_id[..8] == block_number`）及摘要构造，全部通过后才调用回调闭包触发 `SchsmReadSignBackend::open` 开启硬件会话。
   * `open()` 内部严格按序执行并持有私有已验证守卫（外部无法跳过鉴权或重复触发 `VERIFY`）：
     1. `select_applet`：`00 A4 04 0C 0B E8 2B 06 01 04 01 81 C3 1F 02 01`（`P2 = 0x0C`）；收到 `6A 82` 映射为 `WalletError::AppletNotFound`。
     2. `get_pin_retry_counter`：发送标准 4 字节 Case 1 APDU `00 20 00 81`（不附带 `Le = 0x00`）：
        * `63 CX` → 返回剩余次数 `X`；
        * `69 83` → 映射为 `WalletError::PinLocked`（阻断操作）；
        * `69 84` 或 `6A 88` → 映射为 `WalletError::PinNotInitialized`；
        * 上电后立即返回 `90 00` → 判定为会话状态未复位异常并中止；
        * 若 `X == 1 && !allow_final_try` → 立即执行 `IccPowerOff (0x63)`（**不发送 `INS_VERIFY`**）并返回 `WalletError::FinalTryConfirmationRequired`，由界面清零原缓冲并弹出红色二次确认框，待用户勾选确认并**重新输入 PIN**（附带 `allow_final_try = true`）后手动提交。
     3. **`verify_pin`（零自动重试不变量）**：发送 `00 20 00 81 <len> <pin_bytes>`。任何传输超时或状态字错误均严禁自动重发 `INS_VERIFY`；临时 APDU 缓冲在发送后立即 `zeroize`。`63 CX` 映射为 `WalletError::InvalidPin { retries_remaining: X }`。

2. **PIN 验证通过后的只读枚举与解析**：
   * **设备序列号 `EF.C_DevAut`（FID `2F 02`）**：经奇数 `READ BINARY`（`00 B1 2F 02` + `54 02 <offset>` 分块读取，单文件上限 4096 字节；遇到 `SW = 62 82` 先追加本次返回的尾部有效数据再停止，遇到 `SW = 6B 00` 直接停止）。`EF.2F02` 包含两个拼接的 CVC（Device EE CVC 与 DICA CVC），解析器必须严格读取**第一个** `7F21 -> 7F4E -> 5F20`（缺失或长度 `<= 5` 字节直接报错），截去末尾 5 字节得到与 OpenSC `CK_TOKEN_INFO.serialNumber` 一致的 `device_id`。
   * **对象枚举（`80 58 00 00 00`）**：完整支持 `61 XX`（含 `61 00`）分页拼接，校验总长度为偶数，按每 2 字节解析全部 FID，并仅收集同时存在完整 `(CC<ref>, C4<ref>, CE<ref>)` 三元组的 `key_ref`（`1..=254`）；若存在匹配 `C4<ref>` 与 `CC<ref>` 但缺少 `CE<ref>` 则返回 `WalletError::ProtocolError { stage: "STAGE_PK15_PUBKEY", .. }`，绝不导入无对应私钥的孤儿公钥。
   * **PRKD 过滤（`EF.C4<ref>`）**：解析 ASN.1 DER PRKD 时，仅筛选 EC 私钥描述对象（Tag `0xA0`）且 `CommonKeyAttributes.id` 为 1 字节（`0..=254`）的对象；安全跳过非 EC 对象、多字节 PKI `CKA_ID`、非 UTF-8 标签与 X.509 证书，不中断枚举。不在 `EF.C4xx` 内要求出现 `secp256k1` namedCurve OID（OpenSC 默认仅写 `keySize = 256`）。按 `(CKA_LABEL, CKA_ID)` 建立匹配，发现 0 个返回 `KeyNotFound`、多个返回 `AmbiguousKeyMatch`，**绝不回显卡内其他标签**。
   * **公钥与曲线校验（`EF.CE<ref>`）**：解析 CVC 路径 `7F21 -> 7F4E -> 7F49`：若包含 BSI TR-03110 显式域参数 Tag `81`（素数 `p`），校验其等于 secp256k1 素数 `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F`（不符则安全跳过非 secp256k1 密钥）；从 Tag `86` 提取 65 字节未压缩点（`04 || X || Y`）并通过 `k256::VerifyingKey::from_sec1_bytes` 验证曲线点合法性。

3. **硬件签名（`sign_tx`）与 DKEK 备卡兼容**：
   * 定位 `(CKA_LABEL, CKA_ID)` 后，将读出的 65 字节公钥与本地 `WalletStore` 缓存公钥逐字节比对（不等则立即返回 `PublicKeyMismatch` 中止）。
   * 若硬件 `EF.2F02` 序列号与本地缓存 `device_id` 不同但 65 字节公钥完全一致（例如使用 DKEK 恢复的同密钥备份 HSM 签名），允许继续签名并在 `SignedTxResult.device_sn_mismatch_warning` 中返回非阻断提示。
   * 发送 SmartCard-HSM 预哈希 ECDSA 签名指令 `80 68 <key_ref> 70 20 <32-byte digest> 00`（`P2 = 0x70` `ALGO_EC_RAW`），兼容卡片返回 ASN.1 DER `(r, s)` 或 64 字节裸 `r || s`。
   * 扩展核心库签名规范化函数同时支持 DER 与 64 字节裸 `r || s`（消除桌面端重复实现），完成 low-s 规范化、recovery id `0/1` 恢复及最终交易发送方地址回验。

4. **日志脱敏与黄金向量**：
   * 在 `Transport` 实现内部强制脱敏日志：仅输出阶段名、耗时、`CLA INS P1 P2 Lc` 与 `SW1 SW2`，所有 APDU（包括 `INS == 0x20` 与读写 `EF.C4xx` 期间）均严禁记录命令或响应载荷字节。
   * 在 Phase 0 从 macOS `OPENSC_DEBUG=9` 真实采集脱敏后的 `EF.2F02`、`EF.C4xx`、`EF.CExx` 字节样本作为 `wallet-core` 黄金向量单测输入。

---

### 5. Watch-Only 存储兼容性与本地「账户备注名」

直接复用 `rust/src/storage.rs` 中的 `WalletStore`，做以下兼容性与持久化修复（保持双端 JSON 互通）：

1. **POSIX 持久化顺序与并发保护**：`WalletStore::load(path)` 与 `save(path)` 由调用方传入路径（Android 传入 `context.filesDir/wallet_cache.json`，绝不调用 `default_path()`）；`save()` 严格按 `OpenOptions(mode 0600)` 创建 `.tmp` → `write_all` → `file.sync_all()` → 原子 `rename` → `parent_dir.sync_all()` 顺序执行。`WalletCoreSession` 通过 `Mutex<WalletStore>` 串行化并发读写。
2. **损坏文件非致命隔离**：`load_or_quarantine(path)` 遇到无法解析的缓存 JSON 时，将原文件重命名为 `wallet_cache.json.corrupt.<unix_ts>`，以空存储初始化会话并通过 `WalletView.quarantined_corrupt_file` 通知界面提示用户。
3. **`account_name` 保留语义与多设备作用域兼容**：
   * `WalletStore` 沿用 `{ devices: HashMap<String, DeviceWalletCache> }` 结构；`import_account` 保留历史设备缓存仅作桌面格式兼容与非破坏性重导，并更新 `latest_device()`（Android v1 不新增多设备切换管理页面）；`DuplicatePublicKey` 公钥查重限定于当前 `device_id` 内（不误阻断 DKEK 备卡导入）；`sign_tx` 按 `key_id` 从当前 `latest_device()` 查找预期公钥（DKEK 备卡凭相同公钥通过比对）。
   * 保持 `AccountSlot` 的 `#[serde(alias = "slot_id")]` 向后兼容历史缓存；读写循环中原样保留桌面端 `tags` 与 `chain_tags` 字段；`WalletView.device_name` 沿用 `"Nitrokey HSM 2 (<device_id 末尾 6 字符>)"`。
   * 修复 `storage.rs` 中直接对 `device_id` 按字节切片的问题，改为按 UTF-8 字符安全取末尾 6 位，避免非 ASCII 回退串 panic。
   * `upsert_account(..., nickname: Option<&str>)` 采用明确的保留与初始化语义（修正原 `upsert_account` 重导入时覆写已有 `account_name` 的行为）：
     * 同一 `device_id` 下 `key_id` 已存在时：若读出的 65 字节公钥与缓存内原有公钥不一致则阻断并返回 `WalletError::PublicKeyMismatch`（不静默覆写）；公钥一致时，传入 `None` 或空白字符串保留原 `account_name`，传入 `Some(非空)` 时更新；桌面端 `import_account` 统一传入 `None`。
     * `key_id` 为新增时：传入 `None` 或空白字符串赋默认名 `"账户 #<key_id>"`，否则使用去首尾空白后的 `nickname`。
   * `set_account_name(key_id, nickname)` 去除首尾空白，若结果为空则返回 `WalletError::InvalidInput`。
   * 若本地已有其他历史设备缓存且导入后活跃 `device_id` 发生切换，界面在导入完成后给出非阻断提示（并提醒 DKEK 备卡签名无需重导）。
   * 序列化单元测试断言落盘 JSON 绝不包含 `pin`、`cka_label` 或私钥字段（`SafePin` 不实现 `Serialize`）。

---

### 6. 原生 Kotlin UI（Jetpack Compose）、网络层与安全加固

1. **确定性金融逻辑留在 Rust，薄 HTTPS 客户端在 Kotlin**：
   * `OkHttpClient` 强制 `followRedirects(false)` 与 `followSslRedirects(false)`（防止 `TRON-PRO-API-KEY` 请求头随重定向泄漏至第三方域名），搭配 `network_security_config.xml` 禁止明文 HTTP。
   * 取消桌面端 2 分钟后台轮询，改为进入页面或下拉按需刷新；在 Compose 路由离开列表/详情页进入 `TransferScreen` 时自动取消页面作用域内的 Watch-Only 刷新协程，避免与提交签名时的即时请求争抢 250 ms 队列。
   * 完整端点清单：
     * **ETH / BSC**：`eth_chainId`（保存自定义 RPC 时校验 `0x1` / `0x38`）、`eth_blockNumber`、`eth_getBalance`、`eth_call`（USDT `balanceOf`）、`eth_getTransactionCount`（与 `eth_gasPrice`、`eth_estimateGas` 一并在进入「签名认证页」前获取并锁定，确保用户核对的手续费与实际签名一致）、`eth_gasPrice`（×1.2）、`eth_estimateGas`（ERC-20/BEP-20 按估算值 ×1.3；原生 ETH/BNB 转账按估算值 `est <= 21_000 ? 21_000 : est ×1.3`，与桌面端一致）、`eth_sendRawTransaction`（校验返回 hash 与本地 `tx_id` 一致）、`eth_getTransactionReceipt` + `eth_getTransactionByHash`（广播超时状态查询）；历史记录采用 ETH Blockscout v2 与 BSC Routescan + 失败/429 时回退 `eth_getLogs`（最近 45,000 区块）。
     * **TRON**（250 ms 串行限速队列 + 429 指数退避 + 可选 `TRON-PRO-API-KEY`）：`/v1/accounts/{addr}`、`/v1/accounts/{addr}/transactions`、`/v1/accounts/{addr}/transactions/trc20`、`/wallet/getaccount`（校验收款地址激活状态）、`/wallet/getaccountresource`（可用能量、免费与质押带宽）、`/wallet/getchainparameters`（实时能量/带宽单价）、`/wallet/triggerconstantcontract`（模拟能量消耗）、`/wallet/getnowblock`（**在用户点击提交签名时即时拉取**，避免参考区块在填表期间临近过期）、`/wallet/broadcasthex`、`/wallet/gettransactionbyid` + `/wallet/gettransactioninfobyid`（广播超时状态查询）。
   * 金额解析、地址校验和、EVM 手续费上限（`gas_limit <= 10_000_000`、`gas_price <= 500 Gwei`）、TRON `estimate_tron_fee`（纯 `u64` SUN 整数计算，免费带宽与质押带宽分池独立判断、未激活 1 TRX 激活费、内置 `TRON_FEE_LIMIT_SUN = 50_000_000` 及 `> 90%` `exceeds_fee_limit_block` 阻断标志）与参考区块窗口校验全部由 `wallet-core` 执行。

2. **收拢为 4 个核心屏幕 + 主窗口内全屏认证路由（避免弹窗独立 `Window` 绕过主 `Activity` 的 `FLAG_SECURE`）**：
   * **`HomeScreen.kt`**：Watch-Only 账户列表（「账户备注名」 + `CKA_ID` 双格式 `20 (0x14)`）、三链六资产余额汇总、损坏缓存隔离提示条、设备切换非阻断提示，以及主窗口内全屏路由「导入账户」视图。
   * **`AccountDetailScreen.kt`**：单账户三链余额与最近交易历史（部分加载失败提示）、离线编辑本地「账户备注名」（明确提示「仅保存在本机展示，请勿填写 HSM 密钥标签」）、仅从本机缓存移除该账户的确认入口（调用 `remove_account`，不影响 HSM 密钥），以及内嵌收款二维码视图（ZXing Core `3.5.3` 纯矩阵生成，零相机权限，附带「地址来自本机缓存，大额收款前建议独立核验」提示）。
   * **`TransferScreen.kt`**：包含转账表单（地址粘贴与校验、金额输入、实时费用/TRON 能量估算预览）→ 主窗口内全屏路由「签名认证页」（完整核对收款地址/金额/手续费、`CKA_LABEL` 与 `PIN` 使用标准隐私密码输入框 `KeyboardType.Password` + `IME_FLAG_NO_PERSONALIZED_LEARNING` + 禁自动填充 + 提交前按住明文核对开关、剩余 1 次 PIN 红色二次确认弹窗要求勾选确认并重新输入 PIN）→「手动广播与查链页」（将 `PendingSignedTx` `@Parcelize` 包装体存入 `SavedStateHandle` 防止进程被杀或旋转丢失，直接使用 `SignedTxResult.tron_expiration_ms` 展示 10 分钟交易有效期倒计时及「设备会话已关闭，请拔出 Nitrokey 后再确认广播」、在 API 33+ 标记 `EXTRA_IS_SENSITIVE` 的复制原始交易、手动广播与超时查链恢复）。
   * **`SettingsScreen.kt`**：自定义 ETH/BSC/TRON HTTPS RPC 与可选 TronGrid API Key 配置（强制校验 `https://`、验证 EVM `eth_chainId`、提供「恢复默认节点」按钮；存入已从备份排除的普通 `SharedPreferences`）；无状态「测试 HSM 连接」按钮与脱敏结果弹窗（调用 `probe_hsm_diagnostics`）；以及移动端无屏硬件威胁模型说明页。

3. **GrapheneOS & Android 15/16 平台加固**：
   * `MainActivity` 设置 `WindowManager.LayoutParams.FLAG_SECURE` 与 `window.decorView.filterTouchesWhenObscured = true`；所有必须弹出小型确认框的 `AlertDialog`（如剩余 1 次 PIN 二次确认）在对话框窗口上同样开启 `SecureFlagPolicy.SecureOn` 与防遮罩。
   * `MainActivity.onNewIntent` 仅刷新 USB 设备就绪状态提示，不打断进行中的签名或广播流程；`onStop` 在主线程立即清空未提交的 `PIN` 与 `CKA_LABEL` 输入缓冲（保留收款地址与金额，且绝不阻塞主线程）；若单线程 USB 调度器已有在途后台协程，则由该后台协程在其自身的 `finally` 块中清零所持临时 `ByteArray`。
   * 默认仅构建 `arm64-v8a`；在 `rust/.cargo/config.toml` 中**仅针对 `[target.aarch64-linux-android]`** 配置 `-C link-arg=-Wl,-z,max-page-size=16384`（避免破坏 macOS 宿主机 `ld64` 链接）；`android/app/build.gradle.kts` 设置 `packaging.jniLibs.useLegacyPackaging = false`；`AndroidManifest.xml` 设置 `android:extractNativeLibs="false"` 与 `android:allowBackup="false"`（含 `data_extraction_rules.xml` 与 `backup_rules.xml`）。

---

## Risks & Mitigations

| 风险 | 影响 | 缓解措施 |
|---|---|---|
| **3 次输错 PIN 导致 HSM 锁死** | 设备进入 `69 83` 锁定态，必须回桌面用 SO-PIN 与 `sc-hsm-tool` 解锁 | 零自动重试 `INS_VERIFY`；前置 `00 20 00 81` 检查真实剩余次数（`0` 次阻断、`1` 次先 `IccPowerOff`、清零缓冲并经红色弹窗确认后重新输入 PIN）；隐私密码框配合按住明文核对减少误输入。 |
| **无屏硬件盲签与被攻陷手机风险** | 手机被控时攻击者可篡改 UI 展示内容或截获输入期间的 PIN | 移除 WebView、强制 `FLAG_SECURE` 与 `filterTouchesWhenObscured`、签完立即 `IccPowerOff` 并提示拔卡；在设置页、签名确认页与 `docs/ANDROID_BUILD.md` 中明确披露无屏盲签与临时 `RustBuffer`/ART 堆快照边界。 |
| **OpenSC PKCS#15 布局或 CCID 交换模式差异** | 真机无法解析桌面端密钥或 CCID 通信超时失败 | 设立 Phase 0 真机硬件采集门禁（实测 `dwFeatures`/`ATR` 与 `OPENSC_DEBUG=9` 黄金字节向量）；在 `EF.C4xx` 不强制要求 `secp256k1` OID，改为在 `EF.CExx` `7F49` 校验素数 `p` 与曲线点；正确按 `bmCommandStatus` 解码 WTX 帧。 |
| **公共 RPC / TronGrid 429 限流或广播超时状态模糊** | 余额无法刷新，或用户误判交易未上链而重复签名发送 | 取消后台定时轮询；保留 TRON 250 ms 串行限速、BSC 45,000 区块 `eth_getLogs` 回退，支持用户配置自定义 HTTPS RPC 与 TronGrid API Key；`PendingSignedTx` 持久化在 `SavedStateHandle` 中，广播超时后提供直接查链状态按钮，绝不自动重签或自动重试广播。 |
| **单卡与 254 槽位硬件上限** | 多卡同时接入或超出单字节 `CKA_ID`（0–254）无法导入 | 检测到多台设备立即报 `MultipleDevices`；输入层明确校验 `0..=254`；允许 DKEK 备卡凭相同公钥签名并给出序列号差异非阻断提示。 |
| **Android 15/16 16 KB 页对齐与 GrapheneOS MTE 崩溃** | 应用在 Pixel 10 Pro XL 启动加载 `.so` 时直接崩溃或触发内存标记中止 | 锁定 NDK `27.2.12479018`、JNA `5.16.0@aar`、`useLegacyPackaging = false` 与 `max-page-size=16384`，在构建脚本中用 `llvm-readelf -l` 同时验证 `libnitrokey_wallet_core.so` 与 `libjnidispatch.so`；单线程持有 `UsbDeviceConnection` 消除跨线程关闭竞态；在真机开启 MTE 且关闭兼容模式实测。 |

---

## Alternatives Considered

### Alternative A: 使用 Flutter（Dart + Rust + Kotlin 三层栈）构建跨平台移动 UI

* **Pros**: 理论上可提供一套跨 Android / iOS 的声明式 UI 代码，便于未来若 iOS 放开限制时扩展。
* **Cons**: iOS 对非 MFi 认证的 USB CCID 智能卡存在系统级限制，无法兑现双端复用收益；引入 Dart 会形成 Dart + Rust + Kotlin 三语言桥接，抬高源码自编译门槛、调试链路复杂度和 APK 体积。
* **Reason for Rejection**: Rejected (scope & buildability): 单纯 Android 场景下引入 Flutter 无法换取跨端价值，反而抬高开源用户审计和自行编译成本；改用原生 Android（Kotlin / Jetpack Compose）直接对接 Rust 核心。

### Alternative B: 交叉编译并打包 OpenSC（`libopensc` / `opensc-pkcs11.so` + OpenSSL）到 Android APK

* **Pros**: 直接复用桌面端相同的 PKCS#11 与 PKCS#15 驱动代码，无需重新实现 `EF.C4xx` / `EF.CExx` 解析。
* **Cons**: OpenSC 采用 **LGPL-2.1** 协议，与本仓库 **The Unlicense** 公有领域发布存在许可证冲突；打包 OpenSC 与 OpenSSL 的大型 C 代码库会增加 GrapheneOS ARM64 MTE 下的内存安全崩溃风险、16 KB 页对齐排查难度以及 NDK Autotools 脆弱性。
* **Reason for Rejection**: Rejected (technical & licensing): 许可证冲突加上沉重的 C 构建与内存安全维护成本不可接受；改为在纯 Rust 中实现仅面向 SmartCard-HSM + secp256k1 的只读 PKCS#15 与签名子集，并用 macOS OpenSC 黄金字节向量校验一致性。

### Alternative C: Android `WebView` 直接复用桌面 `rust/src/ui/index.html`（含 WebView + 原生 Kotlin PIN 弹窗混合方案）

* **Pros**: 几乎无需在 Kotlin 中重写三链 RPC/浏览器查询与界面交互逻辑。
* **Cons**: 将 Chromium / V8 渲染与 JS 引擎引入高敏感钱包进程，扩大攻击面；桌面布局在手机屏幕及旋转/键盘生命周期下体验差，且 `index.html` 依赖阻塞式 `window.ipc` 语义。
* **Reason for Rejection**: Rejected (security boundary): 为避免引入 WebView 攻击面与桌面布局妥协，采用全原生 Kotlin（Jetpack Compose + OkHttp），并将确定性金额/手续费/校验逻辑保留在 Rust `wallet-core`。

### Alternative D: 在 Android 端支持新建 HSM 密钥（`create_account`）

* **Pros**: 与 macOS 桌面端在功能菜单上保持对称，可在手机上临时生成新账户。
* **Cons**: SmartCard-HSM 建钥需要顺序执行 3 步非原子写卡操作（`00 46` 生成 `CCxx` → `00 D7` 写 `EF.CExx` → `00 D7` 写 `EF.C4xx`），USB 拔出或故障易留下孤儿槽位；必须与 OpenSC 写入字节完全对齐；且 DKEK 备份本就只能通过桌面 `sc-hsm-tool` 初始化。
* **Reason for Rejection**: Rejected (scope & flash safety): 移动端定位收敛为只读导入与硬件签名，不在手机端向 HSM 闪存写入新密钥，统一在桌面端完成密钥生成与 DKEK 备份。

### Alternative E: 发送 `VERIFY PIN` 前免 PIN 预读 `EF.C4xx`/`EF.CExx` 校验 `CKA_LABEL` + `CKA_ID`

* **Pros**: 在用户触屏输错 `CKA_LABEL` 或 `CKA_ID` 时提前拦截，不消耗 3 次硬件 PIN 重试机会。
* **Cons**: 使应用在未验证 PIN 的状态下即可按需读取卡内公钥与 PRKD 元数据，违背应用层“必须先验 PIN 防便捷遍历钱包”的设计约束，且认证报错顺序与桌面端不一致。
* **Reason for Rejection**: Rejected (security invariant): 坚持先验 PIN 再读取卡内对象，改为使用提交前 `CKA_LABEL` 与 PIN 按住明文核对开关、严禁 `INS_VERIFY` 自动重试及剩余 1 次先断电清零并经二次确认重输的机制控制误锁风险。

### Alternative F: 窄接口手写 JNI（独立 `ByteArray` + JSON）替代 UniFFI

* **Pros**: 无代码生成器依赖，Rust 依赖树更精简，手写入口可控 `ByteArray` 与 JSON 的物理隔离。
* **Cons**: 需手工维护 JNI 局部/全局引用释放、`AttachCurrentThread` 与异常转换（在 GrapheneOS MTE 下极易因细节疏漏崩溃），且复杂结构体缺乏编译期类型校验。
* **Reason for Rejection**: Rejected (maintainability & memory safety): 选用 UniFFI 自动生成强类型 Kotlin 绑定以降低跨语言内存与接口维护风险，同时对 `PIN` 和 `CKA_LABEL` 参数显式约束为独立 `Vec<u8>` / `ByteArray` 并在使用后立即清零。

### Alternative G: 内置应用内自定义数字 PIN 小键盘替代系统隐私密码框

* **Pros**: 纯数字 PIN 按键无需经过第三方输入法进程或输入框文本快照。
* **Cons**: SmartCard-HSM 支持字母数字混合 User PIN；同屏输入的 `CKA_LABEL` 依然通过系统键盘与 ART 堆字符串，且 PIN 经 UniFFI 跨边界时仍短暂经过 JNA / `RustBuffer` 临时分配；在 GrapheneOS（无遥测 AOSP 键盘）上额外维护自定义 0–9 键盘与双模式切换逻辑无法闭合实质性安全边界。
* **Reason for Rejection**: Rejected (YAGNI & input compatibility): 统一使用标准 Compose 隐私密码输入控件（配置 `IME_FLAG_NO_PERSONALIZED_LEARNING`、禁自动填充、提交前按住明文核对，并在提交后 `.fill(0)` 覆写缓冲），天然兼容混合字符 PIN 并减少界面状态复杂度。

### Alternative H: 将 HTTP / RPC 客户端放入 Rust 核心库，或在 Android 侧另建 Room/SQLite 缓存

* **Pros**: HTTP 放进 Rust 可消除双端 RPC 逻辑重复；Room 符合传统 Android 本地持久化习惯。
* **Cons**: 将 HTTP/TLS 放入 Rust 会破坏 `docs/ARCHITECTURE.md` 确立的“Rust 核心零网络依赖”边界，引入交叉编译 OpenSSL/rustls 与异步运行时体积；另建 Room/SQLite 会与桌面 `WalletStore` 格式及去重/不变量分叉。
* **Reason for Rejection**: Rejected (security boundary & duplication): 保持 Rust 核心严格离线，仅下沉确定性金融计算；直接复用 Rust `WalletStore` 读写 `context.filesDir/wallet_cache.json`。

### Alternative I: 有状态 Rust 凭据/诊断对象与高频多阶段交互备选

* **Pros**: 为敏感凭据提供 Rust 侧跨调用句柄（`PinVault`）、利用 `EncryptedSharedPreferences` 加密节点配置、通过异步 `UsbRequest` 池提升吞吐、针对剩余 1 次 PIN 或设备切换前置双次 USB/状态机交互，或提供独立的本地诊断环形缓冲页。
* **Cons**:
  1. `PinVault` 导致每次按键跨 JNI 边界且无法消除 ART 与 `RustBuffer` 分配；
  2. `EncryptedSharedPreferences` 已被官方废弃且本应用仅在 `SharedPreferences` 中存非私钥 URL/Key；
  3. 异步 `UsbRequest` 池吞吐收益有限，却增加异步缓冲生命周期管理复杂度与多线程 MTE 竞态风险；
  4. Phase 0 实测前预写双 CCID 链路层属于未确认假设代码；
  5. 为剩余 1 次 PIN 增加双次 USB 会话前置探测或为跨卡导入建立两阶段提交状态机与双优先级 TRON 队列会引入多余状态转换；
  6. 有状态诊断环形缓冲与独立页面会增加跨调用状态维护与日志脱敏泄漏面，而阶段错误码 + 无状态 `probe_hsm_diagnostics()` 已足以定位故障。
* **Reason for Rejection**: Rejected (scope & complexity): 上述机制均增加状态机与生命周期维护成本却无对等安全或可用性收益；保留单步直写、`Drop` 绕过业务取消的短超时断电、Compose 路由取消刷新协程与无状态连接测试弹窗。

---

## Non-Functional Requirements

* **Security & Privacy**:
  * **私钥与凭据零持久化**：私钥永不离开 Nitrokey HSM 2；`PIN` 与 `CKA_LABEL` 绝不写入 `wallet_cache.json`、`SharedPreferences`、`logcat` 或磁盘文件。
  * **防暴力锁卡**：`INS_VERIFY` 严禁自动重试（每次用户提交最多 1 次 APDU）；每次操作前先查询真实重试次数（`0` 次阻断、`1` 次先断电清零并经二次确认后重新输入 PIN）；操作结束后 `finally` 强制发送 `IccPowerOff (0x63)`。
  * **移动端系统防护**：主 `Activity` 强制 `FLAG_SECURE` 与 `decorView.filterTouchesWhenObscured = true`；导入与签名认证作为主窗口内全屏路由页渲染（小型确认弹窗显式开启 `SecureFlagPolicy.SecureOn` 与防遮罩）；`android:allowBackup="false"` 与 `dataExtractionRules` 排除缓存；全应用强制 HTTPS（`cleartextTrafficPermitted="false"`）且 `OkHttpClient` 禁用重定向。
  * **可核查的安全边界披露**：在「设置 → 安全与威胁模型」页、收款与签名确认页以及 `docs/ANDROID_BUILD.md` 中明确披露：Nitrokey HSM 2 无独立屏幕和物理按键，被攻陷的手机仍可诱骗盲签或截获输入期 PIN，且 UniFFI `RustBuffer` 与系统键盘输入在 GC/释放前可能存在短暂内存残留。
* **Performance & Latency**:
  * 所有 USB CCID I/O、SmartCard-HSM APDU 与 Rust 密码学运算运行在单线程后台调度器，绝不阻塞 Android 主线程。
  * ECDSA 签名与 PKCS#15 枚举须支持 WTX 时间扩展轮询（上限 20 帧 WTX / 10 秒总预算），UI 提供明确进度阶段反馈；取消后台定时轮询，仅在用户主动下拉或进入页面时查询 RPC。
* **Rollout, Compatibility & Buildability**:
  * **双端存储与密钥互通**：Android 与 macOS 共享 `WalletStore` JSON 模型（原样保留 `tags`/`chain_tags`、兼容 `slot_id` 别名、不覆盖自定义 `account_name`），`device_id` 与 OpenSC `CK_TOKEN_INFO.serialNumber` 字节一致。
  * **Pixel 10 Pro XL / GrapheneOS 兼容**：默认构建 `arm64-v8a`，强制 `-Wl,-z,max-page-size=16384`、`useLegacyPackaging = false`、`extractNativeLibs="false"` 与 JNA `5.16.0@aar` 满足 16 KB 页对齐，须通过真机开启 MTE 且关闭兼容模式的运行验证。
  * **源码自编译可复现性**：锁定全部工具链与依赖版本，提供统一脚本 `android/scripts/build-android.sh` 与离线 Mock 构建/测试验证路径。

---

## Additional Resources

* [README.zh-CN.md](../../README.zh-CN.md)（项目定位、资产范围与风险披露）
* [docs/ARCHITECTURE.md](../ARCHITECTURE.md)（桌面端架构、安全模型、IPC 与交易构造规范）
* [docs/designs/android-apk.md](./android-apk.md)（头脑风暴 RFC 简报）
* [rust/src/ui/index.html](../../rust/src/ui/index.html)（三链公共 RPC/浏览器 API 参数、TRON 限流与 BSC 日志回退参照）
* [android/app/src/main/kotlin/com/nitrokey/wallet/UsbCcidPlugin.kt](../../android/app/src/main/kotlin/com/nitrokey/wallet/UsbCcidPlugin.kt)（待替换的现有 USB CCID 原型）

---

## Future Improvements

* **桌面端与 Android 共用纯 Rust `SmartCard-HSM` PC/SC 回退通道**：待 Android 上纯 Rust `schsm` 与 CCID 协议经真机稳定验证后，可在 `wallet-desktop` 按需新增基于 `SchsmReadSignBackend<PcscTransport>` 的可选 PC/SC 后端（替代历史上已移除的占位实现）。
* **按需评估第二阶段写卡能力**：若未来确有移动端初始化或建钥需求，可在已完成黄金向量校验的基础上单独设计带事务回滚的 `create_account` 扩展，仍建议优先在桌面完成 DKEK 配置。
* **可复现构建校验**：后续可引入确定性容器构建（Docker/Nix）与 APK 校验和发布清单，方便开源用户核对自编译产物。

---

## Detailed Implementation Plan

### 锁定工具链与核心依赖版本

| 组件 | 锁定版本 | 说明 |
|---|---|---|
| Rust | `1.99.0` | 通过 `rust/rust-toolchain.toml` 锁定，附带 `aarch64-linux-android` target |
| `cargo-ndk` | `3.5.4` | 交叉编译 `arm64-v8a` `.so` |
| Android NDK | `27.2.12479018`（r27c） | 原生支持 Android 15/16 16 KB ELF 页对齐 |
| JDK | `17`（Temurin 17） | Gradle 与 Kotlin 编译运行环境 |
| Gradle / AGP | `8.11.1` / `8.7.3` | 启用 `useLegacyPackaging = false` |
| Kotlin | `2.1.0` | 原生 Android 语言、Compose 编译器、`kotlin-parcelize` 与 `kotlin-serialization` 插件 |
| Compose BOM / Navigation | `2025.01.00` / `2.8.5` | Jetpack Compose Material 3 与全屏路由导航 |
| OkHttp | `4.12.0` | HTTPS 客户端与 `MockWebServer` 单测 |
| `kotlinx-serialization-json` | `1.7.3` | 纯 Kotlin JSON 序列化（支持 JVM 离线单测，不依赖 Android `org.json` stub） |
| ZXing Core | `3.5.3` | 纯矩阵二维码生成（无相机模块） |
| UniFFI | `0.28.3` | `proc-macro` 模式 + `uniffi-bindgen`（`cli` feature） |
| JNA | `net.java.dev.jna:jna:5.16.0@aar` | `>= 5.15.0` 确保 `libjnidispatch.so` 16 KB 对齐 |

### 分阶段执行计划

* **Phase 0（真机硬件采集门禁，零业务代码提交）**：
  * 在 macOS 连接真实 Nitrokey HSM 2，通过 `LIBCCID_ifdLogLevel=0x000F` / `OPENSC_DEBUG=9` 或小型 `libusb` 抓取脚本采集 USB CCID 类描述符 `0x21`（记录真实 `dwFeatures`、`dwMaxCCIDMessageLength`、`wMaxPacketSize`）与上电 `ATR`，同时实测 64 字节整倍数 APDU 响应是否附带 0 字节 ZLP 包，并采集 `OPENSC_DEBUG=9` 脱敏后的 `EF.2F02`、`EF.C4xx`（含 `CKA_ID = 0`、`CKA_ID = 20`、`key_ref != CKA_ID`、UTF-8 中文标签、非 secp256k1 对象）与 `EF.CExx` 黄金字节向量。
  * 检查点：确认单一 CCID 交换模式，并将 `ccid_descriptor.txt` 与脱敏黄金向量夹具暂存于 `rust/crates/wallet-core/tests/fixtures/opensc/`（待 Phase 1 建立 Workspace 后直接纳入 `wallet-core` 测试路径；本阶段不提交任何业务源码）。
* **Phase 1（Cargo Workspace 重构与 macOS 桌面兼容）**：
  * 完成 `rust/Cargo.toml` Workspace 化（**本阶段 `members` 仅包含 `["crates/wallet-core", "crates/wallet-desktop"]`**），建立 `wallet-core` 与 `wallet-desktop`；删除实验性的 `rust/src/session.rs`、`rust/src/transport/pcsc.rs`、`rust/src/transport/android.rs`、`macos-pcsc` 及 6 个旧版 `chains` 占位符号；`wallet-core` 暂保留 `SlotPublicKey`、`TronAccountResource`、`TronEstimateResult`、`estimate_tron_trc20_fee` 与 `SafePin::new`，`lib.rs` 仅导出 `types, crypto, chains, storage, transport, schsm`；迁入共享辅助函数与 `process_hsm_signature` 64 字节统一支持；`wallet-desktop` 临时保留 `hex`/`sha2` 依赖，移除 `HardwareBackend::Pcsc`、7 个未调用 `Pkcs11Hsm` 方法与 `hardware_sign` 冗余 `pin` 参数，并同步清理 `wallet_integration_tests.rs` 与 `demo.rs` 中对 `SignSessionManager` 和 6 个旧占位符号的引用（改用 `EthLegacyTx`/`TronTx` 与 `process_hsm_signature`），更新 `rust/scripts/bundle-macos.sh`。
  * 检查点：`cd rust && cargo test`、`cd rust && cargo clippy --workspace --all-targets -- -D warnings`、`cd rust && cargo run -p wallet-core --example demo` 与 `cd rust && ./scripts/bundle-macos.sh --no-install` 全部通过。
* **Phase 2（纯 Rust CCID、SmartCard-HSM PKCS#15、`WalletStore` 与 `WalletService`）**：
  * 实现按 Phase 0 锁定的单一模式 `transport/ccid.rs`（500 ms 分片与 Rust 侧取消检查、WTX `bmCommandStatus`、精确 `10 + dwLength` 停止、`61 XX`/`6C XX`、`Drop` 直接发送短超时 `IccPowerOff`），重写 `schsm/{constants,client}.rs` 并新增 `schsm/pkcs15.rs`，升级 `MockTransport`，完善 `WalletStore`（POSIX `fsync`、非致命损坏隔离、`account_name` 保留语义）、切换 `SafePin::from_bytes`/`estimate_tron_fee` 并删除 `SlotPublicKey`/`TronAccountResource`/`TronEstimateResult`，实现 `backend.rs`/`service.rs` 与共享 `WalletView`/`AccountView` 并在 `lib.rs` 导出 `backend, service`，将 `wallet-desktop/src/main.rs` 切换至 `WalletService`（移除临时 `hex`/`sha2` 依赖并保持空缓存返回 `Option<WalletView>` JSON `null`），**同步重写 `demo.rs`** 与扩充 `wallet_integration_tests.rs`（含 Phase 0 OpenSC 黄金向量单测）。
  * 检查点：`cd rust && cargo test -p wallet-core`、`cd rust && cargo run -p wallet-core --example demo` 与 `cd rust && cargo clippy --workspace --all-targets -- -D warnings` 全部通过。
* **Phase 3（UniFFI 桥接层与 16 KB `.so` 交叉编译）**：
  * 将 `crates/wallet-android-ffi` 加入 `rust/Cargo.toml` `members`，实现 `wallet-android-ffi`（`libnitrokey_wallet_core.so` + `uniffi-bindgen`）与目标限定 `rust/.cargo/config.toml`，编写 `android/scripts/build-android.sh`（支持 `so-only` / `debug` / `release`）。
  * 检查点：`cd rust && cargo test -p wallet-android-ffi` 与 `cd android && ./scripts/build-android.sh so-only` 成功产出 `.so` 至 `android/app/src/main/jniLibs/arm64-v8a/` 与 Kotlin 绑定，且 `$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/*/bin/llvm-readelf -l` 确认 `libnitrokey_wallet_core.so` 所有 `PT_LOAD` 段对齐为 `0x4000`。
* **Phase 4（原生 Android 工程、4 个核心屏与离线 JVM 单测）**：
  * 搭建 Gradle 工程、`UsbCcidBridge.kt`、`ChainRpcClient.kt`、`WalletRepository.kt`、`NetworkConfigStore.kt`、4 个 Compose 核心屏 + `SecureInputs.kt`，删除旧 `UsbCcidPlugin.kt`，补齐 JVM 单测。
  * 检查点：在 `android/` 目录下执行 `./scripts/build-android.sh debug`、`./scripts/build-android.sh release`（验证 R8 混淆后的 `app-release-unsigned.apk`）、`./gradlew testDebugUnitTest`、`./gradlew lintDebug`、`aapt2 dump badging` / `apkanalyzer manifest print` 清单校验及解压 APK 后对 `libnitrokey_wallet_core.so` 与 `libjnidispatch.so` 的 `llvm-readelf -l` 16 KB 页对齐校验，全部通过。
* **Phase 5（Pixel 10 Pro XL GrapheneOS 真机验证与开源文档）**：
  * 在开启 MTE 且关闭兼容模式的真机完成跨端互通、三链查询与签名广播、异常保护与日志/存储泄露审计；新增 `docs/ANDROID_BUILD.md`，并更新 `docs/ARCHITECTURE.md`、`README.md`、`README.zh-CN.md`。

---

### Target Files to Create / Modify / Move / Delete

#### A. Rust Cargo Workspace 与纯离线核心 (`rust/`)

1. **`rust/Cargo.toml` `(Modify)` & `rust/rust-toolchain.toml` `(Create)` & `rust/.cargo/config.toml` `(Create)`**
   * `rust/Cargo.toml`：重构为 Cargo Workspace，声明 `[workspace.package] version`、`members` 在 Phase 1 先包含 `["crates/wallet-core", "crates/wallet-desktop"]`（Phase 3 创建 FFI crate 时再追加 `"crates/wallet-android-ffi"`），设置 `default-members = ["crates/wallet-core", "crates/wallet-desktop"]`，确保 macOS 默认执行 `cargo build` / `cargo test` 仅构建核心库与桌面端、不触发 `cdylib` / `uniffi-bindgen` 构建（运行 FFI 单测时显式指定 `-p wallet-android-ffi`）。
   * `rust/rust-toolchain.toml`：锁定 `channel = "1.99.0"` 与 `targets = ["aarch64-linux-android"]`。
   * `rust/.cargo/config.toml`：**仅**在 `[target.aarch64-linux-android]` 下配置 `rustflags = ["-C", "link-arg=-Wl,-z,max-page-size=16384"]`，不影响 macOS 宿主机 `ld64` 编译 `wallet-desktop` 与 `uniffi-bindgen`。

2. **`rust/crates/wallet-core/Cargo.toml` `(Create)` & `rust/crates/wallet-core/src/lib.rs` `(Move & Modify from rust/src/lib.rs)`**
   * 默认 `rlib` crate；仅依赖纯 Rust 加密与序列化库（`k256`, `sha2`, `sha3`, `bs58`, `zeroize`, `serde`, `serde_json`, `thiserror`, `anyhow`, `hex`），**零** `wry`/`tao`/`cryptoki`/`objc2`/`pcsc`/`secrecy`/HTTP 依赖。
   * Phase 1 仅导出 `types, crypto, chains, storage, transport, schsm`；Phase 2 新增导出 `backend, service`；并在 `lib.rs` 重导出共享常量/辅助函数：`MAX_KEY_ID`、`fmt_key_id`、`parse_key_id`（位于 `types.rs`）、`OID_SECP256K1`（位于 `crypto/secp256k1.rs`）、`parse_u64_hex_or_dec`、`parse_u128_hex_or_dec`（统一兼容 `"0x"` 与 `"0X"` 前缀）、`now_ms`（位于 `chains/mod.rs`）。

3. **`rust/crates/wallet-core/src/types.rs` `(Move & Modify from rust/src/types.rs)`**
   * Phase 1 暂保留 `SafePin::new`、`SlotPublicKey`、`TronAccountResource`、`TronEstimateResult` 以兼容未改写的 `schsm/client.rs` 与 `demo.rs`；Phase 2 将 `SafePin` 内部字段由 `pub pin: String` 改为私有 `bytes: Vec<u8>`（`Zeroize` + `ZeroizeOnDrop`，不参与 `wallet_cache.json` 序列化，构造时拒绝空字节及 `> 64` 字节输入），新增 `SafePin::from_bytes(Vec<u8>) -> Result<Self, WalletError>` 与 `ZeroizingLabel`（执行 UTF-8 首尾空白裁剪及非空校验），**并删除旧版废弃结构体 `DeviceInfo`、`SlotPublicKey`、`TronAccountResource`、`TronEstimateResult`**。
   * 保持 `AccountSlot`（含 `#[serde(alias = "slot_id")]`、`tags`、`chain_tags`）、`DeviceWalletCache`、`EcdsaSignatureResult` 序列化兼容；新增 `AccountView`、`WalletView`（含 `from_cache(&DeviceWalletCache)` 转换）、`CcidDescriptorInfo`、`HsmDiagnostics`、`TronFeeInput`、`TronFeeEstimate`、`SignTxRequest`、`SignedTxResult`、`WalletError`、`UsbIoError`。

4. **`rust/crates/wallet-core/src/chains/{mod.rs,eth.rs,tron.rs}` `(Move & Modify from rust/src/chains/{mod.rs,eth.rs,tron.rs})`**
   * Phase 1 **无条件删除**全部 6 个旧版占位符号：`EthUnsignedTx`、`EthSignedTx`、`build_eth_signing_hash`、`finalize_eth_transaction`、`build_tron_trc20_signing_hash`、`finalize_tron_transaction`（禁止使用 `#[cfg(test)]` 门控）。
   * 保留 `parse_amount`, `eth_legacy_signing_hash`, `eth_legacy_finalize`, `erc20_transfer_data`, `parse_eth_address`, `tron_build_raw_data`, `tron_finalize_tx`, `parse_tron_address`，并补充 `tron_address_to_hex` / `tron_hex_to_address` 及 `ChainKind`/`AssetKind` 映射精度常量（`ETH=18`, `ETH_USDT=6`, `BNB=18`, `BSC_USDT=18`, `TRX=6`, `TRON_USDT=6`）。
   * Phase 1 暂保留 `estimate_tron_trc20_fee` 供 `demo.rs` 编译通过；Phase 2 将其替换为纯 `u64` SUN 整数函数 `estimate_tron_fee(TronFeeInput) -> TronFeeEstimate`（仅返回数值与状态标志，不拼接 UI 文案），定义常量 `TRON_FEE_LIMIT_SUN = 50_000_000` 并严格按以下公式计算：`estimated_bandwidth = if is_usdt { 350 } else { 280 }`；`bandwidth_burn_sun = if free_net_remaining >= estimated_bandwidth || staked_net_remaining >= estimated_bandwidth { 0 } else { estimated_bandwidth.saturating_mul(net_fee_sun) }`；`energy_burn_sun = if is_usdt { sim_energy_used.saturating_sub(account_energy_remaining).saturating_mul(energy_fee_sun) } else { 0 }`；`activation_fee_sun = if !is_usdt && !to_activated { 1_000_000 } else { 0 }`；`total_fee_sun = bandwidth_burn_sun.saturating_add(energy_burn_sun).saturating_add(activation_fee_sun)`；`exceeds_fee_limit_block = is_usdt && energy_burn_sun > TRON_FEE_LIMIT_SUN * 9 / 10`；`insufficient_trx_for_fee = if is_usdt { total_fee_sun > trx_balance_sun } else { transfer_amount_sun.saturating_add(total_fee_sun) > trx_balance_sun }`。
   * 正式迁入原在 `main.rs` 中的 `validate_tron_ref_block(block_number, block_id, block_timestamp)`（校验 32 字节 `block_id` 长度、`block_id[..8] == block_number` 与时间窗口 `block_timestamp + 300_000 >= now && block_timestamp <= now + 60_000`），并内置 TRC-20 固定 `TRON_FEE_LIMIT_SUN = 50_000_000`（原为 `main.rs` 硬编码值）与 EVM 手续费上限校验（`gas_limit <= 10_000_000`、`gas_price <= 500 Gwei`）。

5. **`rust/crates/wallet-core/src/crypto/{mod.rs,address.rs,secp256k1.rs}` `(Move & Modify from rust/src/crypto/{mod.rs,address.rs,secp256k1.rs})`**
   * 扩展 `crypto::secp256k1::process_hsm_signature` 同时支持 64 字节裸 `r || s`（`Signature::from_slice`）与 ASN.1 DER（`Signature::from_der`），供 `wallet-core` 与 `wallet-desktop` 共用。

6. **`rust/crates/wallet-core/src/storage.rs` `(Move & Modify from rust/src/storage.rs)`**
   * 实现 POSIX 持久顺序 `OpenOptions(0600) -> write_all -> file.sync_all() -> rename -> parent_dir.sync_all()`；实现非致命 `load_or_quarantine(path)`；将 `device_id` 字节切片修复为 `.chars()` 安全取末尾 6 个字符；修正 `upsert_account` 的 `Option<&str>` 备注保留语义（含同设备同 `key_id` 公钥变更返回 `PublicKeyMismatch` 保护）与默认命名，保留并暴露 `remove_account(&mut self, key_id: u8)`（供 `WalletCoreSession::remove_account` 更新并 `save` 落盘）与带非空校验的 `set_account_name`；补充零凭据落盘序列化单测。

7. **`rust/crates/wallet-core/src/transport/{mod.rs,ccid.rs,mock.rs}` `(Move/Create/Modify; 原 rust/src/transport/{mod.rs,mock.rs})`**
   * `transport/mod.rs`：定义 `RawUsbBulkPipe`（含 `descriptors()`, `bulk_out()`, `bulk_in()`, `is_cancelled()`, `close()`），并扩展现有 `Transport` trait（内置强制脱敏日志钩子）。
   * `transport/ccid.rs` `(Create)`：实现 `CcidTransport<P: RawUsbBulkPipe>`，按 Phase 0 硬件采集结果实现单一交换模式；正常交换使用 `500 ms` 分片调用 `pipe.bulk_in` 并在 Rust 侧检查 `pipe.is_cancelled()`；强制 `IccPowerOn (bPowerSelect = 0x00)` / `Drop` 直接调用 `bulk_out(..., 500)` 与 `bulk_in(..., 500)`（不检查 `pipe.is_cancelled()`，仅收到 `Disconnected` 跳过）发送短超时 `IccPowerOff (0x63)`；先解码 `bmCommandStatus = bStatus & 0xC0` 处理 WTX（上限 20 帧 / 10 秒），校验 `dwLength <= dwMaxCCIDMessageLength` 并在 `10 + dwLength` 字节处停止 Bulk-IN 循环（按 Phase 0 结果在首包按需跳过 0 字节 ZLP），处理 ISO 7816 `61 XX`（含 `61 00`）与 `6C XX`（仅只读 APDU 重发正确 `Le`，严禁对 `INS_VERIFY` 重试）。
   * `transport/mock.rs`：升级为 SmartCard-HSM 只读与签名 APDU 状态机 Mock（支持 `EF.2F02`、`80 58` 分页、`00 B1` 含 `62 82` EOF 与 `6B 00`、`61 XX`/`6C XX`、`EF.C4xx`/`EF.CExx`、`key_ref != CKA_ID`、混存 PKI 对象、WTX 扩展、3 次 PIN 计数/`69 83`/`69 84`/`6A 82`/上电即 `90 00` 异常及中途断连）。

8. **`rust/crates/wallet-core/src/schsm/{mod.rs,constants.rs,client.rs,pkcs15.rs}` `(Move/Rewrite/Create; 原 rust/src/schsm/{mod.rs,constants.rs,client.rs})`**
   * Phase 2 重写 `constants.rs` 与 `client.rs`（删除全部占位指令），新增 `pkcs15.rs`：实现 `(CC, C4, CE)` 三元组校验、`EF.C4xx` 仅按 `0xA0` + 1 字节 `CKA_ID` 过滤并跳过非钱包对象、`EF.CExx` `7F49` Tag `81` 素数 `p` 与 `k256` 公钥验证、`00 B1` 分块读取与 `EF.2F02` 首个 CVC 序列号提取。

9. **`rust/crates/wallet-core/src/backend.rs` `(Create in Phase 2)` & `rust/crates/wallet-core/src/service.rs` `(Create in Phase 2)`**
   * `backend.rs`：定义 `HsmBackend` trait：`fn device_id(&self) -> Result<String, WalletError>`、`fn get_public_key_by_label_id(&mut self, label: &ZeroizingLabel, key_id: u8) -> Result<Vec<u8>, WalletError>`、`fn sign_by_label_id(&mut self, label: &ZeroizingLabel, key_id: u8, hash: &[u8; 32], expected_pubkey: &[u8]) -> Result<EcdsaSignatureResult, WalletError>`；实现构造即鉴权的 `SchsmReadSignBackend::open(transport, pin, allow_final_try)`（私有已验证守卫保证不重发 `VERIFY`，剩余 1 次且 `!allow_final_try` 时立即 `IccPowerOff` 并返回 `FinalTryConfirmationRequired`），并在 `backend.rs` 提供免 PIN 只读连接探测函数 `probe_hsm_diagnostics(transport)`（`6A 82` 返回 `applet_selected: false`、`69 83` 返回 `Some(0)`、`69 84`/`6A 88` 返回 `None`、上电即 `90 00` 返回 `Err(ProtocolError)`）。
   * `service.rs`：围绕「锁外执行 USB I/O、离线校验先行」设计 `WalletService`：
     * `read_import_account(backend: &mut impl HsmBackend, key_id: u8, label: &ZeroizingLabel) -> Result<(String, Vec<u8>), WalletError>` + 短锁落盘 `save_imported_account(store: &mut WalletStore, cache_path: &Path, device_id: &str, key_id: u8, pubkey: &[u8], nickname: Option<&str>) -> Result<WalletView, WalletError>`；
     * `sign_tx<B: HsmBackend>(slot: &AccountSlot, expected_device_id: &str, params: &SignTxRequest, label: &ZeroizingLabel, open_backend: impl FnOnce() -> Result<B, WalletError>) -> Result<SignedTxResult, WalletError>`（内部先完成离线参数校验与摘要构造，通过后才调用 `open_backend()` 触发 `open()` 鉴权与片上签名，写入 TRON `tron_expiration_ms` 并在模块边界将 `storage`/`chains` 内部 `anyhow::Error` 映射为 `StorageError`/`InvalidInput`）。

10. **`rust/crates/wallet-core/tests/wallet_integration_tests.rs` `(Move & Rewrite from rust/tests/wallet_integration_tests.rs)`、`rust/crates/wallet-core/examples/demo.rs` `(Move & Rewrite from rust/examples/demo.rs)`、`rust/crates/wallet-core/tests/fixtures/opensc/{ccid_descriptor.txt,ef_2f02.hex,ef_c4_id0.hex,ef_ce_id0.hex,ef_c4_id20_utf8.hex,ef_ce_id20_utf8.hex,ef_c4_non_secp256k1.hex}` `(Create in Phase 0)`**
    * Phase 1 先清理 `wallet_integration_tests.rs` 与 `demo.rs` 中对 `SignSessionManager` 和 6 个旧 `chains` 占位符号的引用；Phase 2 **同步将 `demo.rs` 迁移至**升级后的 `MockTransport`、`SchsmReadSignBackend`、`WalletService` 与 `estimate_tron_fee`，并扩充 `wallet_integration_tests.rs` 覆盖 OpenSC 脱敏黄金向量用例。

11. **`rust/crates/wallet-desktop/{Cargo.toml,src/main.rs,src/pkcs11/mod.rs,src/ui/index.html}` `(Create / Move & Modify from rust/src/{main.rs,pkcs11/mod.rs,ui/index.html})`**
    * `Cargo.toml` 使用 `version.workspace = true`，声明 `[[bin]] name = "nitrokey-wallet"`，直接依赖 `wallet-core`、`wry`、`tao`、`cryptoki`、`secrecy`、`anyhow`、`serde`、`serde_json`、`zeroize`、`k256`（Phase 1 临时保留 `hex` 与 `sha2` 供未切换的 `main.rs` 编译，Phase 2 切至 `WalletService` 后移除），以及 `[target.'cfg(target_os = "macos")'.dependencies]` 下的 `objc2`、`objc2-foundation`、`objc2-app-kit`（移除 `pcsc` 与 `macos-pcsc`）。
    * `main.rs`：Phase 1 移除 `HardwareBackend::Pcsc` 分支与 `hardware_sign` 冗余的 `pin: &SecretString` 参数（保留原有 `import_account`/`sign_tx`/`WalletView`）；Phase 2 精简为桌面窗口/菜单栏/IPC 层，调用 `wallet-core::WalletService`（`nickname = None`），在 `load_cache`/`remove_account`/`set_account_tags`/`set_chain_tags` 继续返回 `Option<WalletView>`（通过 `store.latest_device().map(WalletView::from_cache)` 确保空缓存时向 `ui/index.html` 发送 JSON `null`），保留 `"sync_wallet"`、`"set_account_tags"`、`"set_chain_tags"` 与 `"create_account"`（直调 `Pkcs11Hsm::generate_key_pair_with_id` + `store.upsert_account(..., None)`），并移除已迁至 `wallet-core` 的辅助函数及 `use secrecy::ExposeSecret` 的 `macos-pcsc` 条件门控。
    * `pkcs11/mod.rs`：Phase 1 迁入纯二进制 crate 时移除未调用的 7 个 `Pkcs11Hsm` 方法（`set_key_label`、`is_connected`、`get_public_key`、`generate_key_pair`、`sign`、`has_key`、`key_label`）以及重复的 64 字节签名循环和已迁入 `wallet-core` 的 4 个常量/函数，避免 `-D warnings` 报错；Phase 2 实现 `Pkcs11Backend: HsmBackend`（`SafePin` / `ZeroizingLabel` 适配并映射为 `WalletError`）。

12. **`rust/scripts/bundle-macos.sh` `(Modify)`**
    * 保留在原路径，`wallet-desktop/Cargo.toml` 使用 `version.workspace = true`，更新脚本从 `rust/Cargo.toml` `[workspace.package]` 段精确提取 `version`，构建命令改为 `cargo build --release -p wallet-desktop`，产物路径保持 `target/release/nitrokey-wallet`。

13. **显式删除的旧 Rust 源文件 `(Delete)`**
    * `rust/src/session.rs` `(Delete)`
    * `rust/src/transport/pcsc.rs` `(Delete)`
    * `rust/src/transport/android.rs` `(Delete)`
    * （上述已迁移至 `rust/crates/wallet-core/` 与 `rust/crates/wallet-desktop/` 的原 `rust/src/*`、`rust/tests/wallet_integration_tests.rs`、`rust/examples/demo.rs` 均在移动后从旧路径清除。）

---

#### B. Rust-Android UniFFI 桥接层 (`rust/crates/wallet-android-ffi/`)

14. **`rust/crates/wallet-android-ffi/{Cargo.toml,src/lib.rs,src/bin/uniffi-bindgen.rs}` `(Create)`**
    * `Cargo.toml`：声明 `[lib] name = "nitrokey_wallet_core"`、`crate-type = ["cdylib"]`（单元测试写在 `src/lib.rs` 内联 `mod tests` 中）、`[[bin]] name = "uniffi-bindgen"`，依赖 `wallet-core` 与 `uniffi = { version = "0.28.3", features = ["cli"] }`（`proc-macro` 模式）。
    * `src/lib.rs`：通过 `#[uniffi::export(with_foreign)]` 标注 `UsbBulkTransport` 回调 trait，导出 Technical Plan §2 定义的全部顶层无状态函数、`WalletCoreSession`（内部使用 `Mutex<WalletStore>`）与数据类型/错误枚举；不包含有状态内存诊断环形缓冲；补齐错误映射与脱敏单元测试。

---

#### C. 原生 Android 工程 (`android/`)

15. **Gradle 工程与配置 `(Create)`**
    * `android/settings.gradle.kts`
    * `android/build.gradle.kts`
    * `android/gradle.properties`
    * `android/gradle/libs.versions.toml`（锁定 AGP `8.7.3`、Kotlin `2.1.0`、`kotlin-parcelize` / `kotlin-serialization` 插件、Compose BOM `2025.01.00`、Navigation `2.8.5`、OkHttp `4.12.0`、`kotlinx-serialization-json` `1.7.3`、ZXing Core `3.5.3`、JNA `5.16.0@aar`）
    * `android/gradlew`、`android/gradlew.bat`、`android/gradle/wrapper/gradle-wrapper.jar`、`android/gradle/wrapper/gradle-wrapper.properties`（Gradle `8.11.1`）
    * `android/app/build.gradle.kts`（设置 `namespace = "com.nitrokey.wallet"`、`applicationId = "com.nitrokey.wallet"`、`compileSdk = 35`、`targetSdk = 35`、`minSdk = 29`、`abiFilters += "arm64-v8a"`、启用 `kotlin-parcelize` 与 `kotlin-serialization`、`release` buildType 开启 `isMinifyEnabled = true`、`packaging.jniLibs.useLegacyPackaging = false`、`sourceSets["main"].java.srcDir("build/generated/uniffi/kotlin")`、JNA `5.16.0@aar` 与 `kotlinx-serialization-json` `1.7.3`）
    * `android/app/proguard-rules.pro`（保留 JNA 与 UniFFI 生成类及 native 回调：`-keep class uniffi.nitrokey_wallet_core.** { *; }`、`-keep class com.sun.jna.** { *; }`、`-keep class * implements com.sun.jna.Structure$ByValue { *; }`、`-keep class * extends com.sun.jna.Structure { *; }`）

16. **清单与资源文件 `(Create)`**
    * `android/app/src/main/AndroidManifest.xml`（`usb.host required="false"`、`INTERNET`、**无 `CAMERA` 权限**、`allowBackup="false"`、`extractNativeLibs="false"`、`networkSecurityConfig`、`launchMode="singleTop"`，并在 `MainActivity` 下声明 `android.hardware.usb.action.USB_DEVICE_ATTACHED` `<intent-filter>` 与指向 `@xml/usb_device_filter` 的 `<meta-data>`）
    * `android/app/src/main/res/xml/usb_device_filter.xml`（严格匹配 VID `8352` / `0x20A0`、PID `16944` / `0x4230`）
    * `android/app/src/main/res/xml/network_security_config.xml`（`cleartextTrafficPermitted="false"`）
    * `android/app/src/main/res/xml/data_extraction_rules.xml` & `android/app/src/main/res/xml/backup_rules.xml`（采用 Android 原生整域排除 `<exclude domain="file" path="."/>` 与 `<exclude domain="sharedpref" path="."/>`，不使用通配符）
    * `android/app/src/main/res/values/strings.xml` & `android/app/src/main/res/values/themes.xml`

17. **USB 管道层**
    * `android/app/src/main/kotlin/com/nitrokey/wallet/usb/UsbCcidBridge.kt` `(Create)`：每次硬件调用创建独立实例；严格 VID/PID `0x20A0:0x4230` + 接口类 `0x0B` 过滤、多设备报 `MultipleDevices`、Android 14–16 `ContextCompat.registerReceiver(..., ContextCompat.RECEIVER_NOT_EXPORTED)` + 显式包名 `PendingIntent`（带 30 秒超时与拔卡/取消联动）、`rawDescriptors` 遍历解析 `0x21` 描述符、分离 `isDetached` 与 `isCancelled` 标志；`bulkIn` 为单次 `bulkTransfer` 封装（仅在 `isDetached` 时中止，不检查 `isCancelled`）。
    * `android/app/src/main/kotlin/com/nitrokey/wallet/UsbCcidPlugin.kt` `(Delete)`：删除旧原型。

18. **数据与网络层 `(Create)`**
    * `android/app/src/main/kotlin/com/nitrokey/wallet/data/WalletRepository.kt`：持有 UniFFI `WalletCoreSession` 与单线程 USB 调度器；`finally` 中对传入 `pinBytes`/`labelBytes` 执行 `.fill(0)`（并在触发 `FinalTryConfirmationRequired` 时清零且不自动重发）。
    * `android/app/src/main/kotlin/com/nitrokey/wallet/data/NetworkConfigStore.kt`：若用户配置了自定义 HTTPS RPC URL 或可选 `TronGrid API Key`，仅存入已从备份排除的普通 `SharedPreferences`（不使用已废弃的 `EncryptedSharedPreferences`），提供恢复默认配置方法。
    * `android/app/src/main/kotlin/com/nitrokey/wallet/data/ChainModels.kt` & `android/app/src/main/kotlin/com/nitrokey/wallet/data/ChainRpcClient.kt`：使用 `@Serializable` DTO 与 `@Parcelize data class PendingSignedTx(...) : Parcelable`（包含 `SignedTxResult` 全部字段及 `chain`、`asset`、`to`、`amount`、`tronExpirationMs`，直接取自 `SignedTxResult.tron_expiration_ms`）；`ChainRpcClient` 基于 `OkHttpClient`（`followRedirects(false)`、`followSslRedirects(false)`）与 `kotlinx-serialization-json` 实现 Technical Plan §6 所列全部 ETH/BSC/TRON 端点、原生 `est <= 21_000 ? 21_000 : est * 1.3` gas 规则、BSC 45,000 区块 `eth_getLogs` 回退、TRON 250 ms 串行限速与 429 指数退避、以及系统 `Network` 权限拒绝区分。

19. **Jetpack Compose 界面层 `(Create)`**
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/MainActivity.kt`（启用 `FLAG_SECURE` 与 `decorView.filterTouchesWhenObscured = true`；`onNewIntent` 仅刷新 USB 就绪提示；`onStop` 仅在主线程立即清理未提交 UI `PIN`/`CKA_LABEL` 缓冲且不阻塞主线程）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/WalletViewModel.kt`（通过 `SavedStateHandle` 持久化 `@Parcelize PendingSignedTx`，管理按需刷新、Compose 导航协程取消与阶段错误）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/theme/Theme.kt`
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/components/SecureInputs.kt`（标准 Compose 隐私密码输入控件 `KeyboardType.Password` + `IME_FLAG_NO_PERSONALIZED_LEARNING` + 禁自动填充 + 提交前按住明文核对开关，以及 `CKA_ID` 双格式预览输入组件）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/screens/HomeScreen.kt`（账户列表 + 设备切换非阻断提示 + 全屏导入路由）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/screens/AccountDetailScreen.kt`（账户余额/历史 + 离线备注编辑 + 仅删本机缓存移除账户确认入口 + ZXing 本地收款二维码）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/screens/TransferScreen.kt`（转账表单 + 全屏签名认证路由 + 剩余 1 次 PIN `SecureOn` 二次确认弹窗要求重新输入 + 手动广播/倒计时/查链恢复）
    * `android/app/src/main/kotlin/com/nitrokey/wallet/ui/screens/SettingsScreen.kt`（HTTPS RPC / TronGrid API Key 设置 + `eth_chainId` 校验 + 无状态「测试 HSM 连接」弹窗 + 安全边界披露）

20. **Android JVM 单元测试 `(Create)`**
    * `android/app/src/test/kotlin/com/nitrokey/wallet/usb/UsbCcidDescriptorTest.kt`（`0x21` 描述符字节解析、`dwFeatures`/`dwMaxCCIDMessageLength` 边界、多设备拦截、授权超时与拔卡取消联动）
    * `android/app/src/test/kotlin/com/nitrokey/wallet/data/ChainRpcClientTest.kt`（`MockWebServer` 验证重定向禁用、Blockscout/Routescan/`eth_getLogs` 回退、TronGrid 429 退避、原生 gas `est <= 21_000 ? 21_000 : est * 1.3`、`eth_chainId` 校验、网络权限拒绝区分、广播返回 txid 不匹配与广播超时状态保持）
    * `android/app/src/test/kotlin/com/nitrokey/wallet/ui/SecureInputAndViewModelTest.kt`（密码输入提取与 `.fill(0)` 清零、`FinalTryConfirmationRequired` 清零后不自动重发、`PendingSignedTx` Parcelable 恢复与 `SavedStateHandle` 保持、`onStop` 仅清除未提交 `PIN`/`CKA_LABEL` 而保留收款地址与金额）

---

#### D. 构建脚本、忽略规则与开源文档

21. **`android/scripts/build-android.sh` `(Create)` & `.gitignore` `(Modify)`**
    * `android/scripts/build-android.sh`：校验固定版本工具链（Rust `1.99.0`、`cargo-ndk 3.5.4`、NDK `27.2.12479018`、JDK 17）；支持 `so-only` / `debug` / `release` 三个子命令：
      * 执行 `cargo ndk -t arm64-v8a -o ../android/app/src/main/jniLibs build --release -p wallet-android-ffi` 生成 `.so`（保留 unstripped 符号 `rust/target/aarch64-linux-android/release/libnitrokey_wallet_core.so`）并运行 `cargo run -p wallet-android-ffi --bin uniffi-bindgen -- generate --library ../android/app/src/main/jniLibs/arm64-v8a/libnitrokey_wallet_core.so --language kotlin --out-dir ../android/app/build/generated/uniffi/kotlin`；
      * `so-only` 模式直接使用 `$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/*/bin/llvm-readelf -l` 校验 `android/app/src/main/jniLibs/arm64-v8a/libnitrokey_wallet_core.so`；
      * `debug` / `release` 模式分别调用 `./gradlew assembleDebug` / `./gradlew assembleRelease`（产物分别为 `app/build/outputs/apk/debug/app-debug.apk` 与 `app/build/outputs/apk/release/app-release-unsigned.apk`），解压 APK 并使用上述 `llvm-readelf -l` 同时校验 `lib/arm64-v8a/libnitrokey_wallet_core.so` 与 `lib/arm64-v8a/libjnidispatch.so` 的全部 `PT_LOAD` 段对齐为 `0x4000`。
    * `.gitignore`：仅追加 `android/app/src/main/jniLibs/`、`*.jks` 与 `*.keystore`（`android/app/build/generated/uniffi/` 已由现有 `android/**/build/` 规则覆盖）。

22. **`docs/ANDROID_BUILD.md` `(Create)`、`docs/ARCHITECTURE.md` `(Modify)`、`README.md` `(Modify)`、`README.zh-CN.md` `(Modify)`**
    * `docs/ANDROID_BUILD.md`：记录固定工具链版本、macOS/Linux 源码自编译步骤、GrapheneOS 侧载与 `USB-C 端口` 配置、MTE 验证步骤、离线 Mock 测试方法以及移动端无屏硬件威胁模型与内存残留披露。
    * `docs/ARCHITECTURE.md` / `README.md` / `README.zh-CN.md`：更新 Cargo Workspace 目录结构与 Android 原生客户端定位，移除“Android 仅为原型”旧描述，同步只读导入 + 硬件签名边界。

---

### Verification Plan

* **Compilation & Build Verification**:
  * 桌面端兼容：`cd rust && cargo test`、`cd rust && cargo run -p wallet-core --example demo` 与 `cd rust && ./scripts/bundle-macos.sh --no-install` 在 macOS 上全部通过。
  * Android 构建与 16 KB 对齐：在 `android/` 目录下执行 `./scripts/build-android.sh debug` 与 `./scripts/build-android.sh release` 无报错完成；脚本解压 APK（`app-debug.apk` / `app-release-unsigned.apk`）后执行 `llvm-readelf -l` 确认 `lib/arm64-v8a/libnitrokey_wallet_core.so` 与 `lib/arm64-v8a/libjnidispatch.so` 的所有 `PT_LOAD` 段对齐均为 `0x4000`。
  * 清单与权限审计：对构建出的 APK 执行 `aapt2 dump badging` 与 `apkanalyzer manifest print`，确认不含 `android.permission.CAMERA`，且已正确配置 `android:allowBackup="false"` 与 `android:extractNativeLibs="false"`。
* **Unit Tests (Offline)**:
  * 在 `rust/` 目录下执行 `cargo test -p wallet-core` 与 `cargo test -p wallet-android-ffi`：
    * OpenSC 脱敏黄金向量测试：`EF.2F02`（双 CVC 取首个 `5F 20`、长度 `<= 5` 报错）、`EF.C4xx`（`CKA_ID = 0`、`CKA_ID = 20`、UTF-8 中文标签、`key_ref != CKA_ID`、安全跳过非 EC/多字节 PKI/非 UTF-8 对象）、`EF.CExx`（`7F49` 素数 `p` 与 `k256` 校验、`(CC, C4, CE)` 三元组缺项及缺 `CE<ref>` 映射）以及截断或畸形 ASN.1 安全拒绝与跳过（无 panic）。
    * CCID 与协议安全测试：单一交换模式、`bmCommandStatus == 0x80` 非零 `bError` WTX 轮询与 20 帧上限、精确 `10 + dwLength` 停止读取与首包 0 字节 ZLP 跳过、`61 XX`（含 `61 00`）与 `6C XX`（只读重发 `Le` / `INS_VERIFY` 严禁重试）、`00 B1` `62 82` 尾部数据追加、`69 84`/`6A 88`/`6A 82` 映射、上电即返回 `90 00` 报错、剩余 1 次 PIN 在 `!allow_final_try` 下先 `IccPowerOff` 且不发 `INS_VERIFY`、`Drop` 绕过业务取消标志的短超时 `IccPowerOff`、APDU 日志脱敏、签名前后公钥/地址不匹配阻断、`validate_tron_ref_block` 与 `estimate_tron_fee` `u64` 边界用例，以及 `WalletStore`（POSIX `fsync`、非致命损坏隔离、`account_name` 保留语义、同设备同槽位公钥冲突、原样保留 `tags`/`chain_tags`、JSON 零凭据不变量）。
    * `wallet-android-ffi`：错误枚举映射与错误消息不含 `PIN`/`CKA_LABEL` 断言。
  * 在 `android/` 目录下执行 `./gradlew testDebugUnitTest`：运行 `UsbCcidDescriptorTest`、`ChainRpcClientTest`、`SecureInputAndViewModelTest`。
* **Static Analysis & Linting**:
  * `cd rust && cargo clippy --workspace --all-targets -- -D warnings` 无警告通过。
  * `cd android && ./gradlew lintDebug` 无错误通过（校验 Android 14–16 `PendingIntent`、`ContextCompat.RECEIVER_NOT_EXPORTED` 与资源/代码规则）。
* **Real-Device E2E & Cross-Device Interop Matrix (Pixel 10 Pro XL GrapheneOS + macOS OpenSC + Nitrokey HSM 2)**:
  1. **macOS → Android 跨端互通**：在 macOS 桌面客户端/OpenSC 上创建含 `CKA_ID = 0`、`CKA_ID = 20`（`key_ref != CKA_ID`）及非 ASCII 中文 `CKA_LABEL` 的密钥，并确保卡内混存至少一个非 secp256k1 密钥；在 Pixel 10 Pro XL（GrapheneOS，**开启 MTE 且关闭 Exploit Protection Compatibility Mode**）导入上述密钥，验证派生出的 ETH / BSC / TRON 地址与 macOS 桌面端逐字节一致。
  2. **三链只读与本地「账户备注名」**：拔出 Nitrokey HSM 2 后验证冷启动直接进入 watch-only；下拉刷新 ETH / BSC / TRON 及各自 USDT 余额与历史；离线修改「账户备注名」后再次插卡重新导入同 `CKA_ID`，确认自定义备注名未被覆盖且不持久化 `CKA_LABEL`；验证从本机缓存移除账户不触碰硬件密钥。
  3. **三链签名与手动广播**：在真机完成 ETH / BSC / TRON（含 TRC-20 实时能量预估与对齐桌面的 `eth_estimateGas` 原生 `est <= 21_000 ? 21_000 : est * 1.3` 规则）转账签名，验证签名后提示已断电可拔卡、旋转屏幕与后台重建不丢失 `PendingSignedTx`、`raw_tx_hex`，测试小额真实广播成功（含返回 txid 一致性校验）及断网模拟广播超时查链。
  4. **安全与故障矩阵**：
     * *GrapheneOS USB-C 策略*：验证「锁屏时仅充电」状态下锁屏插卡的报错提示与解锁重插恢复。
     * *先验 PIN、断电验证与防误锁*：故意输错 1 次 PIN（**立即停止，绝不连续试满 3 次锁卡**）验证剩余次数从 3 降为 2 并提示，随后用正确 PIN 复位计数器并验证 `INS_VERIFY` 仅发送 1 次；在**拔卡前**验证会话退出日志记录了 `PC_to_RDR_IccPowerOff (0x63)`，且紧接执行一次「测试 HSM 连接」时，脱敏 APDU 日志中 `00 20 00 81` 返回 `63 C3`（未验证态）而非 `90 00`，诊断结果展示剩余 PIN 次数 `3`。
     * *中断与泄露审计*：测试传输中途物理拔出 USB OTG 及用户主动取消后的断电与恢复；在真机运行调试包检查 `adb logcat` 与 `adb shell run-as com.nitrokey.wallet cat files/wallet_cache.json`，确认零 `PIN` 与零 `CKA_LABEL` 泄露；验证导入与签名认证全屏路由在系统截屏/最近任务视图中受 `FLAG_SECURE` 保护。

---

*Drafted with EGM*
