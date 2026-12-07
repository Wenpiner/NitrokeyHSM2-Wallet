# 技术架构

## 总览

本项目采用 **Cargo Workspace + 共享离线核心库（`wallet-core`）+ 双端原生壳** 的分层架构：桌面端（macOS）与移动端（Android）共用同一个零网络依赖、纯 Rust 实现的密码学、链上交易构造与钱包状态引擎；网络通信分别由桌面端 WebView 与 Android 原生 OkHttp 客户端承担，私钥始终留在 Nitrokey HSM 2 芯片内部。

```text
┌─────────────────────────── macOS 桌面端 (wallet-desktop) ───────────────────────────┐
│  [WebView (wry + ui/index.html)] ◀── IPC JSON ──▶ [main.rs] ──▶ [Pkcs11Backend]     │
│        │ HTTPS (RPC / Explorer)                        │              │             │
│        ▼                                               ▼              │             │
│   公共 HTTPS 节点                              [wallet-core] ◀────────┘             │
│                                                  │  (opensc-pkcs11.so)              │
└──────────────────────────────────────────────────┼──────────────────────────────────┘
                                                   │
┌─────────────────────────── Android 客户端 (Kotlin / Compose) ────────────────────────┐
│  [Jetpack Compose 4 核心屏] ──▶ [ChainRpcClient.kt (OkHttp HTTPS)] ──▶ 公共/自定义 RPC │
│        │                                                                            │
│        ▼ UniFFI 0.28.3 (ByteArray PIN/Label)                                        │
│  [wallet-android-ffi (libnitrokey_wallet_core.so)]                                  │
│        │                                                                            │
│        ▼                                                                            │
│  [wallet-core (纯 Rust 离线核心)]                                                   │
│   · WalletService / WalletStore (watch-only 缓存，POSIX fsync + 损坏隔离)           │
│   · chains/{eth,tron} (RLP/EIP-155, Protobuf, u64 SUN TRON 费用计算)                │
│   · crypto/{address,secp256k1} (EIP-55 / Base58Check, DER & 64B 签名规范化)         │
│   · schsm (SELECT, VERIFY, 80 58 枚举, 00 B1 读 EF.2F02/C4/CE, 80 68 <ref> 70 签名) │
│   · transport/ccid (IccPowerOn, 运行时 T=1 TPDU + Short/Extended APDU, WTX, Off)    │
│        │ UniFFI 回调 (RawUsbBulkPipe / UsbBulkTransport)                            │
│        ▼                                                                            │
│  [UsbCcidBridge.kt] (UsbManager 严格 VID/PID 过滤 + bulkTransfer 原始收发)          │
└────────┼────────────────────────────────────────────────────────────────────────────┘
         │ USB-C OTG / CCID (VID 0x20A0, PID 0x4230)
 ┌───────▼────────┐
 │ Nitrokey HSM 2 │  私钥在此生成、在此签名
 └────────────────┘
```

核心设计原则：**`wallet-core` 零网络依赖、零桌面 GUI 依赖、零 C 中间件（OpenSC/libusb）依赖**；移动端收敛为**只读导入与硬件签名**（不在手机端向 HSM 闪存写入新密钥或管理 DKEK），桌面端保留完整的密钥创建（`create_account`）、导入、签名与 DKEK 管理配套能力。

## 目录结构

```text
rust/
├── Cargo.toml                           Cargo Workspace（wallet-core / wallet-desktop / wallet-android-ffi）
├── rust-toolchain.toml                  锁定 Rust 1.99.0 + aarch64-linux-android target
├── .cargo/config.toml                   仅对 aarch64-linux-android 配置 16 KB ELF 页对齐链接参数
├── crates/
│   ├── wallet-core/                     纯 Rust 离线核心库（rlib）
│   │   ├── src/
│   │   │   ├── lib.rs                   统一导出核心模块与共享辅助函数
│   │   │   ├── types.rs                 公共数据结构、SafePin、ZeroizingLabel、WalletError、视图模型
│   │   │   ├── crypto/                  地址派生（EIP-55 / Base58Check）、DER & 64B 签名规范化与 v 恢复
│   │   │   ├── chains/                  eth.rs（RLP / EIP-155）、tron.rs（Protobuf）、u64 SUN 费用估算
│   │   │   ├── storage.rs               WalletStore（0600 原子写入 + POSIX fsync + 损坏文件隔离）
│   │   │   ├── transport/
│   │   │   │   ├── mod.rs               Transport / RawUsbBulkPipe trait 与 APDU 日志脱敏钩子
│   │   │   │   ├── ccid.rs              纯 Rust CCID 状态机（T=1 TPDU + Short/Extended APDU、WTX、电源管控）
│   │   │   │   └── mock.rs              SmartCard-HSM APDU 与 PKCS#15 状态机 Mock
│   │   │   ├── schsm/                   SmartCard-HSM 只读 PKCS#15 解析（EF.2F02/C4/CE）与 ECDSA 签名客户端
│   │   │   ├── backend.rs               HsmBackend trait、构造即鉴权的 SchsmReadSignBackend、免 PIN 诊断探测
│   │   │   └── service.rs               WalletService（锁外 USB I/O、离线校验先行、签名/导入编排）
│   │   ├── tests/
│   │   │   ├── wallet_integration_tests.rs  核心集成测试（含 OpenSC 黄金向量、CCID/WTX/PIN/存储用例）
│   │   │   └── fixtures/opensc/         CCID 描述符参考与脱敏 EF.2F02/C4/CE 测试夹具
│   │   └── examples/demo.rs             基于 MockTransport 的核心流程演示
│   ├── wallet-desktop/                  macOS 桌面端二进制（nitrokey-wallet）
│   │   ├── src/main.rs                  窗口、macOS 菜单栏、IPC 分发、调用 WalletService 与 create_account
│   │   ├── src/pkcs11/mod.rs            OpenSC PKCS#11 后端（实现 HsmBackend + 密钥生成）
│   │   └── src/ui/index.html            单文件前端，编译期通过 include_str! 内嵌
│   └── wallet-android-ffi/              Android UniFFI 0.28.3 桥接层
│       ├── src/lib.rs                   libnitrokey_wallet_core.so（cdylib）：导出 WalletCoreSession 与无状态工具函数
│       └── src/bin/uniffi-bindgen.rs    Kotlin 绑定生成器入口
└── scripts/
    ├── bundle-macos.sh                  构建并打包 macOS .app
    └── capture-phase0.sh                可选 macOS 只读 CCID/PKCS#15 诊断与夹具采集辅助脚本

android/
├── gradle/libs.versions.toml            锁定 AGP 8.7.3、Kotlin 2.1.0、Compose BOM、OkHttp、JNA 5.16.0 等版本
├── gradle/wrapper/                      Gradle 8.11.1 Wrapper 配置
├── scripts/build-android.sh             统一构建脚本（so-only / debug / release + 16 KB ELF 对齐检查）
└── app/src/
    ├── main/
    │   ├── AndroidManifest.xml          allowBackup=false、extractNativeLibs=false、按需运行时 CAMERA 扫码权限
    │   ├── res/xml/                     usb_device_filter（0x20A0:0x4230）、network_security_config、backup 排除规则
    │   └── kotlin/com/nitrokey/wallet/
    │       ├── usb/                     UsbCcidBridge.kt、UsbCcidDescriptorParser.kt
    │       ├── data/                    ChainModels.kt、ChainRpcClient.kt、NetworkConfigStore.kt、WalletRepository.kt
    │       └── ui/                      MainActivity.kt、WalletViewModel.kt、SecureInputs.kt、4 个核心屏幕
    └── test/kotlin/com/nitrokey/wallet/ JVM 离线单元测试（CCID 描述符、RPC 客户端、安全输入与 ViewModel）

docs/
├── ARCHITECTURE.md                      本文档
└── ANDROID_BUILD.md                     Android 源码编译、GrapheneOS / MTE 验证与威胁模型指南
```

## 账户模型

一个账户对应 HSM 芯片内一对 `secp256k1` 密钥，由 `CKA_LABEL` + `CKA_ID` 共同定位：

- `CKA_ID`（`key_id`）：单字节 `0..=254`，在界面上以「十进制 (`0x十六进制`)」双格式显示，与 `pkcs11-tool --id` 对应
- `CKA_LABEL`：用户记忆的密钥标签（UTF-8，不保存、不回显，每次导入或签名时输入）
- `key_ref`：SmartCard-HSM 芯片内部文件引用号（`1..=254`），用于定位 `CC<ref>` / `EF.C4<ref>` / `EF.CE<ref>` 与签名指令 `P1`；卡内 `key_ref` 不一定等于 `CKA_ID`

同一未压缩公钥 `04 || X || Y` 取 `Keccak256(X || Y)` 后 20 字节加 `0x` 前缀并做 EIP-55 校验得到 ETH / BSC 地址，加 `0x41` 前缀并做 Base58Check 得到 TRON 地址。同一把密钥在三条链上共享底层控制权。

## 双端功能边界与协议接口

### 桌面端 IPC 协议（`wallet-desktop`）

前端通过 `window.ipc.postMessage(JSON.stringify({...}))` 发起请求，Rust 处理后通过 `evaluate_script` 回调页面全局函数：

| action | 关键参数 | 是否访问设备 | 回调 |
|---|---|---|---|
| `load_cache` | — | 否 | `onWalletLoaded(wallet \| null)` |
| `import_account`（兼容别名 `sync_wallet`） | `key_id`, `key_label`, `pin` | 是 | `onAuthCompleted({mode:"import", result})` |
| `create_account` | `key_id`, `key_label`, `pin` | 是 | `onAuthCompleted({mode:"create", result})` |
| `remove_account` | `key_id` | 否，只删本地缓存 | `onAccountRemoved(result)` |
| `set_account_tags` / `set_chain_tags` | `key_id`, `tags`, (`chain`) | 否，只改本地缓存 | `onTagsUpdated(result)` |
| `sign_tx` | `key_id`, `key_label`, `pin`, `chain`, `asset`, `to`, `amount` 及链相关字段 | 是 | `onAuthCompleted({mode:"sign", result})` |

`key_id` 接受整数或 `"20"` / `"0x14"` 字符串；请求体解析后立即 `zeroize`，`pin` 与 `key_label` 分别封装为 `SafePin` 与 `ZeroizingLabel`。

### Android UniFFI 跨语言接口（`wallet-android-ffi`）

Android 原生层通过 **UniFFI 0.28.3**（搭配 `net.java.dev.jna:jna:5.16.0@aar`）调用 `wallet-core`，由 Kotlin 单线程 USB 调度器串行调用：

- **有状态会话 `WalletCoreSession`**：绑定 `context.filesDir/wallet_cache.json` 并以 `Mutex<WalletStore>` 保护（**绝不在持有锁期间执行 USB I/O**）：
  - Watch-only 操作：`load_wallet`、`rename_account`（离线编辑本地「账户备注名」）、`remove_account`
  - 硬件操作（接收 `UsbBulkTransport` 回调）：`probe_hsm_diagnostics`（免 PIN 只读连接测试，绝不枚举密钥或标签）、`import_account`、`sign_tx`
- **顶层无状态函数**：`parse_key_id`、`validate_address`、`parse_and_validate_amount`、`estimate_tron_fee`、`tron_address_to_hex`、`tron_hex_to_address`
- **凭据参数约束**：`pin` 与 `key_label` 以独立 `ByteArray` / `Vec<u8>` 跨边界传递，Kotlin 侧在 `finally` 块中执行 `.fill(0)`，Rust 侧立即转入 `SafePin` / `ZeroizingLabel`。

## 核心流程与硬件后端

### 硬件后端对照

| 后端 | 所在位置 | 适用端 | 支持能力与说明 |
|---|---|---|---|
| PKCS#11（OpenSC `opensc-pkcs11.so`） | `wallet-desktop/src/pkcs11` | macOS 桌面端 | 主路径：支持导入、创建新密钥（`C_GenerateKeyPair`）、ECDSA 签名，按 `CKA_LABEL` + `CKA_ID` 定位密钥 |
| 纯 Rust CCID + SmartCard-HSM | `wallet-core/src/{transport/ccid,schsm,backend}.rs` | Android 原生端 | 主路径：基于 `dwFeatures` 运行时自适应 **T=1 TPDU**（含 NAD/PCB/LEN/LRC/EDC、IFSD 协商、链式与重传）或 **Short / Extended APDU**，实现只读 PKCS#15（`EF.2F02`/`EF.C4xx`/`EF.CExx`）与签名；**对 HSM 闪存零写入** |
| Mock (`MockTransport`) | `wallet-core/src/transport/mock.rs` | 离线测试与 `demo` | 内存中模拟 SmartCard-HSM APDU、CCID/WTX、PKCS#15 三元组与 PIN 计数行为 |

### 纯 Rust CCID 与 SmartCard-HSM 协议要点

1. **会期电源与超时取消管控（`CcidTransport`）**：
   - 每次硬件操作先执行 `PC_to_RDR_IccPowerOn (0x62)` 读取 `ATR`（T=1 TPDU 模式按需协商 IFSD），结束后在 `Drop` 中无条件发送短超时 `PC_to_RDR_IccPowerOff (0x63)`（绕过业务取消标志，仅物理拔卡 `Disconnected` 时跳过），确保卡片可靠退出已验证态。
   - 正常 Bulk-IN 循环以 `500 ms` 分片轮询 `is_cancelled()`（总预算 `10 秒`、最多 `20` 帧 WTX 时间扩展）；先解码 `bmCommandStatus = bStatus & 0xC0` 处理 WTX，在 `10 + dwLength` 字节处精确停止（兼容首包 0 字节 ZLP），并处理 ISO 7816 `61 XX`（含 `61 00`）与 `6C XX`（只读 APDU 重发正确 `Le`，**严禁对 `INS_VERIFY` 重试**）。
2. **构造即鉴权的只读与签名引擎（`SchsmReadSignBackend`）**：
   - 先选中 SmartCard-HSM Applet（`00 A4 04 0C 0B E8 2B 06 01 04 01 81 C3 1F 02 01`），再发 Case 1 查询剩余 PIN 次数（`00 20 00 81`）。
   - 剩余 `0` 次返回 `PinLocked`；上电即 `90 00` 判定会话未复位并中止；剩余 `1` 次且 `!allow_final_try` 时立即 `IccPowerOff` 并返回 `FinalTryConfirmationRequired`（要求界面清零缓冲、弹窗勾选确认并重新输入 PIN）。
   - `verify_pin`（`00 20 00 81 <len> <pin>`）**零自动重试**；通过后才读取 `EF.2F02`（取首个 `7F21 -> 7F4E -> 5F20` 截去末尾 5 字节得 `device_id`）、枚举 `80 58` 匹配完整 `(CC<ref>, C4<ref>, CE<ref>)` 三元组、按 `0xA0` + 1 字节 `CKA_ID` 解析 `EF.C4<ref>`、在 `EF.CE<ref>` `7F49` 校验 `secp256k1` 素数 `p` 与 `k256` 公钥点。
   - 签名发送预哈希指令 `80 68 <key_ref> 70 20 <32-byte digest> 00`，支持 64 字节裸 `r || s` 与 ASN.1 DER 编码；签名后强制执行 low-s 规范化、recovery id 恢复及发送方地址回验。
   - 仅当本地缓存存在同设备同公钥时才允许签名（允许 DKEK 备份卡凭相同公钥继续签名并给出非阻断设备序列号变更提醒）。

### 创建账户（仅桌面端）

1. 检查本地缓存中当前设备下没有该 `CKA_ID`
2. 在设备上检查：该 `CKA_ID` 未被任何标签占用，且该标签未用于其他 `CKA_ID`
3. `C_GenerateKeyPair`（`CKM_EC_KEY_PAIR_GEN`，曲线 `secp256k1`），私钥属性 `CKA_TOKEN / CKA_SENSITIVE / CKA_SIGN` 为真、`CKA_EXTRACTABLE = true`（以便桌面端通过 `sc-hsm-tool --wrap-key` 做 DKEK 备份）
4. 用标签 + ID 重新回读公钥并写入缓存

## 交易构造

### Ethereum / BSC

- Legacy 交易 + EIP-155：ETH `chain_id = 1`、BSC `chain_id = 56`，RLP 编码由 `chains/eth.rs` 手写
- 签名摘要：`keccak256(rlp([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]))`，`v = chainId * 2 + 35 + recid`
- USDT 转账：`to` 为对应链 USDT 合约（ETH 6 位精度、BSC 18 位精度），`data = a9059cbb || pad32(收款地址) || pad32(数量)`
- 后端硬限制：`gas_limit <= 10_000_000`、`gas_price <= 500 Gwei`

### TRON

- 无第三方 TRON SDK，`chains/tron.rs` 按 TRON Protobuf 定义手写 `Transaction.raw` 编码，支持 `TransferContract`（TRX，6 位精度）与 `TriggerSmartContract`（TRC-20 USDT，6 位精度）
- `ref_block_bytes` 取区块高度低 2 字节，`ref_block_hash` 取 `block_id` 第 8–15 字节，`sha256(raw_data)` 为签名摘要与 txID
- 离线校验参考区块：`block_id` 为 32 字节且前 8 字节等于 `block_number`，区块时间满足 `block_timestamp + 5 分钟 >= now && block_timestamp <= now + 60 秒`
- `expiration = 参考区块时间 + 10 分钟`，内置 `TRON_FEE_LIMIT_SUN = 50_000_000`（50 TRX）
- 费用估算 `estimate_tron_fee` 在 `wallet-core` 内以纯 `u64` SUN 整数运算（独立判断免费带宽与质押带宽、未激活 1 TRX 激活费及能量消耗）
- 签名格式为 65 字节 `r || s || v`（`v` 取 `0/1`），输出带签名 Protobuf `Transaction` 十六进制

金额统一由 `chains::parse_amount`（及 FFI `parse_and_validate_amount`）按精度将十进制字符串解析为整数，全程不经过浮点数。

## 本地存储

`WalletStore` 为双端互通的 watch-only 缓存，结构为 `{ devices: { <device_id>: DeviceWalletCache } }`：

- 仅存储设备序列号、公钥、派生地址、本地「账户备注名」（`account_name`）以及桌面端分类字段 `tags` / `chain_tags`；**绝不存储 PIN、密钥标签或私钥**
- 兼容历史 `slot_id` 字段别名（`#[serde(alias = "slot_id")]`）；Android 端读写缓存时原样保留 `tags` / `chain_tags`，且重新导入同一 `key_id` 时保留用户已编辑的 `account_name`
- 持久化顺序：`OpenOptions(0600)` 写 `.tmp` → `write_all` → `file.sync_all()` → 原子 `rename` → `parent_dir.sync_all()`
- 非致命损坏隔离：`load_or_quarantine` 遇到损坏 JSON 时重命名为 `wallet_cache.json.corrupt.<unix_ts>` 并以空缓存初始化、通过 `WalletView.quarantined_corrupt_file` 通知界面
- 桌面端默认路径为 macOS `~/Library/Application Support/nitrokey-wallet/wallet_cache.json`（可用 `WALLET_CACHE_PATH` 覆盖）；Android 端显式保存在应用私有目录 `context.filesDir/wallet_cache.json`（Manifest 配置 `allowBackup="false"` 与整域备份排除规则）

## 网络模型

`wallet-core` 不发起任何网络请求，双端前端/原生网络层直接访问 HTTPS 节点与浏览器 API：

| 用途 | 默认公共服务 | Android 自定义能力 |
|---|---|---|
| ETH 余额、nonce、gasPrice、estimateGas、广播、查链 | `https://ethereum-rpc.publicnode.com` | 设置页可配置自定义 HTTPS RPC（校验 `eth_chainId == 0x1`） |
| ETH 交易记录 | `https://eth.blockscout.com/api/v2` | — |
| BSC 余额、nonce、gasPrice、estimateGas、广播、查链 | `https://bsc-rpc.publicnode.com` | 设置页可配置自定义 HTTPS RPC（校验 `eth_chainId == 0x38`） |
| BSC 交易记录 | `https://api.routescan.io/v2/network/mainnet/evm/56/etherscan/api` | 失败或 429/5xx 时自动回退扫描最近 45,000 个区块的 `eth_getLogs` |
| TRON 余额、资源、参考区块、交易记录、广播、查链 | `https://api.trongrid.io` | 支持 250 ms 串行限速 + 429 指数退避、自定义节点与可选 `TRON-PRO-API-KEY` |

Android `OkHttpClient` 全局强制 `followRedirects(false)` 与 `followSslRedirects(false)`（防止 `TRON-PRO-API-KEY` 随重定向泄漏），且 `network_security_config.xml` 禁止所有明文 HTTP。

## 安全设计

### 信任边界

```text
  不可信                         部分可信（无恶意控制时可信）               可信
┌───────────┐   HTTPS   ┌──────────────────────────────────────────┐   USB   ┌────────────┐
│ 公共 RPC  │ ◀───────▶ │ 主机（macOS / GrapheneOS + 客户端代码）  │ ◀─────▶ │ HSM 芯片    │
└───────────┘           └──────────────────────────────────────────┘         └────────────┘
```

HSM 是唯一被假定绝对可信的组件。桌面主机与手机在未被攻陷的前提下可信，这是本方案与带独立屏幕/物理按键的专业硬件钱包之间的根本差异。

### 它能防住什么

| 威胁 | 措施 |
|---|---|
| 主机 / 手机被植入窃密木马，试图窃取私钥 | 私钥仅在 HSM 芯片内生成与签名，软件侧从未存在私钥明文 |
| 设备丢失或应用私有缓存泄露 | 缓存仅含公钥与地址，无 PIN / `CKA_LABEL`；Android 启用 `allowBackup="false"` |
| HSM 丢失 | 硬件 PIN 保护（默认 3 次锁定），且需同时匹配 `CKA_LABEL` 与 `CKA_ID` |
| 暴力试错锁死 HSM | 零自动重试 `INS_VERIFY`；剩余 1 次前先 `IccPowerOff`、清零缓冲并弹窗确认后重新输入 |
| 缓存被篡改或替换卡内公钥 | 签名前逐字节回读比对公钥，签名后从签名恢复发送方地址再核对 |
| 畸形签名 / 签名可延展 | 强制 low-s 规范化，`v` 由公钥恢复确定 |
| 截屏 / 界面遮罩劫持（Android） | 全程原生 Compose（无 WebView；`CAMERA` 仅扫码时按需本地解码），主窗口与认证弹窗强制 `FLAG_SECURE` 与 `filterTouchesWhenObscured` |
| 静默后台签名或自动广播 | 每次签名须重新输入 `CKA_LABEL` 与 PIN；签名后立即释放会话，绝不自动广播 |

### 它防不住什么

这些是无屏通用 HSM 架构的结构性边界（移动端详见 [docs/ANDROID_BUILD.md](ANDROID_BUILD.md#6-移动端无屏硬件威胁模型与内存残留披露)）：

- **没有可信显示与物理确认**：Nitrokey HSM 2 没有屏幕和按键。被完全攻陷的电脑或手机可以在屏幕显示 A 地址、实际向芯片发送 B 地址的摘要进行盲签
- **PIN 与标签经过主机输入**：键盘记录器或受控系统输入法可在插卡期间截获 PIN 与 `CKA_LABEL`
- **跨语言与运行时内存残留**：桌面端 JS 堆与 Android ART 堆 / UniFFI `RustBuffer` 临时分配在 GC/释放前可能短暂存在内存快照（GrapheneOS `hardened_malloc` 会在释放时置零，但无法抵御已获取本进程/系统权限的实时读取）
- **链上参数与展示依赖 RPC**：恶意 RPC 可返回错误余额或诱导支付上限内更高手续费，大额收款前建议在独立设备上核对地址
- **没有 BIP-39 助记词**：备份只能依赖桌面端提前配置的 `DKEK` 机制

## 测试

```bash
# Rust Workspace（离线 Mock 与 OpenSC 黄金向量测试）
cd rust
cargo test
cargo test -p wallet-android-ffi
cargo run -p wallet-core --example demo
cargo clippy --workspace --all-targets -- -D warnings

# Android JVM 离线单元测试与 Lint（先构建一次 UniFFI 绑定）
cd ..
./android/scripts/build-android.sh so-only
cd android
./gradlew testDebugUnitTest lintDebug
```

真实 Nitrokey HSM 2 的联调与 GrapheneOS（开启 MTE 且关闭兼容模式）真机验证步骤见 [docs/ANDROID_BUILD.md](ANDROID_BUILD.md)。

## 已知限制与后续方向

- 支持 Ethereum 主网、BSC 主网与 TRON 主网（ETH / BNB / TRX 与各链 USDT）；ETH / BSC 仅支持 Legacy (EIP-155) 交易，暂不支持 EIP-1559
- 桌面端主要在 macOS（OpenSC）验证，Android 端以 GrapheneOS（`arm64-v8a`、16 KB 页对齐、MTE 开启）为首要目标平台
- Android 端不提供链上新密钥生成（`create_account`）、`DKEK` 管理或 `tags`/`chain_tags` 编辑界面
- 仅提供源码与自编译指南（The Unlicense），未提供可复现容器构建与官方签名发布包
- 不打算引入 WebView 移动端、dApp 浏览器、WalletConnect 或通用多签扩展
