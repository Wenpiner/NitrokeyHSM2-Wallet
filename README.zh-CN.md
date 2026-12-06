# NitrokeyHSM2-Wallet

[English](README.md) | **简体中文**

把 Nitrokey HSM 2 当作 ETH / BSC / TRON 硬件钱包使用的 **macOS 桌面端** 与 **原生 Android（USB-C OTG）配套客户端**。私钥在 HSM 芯片内生成、在芯片内签名，电脑和手机上的软件只接触公钥与签名结果。

> [!WARNING]
> 这是个人业余项目，未经任何第三方安全审计，与 Nitrokey GmbH / CardContact 没有任何关联。
> **如果你要保管真实的、有价值的资产，请购买专业的区块链硬件钱包。** 原因见下文「为什么会有这个项目」。

## 为什么会有这个项目

说实话，起因很简单：手边刚好有一个 Nitrokey HSM 2。

它本来是给 PKI、CA 根密钥、代码签名准备的通用 HSM，但它支持 `secp256k1` 曲线，而这正是以太坊、BSC 和 TRON 用的签名曲线。既然设备已经在抽屉里了，私钥不出芯片的特性又是现成的，那就写了 macOS 桌面端，并进一步补齐原生 Android 客户端（面向 GrapheneOS 验证），以便外出时随时查账并在需要时通过 USB-C OTG 硬件签名。

### 为什么不直接用普通手机热钱包

普通手机钱包的私钥或助记词最终存在手机里。即便有 Secure Enclave / StrongBox 加持，助记词在创建、备份、恢复时仍会经过 App 内存；面对层出不穷的系统 0day，普通用户无法确定手机绝对干净。

HSM 的思路是让私钥严格留在智能卡芯片内部，没有任何接口可以把明文私钥读出来。在 Android 端，本项目进一步收敛为**只读导入与硬件签名**模型（不在手机端建新密钥或管理 DKEK），采用纯原生 Jetpack Compose + OkHttp（**无 WebView、无 `CAMERA` 权限**），并通过纯 Rust 实现的 CCID 与只读 SmartCard-HSM 协议栈直接与 HSM 通信。

### 但它不是专业硬件钱包

HSM 能保证「私钥偷不走」，但不能保证「签的就是你想签的那笔交易」：

- **没有屏幕，没有按键。** 交易在电脑或手机上构造并计算哈希，HSM 只看到一个 32 字节摘要。如果设备已被入侵，恶意软件可以在你点击签名的瞬间把收款地址换掉，HSM 无从察觉。
- **PIN 在电脑键盘或手机屏幕上输入。** 键盘记录器或被攻陷的系统/输入法可以在设备插着的时候截获 PIN。
- **跨语言瞬时内存边界。** 在 Android 端，`PIN` 与 `CKA_LABEL` 在清除前会短暂经过 ART 堆字符串及 UniFFI `RustBuffer` / JNA 临时缓冲（GrapheneOS 的 `hardened_malloc` 会在释放时立即置零；普通 Android 不保证立即逐字节擦除）。
- **没有助记词。** 设备损坏或丢失，资产能否找回取决于你是否事先在桌面端做了 DKEK 备份（见下文）。

Ledger、Trezor、Keystone、OneKey 等专业硬件钱包会在**设备自己的屏幕**上解析并显示收款地址和金额，需要在设备上物理确认，并提供标准化助记词备份，这正是本项目做不到的。

**结论：** 本项目适合手上恰好有 HSM、想理解硬件签名全过程、愿意自己承担风险的极客。存放真实资产，请用专业硬件钱包。

## 功能

- **macOS 桌面端 + 原生 Android 配套客户端**：共享纯 Rust 离线核心库 `wallet-core`（Rust 层零网络、零 OpenSC C 库依赖）
- **桌面端密钥生命周期**：在 HSM 内创建 `secp256k1` 密钥（`create_account`）、导入已有密钥、配合 OpenSC 完成 DKEK 备份
- **Android 只读导入与片上签名**：通过 USB-C OTG 使用纯 Rust CCID（运行时支持 T=1 TPDU 与 Short/Extended APDU）及只读 PKCS#15 引擎导入桌面端已创建的密钥并签名，**对 HSM 闪存零写入**
- **三链六资产对齐**：支持 ETH、USDT (ERC-20)、BNB、USDT (BEP-20)、TRX、USDT (TRC-20) 的余额与历史查询、手续费与 TRON 能量/带宽估算、硬件签名及手动确认广播
- **Watch-only 查账**：导入后即可拔出设备；查看余额、交易历史、修改本地备注名与生成收款二维码（零相机权限）都不需要插入硬件
- **安全加固**：签名前回读公钥逐字节核对缓存并回验签名地址；Android 启用 `FLAG_SECURE`、`filterTouchesWhenObscured`、`IME_FLAG_NO_PERSONALIZED_LEARNING`、零自动重试 `INS_VERIFY`、剩余 1 次 PIN 断电清零二次确认、退出即 `IccPowerOff`

## 安全模型速览

| 威胁 | 能否防御 | 说明 |
| --- | --- | --- |
| 电脑 / 手机被入侵，窃取私钥 | ✅ | 私钥不出 HSM，主机与手机侧不存在私钥 |
| 本地缓存文件泄露 | ✅ | `wallet_cache.json` 只含公钥、地址与本地备注名，不含 PIN 或标签（Android 禁用系统备份） |
| 设备被盗 | ⚠️ | 需要 User PIN；连续输错达到重试上限（默认 3 次）后锁定；Android 禁止自动重试并在最后 1 次前弹窗确认 |
| 电脑 / 手机被入侵，篡改交易内容 | ❌ | HSM 无屏幕，无法独立核对收款地址和金额 |
| 电脑 / 手机被入侵，截获 PIN 后偷签 | ❌ | 签完请立即拔出设备，缩小暴露窗口（Android 结束会话即强制断电） |
| 设备损坏 / 丢失 | ⚠️ | 无助记词，只能依赖事先在桌面端配置的 DKEK 备份 |

完整分析见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#安全设计) 与 [docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md#6-移动端无屏硬件威胁模型与内存残留披露)。

## 快速开始

### 1. macOS 桌面端

#### 环境要求

- macOS 11+
- Rust 工具链（`rust/rust-toolchain.toml` 锁定 `1.99.0`）
- [OpenSC](https://github.com/OpenSC/OpenSC)：提供 `opensc-pkcs11.so`、`pkcs11-tool`、`sc-hsm-tool`
- Nitrokey HSM 2（或其他 SmartCard-HSM 兼容设备）

```bash
brew install --cask opensc
```

桌面程序会依次查找 `/Library/OpenSC/lib`、`/usr/local/lib`、`/opt/homebrew/lib`、`/usr/lib` 下的 `opensc-pkcs11.so`，也可以用 `PKCS11_MODULE` 指定。

#### 编译与运行

```bash
cd rust
cargo run -p wallet-desktop --release

# 或打包成 .app 并安装到 /Applications
./scripts/bundle-macos.sh             # 加 --no-install 只打包不安装
```

打包脚本使用 ad-hoc 签名，只适合本机使用。

#### 初始化设备（仅桌面端，可选）

全新设备或想重置时才需要。**初始化会清空设备上的所有密钥。**

```bash
# SO-PIN 必须是 16 位十六进制；User PIN 至少 6 位
sc-hsm-tool --initialize --so-pin <16位SO-PIN> --pin <User-PIN>
```

不要沿用出厂默认 PIN。如果需要备份密钥，请在生成密钥**之前**按 [Nitrokey 文档](https://docs.nitrokey.com/) 配置 DKEK，之后生成的密钥才能被加密导出。

密钥可以在桌面客户端里创建，也可以用命令行创建后再导入桌面端或 Android：

```bash
# --id 是十六进制，0x14 即客户端里的 CKA_ID 20
pkcs11-tool --module /Library/OpenSC/lib/opensc-pkcs11.so --login \
  --keypairgen --key-type EC:secp256k1 --label <标签> --id 14
```

#### 桌面端环境变量

| 变量 | 说明 |
| --- | --- |
| `PKCS11_MODULE` | PKCS#11 动态库路径，默认自动探测 |
| `HSM_SN` | 按 Token 序列号选择设备，插了多张智能卡时使用 |
| `HSM_SLOT` | 直接指定 PKCS#11 slot ID，优先级高于 `HSM_SN` |
| `WALLET_CACHE_PATH` | 本地缓存路径，默认 `~/Library/Application Support/nitrokey-wallet/wallet_cache.json` |

### 2. Android 客户端（仅源码自编译）

本项目**不发布预编译签名 APK**。请使用锁定工具链（`Rust 1.99.0`、`cargo-ndk 3.5.4`、Android NDK `27.2.12479018`、JDK `17`、Gradle `8.11.1`）自行编译：

```bash
./android/scripts/build-android.sh debug    # 或 release / so-only
```

完整的环境配置、16 KB ELF 页对齐校验、清单权限核对、GrapheneOS USB-C 端口策略与 MTE 真机验证步骤请见 **[docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md)**。

## 使用流程

1. **桌面端建钥 / 导入**：插入设备，点击「添加账户」，选择「创建新密钥」或「导入已有密钥」，输入密钥标签、`CKA_ID`（0-254）和 PIN。
2. **Android 导入**：解锁手机后通过 USB-C OTG 插入 Nitrokey HSM 2，点击「导入账户」，输入 `CKA_ID`、`CKA_LABEL`、`PIN` 及可选本地备注名。读取公钥后硬件会话立即关闭并提示拔卡。
3. **日常 Watch-only**：拔卡后即可随时查看三链六资产余额、交易记录、编辑本地备注名或展示收款二维码。
4. **发起转账与硬件签名**：填写收款地址与金额预览手续费后进入全屏签名认证页，插入 HSM 核对信息并输入标签与 PIN。签名完成后**不会自动广播**，请先拔出硬件，再点击「广播交易」或复制原始交易十六进制自行广播。

密钥标签不会被保存或显示，请自己记住。它的作用是防止选错密钥，不是额外的密码。

## 网络与隐私

Rust 核心库（`wallet-core`）不发起任何网络请求。桌面端 WebView（`rust/crates/wallet-desktop/src/ui/index.html`）与 Android 原生 `OkHttpClient`（全局禁用 HTTP 重定向并强制 HTTPS）直接访问以下服务：

- Ethereum：`ethereum-rpc.publicnode.com`、`eth.blockscout.com`
- BSC：`bsc-rpc.publicnode.com`、`api.routescan.io`
- TRON：`api.trongrid.io`

在 Android 端「设置与安全」页可直接配置自定义 HTTPS RPC 节点（自动校验 `eth_chainId`）与可选 `TronGrid API Key`；桌面端可修改 `rust/crates/wallet-desktop/src/ui/index.html` 顶部常量切换节点。

## 当前限制

- 只支持 Ethereum 主网、BSC 主网与 TRON 主网，资产仅 ETH / BNB / TRX 与各链上的 USDT
- ETH / BSC 使用 Legacy (EIP-155) 交易，暂不支持 EIP-1559
- Android 端仅支持只读导入与硬件签名，不支持在手机上新建密钥（`create_account`）、管理 DKEK 或编辑 `tags` / `chain_tags`
- 桌面端在 macOS（OpenSC）测试，Android 端面向 `arm64-v8a`（Android 10+ / GrapheneOS，16 KB 页对齐与 MTE）
- 没有可复现容器构建，也不提供官方签名二进制发布包，请自行从源码编译

## 工作区与开发测试

`rust/Cargo.toml` 为 Cargo Workspace，包含 `crates/wallet-core`、`crates/wallet-desktop` 与 `crates/wallet-android-ffi`：

```bash
# Rust 测试、Mock 演示与静态检查
cd rust
cargo test                         # wallet-core + wallet-desktop 测试
cargo test -p wallet-core          # CCID、OpenSC 黄金向量、PKCS#15、三链与存储单测
cargo test -p wallet-android-ffi   # UniFFI 错误映射与脱敏单测
cargo run -p wallet-core --example demo
cargo clippy --workspace --all-targets -- -D warnings

# Android 离线 JVM 单元测试与 Lint（需先生成 UniFFI Kotlin 绑定）
cd ..
./android/scripts/build-android.sh so-only
cd android
./gradlew testDebugUnitTest lintDebug
```

技术架构详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，Android 编译与真机安全验证详见 [docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md)。

## 安全问题反馈

发现安全漏洞请按 [SECURITY.md](SECURITY.md#安全策略) 私下报告，不要提交公开 Issue。

## 开源协议

本项目以 [The Unlicense](LICENSE) 发布到公有领域：你可以复制、修改、发布、商用、闭源再分发，无需署名，也无需保留许可声明。

## 免责声明

本软件按「原样」提供，不附带任何形式的担保。使用本软件造成的任何资产损失，作者不承担责任。转账前请先用小额测试。

Nitrokey 是 Nitrokey GmbH 的商标，SmartCard-HSM 是 CardContact Systems GmbH 的商标，本项目与它们没有任何关联。
