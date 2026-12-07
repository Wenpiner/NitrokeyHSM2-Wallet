# Android 源码编译、验证与安全指南

本文档面向希望从源码自行编译 NitrokeyHSM2-Wallet 原生 Android 客户端（APK）的用户与开发者。本项目以 [The Unlicense](../LICENSE) 开源，**不发布预编译签名 APK**，请按本文档自行构建并在真机上核验。

> [!WARNING]
> **移动端只读导入与硬件签名边界：** Android 端仅支持从 Nitrokey HSM 2 **只读导入**桌面端已创建的 `secp256k1` 密钥并执行硬件片上签名；**不在手机端创建新密钥（`create_account`）或初始化/管理 DKEK**。请先在桌面端完成 HSM 初始化、`DKEK` 备份与密钥生成。

---

## 1. 锁定工具链与核心依赖版本

编译脚本 [`android/scripts/build-android.sh`](../android/scripts/build-android.sh) 与 [`rust/rust-toolchain.toml`](../rust/rust-toolchain.toml)、[`android/gradle/libs.versions.toml`](../android/gradle/libs.versions.toml) 锁定了以下版本：

| 组件 | 锁定版本 | 配置来源 / 说明 |
|---|---|---|
| Rust 工具链 | `1.99.0` + `aarch64-linux-android` | `rust/rust-toolchain.toml` |
| `cargo-ndk` | `3.5.4` | `cargo install cargo-ndk --version 3.5.4 --locked` |
| Android NDK | `27.2.12479018`（r27c） | 原生支持 Android 15/16 16 KB ELF 页对齐 |
| JDK | `17`（如 Eclipse Temurin 17） | `compileOptions` / `jvmTarget = "17"` |
| Gradle / AGP | `8.11.1` / `8.7.3` | `gradle-wrapper.properties` & `libs.versions.toml` |
| Kotlin | `2.1.0` | Compose、Parcelize、`kotlinx-serialization` 插件 |
| UniFFI | `0.28.3`（`proc-macro` + `uniffi-bindgen`） | `rust/crates/wallet-android-ffi/Cargo.toml` |
| JNA | `net.java.dev.jna:jna:5.16.0@aar` | `>= 5.15.0` 确保 `libjnidispatch.so` 满足 16 KB 页对齐 |
| Compose BOM / Navigation | `2025.01.00` / `2.8.5` | Jetpack Compose Material 3 与全屏路由导航 |
| OkHttp / `kotlinx-serialization-json` | `4.12.0` / `1.7.3` | HTTPS RPC 客户端（禁用重定向）与纯 Kotlin JSON 解析 |
| ZXing Core / CameraX | `3.5.3` / `1.4.1` | 本地收款地址二维码生成，以及按需申请 `CAMERA` 权限的本地扫码识别（无 Play Services） |

其他 Android SDK 要求：`compileSdk = 35`、`targetSdk = 35`、`minSdk = 29`（Android 10+），默认仅构建 `arm64-v8a`。

---

## 2. 环境准备（macOS / Linux）

### 2.1 安装 Rust 与 `cargo-ndk`

```bash
# 安装 rustup 后，进入 rust/ 目录会自动按 rust-toolchain.toml 安装 1.99.0 与 aarch64-linux-android
cd rust
rustup show
rustup target list --installed | grep aarch64-linux-android

# 安装锁定版本的 cargo-ndk
cargo install cargo-ndk --version 3.5.4 --locked
```

### 2.2 安装 JDK 17、Android SDK 35 与 NDK `27.2.12479018`

* **JDK 17**：确保 `java -version` 输出主版本为 `17`（macOS 可使用 Temurin 17 并设置 `JAVA_HOME`）。
* **Android SDK 与 NDK**：安装 Android Platform `android-35`、Build-Tools `35.x` 及 NDK `27.2.12479018`：

```bash
sdkmanager "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018"
```

环境变量示例（按本机 SDK 路径调整）：

```bash
export ANDROID_HOME="$HOME/Android/Sdk"            # macOS 常见为 "$HOME/Library/Android/sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/build-tools/35.0.0:$PATH"
```

### 2.3 生成 Gradle Wrapper（若仓库未包含 `gradlew`）

[`android/gradle/wrapper/gradle-wrapper.properties`](../android/gradle/wrapper/gradle-wrapper.properties) 已锁定 `gradle-8.11.1-bin.zip`。如果当前工作区尚未生成 `android/gradlew` 或 `android/gradle/wrapper/gradle-wrapper.jar`，请先使用本机安装的 Gradle 8.11.1（或兼容版本）初始化 Wrapper：

```bash
cd android
gradle wrapper --gradle-version 8.11.1
chmod +x gradlew
```

---

## 3. 从源码编译与产物验证

统一构建入口为 [`android/scripts/build-android.sh`](../android/scripts/build-android.sh)，支持 `so-only`、`debug`、`release` 三个子命令。脚本会自动校验 `Rust 1.99.0`、`aarch64-linux-android`、`cargo-ndk 3.5.4`、NDK `27.2.12479018` 与 `JDK 17`。

### 3.1 仅编译 Rust `.so` 与 UniFFI Kotlin 绑定（`so-only`）

```bash
./android/scripts/build-android.sh so-only
```

该命令会执行：
1. `cargo ndk -t arm64-v8a -o ../android/app/src/main/jniLibs build --release -p wallet-android-ffi`（目标限定配置 [`rust/.cargo/config.toml`](../rust/.cargo/config.toml) 会自动向 `aarch64-linux-android` 传递 `-C link-arg=-Wl,-z,max-page-size=16384`，同时保留未 strip 符号于 `rust/target/aarch64-linux-android/release/libnitrokey_wallet_core.so`）。
2. `cargo run -p wallet-android-ffi --bin uniffi-bindgen -- generate --library ../android/app/src/main/jniLibs/arm64-v8a/libnitrokey_wallet_core.so --language kotlin --out-dir ../android/app/build/generated/uniffi/kotlin`。
3. 调用 NDK 的 `llvm-readelf -l` 校验 `android/app/src/main/jniLibs/arm64-v8a/libnitrokey_wallet_core.so` 所有 `PT_LOAD` 段对齐均为 `0x4000`（16 KB）。

### 3.2 编译 Debug / Release APK

```bash
# 编译 Debug APK
./android/scripts/build-android.sh debug

# 编译 Release APK（开启 R8 混淆与资源压缩）
./android/scripts/build-android.sh release
```

输出路径：
* Debug APK：`android/app/build/outputs/apk/debug/app-debug.apk`
* Release 未签名 APK：`android/app/build/outputs/apk/release/app-release-unsigned.apk`

> [!NOTE]
> `release` 构建产物为未签名 APK。若需安装到 GrapheneOS 真机，请使用你自己的签名密钥通过 `zipalign`（已由 AGP 完成）与 `apksigner` 签名：
> ```bash
> apksigner sign --ks /path/to/your-release.jks \
>   --out android/app/build/outputs/apk/release/app-release-signed.apk \
>   android/app/build/outputs/apk/release/app-release-unsigned.apk
> ```
> 请勿将 `*.jks` 或 `*.keystore` 提交至仓库。

### 3.3 16 KB ELF 页对齐手动验证

`build-android.sh debug` / `release` 在构建完成后会自动解压 APK，并用 `llvm-readelf -l` 同时检查 `libnitrokey_wallet_core.so` 与 `libjnidispatch.so`。如需手动复核：

```bash
TMP_SO_DIR="$(mktemp -d)"
unzip -q -o android/app/build/outputs/apk/release/app-release-unsigned.apk \
  "lib/arm64-v8a/libnitrokey_wallet_core.so" \
  "lib/arm64-v8a/libjnidispatch.so" \
  -d "$TMP_SO_DIR"

"$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf -l \
  "$TMP_SO_DIR/lib/arm64-v8a/libnitrokey_wallet_core.so" | grep -E 'LOAD'
"$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf -l \
  "$TMP_SO_DIR/lib/arm64-v8a/libjnidispatch.so" | grep -E 'LOAD'
rm -rf "$TMP_SO_DIR"
```

确认两个共享库输出的每个 `LOAD` 行末尾对齐值（`Align`）均为 `0x4000`。同时确认 [`android/app/build.gradle.kts`](../android/app/build.gradle.kts) 已设置 `packaging.jniLibs.useLegacyPackaging = false`，且 [`AndroidManifest.xml`](../android/app/src/main/AndroidManifest.xml) 已设置 `android:extractNativeLibs="false"`。

### 3.4 清单、权限与静态安全审计

对产出的 APK 执行 `aapt2` 与 `apkanalyzer` 校验，确保零多余权限与备份排除生效：

```bash
aapt2 dump badging android/app/build/outputs/apk/release/app-release-unsigned.apk
apkanalyzer manifest print android/app/build/outputs/apk/release/app-release-unsigned.apk
```

核对项：
* 仅申请 `android.permission.INTERNET`、按需使用的 `android.permission.CAMERA`（仅点击扫码时请求运行时授权）与 `android.permission.REQUEST_INSTALL_PACKAGES`（仅用于设置页固定 GitHub 仓库 `Wenpiner/NitrokeyHSM2-Wallet` Release 经过 `SHA256SUMS.txt` 校验后的应用内安装更新），且声明 `<uses-feature android:name="android.hardware.usb.host" android:required="false" />` 与 `<uses-feature android:name="android.hardware.camera" android:required="false" />`；
* `<application>` 包含 `android:allowBackup="false"`、`android:extractNativeLibs="false"` 与 `android:networkSecurityConfig="@xml/network_security_config"`（全应用禁止明文 HTTP）。

### 3.5 GitHub Actions 云端编译与发布（无需本地 NDK）

如果不想在本机安装 Android SDK / NDK 与 Rust 交叉编译工具链，可以直接使用仓库的 GitHub Actions 工作流（`.github/workflows/android-apk.yml`，**Android APK Build & Release**）在 `ubuntu-latest` 云端完成完整编译与校验。

1. **触发方式**：
   * **自动构建**：向 `main` 分支 `push` 或提交 `pull_request`（改动涉及 `android/**`、`rust/**` 或 `.github/workflows/android-apk.yml`）时自动运行，并上传名为 `nitrokey-hsm2-wallet-android-apks` 的工作流产物（默认保留 30 天）。
   * **手动触发**：在 GitHub 仓库进入 **Actions → Android APK Build & Release → Run workflow**，可勾选 `publish_release`（是否同时创建/更新 GitHub Release）并填写可选的 `release_tag`（如 `android-v0.1.0`，留空时默认使用 `android-build-<run_number>`）。
   * **Tag 触发自动发布 Release**：推送匹配 `android-v*` 或 `v*` 的标签时自动编译并发布 GitHub Release：
     ```bash
     git tag android-v0.1.0
     git push origin android-v0.1.0
     ```

2. **产出文件清单（附带 `SHA256SUMS.txt`）**：
   * `nitrokey-hsm2-wallet-arm64-v8a-debug.apk`：无需配置任何签名密钥即可直接下载，可通过 `adb install` 或手机文件管理器直接侧载安装到 Android / GrapheneOS 真机。
   * `nitrokey-hsm2-wallet-arm64-v8a-release-unsigned.apk`：经过 R8 混淆与资源压缩的未签名 Release APK（需使用你自己的密钥签名后才能安装）。
   * `nitrokey-hsm2-wallet-arm64-v8a-release.apk`：当你在自己的 GitHub 仓库设置了以下 4 个可选 Secrets 时，CI 会自动执行 16 KB `zipalign` 与 `apksigner` 签名并产出可直接安装的 Release APK：
     * `ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`
     * 如需自行生成密钥库并转换为 Base64（切勿将 `.jks` / `.keystore` 提交到仓库）：
       ```bash
       keytool -genkeypair -v -keystore release.keystore -alias nitrokey-wallet \
         -keyalg RSA -keysize 4096 -validity 10000
       base64 -i release.keystore | tr -d '\n'   # macOS（Linux 可用 base64 -w 0 release.keystore）
       ```

3. **CI 自动验证范围（全程离线、不接触任何物理 HSM）**：
   * Rust 单元测试、静态检查与演示：`cargo test -p wallet-core`、`cargo test -p wallet-android-ffi`、`cargo clippy -p wallet-core -p wallet-android-ffi --all-targets -- -D warnings`、`cargo run -p wallet-core --example demo`。
   * Android 构建、单测与静态审计：`./scripts/build-android.sh debug`、`./gradlew testDebugUnitTest lintDebug`、`./scripts/build-android.sh release`。
   * 16 KB 页对齐与清单安全校验：通过 `llvm-readelf -l` 检查 `.so` 的 `PT_LOAD` `0x4000` 对齐、通过 `zipalign -c -P 16 -v 4` 检查 APK ZIP 页对齐，并通过 `aapt2` 验证启用了 `allowBackup=false` 与 `extractNativeLibs=false`。

---

## 4. 离线单元测试与静态检查（无需硬件）

在提交或安装真机前，可完全离线运行 Rust 与 Android 单元测试及 Lint：

```bash
# 1. Rust 核心库测试（CCID 状态机、OpenSC 脱敏黄金向量、PKCS#15 解析、存储与三链签名）
cd rust
cargo test -p wallet-core

# 2. Rust UniFFI 桥接层测试（错误映射与脱敏断言）
cargo test -p wallet-android-ffi

# 3. Rust Workspace 严格静态检查（保持 desktop 与 core 无警告）
cargo clippy --workspace --all-targets -- -D warnings

# 4. Android JVM 单元测试（先运行 so-only 或 debug 生成 UniFFI Kotlin 绑定）
cd ../android
./gradlew testDebugUnitTest

# 5. Android Lint 检查（校验 Android 14–16 PendingIntent 与 RECEIVER_NOT_EXPORTED 等）
./gradlew lintDebug
```

> [!CAUTION]
> **关于 [`rust/scripts/capture-phase0.sh`](../rust/scripts/capture-phase0.sh) 的重要提示：**
> 该脚本仅为**可选的 macOS 只读诊断与测试夹具采集辅助脚本**（读取 USB CCID 描述符 `0x21`、上电 ATR、ZLP 行为，并通过不带 `--login` 的 `OPENSC_DEBUG=9 pkcs11-tool -O` 提取公开的 `EF.2F02`/`EF.C4xx`/`EF.CExx` 测试向量）。
> * **切勿对生产环境正在保管资产的 HSM 随意运行未知或实验性采集脚本**；即便它是只读的，生产 HSM 的公共标签与设备序列号同样属于隐私元数据。
> * **严禁在任何自动化测试或诊断脚本中发送带 PIN 载荷的 `INS_VERIFY`（`00 20 00 81 <Lc> <PIN>`）**，以免意外触发错误计数导致 3 次锁定。

---

## 5. GrapheneOS 侧载、USB-C 端口策略与 MTE 验证

### 5.1 侧载安装

1. 如安装自行签名的 Release APK，通过 `adb install android/app/build/outputs/apk/release/app-release-signed.apk` 或本机文件管理器侧载（首次需在 GrapheneOS 系统设置允许对应安装源）。
2. 如在**多用户配置文件 / Owner 之外的 User Profile** 运行，确认该配置文件允许访问 USB 设备与网络权限（GrapheneOS `Settings -> Apps -> Nitrokey Wallet -> Permissions` 中确认授予 `Network` 权限；若禁用 `Network` 权限，应用仍可进行本地 watch-only 与硬件离线签名，仅链上查询与广播会明确提示网络权限被拒）。

### 5.2 `USB-C 端口` 配置与插卡顺序

GrapheneOS 默认会严格限制锁屏状态下的 USB 数据连接：

1. 打开 GrapheneOS **设置 → 安全（Security）→ USB-C 端口（USB-C port）**。
2. 默认策略通常为 **「锁屏时仅充电（Charging-only when locked）」**（推荐保持该默认安全策略，勿设为「永久关闭」）。
3. **操作顺序**：务必**先解锁手机屏幕**，再通过 USB-C OTG 线/转接头插入 Nitrokey HSM 2，并在系统弹窗中确认授权访问 `Nitrokey HSM 2`。若在锁屏状态下提前插入过设备，解锁后需**拔出并重新插拔 USB-C**，系统才会重新枚举 CCID 接口。

### 5.3 MTE（Memory Tagging Extension）真机验证（Pixel 10 Pro XL / ARM64）

本工程以开启硬件 MTE 且关闭兼容模式作为真机稳定性验证基准：

1. 在 GrapheneOS 进入 **设置 → 安全 → 内存标记（Memory tagging / MTE）**，确认系统全局启用 MTE。
2. 进入 **设置 → 应用 → Nitrokey Wallet → 漏洞利用防护（Exploit protection）**：
   * 确认 **开启「内存标记（Memory tagging）」**；
   * 确认 **关闭「漏洞利用防护兼容模式（Exploit protection compatibility mode）」**；
   * 确认启用硬件内存零化（`hardened_malloc` 默认行为）。
3. 启动应用并完整执行以下操作，确认无 `SIGSEGV` / `SEGV_MTESERR` 崩溃：
   * 插入/拔出 Nitrokey HSM 2、系统授权后立即点击取消；
   * 执行「测试 HSM 连接」、导入账户、构造并签名 ETH / BSC / TRON 交易；
   * 在签名进行中或弹窗阶段旋转屏幕、切后台（触发 `onStop`）与强行拔出 USB OTG。

### 5.4 安全只读「测试 HSM 连接」验证

在开始导入密钥或签名转账前，建议先验证物理链路与 Applet 状态：

1. 解锁手机并插入 Nitrokey HSM 2。
2. 打开 App 进入 **「设置与安全」** 页，点击 **「测试 HSM 连接」**（内部调用免 PIN 只读函数 `probe_hsm_diagnostics`）。
3. 核对弹窗输出：
   * `USB VID/PID` 应为 `0x20A0:0x4230`；
   * `ATR` 非空；
   * `CCID 交换模式` 显示设备实际声明的 `TPDU (T=1)`、`Short APDU` 或 `Extended APDU`；
   * `SmartCard-HSM Applet` 显示 `已选中`；
   * `剩余 PIN 重试次数` 正常显示（如 `3`）。
4. 此操作**不发送 `VERIFY PIN`**，也**不枚举卡内任何密钥或标签**，对 HSM 零写入、零重试消耗。

---

## 6. 移动端无屏硬件威胁模型与内存残留披露

在移动设备上使用 Nitrokey HSM 2 之前，请务必理解以下安全边界（应用内「设置与安全」页亦提供相同披露）：

1. **私钥硬件隔离（能防什么）**：
   * 私钥在桌面端于 HSM 芯片内生成，永远不会离开 Nitrokey HSM 2；手机磁盘（`wallet_cache.json`）、`SharedPreferences`、`logcat` 与 APK 中均不存在任何私钥、`PIN` 或 `CKA_LABEL`。
   * 每次导入或签名均先执行硬件 `VERIFY PIN`，严禁对 `INS_VERIFY` 做任何自动重试；剩余 1 次机会时程序会先向 HSM 发送 `IccPowerOff (0x63)` 并清零输入缓冲，要求用户勾选红色高危弹窗并重新输入 PIN 后才允许发起校验；操作完成（含取消与报错）立即 `IccPowerOff` 并提示拔出硬件。
2. **无屏硬件盲签风险（防不住什么）**：
   * **Nitrokey HSM 2 没有独立屏幕和物理确认按键**。交易构建、收款地址与金额展示以及哈希计算全部在手机端完成，HSM 芯片只接收 32 字节摘要。
   * **如果手机系统已被攻陷**（例如遭受 0day 提权或恶意无障碍/系统级植入），攻击者仍无法从 HSM 导出私钥，但**可以篡改界面展示内容诱骗盲签（显示 A 地址、实际签发 B 地址），或在插卡期间截获输入的 PIN**。
   * 应用已移除 `WebView`（无 Chromium/V8 攻击面），`CAMERA` 权限仅在用户主动打开转账扫码时按需请求且全程本地解码（无照片存档/无上传），主窗口及全屏认证页与高危确认弹窗均启用 `FLAG_SECURE`（防截屏/录屏与最近任务预览）及 `filterTouchesWhenObscured`（防界面覆盖点击劫持），密码框启用 `IME_FLAG_NO_PERSONALIZED_LEARNING` 与禁用自动填充，但这些均不能替代专用硬件钱包的独立屏幕物理核对。
3. **跨语言与 ART 堆瞬时内存残留边界**：
   * 输入 `PIN` 与 `CKA_LABEL` 时，Jetpack Compose 文本输入状态在被触发 GC 前可能短暂存在 ART 堆字符串快照；在提交后 Kotlin 层会转换为临时 `ByteArray` 并在 `finally` 块中执行 `.fill(0)`，`onStop` 时也会立即清除界面未提交的凭据缓冲。
   * 经 UniFFI 跨越 Kotlin / JNA / Rust FFI 边界传递 `ByteArray` 时，会短暂经过 JNA / `RustBuffer` 临时缓冲分配；进入 Rust 后立即移入 `SafePin` / `ZeroizingLabel`（`ZeroizeOnDrop`）。在普通 Android 上，临时缓冲释放时不保证立即按字节归零；**在 GrapheneOS 上，`hardened_malloc` 会在释放时立即清零内存页**，从而显著缩短残留窗口。
4. **无助记词恢复机制**：
   * SmartCard-HSM 不使用 BIP-39 助记词；设备损坏或永久锁死只能依赖预先在桌面端设置的 `DKEK` 备份恢复。
