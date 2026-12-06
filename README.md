# NitrokeyHSM2-Wallet

**English** | [简体中文](README.zh-CN.md)

A macOS desktop client and native Android (USB-C OTG) companion client that turn a Nitrokey HSM 2 into an ETH / BSC / TRON hardware wallet. Private keys are generated and used for signing strictly inside the HSM chip; software on your computer or phone only ever sees public keys and signatures.

> [!WARNING]
> This is a personal hobby project. It has not been audited by any third party and is not affiliated with Nitrokey GmbH or CardContact.
> **If you are protecting real, valuable assets, buy a dedicated blockchain hardware wallet.** See [Why this project exists](#why-this-project-exists) for the reasons.

## Why this project exists

Honestly, the reason is simple: I happened to have a Nitrokey HSM 2 lying around.

It is a general-purpose HSM meant for PKI, CA root keys and code signing. But it supports the secp256k1 curve, which is exactly the curve Ethereum and TRON use. The device was already in the drawer and "the private key never leaves the chip" came for free, so I wrote a client to turn it into a usable cold-signing wallet — first on macOS, and now with a companion native Android app (built for GrapheneOS) so you can check balances while away from your desk and sign on the go over USB-C OTG.

### Why not just use a mobile software wallet

A typical mobile wallet ultimately keeps its private key or seed phrase on the phone. Even with Secure Enclave / StrongBox, the seed phrase still passes through app memory during creation, backup and recovery. Meanwhile iOS and Android 0days keep coming, and ordinary users have no way to be certain a phone is clean.

The HSM approach keeps the private key inside the smart-card chip: no interface can read the plaintext key back out. On Android, the client takes this boundary a step further by being **read-only import + hardware signing only** (keys and DKEK backups are still created only on desktop), using pure native Jetpack Compose + OkHttp with **no WebView** and **no `CAMERA` permission**, and communicating with the Nitrokey HSM 2 directly via a pure-Rust USB CCID / SmartCard-HSM engine.

### But it is not a dedicated hardware wallet

An HSM guarantees the key can't be stolen. It does not guarantee that what gets signed is the transaction you meant to sign:

- **No screen, no buttons.** Transactions are built and hashed on the computer or phone; the HSM only sees a 32-byte digest. If the host device is compromised, malware can swap the recipient address the moment you click sign, and the HSM has no way to notice.
- **The PIN is entered on the computer or phone.** A keylogger or compromised OS/IME can capture it while the device is plugged in.
- **Transient memory boundaries.** On Android, `PIN` and `CKA_LABEL` pass briefly through ART heap strings and UniFFI `RustBuffer` / JNA allocations before being zeroed (GrapheneOS `hardened_malloc` zeroes freed allocations immediately; stock Android does not guarantee byte-level zeroing on free).
- **No seed phrase.** If the device is lost or broken, recovery depends on whether you set up a DKEK backup on desktop in advance.

Hardware wallets such as Ledger, Trezor, Keystone and OneKey parse and show the recipient and amount **on the device's own screen**, require a physical confirmation on the device, and offer standard seed-phrase backup. This project can do none of that.

**Bottom line:** this project is for geeks who happen to own an HSM, want to understand hardware signing end to end, and are willing to take the risk themselves. For real assets, use a dedicated hardware wallet.

## Features

- **Desktop (macOS) + Native Android (Kotlin / Jetpack Compose)**: shared offline Rust core (`wallet-core`) with zero network dependencies in Rust
- **Desktop key lifecycle**: create `secp256k1` keys inside the HSM (`create_account`), import existing keys, and manage desktop DKEK backups via OpenSC
- **Android read-only import & hardware signing**: import desktop-created keys via USB-C OTG (`CKA_ID` + `CKA_LABEL` + `PIN`) using a pure-Rust CCID (runtime T=1 TPDU + Short/Extended APDU) and read-only PKCS#15 engine — zero writes to HSM flash on mobile
- **Multi-chain support**: balances, history, fee/TRON energy estimation, hardware signing, and manual broadcast for ETH, USDT (ERC-20), BNB, USDT (BEP-20), TRX, and USDT (TRC-20)
- **Watch-only**: viewing balances and receiving QR codes (no camera permission) doesn't need the device; only key operations ask for the PIN
- **Strict verification**: before signing, the public key is read back from the device and compared byte-for-byte with the local cache, and the recovered sender address from the signature is verified before returning the raw transaction
- **Android hardening**: `FLAG_SECURE`, `filterTouchesWhenObscured`, `IME_FLAG_NO_PERSONALIZED_LEARNING`, zero auto-retry on `INS_VERIFY`, final-try power-off confirmation, configurable HTTPS RPCs + optional TronGrid API key

## Security at a glance

| Threat | Protected | Notes |
| --- | --- | --- |
| Compromised computer / phone steals the private key | ✅ | The key never leaves the HSM; no key material exists on the host |
| Local cache file leaks | ✅ | `wallet_cache.json` holds only public keys, addresses, and optional local nicknames — no PIN or key label (`allowBackup="false"` on Android) |
| Device stolen | ⚠️ | Needs the User PIN; locks after the retry limit (3 by default); Android blocks auto-retry and power-cycles before the final try |
| Compromised computer / phone alters the transaction | ❌ | No screen on the HSM, so recipient and amount can't be verified independently |
| Compromised computer / phone captures the PIN | ❌ | Unplug the device immediately after signing (Android powers off ICC on exit) |
| Device lost or broken | ⚠️ | No seed phrase; relies on a DKEK backup set up beforehand on desktop |

Full details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#安全设计) and [docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md#6-移动端无屏硬件威胁模型与内存残留披露) (Chinese).

## Quick start

### 1. macOS Desktop

#### Requirements

- macOS 11+
- Rust toolchain (`rust/rust-toolchain.toml` pins `1.99.0`)
- [OpenSC](https://github.com/OpenSC/OpenSC) (`opensc-pkcs11.so`, `pkcs11-tool`, `sc-hsm-tool`)
- Nitrokey HSM 2 (or another SmartCard-HSM compatible device)

```bash
brew install --cask opensc
```

The desktop app looks for `opensc-pkcs11.so` in `/Library/OpenSC/lib`, `/usr/local/lib`, `/opt/homebrew/lib` and `/usr/lib`, in that order. Set `PKCS11_MODULE` to override.

#### Build and run

```bash
cd rust
cargo run -p wallet-desktop --release

# Or bundle as a .app and install into /Applications
./scripts/bundle-macos.sh             # add --no-install to bundle only
```

The bundle script uses ad-hoc signing and is only meant for your own machine.

#### Initialize the device (desktop only, optional)

Only needed for a new device or a reset. **Initializing wipes every key on the device.**

```bash
# SO-PIN must be 16 hex digits; User PIN at least 6 digits
sc-hsm-tool --initialize --so-pin <16-hex-SO-PIN> --pin <User-PIN>
```

Don't keep the factory default PINs. If you want to back up keys, set up a DKEK **before** generating keys, following the [Nitrokey docs](https://docs.nitrokey.com/). Only keys generated afterwards can be exported in wrapped form.

Keys can be created in the desktop client, or created on the command line and then imported on desktop or Android:

```bash
# --id is hex: 0x14 is CKA_ID 20 in the client
pkcs11-tool --module /Library/OpenSC/lib/opensc-pkcs11.so --login \
  --keypairgen --key-type EC:secp256k1 --label <label> --id 14
```

#### Desktop environment variables

| Variable | Description |
| --- | --- |
| `PKCS11_MODULE` | Path to the PKCS#11 library; auto-detected by default |
| `HSM_SN` | Select the device by token serial number, for when several smart cards are plugged in |
| `HSM_SLOT` | Use this PKCS#11 slot ID directly; takes precedence over `HSM_SN` |
| `WALLET_CACHE_PATH` | Local cache path; defaults to `~/Library/Application Support/nitrokey-wallet/wallet_cache.json` |

### 2. Android (Source-Only Self-Build)

We do **not** publish pre-built signed APKs. Build from source using the locked toolchain (`Rust 1.99.0`, `cargo-ndk 3.5.4`, Android NDK `27.2.12479018`, JDK `17`, Gradle `8.11.1`):

```bash
./android/scripts/build-android.sh debug    # or release / so-only
```

See [docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md) for full instructions covering:
- Toolchain setup and Gradle wrapper bootstrap
- 16 KB ELF page alignment checks (`llvm-readelf -l`) and manifest permission verification
- GrapheneOS sideloading, USB-C port settings, MTE testing, and read-only `测试 HSM 连接` diagnostics

## Usage

The UI is currently in Chinese:

1. **Desktop setup**: Plug in the HSM, click "添加账户" to create or import a `secp256k1` key (`CKA_LABEL`, `CKA_ID` `0-254`, `PIN`).
2. **Android import**: Unlock your phone, plug in the Nitrokey HSM 2 via USB-C OTG, tap "导入账户", and enter `CKA_ID`, `CKA_LABEL`, `PIN`, and an optional local nickname. The hardware session powers off immediately afterward.
3. **Watch-only**: Once imported, unplug the HSM. You can check balances, history, local nicknames, and receive QR codes offline from the HSM.
4. **Sign & broadcast**: Build a transfer, plug in the HSM on the full-screen confirmation route, verify recipient, amount, and fee, and enter `CKA_LABEL` + `PIN`. Signed transactions are **never broadcast automatically** — unplug the HSM, then tap broadcast or copy the raw hex.

The key label is never stored or displayed, so remember it yourself. It guards against picking the wrong key; it is not an extra password.

## Network and privacy

The Rust core (`wallet-core`) makes no network requests. The desktop WebView (`rust/crates/wallet-desktop/src/ui/index.html`) and Android `OkHttpClient` (`ChainRpcClient.kt`, with redirects disabled and HTTPS-only enforced) talk directly to:

- Ethereum: `ethereum-rpc.publicnode.com`, `eth.blockscout.com`
- BSC: `bsc-rpc.publicnode.com`, `api.routescan.io`
- TRON: `api.trongrid.io`

On Android, you can configure custom HTTPS RPC URLs (verified against `eth_chainId`) and an optional `TRON-PRO-API-KEY` directly in Settings ("设置与安全"). On desktop, edit the constants at the top of `rust/crates/wallet-desktop/src/ui/index.html`.

## Current limitations

- Ethereum mainnet, BSC mainnet and TRON mainnet only; assets limited to ETH / BNB / TRX and USDT on each chain
- ETH / BSC use Legacy (EIP-155) transactions; EIP-1559 is not supported
- Android supports read-only key import and signing only (no on-device `create_account`, DKEK management, or `tags`/`chain_tags` editor)
- Desktop tested on macOS with OpenSC; Android targets `arm64-v8a` (Android 10+ / GrapheneOS with 16 KB page alignment and MTE)
- No reproducible container builds and no signed release binaries; build from source yourself

## Workspace & Development

`rust/Cargo.toml` is a Cargo Workspace containing `crates/wallet-core`, `crates/wallet-desktop`, and `crates/wallet-android-ffi`:

```bash
# Rust tests, mock demo, and lints
cd rust
cargo test                         # wallet-core + wallet-desktop tests
cargo test -p wallet-core          # CCID, OpenSC golden fixtures, PKCS#15, chains, storage
cargo test -p wallet-android-ffi   # UniFFI error mapping & redaction tests
cargo run -p wallet-core --example demo
cargo clippy --workspace --all-targets -- -D warnings

# Android unit tests & lint (requires UniFFI Kotlin bindings generated first)
cd ..
./android/scripts/build-android.sh so-only
cd android
./gradlew testDebugUnitTest lintDebug
```

Technical architecture is documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (Chinese), and Android build & verification details are in [docs/ANDROID_BUILD.md](docs/ANDROID_BUILD.md) (Chinese).

## Security

Found a vulnerability? Please report it privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

Released into the public domain under [The Unlicense](LICENSE). You may copy, modify, publish, sell, or redistribute it, closed-source or not, with no attribution and no need to keep the license notice.

## Disclaimer

This software is provided "as is", without warranty of any kind. The authors are not responsible for any loss of assets resulting from its use. Test with small amounts before making real transfers.

Nitrokey is a trademark of Nitrokey GmbH, and SmartCard-HSM is a trademark of CardContact Systems GmbH. This project is not affiliated with either.
