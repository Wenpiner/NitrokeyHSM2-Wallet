use std::collections::{BTreeMap, HashMap};
use std::fmt;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 账户允许的 CKA_ID 上限（单字节，0..=254）
pub const MAX_KEY_ID: u8 = 254;

/// 以「十进制 (0x十六进制)」展示 CKA_ID，方便与 pkcs11-tool --id（十六进制）对照
pub fn fmt_key_id(id: u8) -> String {
    format!("{} (0x{:02x})", id, id)
}

/// 解析用户输入的 CKA_ID：十进制 "20" 或十六进制 "0x14"，必须小于 255
pub fn parse_key_id(input: &str) -> Result<u8> {
    let s = input.trim();
    let n = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) if !h.is_empty() => u32::from_str_radix(h, 16),
        _ if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse::<u32>(),
        _ => return Err(anyhow!("CKA_ID 格式无效，请输入 0-{} 的整数", MAX_KEY_ID)),
    }
    .map_err(|_| anyhow!("CKA_ID 超出范围 (0-{})", MAX_KEY_ID))?;
    u8::try_from(n)
        .ok()
        .filter(|&v| v <= MAX_KEY_ID)
        .ok_or_else(|| anyhow!("CKA_ID 超出范围 (0-{})", MAX_KEY_ID))
}

/// 多链账户模型：以设备内密钥的 CKA_ID 作为账户标识 (1 个 CKA_ID = 1 个多链账户)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSlot {
    /// PKCS#11 CKA_ID (0-254)；兼容旧缓存中的 slot_id 字段
    #[serde(alias = "slot_id")]
    pub key_id: u8,
    pub account_name: String,
    pub public_key_hex: String,
    pub eth_address: String,
    pub tron_address: String,
    /// 本地账户级标签（纯本地展示用，与设备内 PKCS#11 CKA_LABEL 无关）
    #[serde(default)]
    pub tags: Vec<String>,
    /// 本地链级标签：chain ("ETH" | "BSC" | "TRON") -> 标签列表
    #[serde(default)]
    pub chain_tags: BTreeMap<String, Vec<String>>,
}

/// 本地 Watch-only 钱包缓存
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceWalletCache {
    pub device_id: String,
    pub device_name: String,
    pub last_sync_timestamp: u64,
    pub slots: Vec<AccountSlot>,
}

/// ECDSA secp256k1 签名结果
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EcdsaSignatureResult {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub v: u8, // 0 或 1 (Recovery ID)
}

/// 密码安全擦除容器 (私有字节缓冲，离开作用域时由 zeroize 自动清零，绝不实现 Serialize)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SafePin {
    bytes: Vec<u8>,
}

impl SafePin {
    pub fn from_bytes(mut bytes: Vec<u8>) -> std::result::Result<Self, WalletError> {
        if bytes.is_empty() {
            bytes.zeroize();
            return Err(WalletError::InvalidInput {
                message: "PIN 不能为空".into(),
            });
        }
        if bytes.len() > 64 {
            bytes.zeroize();
            return Err(WalletError::InvalidInput {
                message: "PIN 长度不能超过 64 字节".into(),
            });
        }
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SafePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SafePin([REDACTED])")
    }
}

/// 密钥标签安全擦除容器 (UTF-8 首尾空白裁剪及非空校验，离开作用域自动清零)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizingLabel {
    bytes: Zeroizing<Vec<u8>>,
}

impl ZeroizingLabel {
    pub fn from_bytes(mut bytes: Vec<u8>) -> std::result::Result<Self, WalletError> {
        let parsed = std::str::from_utf8(&bytes).map(|s| s.trim().as_bytes().to_vec());
        bytes.zeroize();
        let trimmed = match parsed {
            Ok(v) => v,
            Err(_) => {
                return Err(WalletError::InvalidInput {
                    message: "密钥标签 (Key Label) 必须是有效 UTF-8".into(),
                })
            }
        };
        if trimmed.is_empty() {
            return Err(WalletError::InvalidInput {
                message: "密钥标签 (Key Label) 不能为空".into(),
            });
        }
        Ok(Self {
            bytes: Zeroizing::new(trimmed),
        })
    }

    pub fn from_str_trimmed(s: &str) -> std::result::Result<Self, WalletError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(WalletError::InvalidInput {
                message: "密钥标签 (Key Label) 不能为空".into(),
            });
        }
        Ok(Self {
            bytes: Zeroizing::new(trimmed.as_bytes().to_vec()),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_str(&self) -> &str {
        // 构造时已校验过 UTF-8
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl fmt::Debug for ZeroizingLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingLabel([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainKind {
    Eth,
    Bsc,
    Tron,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetKind {
    Native,
    Usdt,
}

/// 前端/移动端展示用的账户视图（不包含硬件私钥的 CKA_LABEL）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountView {
    pub key_id: u8,
    pub account_name: String,
    pub eth_address: String,
    pub tron_address: String,
    pub tags: Vec<String>,
    pub chain_tags: HashMap<String, Vec<String>>,
}

impl From<&AccountSlot> for AccountView {
    fn from(s: &AccountSlot) -> Self {
        Self {
            key_id: s.key_id,
            account_name: s.account_name.clone(),
            eth_address: s.eth_address.clone(),
            tron_address: s.tron_address.clone(),
            tags: s.tags.clone(),
            chain_tags: s.chain_tags
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

/// 前端/移动端展示用的钱包视图（包含所有账户）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletView {
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub accounts: Vec<AccountView>,
    pub last_sync_timestamp: u64,
    pub quarantined_corrupt_file: Option<String>,
}

impl WalletView {
    pub fn from_cache(cache: &DeviceWalletCache) -> Self {
        Self {
            device_id: Some(cache.device_id.clone()),
            device_name: Some(cache.device_name.clone()),
            accounts: cache.slots.iter().map(AccountView::from).collect(),
            last_sync_timestamp: cache.last_sync_timestamp,
            quarantined_corrupt_file: None,
        }
    }

    pub fn empty(quarantined_corrupt_file: Option<String>) -> Self {
        Self {
            device_id: None,
            device_name: None,
            accounts: Vec::new(),
            last_sync_timestamp: 0,
            quarantined_corrupt_file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcidDescriptorInfo {
    pub usb_vid: u16,
    pub usb_pid: u16,
    pub dw_features: u32,
    pub dw_max_ccid_message_length: u32,
    pub w_max_packet_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HsmDiagnostics {
    pub usb_vid: u16,
    pub usb_pid: u16,
    pub atr_hex: String,
    pub ccid_exchange_mode: String,
    pub applet_selected: bool,
    pub pin_retries_remaining: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronFeeInput {
    pub sim_energy_used: u64,
    pub account_energy_remaining: u64,
    pub energy_fee_sun: u64,
    pub net_fee_sun: u64,
    pub free_net_remaining: u64,
    pub staked_net_remaining: u64,
    pub trx_balance_sun: u64,
    pub transfer_amount_sun: u64,
    pub to_activated: bool,
    pub is_usdt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronFeeEstimate {
    pub estimated_bandwidth: u64,
    pub bandwidth_burn_sun: u64,
    pub energy_burn_sun: u64,
    pub activation_fee_sun: u64,
    pub total_fee_sun: u64,
    pub exceeds_fee_limit_block: bool,
    pub insufficient_trx_for_fee: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignTxRequest {
    Eth {
        chain_id: u64,
        key_id: u8,
        to: String,
        asset: AssetKind,
        amount: String,
        nonce: u64,
        gas_price_wei: String,
        gas_limit: u64,
    },
    Tron {
        key_id: u8,
        to: String,
        asset: AssetKind,
        amount: String,
        block_number: u64,
        block_id_hex: String,
        block_timestamp_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTxResult {
    pub raw_tx_hex: String,
    pub tx_id: String,
    pub from: String,
    pub device_sn_mismatch_warning: Option<String>,
    pub tron_expiration_ms: Option<u64>,
}

/// USB Bulk 底层通信错误（7 种）
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsbIoError {
    #[error("未检测到 Nitrokey HSM 2 USB 设备")]
    NoDevice,
    #[error("检测到多台 Nitrokey HSM 2 设备，请仅保留一台连接")]
    MultipleDevices,
    #[error("USB 设备访问权限被拒绝")]
    PermissionDenied,
    #[error("USB 设备已断开连接")]
    Disconnected,
    #[error("USB 传输超时")]
    Timeout,
    #[error("操作已取消")]
    Cancelled,
    #[error("USB I/O 失败: {message}")]
    IoFailure { message: String },
}

/// 钱包核心错误枚举（19 种；严禁在任何错误消息中回显 PIN 或 CKA_LABEL）
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WalletError {
    #[error("未检测到 Nitrokey HSM 2 设备")]
    NoDevice,
    #[error("检测到多台 CCID 设备，请仅保留一台 Nitrokey HSM 2")]
    MultipleDevices,
    #[error("USB 访问权限被拒绝")]
    UsbPermissionDenied,
    #[error("USB 设备连接已断开")]
    UsbDisconnected,
    #[error("操作已取消")]
    UsbCancelled,
    #[error("USB 通信超时")]
    UsbTimeout,
    #[error("不支持的 CCID 交换模式 (dwFeatures=0x{dw_features:08x})")]
    UnsupportedCcidExchangeMode { dw_features: u32 },
    #[error("未找到 SmartCard-HSM Applet")]
    AppletNotFound,
    #[error("设备 User PIN 尚未初始化")]
    PinNotInitialized,
    #[error("User PIN 已被锁定，请在桌面端使用 sc-hsm-tool 与 SO-PIN 解锁")]
    PinLocked,
    #[error("PIN 仅剩最后 1 次尝试机会，需要二次确认后重新输入 PIN")]
    FinalTryConfirmationRequired,
    #[error("PIN 错误，剩余尝试机会: {retries_remaining} 次")]
    InvalidPin { retries_remaining: u8 },
    #[error("设备中未找到标签与该 CKA_ID 匹配的 secp256k1 密钥")]
    KeyNotFound,
    #[error("标签与 CKA_ID 匹配到多个密钥对象，无法确定唯一账户")]
    AmbiguousKeyMatch,
    #[error("设备中该密钥的公钥与本地缓存不一致")]
    PublicKeyMismatch,
    #[error("该公钥已作为 ID {} 导入", fmt_key_id(*.existing_key_id))]
    DuplicatePublicKey { existing_key_id: u8 },
    #[error("参数无效: {message}")]
    InvalidInput { message: String },
    #[error("HSM 协议错误 ({stage}, SW={sw:?}): {message}")]
    ProtocolError {
        stage: String,
        sw: Option<u16>,
        message: String,
    },
    #[error("本地存储错误: {message}")]
    StorageError { message: String },
}

impl From<UsbIoError> for WalletError {
    fn from(err: UsbIoError) -> Self {
        match err {
            UsbIoError::NoDevice => WalletError::NoDevice,
            UsbIoError::MultipleDevices => WalletError::MultipleDevices,
            UsbIoError::PermissionDenied => WalletError::UsbPermissionDenied,
            UsbIoError::Disconnected => WalletError::UsbDisconnected,
            UsbIoError::Timeout => WalletError::UsbTimeout,
            UsbIoError::Cancelled => WalletError::UsbCancelled,
            UsbIoError::IoFailure { message } => WalletError::ProtocolError {
                stage: "STAGE_USB_IO".into(),
                sw: None,
                message,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_id_accepts_dec_and_hex() {
        assert_eq!(parse_key_id("20").unwrap(), 20);
        assert_eq!(parse_key_id(" 0x14 ").unwrap(), 20);
        assert_eq!(parse_key_id(" 0X14 ").unwrap(), 20);
        assert_eq!(parse_key_id("0").unwrap(), 0);
        assert_eq!(parse_key_id("254").unwrap(), 254);
    }

    #[test]
    fn parse_key_id_rejects_invalid() {
        for bad in ["255", "0xff", "256", "-1", "", "abc", "1.5", "0x", "20a"] {
            assert!(parse_key_id(bad).is_err(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn safe_pin_and_zeroizing_label_validation_and_redaction() {
        assert!(SafePin::from_bytes(vec![]).is_err());
        assert!(SafePin::from_bytes(vec![b'1'; 65]).is_err());
        let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
        assert_eq!(pin.as_bytes(), b"648219");
        assert!(!format!("{:?}", pin).contains("648219"));

        assert!(ZeroizingLabel::from_bytes(b"   ".to_vec()).is_err());
        assert!(ZeroizingLabel::from_bytes(vec![0xff, 0xfe]).is_err());
        let label = ZeroizingLabel::from_bytes("  主钱包🔑 \n".as_bytes().to_vec()).unwrap();
        assert_eq!(label.as_str(), "主钱包🔑");
        assert!(!format!("{:?}", label).contains("主钱包"));
    }
}
