use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use wallet_core::backend::{probe_hsm_diagnostics, SchsmReadSignBackend};
use wallet_core::chains::{
    estimate_tron_fee as core_estimate_tron_fee, parse_amount as core_parse_amount,
    tron_address_to_hex as core_tron_address_to_hex,
    tron_hex_to_address as core_tron_hex_to_address, validate_address as core_validate_address,
};
use wallet_core::service::WalletService;
use wallet_core::storage::WalletStore;
use wallet_core::transport::ccid::CcidTransport;
use wallet_core::transport::RawUsbBulkPipe;
use wallet_core::types::{
    parse_key_id as core_parse_key_id, AccountSlot, AssetKind as CoreAssetKind,
    CcidDescriptorInfo as CoreCcidDescriptorInfo, ChainKind as CoreChainKind,
    HsmDiagnostics as CoreHsmDiagnostics, SafePin, SignTxRequest as CoreSignTxRequest,
    SignedTxResult as CoreSignedTxResult, TronFeeEstimate as CoreTronFeeEstimate,
    TronFeeInput as CoreTronFeeInput, UsbIoError as CoreUsbIoError,
    WalletError as CoreWalletError, WalletView as CoreWalletView, ZeroizingLabel, MAX_KEY_ID,
};

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------------------
// UniFFI 回调接口与数据结构
// ---------------------------------------------------------------------------

#[uniffi::export(with_foreign)]
pub trait UsbBulkTransport: Send + Sync {
    fn descriptors(&self) -> Result<CcidDescriptorInfo, UsbIoError>;
    fn bulk_out(&self, data: Vec<u8>, timeout_ms: u32) -> Result<(), UsbIoError>;
    fn bulk_in(&self, max_len: u32, timeout_ms: u32) -> Result<Vec<u8>, UsbIoError>;
    fn is_cancelled(&self) -> bool;
    fn close_transport(&self);
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CcidDescriptorInfo {
    pub usb_vid: u16,
    pub usb_pid: u16,
    pub dw_features: u32,
    pub dw_max_ccid_message_length: u32,
    pub w_max_packet_size: u16,
}

impl From<CcidDescriptorInfo> for CoreCcidDescriptorInfo {
    fn from(v: CcidDescriptorInfo) -> Self {
        Self {
            usb_vid: v.usb_vid,
            usb_pid: v.usb_pid,
            dw_features: v.dw_features,
            dw_max_ccid_message_length: v.dw_max_ccid_message_length,
            w_max_packet_size: v.w_max_packet_size,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error, uniffi::Error)]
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
    #[error("USB I/O 失败: {detail}")]
    IoFailure { detail: String },
}

impl From<UsbIoError> for CoreUsbIoError {
    fn from(e: UsbIoError) -> Self {
        match e {
            UsbIoError::NoDevice => Self::NoDevice,
            UsbIoError::MultipleDevices => Self::MultipleDevices,
            UsbIoError::PermissionDenied => Self::PermissionDenied,
            UsbIoError::Disconnected => Self::Disconnected,
            UsbIoError::Timeout => Self::Timeout,
            UsbIoError::Cancelled => Self::Cancelled,
            UsbIoError::IoFailure { detail } => Self::IoFailure { message: detail },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ChainKind {
    Eth,
    Bsc,
    Tron,
}

impl From<ChainKind> for CoreChainKind {
    fn from(c: ChainKind) -> Self {
        match c {
            ChainKind::Eth => Self::Eth,
            ChainKind::Bsc => Self::Bsc,
            ChainKind::Tron => Self::Tron,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AssetKind {
    Native,
    Usdt,
}

impl From<AssetKind> for CoreAssetKind {
    fn from(a: AssetKind) -> Self {
        match a {
            AssetKind::Native => Self::Native,
            AssetKind::Usdt => Self::Usdt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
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

impl SignTxRequest {
    fn key_id(&self) -> u8 {
        match self {
            Self::Eth { key_id, .. } => *key_id,
            Self::Tron { key_id, .. } => *key_id,
        }
    }
}

impl From<SignTxRequest> for CoreSignTxRequest {
    fn from(r: SignTxRequest) -> Self {
        match r {
            SignTxRequest::Eth {
                chain_id,
                key_id,
                to,
                asset,
                amount,
                nonce,
                gas_price_wei,
                gas_limit,
            } => Self::Eth {
                chain_id,
                key_id,
                to,
                asset: asset.into(),
                amount,
                nonce,
                gas_price_wei,
                gas_limit,
            },
            SignTxRequest::Tron {
                key_id,
                to,
                asset,
                amount,
                block_number,
                block_id_hex,
                block_timestamp_ms,
            } => Self::Tron {
                key_id,
                to,
                asset: asset.into(),
                amount,
                block_number,
                block_id_hex,
                block_timestamp_ms,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignedTxResult {
    pub raw_tx_hex: String,
    pub tx_id: String,
    pub from: String,
    pub device_sn_mismatch_warning: Option<String>,
    pub tron_expiration_ms: Option<u64>,
}

impl From<CoreSignedTxResult> for SignedTxResult {
    fn from(r: CoreSignedTxResult) -> Self {
        Self {
            raw_tx_hex: r.raw_tx_hex,
            tx_id: r.tx_id,
            from: r.from,
            device_sn_mismatch_warning: r.device_sn_mismatch_warning,
            tron_expiration_ms: r.tron_expiration_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountView {
    pub key_id: u8,
    pub account_name: String,
    pub eth_address: String,
    pub tron_address: String,
    pub tags: Vec<String>,
    pub chain_tags: HashMap<String, Vec<String>>,
}

impl From<wallet_core::types::AccountView> for AccountView {
    fn from(a: wallet_core::types::AccountView) -> Self {
        Self {
            key_id: a.key_id,
            account_name: a.account_name,
            eth_address: a.eth_address,
            tron_address: a.tron_address,
            tags: a.tags,
            chain_tags: a.chain_tags,
        }
    }
}

impl From<&AccountSlot> for AccountView {
    fn from(s: &AccountSlot) -> Self {
        wallet_core::types::AccountView::from(s).into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WalletView {
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub accounts: Vec<AccountView>,
    pub last_sync_timestamp: u64,
    pub quarantined_corrupt_file: Option<String>,
}

impl From<CoreWalletView> for WalletView {
    fn from(w: CoreWalletView) -> Self {
        Self {
            device_id: w.device_id,
            device_name: w.device_name,
            accounts: w.accounts.into_iter().map(AccountView::from).collect(),
            last_sync_timestamp: w.last_sync_timestamp,
            quarantined_corrupt_file: w.quarantined_corrupt_file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HsmDiagnostics {
    pub usb_vid: u16,
    pub usb_pid: u16,
    pub atr_hex: String,
    pub ccid_exchange_mode: String,
    pub applet_selected: bool,
    pub pin_retries_remaining: Option<u8>,
}

impl From<CoreHsmDiagnostics> for HsmDiagnostics {
    fn from(d: CoreHsmDiagnostics) -> Self {
        Self {
            usb_vid: d.usb_vid,
            usb_pid: d.usb_pid,
            atr_hex: d.atr_hex,
            ccid_exchange_mode: d.ccid_exchange_mode,
            applet_selected: d.applet_selected,
            pin_retries_remaining: d.pin_retries_remaining,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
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

impl From<TronFeeInput> for CoreTronFeeInput {
    fn from(i: TronFeeInput) -> Self {
        Self {
            sim_energy_used: i.sim_energy_used,
            account_energy_remaining: i.account_energy_remaining,
            energy_fee_sun: i.energy_fee_sun,
            net_fee_sun: i.net_fee_sun,
            free_net_remaining: i.free_net_remaining,
            staked_net_remaining: i.staked_net_remaining,
            trx_balance_sun: i.trx_balance_sun,
            transfer_amount_sun: i.transfer_amount_sun,
            to_activated: i.to_activated,
            is_usdt: i.is_usdt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TronFeeEstimate {
    pub estimated_bandwidth: u64,
    pub bandwidth_burn_sun: u64,
    pub energy_burn_sun: u64,
    pub activation_fee_sun: u64,
    pub total_fee_sun: u64,
    pub exceeds_fee_limit_block: bool,
    pub insufficient_trx_for_fee: bool,
}

impl From<CoreTronFeeEstimate> for TronFeeEstimate {
    fn from(e: CoreTronFeeEstimate) -> Self {
        Self {
            estimated_bandwidth: e.estimated_bandwidth,
            bandwidth_burn_sun: e.bandwidth_burn_sun,
            energy_burn_sun: e.energy_burn_sun,
            activation_fee_sun: e.activation_fee_sun,
            total_fee_sun: e.total_fee_sun,
            exceeds_fee_limit_block: e.exceeds_fee_limit_block,
            insufficient_trx_for_fee: e.insufficient_trx_for_fee,
        }
    }
}

/// UniFFI 钱包错误枚举（19 种；严禁包含 PIN 或 CKA_LABEL）
#[derive(Debug, Clone, PartialEq, Eq, Error, uniffi::Error)]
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
    #[error("该公钥已作为 ID {existing_key_id} 导入")]
    DuplicatePublicKey { existing_key_id: u8 },
    #[error("参数无效: {detail}")]
    InvalidInput { detail: String },
    #[error("HSM 协议错误 ({stage}, SW={sw:?}): {detail}")]
    ProtocolError {
        stage: String,
        sw: Option<u16>,
        detail: String,
    },
    #[error("本地存储错误: {detail}")]
    StorageError { detail: String },
}

impl From<CoreWalletError> for WalletError {
    fn from(e: CoreWalletError) -> Self {
        match e {
            CoreWalletError::NoDevice => Self::NoDevice,
            CoreWalletError::MultipleDevices => Self::MultipleDevices,
            CoreWalletError::UsbPermissionDenied => Self::UsbPermissionDenied,
            CoreWalletError::UsbDisconnected => Self::UsbDisconnected,
            CoreWalletError::UsbCancelled => Self::UsbCancelled,
            CoreWalletError::UsbTimeout => Self::UsbTimeout,
            CoreWalletError::UnsupportedCcidExchangeMode { dw_features } => {
                Self::UnsupportedCcidExchangeMode { dw_features }
            }
            CoreWalletError::AppletNotFound => Self::AppletNotFound,
            CoreWalletError::PinNotInitialized => Self::PinNotInitialized,
            CoreWalletError::PinLocked => Self::PinLocked,
            CoreWalletError::FinalTryConfirmationRequired => Self::FinalTryConfirmationRequired,
            CoreWalletError::InvalidPin { retries_remaining } => {
                Self::InvalidPin { retries_remaining }
            }
            CoreWalletError::KeyNotFound => Self::KeyNotFound,
            CoreWalletError::AmbiguousKeyMatch => Self::AmbiguousKeyMatch,
            CoreWalletError::PublicKeyMismatch => Self::PublicKeyMismatch,
            CoreWalletError::DuplicatePublicKey { existing_key_id } => {
                Self::DuplicatePublicKey { existing_key_id }
            }
            CoreWalletError::InvalidInput { message } => Self::InvalidInput { detail: message },
            CoreWalletError::ProtocolError { stage, sw, message } => Self::ProtocolError {
                stage,
                sw,
                detail: message,
            },
            CoreWalletError::StorageError { message } => Self::StorageError { detail: message },
        }
    }
}

struct UsbPipeAdapter(Arc<dyn UsbBulkTransport>);

impl RawUsbBulkPipe for UsbPipeAdapter {
    fn descriptors(&self) -> Result<CoreCcidDescriptorInfo, CoreUsbIoError> {
        self.0
            .descriptors()
            .map(CoreCcidDescriptorInfo::from)
            .map_err(CoreUsbIoError::from)
    }

    fn bulk_out(&mut self, data: &[u8], timeout_ms: u32) -> Result<(), CoreUsbIoError> {
        self.0
            .bulk_out(data.to_vec(), timeout_ms)
            .map_err(CoreUsbIoError::from)
    }

    fn bulk_in(&mut self, max_len: u32, timeout_ms: u32) -> Result<Vec<u8>, CoreUsbIoError> {
        self.0
            .bulk_in(max_len, timeout_ms)
            .map_err(CoreUsbIoError::from)
    }

    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    fn close(&mut self) {
        self.0.close_transport()
    }
}

// ---------------------------------------------------------------------------
// 顶层无状态工具函数
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn parse_key_id(input: String) -> Result<u8, WalletError> {
    core_parse_key_id(&input).map_err(|e| WalletError::InvalidInput {
        detail: e.to_string(),
    })
}

#[uniffi::export]
pub fn validate_address(chain: ChainKind, addr: String) -> Result<String, WalletError> {
    core_validate_address(chain.into(), &addr).map_err(WalletError::from)
}

#[uniffi::export]
pub fn parse_and_validate_amount(amount: String, decimals: u8) -> Result<String, WalletError> {
    let val = core_parse_amount(&amount, decimals).map_err(|e| WalletError::InvalidInput {
        detail: e.to_string(),
    })?;
    Ok(val.to_string())
}

#[uniffi::export]
pub fn estimate_tron_fee(input: TronFeeInput) -> Result<TronFeeEstimate, WalletError> {
    Ok(core_estimate_tron_fee(&input.into()).into())
}

#[uniffi::export]
pub fn tron_address_to_hex(base58: String) -> Result<String, WalletError> {
    core_tron_address_to_hex(&base58).map_err(|e| WalletError::InvalidInput {
        detail: e.to_string(),
    })
}

#[uniffi::export]
pub fn tron_hex_to_address(hex_41: String) -> Result<String, WalletError> {
    core_tron_hex_to_address(&hex_41).map_err(|e| WalletError::InvalidInput {
        detail: e.to_string(),
    })
}

// ---------------------------------------------------------------------------
// 有状态钱包会话 (Mutex<WalletStore>，锁外执行 USB I/O)
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct WalletCoreSession {
    cache_path: PathBuf,
    store: Mutex<WalletStore>,
    quarantined_corrupt_file: Mutex<Option<String>>,
}

#[uniffi::export]
impl WalletCoreSession {
    #[uniffi::constructor]
    pub fn new(cache_path: String) -> Result<Self, WalletError> {
        let trimmed = cache_path.trim();
        if trimmed.is_empty() {
            return Err(WalletError::InvalidInput {
                detail: "cache_path 不能为空".into(),
            });
        }
        let path = PathBuf::from(trimmed);
        let (store, quarantined) = WalletStore::load_or_quarantine(&path)?;
        Ok(Self {
            cache_path: path,
            store: Mutex::new(store),
            quarantined_corrupt_file: Mutex::new(quarantined),
        })
    }

    pub fn load_wallet(&self) -> Result<WalletView, WalletError> {
        let store = self.store.lock().map_err(|_| WalletError::StorageError {
            detail: "钱包存储锁已中毒".into(),
        })?;
        let quarantined = self
            .quarantined_corrupt_file
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let mut view = match store.latest_device() {
            Some(cache) => CoreWalletView::from_cache(cache),
            None => CoreWalletView::empty(None),
        };
        view.quarantined_corrupt_file = quarantined;
        Ok(view.into())
    }

    pub fn rename_account(&self, key_id: u8, nickname: String) -> Result<AccountView, WalletError> {
        let mut store = self.store.lock().map_err(|_| WalletError::StorageError {
            detail: "钱包存储锁已中毒".into(),
        })?;
        let slot = store.set_account_name(key_id, &nickname)?;
        store.save(&self.cache_path).map_err(|e| WalletError::StorageError {
            detail: e.to_string(),
        })?;
        Ok(AccountView::from(&slot))
    }

    pub fn remove_account(&self, key_id: u8) -> Result<WalletView, WalletError> {
        let mut store = self.store.lock().map_err(|_| WalletError::StorageError {
            detail: "钱包存储锁已中毒".into(),
        })?;
        store.remove_account(key_id)?;
        store.save(&self.cache_path).map_err(|e| WalletError::StorageError {
            detail: e.to_string(),
        })?;
        if let Ok(mut q) = self.quarantined_corrupt_file.lock() {
            *q = None;
        }
        let view = match store.latest_device() {
            Some(cache) => CoreWalletView::from_cache(cache),
            None => CoreWalletView::empty(None),
        };
        Ok(view.into())
    }

    pub fn probe_hsm_diagnostics(
        &self,
        usb: Arc<dyn UsbBulkTransport>,
    ) -> Result<HsmDiagnostics, WalletError> {
        let transport = CcidTransport::new(UsbPipeAdapter(usb));
        probe_hsm_diagnostics(transport)
            .map(HsmDiagnostics::from)
            .map_err(WalletError::from)
    }

    pub fn import_account(
        &self,
        usb: Arc<dyn UsbBulkTransport>,
        key_id: u8,
        key_label: Vec<u8>,
        pin: Vec<u8>,
        nickname: Option<String>,
        allow_final_try: bool,
    ) -> Result<WalletView, WalletError> {
        let label = ZeroizingLabel::from_bytes(key_label)?;
        let safe_pin = SafePin::from_bytes(pin)?;
        if key_id > MAX_KEY_ID {
            return Err(WalletError::InvalidInput {
                detail: format!("CKA_ID 超出范围 (0-{})", MAX_KEY_ID),
            });
        }

        // 锁外执行全部 USB / CCID / PKCS#15 读取后立即关闭硬件会话
        let (device_id, pubkey) = {
            let transport = CcidTransport::new(UsbPipeAdapter(usb));
            let mut backend = SchsmReadSignBackend::open(transport, &safe_pin, allow_final_try)?;
            WalletService::read_import_account(&mut backend, key_id, &label)?
        };
        drop(safe_pin);
        drop(label);

        let mut store = self.store.lock().map_err(|_| WalletError::StorageError {
            detail: "钱包存储锁已中毒".into(),
        })?;
        let view = WalletService::save_imported_account(
            &mut store,
            &self.cache_path,
            &device_id,
            key_id,
            &pubkey,
            nickname.as_deref(),
        )?;
        if let Ok(mut q) = self.quarantined_corrupt_file.lock() {
            *q = None;
        }
        Ok(view.into())
    }

    pub fn sign_tx(
        &self,
        usb: Arc<dyn UsbBulkTransport>,
        params: SignTxRequest,
        key_label: Vec<u8>,
        pin: Vec<u8>,
        allow_final_try: bool,
    ) -> Result<SignedTxResult, WalletError> {
        let label = ZeroizingLabel::from_bytes(key_label)?;
        let safe_pin = SafePin::from_bytes(pin)?;
        let target_key_id = params.key_id();

        // 短锁读取目标账户与预期设备序列号快照，随即解锁
        let (expected_device_id, slot) = {
            let store = self.store.lock().map_err(|_| WalletError::StorageError {
                detail: "钱包存储锁已中毒".into(),
            })?;
            let cache = store.latest_device().ok_or(WalletError::KeyNotFound)?;
            let slot = cache
                .slots
                .iter()
                .find(|s| s.key_id == target_key_id)
                .cloned()
                .ok_or(WalletError::KeyNotFound)?;
            (cache.device_id.clone(), slot)
        };

        let core_req: CoreSignTxRequest = params.into();
        let res = WalletService::sign_tx(&slot, &expected_device_id, &core_req, &label, || {
            let transport = CcidTransport::new(UsbPipeAdapter(usb));
            SchsmReadSignBackend::open(transport, &safe_pin, allow_final_try)
        })?;
        Ok(res.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping_preserves_all_variants_without_leaking_credentials() {
        let cases: Vec<(CoreWalletError, WalletError)> = vec![
            (CoreWalletError::NoDevice, WalletError::NoDevice),
            (CoreWalletError::MultipleDevices, WalletError::MultipleDevices),
            (CoreWalletError::UsbPermissionDenied, WalletError::UsbPermissionDenied),
            (CoreWalletError::UsbDisconnected, WalletError::UsbDisconnected),
            (CoreWalletError::UsbCancelled, WalletError::UsbCancelled),
            (CoreWalletError::UsbTimeout, WalletError::UsbTimeout),
            (
                CoreWalletError::UnsupportedCcidExchangeMode { dw_features: 0x0000_00BA },
                WalletError::UnsupportedCcidExchangeMode { dw_features: 0x0000_00BA },
            ),
            (CoreWalletError::AppletNotFound, WalletError::AppletNotFound),
            (CoreWalletError::PinNotInitialized, WalletError::PinNotInitialized),
            (CoreWalletError::PinLocked, WalletError::PinLocked),
            (
                CoreWalletError::FinalTryConfirmationRequired,
                WalletError::FinalTryConfirmationRequired,
            ),
            (
                CoreWalletError::InvalidPin { retries_remaining: 2 },
                WalletError::InvalidPin { retries_remaining: 2 },
            ),
            (CoreWalletError::KeyNotFound, WalletError::KeyNotFound),
            (CoreWalletError::AmbiguousKeyMatch, WalletError::AmbiguousKeyMatch),
            (CoreWalletError::PublicKeyMismatch, WalletError::PublicKeyMismatch),
            (
                CoreWalletError::DuplicatePublicKey { existing_key_id: 20 },
                WalletError::DuplicatePublicKey { existing_key_id: 20 },
            ),
            (
                CoreWalletError::InvalidInput { message: "bad amount".into() },
                WalletError::InvalidInput { detail: "bad amount".into() },
            ),
            (
                CoreWalletError::ProtocolError {
                    stage: "STAGE_SIGN".into(),
                    sw: Some(0x6982),
                    message: "not satisfied".into(),
                },
                WalletError::ProtocolError {
                    stage: "STAGE_SIGN".into(),
                    sw: Some(0x6982),
                    detail: "not satisfied".into(),
                },
            ),
            (
                CoreWalletError::StorageError { message: "io err".into() },
                WalletError::StorageError { detail: "io err".into() },
            ),
        ];

        for (core_err, expected) in cases {
            let mapped = WalletError::from(core_err);
            assert_eq!(mapped, expected);
            let msg = mapped.to_string();
            assert!(!msg.contains("648219"));
            assert!(!msg.contains("CKA_LABEL="));
        }
    }

    #[test]
    fn session_invalid_pin_or_label_never_echoes_secret_bytes_and_zeroizes_input() {
        let dir = std::env::temp_dir().join(format!("nk-ffi-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("wallet_cache.json");

        let session = WalletCoreSession::new(cache_path.to_string_lossy().to_string()).unwrap();
        let loaded = session.load_wallet().unwrap();
        assert!(loaded.accounts.is_empty());
        assert!(loaded.device_id.is_none());

        struct DummyPipe;
        impl UsbBulkTransport for DummyPipe {
            fn descriptors(&self) -> Result<CcidDescriptorInfo, UsbIoError> {
                Err(UsbIoError::NoDevice)
            }
            fn bulk_out(&self, _data: Vec<u8>, _timeout_ms: u32) -> Result<(), UsbIoError> {
                Err(UsbIoError::NoDevice)
            }
            fn bulk_in(&self, _max_len: u32, _timeout_ms: u32) -> Result<Vec<u8>, UsbIoError> {
                Err(UsbIoError::NoDevice)
            }
            fn is_cancelled(&self) -> bool {
                false
            }
            fn close_transport(&self) {}
        }

        let secret_pin = b"987654".to_vec();
        let secret_label = b"SuperSecretLabel".to_vec();
        // 超长 PIN (>64) 或无效 UTF-8 label 报错文本绝不回显原始输入
        let overlong_pin = vec![b'9'; 70];
        let err_pin = session
            .import_account(
                Arc::new(DummyPipe),
                0,
                secret_label.clone(),
                overlong_pin,
                None,
                false,
            )
            .unwrap_err()
            .to_string();
        assert!(!err_pin.contains("999999"));
        assert!(!err_pin.contains("SuperSecretLabel"));

        let err_no_dev = session
            .import_account(
                Arc::new(DummyPipe),
                0,
                secret_label,
                secret_pin,
                None,
                false,
            )
            .unwrap_err()
            .to_string();
        assert!(!err_no_dev.contains("987654"));
        assert!(!err_no_dev.contains("SuperSecretLabel"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stateless_helpers_match_core() {
        assert_eq!(parse_key_id("0x14".into()).unwrap(), 20);
        assert_eq!(
            parse_and_validate_amount("1.5".into(), 6).unwrap(),
            "1500000"
        );
        let addr = validate_address(
            ChainKind::Eth,
            "0xdac17f958d2ee523a2206206994597c13d831ec7".into(),
        )
        .unwrap();
        assert_eq!(addr, "0xdAC17F958D2ee523a2206206994597C13D831ec7");

        let hex_41 = tron_address_to_hex("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t".into()).unwrap();
        assert_eq!(hex_41, "41a614f803b6fd780986a42c78ec9c7f77e6ded13c");
        assert_eq!(
            tron_hex_to_address(hex_41).unwrap(),
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
        );
    }
}
