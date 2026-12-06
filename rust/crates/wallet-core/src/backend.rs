use crate::crypto::secp256k1::process_hsm_signature;
use crate::schsm::client::SmartCardHsmClient;
use crate::transport::Transport;
use crate::types::{EcdsaSignatureResult, HsmDiagnostics, SafePin, WalletError, ZeroizingLabel};

/// 跨端硬件后端抽象（SmartCard-HSM CCID 与 macOS PKCS#11 共用）
pub trait HsmBackend {
    fn device_id(&self) -> Result<String, WalletError>;
    fn get_public_key_by_label_id(
        &mut self,
        label: &ZeroizingLabel,
        key_id: u8,
    ) -> Result<Vec<u8>, WalletError>;
    fn sign_by_label_id(
        &mut self,
        label: &ZeroizingLabel,
        key_id: u8,
        hash: &[u8; 32],
        expected_pubkey: &[u8],
    ) -> Result<EcdsaSignatureResult, WalletError>;
}

/// 构造即鉴权的 SmartCard-HSM 只读与签名后端
///
/// 私有 `verified` 守卫保证外部无法跳过 PIN 验证或重复发送 `INS_VERIFY`。
pub struct SchsmReadSignBackend<T: Transport> {
    client: SmartCardHsmClient<T>,
    verified: bool,
    device_id: String,
}

impl<T: Transport> SchsmReadSignBackend<T> {
    pub fn open(
        mut transport: T,
        pin: &SafePin,
        allow_final_try: bool,
    ) -> Result<Self, WalletError> {
        transport.connect()?;
        let mut client = SmartCardHsmClient::new(transport);
        client.select_applet()?;

        let retries = client.get_pin_retry_counter()?;
        if retries == 1 && !allow_final_try {
            let _ = client.disconnect();
            return Err(WalletError::FinalTryConfirmationRequired);
        }

        client.verify_pin(pin)?;
        let device_id = client.get_device_id()?;

        Ok(Self {
            client,
            verified: true,
            device_id,
        })
    }
}

impl<T: Transport> HsmBackend for SchsmReadSignBackend<T> {
    fn device_id(&self) -> Result<String, WalletError> {
        Ok(self.device_id.clone())
    }

    fn get_public_key_by_label_id(
        &mut self,
        label: &ZeroizingLabel,
        key_id: u8,
    ) -> Result<Vec<u8>, WalletError> {
        if !self.verified {
            return Err(WalletError::ProtocolError {
                stage: "STAGE_PIN_VERIFY".into(),
                sw: None,
                message: "HSM session not authenticated".into(),
            });
        }
        let (_key_ref, pubkey) = self.client.find_secp256k1_key_by_label_id(label, key_id)?;
        Ok(pubkey)
    }

    fn sign_by_label_id(
        &mut self,
        label: &ZeroizingLabel,
        key_id: u8,
        hash: &[u8; 32],
        expected_pubkey: &[u8],
    ) -> Result<EcdsaSignatureResult, WalletError> {
        if !self.verified {
            return Err(WalletError::ProtocolError {
                stage: "STAGE_PIN_VERIFY".into(),
                sw: None,
                message: "HSM session not authenticated".into(),
            });
        }
        let (key_ref, pubkey) = self.client.find_secp256k1_key_by_label_id(label, key_id)?;
        if pubkey != expected_pubkey {
            return Err(WalletError::PublicKeyMismatch);
        }
        let sig_bytes = self.client.sign_prehash(key_ref, hash)?;
        process_hsm_signature(&sig_bytes, hash, expected_pubkey).map_err(|e| WalletError::ProtocolError {
            stage: "STAGE_SIGN".into(),
            sw: None,
            message: e.to_string(),
        })
    }
}

/// 免 PIN 只读连接诊断（不枚举任何密钥或标签）
pub fn probe_hsm_diagnostics<T: Transport>(mut transport: T) -> Result<HsmDiagnostics, WalletError> {
    transport.connect()?;
    let (usb_vid, usb_pid) = match transport.ccid_info() {
        Some(info) => (info.usb_vid, info.usb_pid),
        None => (0x20A0, 0x4230),
    };
    let atr_hex = hex::encode_upper(transport.atr());
    let ccid_exchange_mode = transport.exchange_mode_name().to_string();

    let mut client = SmartCardHsmClient::new(transport);
    match client.select_applet() {
        Ok(()) => {}
        Err(WalletError::AppletNotFound) => {
            return Ok(HsmDiagnostics {
                usb_vid,
                usb_pid,
                atr_hex,
                ccid_exchange_mode,
                applet_selected: false,
                pin_retries_remaining: None,
            });
        }
        Err(e) => return Err(e),
    }

    let pin_retries_remaining = match client.get_pin_retry_counter() {
        Ok(r) => Some(r),
        Err(WalletError::PinLocked) => Some(0),
        Err(WalletError::PinNotInitialized) => None,
        Err(e) => return Err(e),
    };

    Ok(HsmDiagnostics {
        usb_vid,
        usb_pid,
        atr_hex,
        ccid_exchange_mode,
        applet_selected: true,
        pin_retries_remaining,
    })
}
