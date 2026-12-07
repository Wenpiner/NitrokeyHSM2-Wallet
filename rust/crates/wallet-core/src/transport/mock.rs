use std::collections::HashMap;
use k256::ecdsa::SigningKey;
use crate::schsm::constants::*;
use crate::transport::{format_sanitized_apdu_log, ApduLogHook, Transport};
use crate::types::{CcidDescriptorInfo, WalletError};

pub struct MockKeySlot {
    pub key_ref: u8,
    pub cka_id: u8,
    pub label: Vec<u8>,
    pub signing_key: SigningKey,
    pub public_key_uncompressed: Vec<u8>,
}

/// SmartCard-HSM 只读 PKCS#15 与签名 APDU 状态机 Mock（支持 EF.2F02 / 80 58 / 00 B1 / EF.C4xx / EF.CExx / 80 68）
pub struct MockTransport {
    pub device_id: String,
    pub user_pin: String,
    pub pin_retry_count: u8,
    pub is_authenticated: bool,
    pub applet_selected: bool,
    pub applet_missing: bool,
    pub pin_not_initialized: bool,
    pub power_on_already_verified: bool,
    pub return_raw_64_sig: bool,
    pub enumerate_page_size: usize,
    pub read_binary_chunk_size: usize,
    pub disconnect_after_apdus: Option<usize>,
    connected: bool,
    apdu_count: usize,
    files: HashMap<u16, Vec<u8>>,
    pub object_fids: Vec<(u8, u8)>,
    keys_by_ref: HashMap<u8, MockKeySlot>,
    pending_get_response: Vec<u8>,
    atr: Vec<u8>,
    ccid_info: CcidDescriptorInfo,
    log_hook: Option<ApduLogHook>,
}

impl MockTransport {
    pub fn new(device_id: impl Into<String>, user_pin: impl Into<String>) -> Self {
        let device_id = device_id.into();
        let mut transport = Self {
            device_id: device_id.clone(),
            user_pin: user_pin.into(),
            pin_retry_count: 3,
            is_authenticated: false,
            applet_selected: false,
            applet_missing: false,
            pin_not_initialized: false,
            power_on_already_verified: false,
            return_raw_64_sig: false,
            enumerate_page_size: 256,
            read_binary_chunk_size: 128,
            disconnect_after_apdus: None,
            connected: false,
            apdu_count: 0,
            files: HashMap::new(),
            object_fids: Vec::new(),
            keys_by_ref: HashMap::new(),
            pending_get_response: Vec::new(),
            atr: vec![0x3B, 0xFE, 0x18, 0x00, 0x00, 0x81, 0x31, 0xFE],
            ccid_info: CcidDescriptorInfo {
                usb_vid: 0x20A0,
                usb_pid: 0x4230,
                dw_features: 0x0001_04BA,
                dw_max_ccid_message_length: 271,
                w_max_packet_size: 64,
            },
            log_hook: None,
        };

        // 默认预置 EF.2F02 (首个 CVC 5F20 末尾 5 字节 "00001" 截去后等于 device_id)
        transport.set_ef_2f02_for_device_id(&device_id);

        // 预置 key_ref=1: CKA_ID=0, label="ETH-Main", priv=[0x11; 32] (Plain CVC 0x7F21)
        transport.add_secp256k1_key(1, 0, b"ETH-Main", [0x11u8; 32]);
        // 预置 key_ref=2: CKA_ID=20, UTF-8 中文 label="主钱包🔑", priv=[0x22; 32] (Authenticated CVC Request 0x67, key_ref != CKA_ID)
        let sk2 = SigningKey::from_bytes(&[0x22u8; 32].into()).unwrap();
        let pub2 = sk2.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let chr2 = format!("{}00002", device_id);
        let ce2 = build_synthetic_authenticated_cvc_req(chr2.as_bytes(), &pub2, &SECP256K1_PRIME_P);
        transport.add_secp256k1_key_with_ce(2, 20, "主钱包🔑".as_bytes(), [0x22u8; 32], ce2);

        transport
    }

    pub fn with_log_hook(mut self, hook: ApduLogHook) -> Self {
        self.log_hook = Some(hook);
        self
    }

    pub fn set_file(&mut self, fid: u16, data: Vec<u8>) {
        self.files.insert(fid, data);
    }

    pub fn set_ef_2f02_for_device_id(&mut self, device_id: &str) {
        let mut chr = device_id.as_bytes().to_vec();
        chr.extend_from_slice(b"00001");
        let sk = SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let pub_pt = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let ee_cvc = build_synthetic_cvc(&chr, &pub_pt, &SECP256K1_PRIME_P);
        let dica_cvc = build_synthetic_cvc(b"UTDICA00001", &pub_pt, &SECP256K1_PRIME_P);
        let mut combined = ee_cvc;
        combined.extend_from_slice(&dica_cvc);
        self.files.insert(FID_EF_DEV_AUT, combined);
    }

    pub fn add_secp256k1_key(&mut self, key_ref: u8, cka_id: u8, label: &[u8], priv_bytes: [u8; 32]) {
        let sk = SigningKey::from_bytes(&priv_bytes.into()).unwrap();
        let pub_bytes = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let mut chr = self.device_id.as_bytes().to_vec();
        chr.extend_from_slice(format!("{:05}", key_ref).as_bytes());
        let ce = build_synthetic_cvc(&chr, &pub_bytes, &SECP256K1_PRIME_P);
        self.add_secp256k1_key_with_ce(key_ref, cka_id, label, priv_bytes, ce);
    }

    pub fn add_secp256k1_key_with_ce(
        &mut self,
        key_ref: u8,
        cka_id: u8,
        label: &[u8],
        priv_bytes: [u8; 32],
        ce: Vec<u8>,
    ) {
        let sk = SigningKey::from_bytes(&priv_bytes.into()).unwrap();
        let pub_bytes = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let c4 = build_synthetic_ec_prkd(label, cka_id, key_ref);

        self.files.insert(0xC400 | key_ref as u16, c4);
        self.files.insert(0xCE00 | key_ref as u16, ce);
        self.object_fids.push((0xCC, key_ref));
        self.object_fids.push((0xC4, key_ref));
        self.object_fids.push((0xCE, key_ref));
        self.keys_by_ref.insert(
            key_ref,
            MockKeySlot {
                key_ref,
                cka_id,
                label: label.to_vec(),
                signing_key: sk,
                public_key_uncompressed: pub_bytes,
            },
        );
    }

    /// 注入一个非 secp256k1 (RSA 0x30 PRKD) 对象用于验证安全跳过
    pub fn add_non_ec_object(&mut self, key_ref: u8, cka_id: u8, label: &[u8]) {
        let rsa_prkd = build_synthetic_rsa_prkd(label, cka_id, key_ref);
        self.files.insert(0xC400 | key_ref as u16, rsa_prkd);
        self.object_fids.push((0xCC, key_ref));
        self.object_fids.push((0xC4, key_ref));
    }

    pub fn remove_ce_file(&mut self, key_ref: u8) {
        self.files.remove(&(0xCE00 | key_ref as u16));
        self.object_fids.retain(|&(prefix, r)| !(prefix == 0xCE && r == key_ref));
    }

    fn log_apdu(&self, stage: &str, apdu: &[u8], resp: &[u8]) {
        if let Some(hook) = &self.log_hook {
            let sw = if resp.len() >= 2 {
                Some(u16::from_be_bytes([resp[resp.len() - 2], resp[resp.len() - 1]]))
            } else {
                None
            };
            hook(&format_sanitized_apdu_log(stage, 1, apdu, sw));
        }
    }

    fn chunk_response_with_61(&mut self, full_data: Vec<u8>, max_chunk: usize) -> Vec<u8> {
        if full_data.len() <= max_chunk {
            let mut out = full_data;
            out.extend_from_slice(&[0x90, 0x00]);
            return out;
        }
        let mut out = full_data[..max_chunk].to_vec();
        self.pending_get_response = full_data[max_chunk..].to_vec();
        let rem = self.pending_get_response.len();
        let sw2 = if rem >= 256 { 0x00 } else { rem as u8 };
        out.extend_from_slice(&[0x61, sw2]);
        out
    }
}

impl Default for MockTransport {
    fn default() -> Self {
        Self::new("SCHSM2-RUST-DEMO-001", "648219")
    }
}

impl Transport for MockTransport {
    fn name(&self) -> &str {
        "Mock-SmartCard-HSM2"
    }

    fn connect(&mut self) -> Result<(), WalletError> {
        self.connected = true;
        self.applet_selected = false;
        self.is_authenticated = false;
        self.apdu_count = 0;
        self.pending_get_response.clear();
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), WalletError> {
        self.connected = false;
        self.applet_selected = false;
        self.is_authenticated = false;
        self.pending_get_response.clear();
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected
    }

    fn atr(&self) -> &[u8] {
        &self.atr
    }

    fn ccid_info(&self) -> Option<&CcidDescriptorInfo> {
        Some(&self.ccid_info)
    }

    fn exchange_mode_name(&self) -> &str {
        "TPDU (T=1)"
    }

    fn transmit_stage(&mut self, stage: &str, apdu: &[u8]) -> Result<Vec<u8>, WalletError> {
        if !self.connected {
            return Err(WalletError::UsbDisconnected);
        }
        self.apdu_count += 1;
        if let Some(limit) = self.disconnect_after_apdus {
            if self.apdu_count > limit {
                self.connected = false;
                return Err(WalletError::UsbDisconnected);
            }
        }
        if apdu.len() < 4 {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: "APDU too short".into(),
            });
        }

        let cla = apdu[0];
        let ins = apdu[1];
        let p1 = apdu[2];
        let p2 = apdu[3];

        // 0. GET RESPONSE (00 C0 00 00 Le)
        if cla == CLA_ISO && ins == INS_GET_RESPONSE {
            let req_len = apdu.get(4).copied().unwrap_or(0);
            let want = if req_len == 0 { 256 } else { req_len as usize };
            let take = want.min(self.pending_get_response.len());
            let mut out: Vec<u8> = self.pending_get_response.drain(..take).collect();
            if self.pending_get_response.is_empty() {
                out.extend_from_slice(&[0x90, 0x00]);
            } else {
                let rem = self.pending_get_response.len();
                out.extend_from_slice(&[0x61, if rem >= 256 { 0x00 } else { rem as u8 }]);
            }
            self.log_apdu(stage, apdu, &out);
            return Ok(out);
        }

        // 1. SELECT AID (00 A4 04 0C 0B <AID>)
        if cla == CLA_ISO && ins == INS_SELECT {
            let resp = if self.applet_missing {
                vec![0x6A, 0x82]
            } else if apdu.len() >= 5 && apdu[5..5 + (apdu[4] as usize).min(apdu.len() - 5)] == SCHSM_AID {
                self.applet_selected = true;
                vec![0x90, 0x00]
            } else {
                vec![0x6A, 0x82]
            };
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        if !self.applet_selected {
            let resp = vec![0x6A, 0x82];
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        // 2. VERIFY PIN (00 20 00 81 ...)
        if cla == CLA_ISO && ins == INS_VERIFY && p1 == 0x00 && p2 == 0x81 {
            let resp = if apdu.len() == 4 || (apdu.len() == 5 && apdu[4] == 0) {
                // Case 1 status check
                if self.power_on_already_verified {
                    vec![0x90, 0x00]
                } else if self.pin_not_initialized {
                    vec![0x69, 0x84]
                } else if self.pin_retry_count == 0 {
                    vec![0x69, 0x83]
                } else {
                    vec![0x63, 0xC0 | (self.pin_retry_count & 0x0F)]
                }
            } else if self.pin_not_initialized {
                vec![0x69, 0x84]
            } else if self.pin_retry_count == 0 {
                vec![0x69, 0x83]
            } else {
                let lc = apdu[4] as usize;
                if apdu.len() < 5 + lc {
                    vec![0x67, 0x00]
                } else {
                    let pin_slice = &apdu[5..5 + lc];
                    if pin_slice == self.user_pin.as_bytes() {
                        self.pin_retry_count = 3;
                        self.is_authenticated = true;
                        vec![0x90, 0x00]
                    } else {
                        self.pin_retry_count = self.pin_retry_count.saturating_sub(1);
                        self.is_authenticated = false;
                        if self.pin_retry_count == 0 {
                            vec![0x69, 0x83]
                        } else {
                            vec![0x63, 0xC0 | (self.pin_retry_count & 0x0F)]
                        }
                    }
                }
            };
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        // 严格先验 PIN 不变量：枚举、读 EF、签名均需先鉴权
        if !self.is_authenticated {
            let resp = vec![0x69, 0x82];
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        // 3. ENUMERATE OBJECTS (80 58 00 00 00)
        if cla == CLA_PROPRIETARY && ins == INS_ENUMERATE_OBJECTS {
            let mut list = Vec::with_capacity(self.object_fids.len() * 2);
            for &(prefix, key_ref) in &self.object_fids {
                list.push(prefix);
                list.push(key_ref);
            }
            let resp = self.chunk_response_with_61(list, self.enumerate_page_size);
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        // 4. ODD READ BINARY (00 B1 <fid_hi> <fid_lo> 04 54 02 <off_hi> <off_lo> <le>)
        if cla == CLA_ISO && ins == INS_READ_BINARY_ODD {
            let fid = u16::from_be_bytes([p1, p2]);
            let resp = match self.files.get(&fid) {
                None => vec![0x6A, 0x82],
                Some(file) => {
                    if apdu.len() < 9 || apdu[4] != 0x04 || apdu[5] != 0x54 || apdu[6] != 0x02 {
                        vec![0x67, 0x00]
                    } else {
                        let offset = u16::from_be_bytes([apdu[7], apdu[8]]) as usize;
                        if offset >= file.len() {
                            vec![0x6B, 0x00]
                        } else {
                            let le_raw = apdu.get(9).copied().unwrap_or(0);
                            let req = if le_raw == 0 { 256 } else { le_raw as usize };
                            let limit = req.min(self.read_binary_chunk_size);
                            let avail = file.len() - offset;
                            if avail <= limit {
                                let mut out = file[offset..].to_vec();
                                out.extend_from_slice(&[0x62, 0x82]);
                                out
                            } else {
                                let mut out = file[offset..offset + limit].to_vec();
                                out.extend_from_slice(&[0x90, 0x00]);
                                out
                            }
                        }
                    }
                }
            };
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        // 5. SIGN (80 68 <key_ref> 70 20 <32-byte digest> 00)
        if cla == CLA_PROPRIETARY && ins == INS_SIGN && p2 == ALGO_EC_RAW {
            let lc = apdu.get(4).copied().unwrap_or(0) as usize;
            let resp = if lc != 32 || apdu.len() < 5 + lc {
                vec![0x67, 0x00]
            } else if let Some(slot) = self.keys_by_ref.get(&p1) {
                let digest = &apdu[5..5 + 32];
                let (sig, _) = slot
                    .signing_key
                    .sign_prehash_recoverable(digest)
                    .map_err(|e| WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: None,
                        message: format!("Mock sign failed: {:?}", e),
                    })?;
                let mut out = if self.return_raw_64_sig {
                    let raw: [u8; 64] = sig.to_bytes().into();
                    raw.to_vec()
                } else {
                    sig.to_der().as_bytes().to_vec()
                };
                out.extend_from_slice(&[0x90, 0x00]);
                out
            } else {
                vec![0x6A, 0x88]
            };
            self.log_apdu(stage, apdu, &resp);
            return Ok(resp);
        }

        let resp = vec![0x6D, 0x00];
        self.log_apdu(stage, apdu, &resp);
        Ok(resp)
    }
}

const SECP256K1_PRIME_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

fn der_tlv(tag: &[u8], val: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    let l = val.len();
    if l < 0x80 {
        out.push(l as u8);
    } else if l <= 0xFF {
        out.push(0x81);
        out.push(l as u8);
    } else {
        out.push(0x82);
        out.push((l >> 8) as u8);
        out.push(l as u8);
    }
    out.extend_from_slice(val);
    out
}

pub fn build_synthetic_ec_prkd(label: &[u8], cka_id: u8, key_ref: u8) -> Vec<u8> {
    let mut coa_val = der_tlv(&[0x0C], label);
    coa_val.extend_from_slice(&der_tlv(&[0x03], &[0x02, 0xC0]));
    let coa = der_tlv(&[0x30], &coa_val);

    let mut cka_val = der_tlv(&[0x04], &[cka_id]);
    cka_val.extend_from_slice(&der_tlv(&[0x03], &[0x02, 0x80]));
    cka_val.extend_from_slice(&der_tlv(&[0x01], &[0xFF]));
    cka_val.extend_from_slice(&der_tlv(&[0x02], &[key_ref]));
    let cka = der_tlv(&[0x30], &cka_val);

    let cpka = der_tlv(&[0xA0], &der_tlv(&[0x30], &[]));
    let mut ec_inner = der_tlv(&[0x05], &[]);
    ec_inner.extend_from_slice(&der_tlv(&[0x02], &[0x01, 0x00]));
    let ec_attrs = der_tlv(&[0xA1], &der_tlv(&[0x30], &ec_inner));

    let mut all = coa;
    all.extend_from_slice(&cka);
    all.extend_from_slice(&cpka);
    all.extend_from_slice(&ec_attrs);
    der_tlv(&[0xA0], &all)
}

pub fn build_synthetic_rsa_prkd(label: &[u8], cka_id: u8, key_ref: u8) -> Vec<u8> {
    let mut coa_val = der_tlv(&[0x0C], label);
    coa_val.extend_from_slice(&der_tlv(&[0x03], &[0x02, 0xC0]));
    let coa = der_tlv(&[0x30], &coa_val);

    let mut cka_val = der_tlv(&[0x04], &[cka_id]);
    cka_val.extend_from_slice(&der_tlv(&[0x02], &[key_ref]));
    let cka = der_tlv(&[0x30], &cka_val);

    let mut all = coa;
    all.extend_from_slice(&cka);
    der_tlv(&[0x30], &all)
}

pub fn build_synthetic_cvc(chr: &[u8], pub_uncompressed: &[u8], prime_p: &[u8; 32]) -> Vec<u8> {
    let mut pub_body = der_tlv(&[0x06], &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03]);
    pub_body.extend_from_slice(&der_tlv(&[0x81], prime_p));
    pub_body.extend_from_slice(&der_tlv(&[0x86], pub_uncompressed));
    pub_body.extend_from_slice(&der_tlv(&[0x87], &[0x01]));

    let mut cert_body = der_tlv(&[0x5F, 0x29], &[0x00]);
    cert_body.extend_from_slice(&der_tlv(&[0x42], b"UTDICA00001"));
    cert_body.extend_from_slice(&der_tlv(&[0x7F, 0x49], &pub_body));
    cert_body.extend_from_slice(&der_tlv(&[0x5F, 0x20], chr));

    let mut cvc_inner = der_tlv(&[0x7F, 0x4E], &cert_body);
    cvc_inner.extend_from_slice(&der_tlv(&[0x5F, 0x37], &[0xAA; 64]));
    der_tlv(&[0x7F, 0x21], &cvc_inner)
}

/// 构造 BSI TR-03110 Authenticated CVC Request (`0x67`)，与真实 SmartCard-HSM 生成密钥后写入 `EF.CExx` 的字节布局一致
pub fn build_synthetic_authenticated_cvc_req(
    chr: &[u8],
    pub_uncompressed: &[u8],
    prime_p: &[u8; 32],
) -> Vec<u8> {
    let mut req_inner = build_synthetic_cvc(chr, pub_uncompressed, prime_p);
    req_inner.extend_from_slice(&der_tlv(&[0x42], b"UTDICA00001"));
    req_inner.extend_from_slice(&der_tlv(&[0x5F, 0x37], &[0xBB; 64]));
    der_tlv(&[0x67], &req_inner)
}
