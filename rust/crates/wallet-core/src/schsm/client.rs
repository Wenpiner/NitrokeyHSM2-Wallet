use zeroize::Zeroizing;
use crate::schsm::constants::*;
use crate::schsm::pkcs15::{
    parse_ef_2f02_device_id, parse_ef_c4_prkd, parse_ef_ce_pubkey, parse_object_list_triplets,
};
use crate::transport::Transport;
use crate::types::{SafePin, WalletError, ZeroizingLabel};

const MAX_EF_READ_BYTES: usize = 4096;
const MAX_GET_RESPONSE_ITERS: usize = 32;

pub struct SmartCardHsmClient<T: Transport> {
    transport: T,
}

impl<T: Transport> SmartCardHsmClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn disconnect(&mut self) -> Result<(), WalletError> {
        self.transport.disconnect()
    }

    /// 选中 SmartCard-HSM Applet (`00 A4 04 0C 0B <SCHSM_AID>`)
    pub fn select_applet(&mut self) -> Result<(), WalletError> {
        let mut apdu = Vec::with_capacity(5 + SCHSM_AID.len());
        apdu.extend_from_slice(&[CLA_ISO, INS_SELECT, 0x04, 0x0C, SCHSM_AID.len() as u8]);
        apdu.extend_from_slice(&SCHSM_AID);

        let res = self.transport.transmit_stage("STAGE_SELECT", &apdu)?;
        let sw = Self::get_sw("STAGE_SELECT", &res)?;
        match sw {
            SW_SUCCESS => Ok(()),
            SW_FILE_NOT_FOUND => Err(WalletError::AppletNotFound),
            _ => Err(WalletError::ProtocolError {
                stage: "STAGE_SELECT".into(),
                sw: Some(sw),
                message: format!("Select SmartCard-HSM applet failed (SW=0x{:04X})", sw),
            }),
        }
    }

    /// 获取 User PIN 剩余重试次数（标准 4 字节 Case 1 APDU `00 20 00 81`，不附带 Le）
    pub fn get_pin_retry_counter(&mut self) -> Result<u8, WalletError> {
        let apdu = [CLA_ISO, INS_VERIFY, 0x00, 0x81];
        let res = self.transport.transmit_stage("STAGE_PIN_CHECK", &apdu)?;
        let sw = Self::get_sw("STAGE_PIN_CHECK", &res)?;

        if (sw & 0xFFF0) == SW_AUTH_FAILED_PREFIX {
            return Ok((sw & 0x000F) as u8);
        }
        match sw {
            SW_PIN_LOCKED => Err(WalletError::PinLocked),
            SW_REF_DATA_INVALIDATED | SW_REF_DATA_NOT_FOUND => Err(WalletError::PinNotInitialized),
            SW_SUCCESS => Err(WalletError::ProtocolError {
                stage: "STAGE_PIN_CHECK".into(),
                sw: Some(SW_SUCCESS),
                message: "Unexpected authenticated state (0x9000) immediately after power-on".into(),
            }),
            _ => Err(WalletError::ProtocolError {
                stage: "STAGE_PIN_CHECK".into(),
                sw: Some(sw),
                message: format!("Unexpected status while reading PIN counter: 0x{:04X}", sw),
            }),
        }
    }

    /// 校验 User PIN（`00 20 00 81 <Lc> <PIN>`；零自动重试，临时 APDU 缓冲立即 zeroize）
    pub fn verify_pin(&mut self, pin: &SafePin) -> Result<(), WalletError> {
        let pin_bytes = pin.as_bytes();
        let mut apdu = Zeroizing::new(Vec::with_capacity(5 + pin_bytes.len()));
        apdu.extend_from_slice(&[CLA_ISO, INS_VERIFY, 0x00, 0x81, pin_bytes.len() as u8]);
        apdu.extend_from_slice(pin_bytes);

        let res = self.transport.transmit_stage("STAGE_PIN_VERIFY", &apdu)?;
        drop(apdu);

        let sw = Self::get_sw("STAGE_PIN_VERIFY", &res)?;
        if sw == SW_SUCCESS {
            return Ok(());
        }
        if (sw & 0xFFF0) == SW_AUTH_FAILED_PREFIX {
            return Err(WalletError::InvalidPin {
                retries_remaining: (sw & 0x000F) as u8,
            });
        }
        match sw {
            SW_PIN_LOCKED => Err(WalletError::PinLocked),
            SW_REF_DATA_INVALIDATED | SW_REF_DATA_NOT_FOUND => Err(WalletError::PinNotInitialized),
            _ => Err(WalletError::ProtocolError {
                stage: "STAGE_PIN_VERIFY".into(),
                sw: Some(sw),
                message: format!("PIN verification failed (SW=0x{:04X})", sw),
            }),
        }
    }

    fn transmit_with_get_response(&mut self, stage: &str, apdu: &[u8]) -> Result<(Vec<u8>, u16), WalletError> {
        let mut resp = self.transport.transmit_stage(stage, apdu)?;
        let mut combined = Vec::new();
        let mut iters = 0usize;

        loop {
            let sw = Self::get_sw(stage, &resp)?;
            combined.extend_from_slice(&resp[..resp.len() - 2]);
            let sw1 = (sw >> 8) as u8;
            let sw2 = (sw & 0xFF) as u8;
            if sw1 != 0x61 {
                return Ok((combined, sw));
            }
            iters += 1;
            if iters > MAX_GET_RESPONSE_ITERS {
                return Err(WalletError::ProtocolError {
                    stage: stage.into(),
                    sw: Some(sw),
                    message: "Exceeded GET RESPONSE iteration limit".into(),
                });
            }
            let get_resp = [CLA_ISO, INS_GET_RESPONSE, 0x00, 0x00, sw2];
            resp = self.transport.transmit_stage(stage, &get_resp)?;
        }
    }

    /// 奇数 READ BINARY (`00 B1 <fid_hi> <fid_lo> 04 54 02 <off_hi> <off_lo> 00`) 分块读取 EF 文件（上限 4096 字节）
    pub fn read_binary_ef(&mut self, stage: &str, fid: u16) -> Result<Vec<u8>, WalletError> {
        let [fid_hi, fid_lo] = fid.to_be_bytes();
        let mut out = Vec::new();
        let mut offset: usize = 0;

        while offset < MAX_EF_READ_BYTES {
            let [off_hi, off_lo] = (offset as u16).to_be_bytes();
            let remaining = MAX_EF_READ_BYTES - offset;
            let le = if remaining >= 256 { 0x00 } else { remaining as u8 };
            let apdu = [
                CLA_ISO,
                INS_READ_BINARY_ODD,
                fid_hi,
                fid_lo,
                0x04,
                0x54,
                0x02,
                off_hi,
                off_lo,
                le,
            ];

            let (chunk, sw) = self.transmit_with_get_response(stage, &apdu)?;
            match sw {
                SW_SUCCESS => {
                    if chunk.is_empty() {
                        break;
                    }
                    out.extend_from_slice(&chunk);
                    offset += chunk.len();
                }
                SW_EOF_TRUNCATED => {
                    if !chunk.is_empty() {
                        let room = MAX_EF_READ_BYTES.saturating_sub(out.len());
                        let take = chunk.len().min(room);
                        out.extend_from_slice(&chunk[..take]);
                    }
                    break;
                }
                SW_OFFSET_OUT_OF_RANGE => break,
                _ => {
                    return Err(WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: Some(sw),
                        message: format!("READ BINARY EF 0x{:04X} failed (SW=0x{:04X})", fid, sw),
                    });
                }
            }
        }

        Ok(out)
    }

    /// 读取并解析 `EF.2F02` 获取设备序列号 (`device_id`)
    pub fn get_device_id(&mut self) -> Result<String, WalletError> {
        let data = self.read_binary_ef("STAGE_DEV_AUT", FID_EF_DEV_AUT)?;
        parse_ef_2f02_device_id(&data)
    }

    /// 发送 `80 58 00 00 00` 枚举卡内文件 FID 列表
    pub fn enumerate_objects(&mut self) -> Result<Vec<u8>, WalletError> {
        let apdu = [CLA_PROPRIETARY, INS_ENUMERATE_OBJECTS, 0x00, 0x00, 0x00];
        let (data, sw) = self.transmit_with_get_response("STAGE_ENUMERATE", &apdu)?;
        if sw != SW_SUCCESS {
            return Err(WalletError::ProtocolError {
                stage: "STAGE_ENUMERATE".into(),
                sw: Some(sw),
                message: format!("ENUMERATE OBJECTS failed (SW=0x{:04X})", sw),
            });
        }
        Ok(data)
    }

    /// 按 `(CKA_LABEL, CKA_ID)` 查找唯一 secp256k1 密钥，返回 `(key_ref, 65字节未压缩公钥)`
    pub fn find_secp256k1_key_by_label_id(
        &mut self,
        label: &ZeroizingLabel,
        key_id: u8,
    ) -> Result<(u8, Vec<u8>), WalletError> {
        let obj_bytes = self.enumerate_objects()?;
        let triplets = parse_object_list_triplets(&obj_bytes)?;
        let mut matches: Vec<(u8, Vec<u8>)> = Vec::new();

        for triplet in triplets {
            let c4_fid = 0xC400 | triplet.key_ref as u16;
            let c4_bytes = self.read_binary_ef("STAGE_PK15_PRKD", c4_fid)?;
            let Some(prkd) = parse_ef_c4_prkd(&c4_bytes) else {
                continue;
            };

            if prkd.key_id != key_id || prkd.label_bytes.as_slice() != label.as_bytes() {
                continue;
            }

            if !triplet.has_ce {
                return Err(WalletError::ProtocolError {
                    stage: "STAGE_PK15_PUBKEY".into(),
                    sw: None,
                    message: format!(
                        "Matching private key (ref=0x{:02X}) is missing EE CVC (EF.CE)",
                        triplet.key_ref
                    ),
                });
            }

            let ce_fid = 0xCE00 | triplet.key_ref as u16;
            let ce_bytes = self.read_binary_ef("STAGE_PK15_PUBKEY", ce_fid)?;
            if let Some(pubkey) = parse_ef_ce_pubkey(&ce_bytes)? {
                matches.push((triplet.key_ref, pubkey));
            }
        }

        match matches.len() {
            0 => Err(WalletError::KeyNotFound),
            1 => Ok(matches.remove(0)),
            _ => Err(WalletError::AmbiguousKeyMatch),
        }
    }

    /// 预哈希 ECDSA 签名：`80 68 <key_ref> 70 20 <32-byte digest> 00`
    pub fn sign_prehash(&mut self, key_ref: u8, digest: &[u8; 32]) -> Result<Vec<u8>, WalletError> {
        let mut apdu = Vec::with_capacity(6 + 32);
        apdu.extend_from_slice(&[CLA_PROPRIETARY, INS_SIGN, key_ref, ALGO_EC_RAW, 0x20]);
        apdu.extend_from_slice(digest);
        apdu.push(0x00);

        let (data, sw) = self.transmit_with_get_response("STAGE_SIGN", &apdu)?;
        match sw {
            SW_SUCCESS => Ok(data),
            SW_REF_DATA_NOT_FOUND | SW_FILE_NOT_FOUND => Err(WalletError::KeyNotFound),
            _ => Err(WalletError::ProtocolError {
                stage: "STAGE_SIGN".into(),
                sw: Some(sw),
                message: format!("Sign prehash failed (SW=0x{:04X})", sw),
            }),
        }
    }

    fn get_sw(stage: &str, res: &[u8]) -> Result<u16, WalletError> {
        if res.len() < 2 {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: "Response APDU too short".into(),
            });
        }
        Ok(u16::from_be_bytes([res[res.len() - 2], res[res.len() - 1]]))
    }
}
