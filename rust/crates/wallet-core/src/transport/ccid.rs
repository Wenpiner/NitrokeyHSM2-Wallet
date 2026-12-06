use std::time::{Duration, Instant};
use crate::schsm::constants::INS_VERIFY;
use crate::transport::{format_sanitized_apdu_log, ApduLogHook, RawUsbBulkPipe, Transport};
use crate::types::{CcidDescriptorInfo, UsbIoError, WalletError};

const CCID_CMD_ICC_POWER_ON: u8 = 0x62;
const CCID_CMD_ICC_POWER_OFF: u8 = 0x63;
const CCID_CMD_XFR_BLOCK: u8 = 0x6F;

const CCID_RESP_DATA_BLOCK: u8 = 0x80;

const CCID_FEATURE_EXCHANGE_MASK: u32 = 0x0007_0000;
const CCID_FEATURE_TPDU: u32 = 0x0001_0000;
const CCID_FEATURE_SHORT_APDU: u32 = 0x0002_0000;
const CCID_FEATURE_EXTENDED_APDU: u32 = 0x0004_0000;
const CCID_FEATURE_AUTO_IFSD: u32 = 0x0000_0400;

const CCID_SLICE_TIMEOUT_MS: u32 = 500;
const CCID_WRITE_TIMEOUT_MS: u32 = 5_000;
const CCID_POWER_OFF_TIMEOUT_MS: u32 = 500;
const CCID_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WTX_FRAMES: u32 = 20;
const MAX_GET_RESPONSE_ITERS: usize = 32;
const MAX_T1_RETRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcidExchangeMode {
    TpduT1,
    ShortApdu,
    ExtendedApdu,
}

impl CcidExchangeMode {
    pub fn from_dw_features(dw_features: u32) -> Result<Self, WalletError> {
        match dw_features & CCID_FEATURE_EXCHANGE_MASK {
            CCID_FEATURE_TPDU => Ok(Self::TpduT1),
            CCID_FEATURE_SHORT_APDU => Ok(Self::ShortApdu),
            CCID_FEATURE_EXTENDED_APDU => Ok(Self::ExtendedApdu),
            _ => Err(WalletError::UnsupportedCcidExchangeMode { dw_features }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TpduT1 => "TPDU (T=1)",
            Self::ShortApdu => "Short APDU",
            Self::ExtendedApdu => "Extended APDU",
        }
    }
}

/// 纯 Rust USB CCID 状态机（支持运行时 dwFeatures 判定 T=1 TPDU 与 Short/Extended APDU 交换）
pub struct CcidTransport<P: RawUsbBulkPipe> {
    pipe: P,
    desc: Option<CcidDescriptorInfo>,
    mode: Option<CcidExchangeMode>,
    atr: Vec<u8>,
    seq: u8,
    powered_on: bool,
    disconnected: bool,
    t1_host_ns: u8,
    t1_card_ns: u8,
    log_hook: Option<ApduLogHook>,
}

impl<P: RawUsbBulkPipe> CcidTransport<P> {
    pub fn new(pipe: P) -> Self {
        Self {
            pipe,
            desc: None,
            mode: None,
            atr: Vec::new(),
            seq: 0,
            powered_on: false,
            disconnected: false,
            t1_host_ns: 0,
            t1_card_ns: 0,
            log_hook: None,
        }
    }

    pub fn with_log_hook(mut self, hook: ApduLogHook) -> Self {
        self.log_hook = Some(hook);
        self
    }

    /// 构造并立即执行 IccPowerOn (+ 必要时 T=1 IFSD 协商)
    pub fn open(pipe: P) -> Result<Self, WalletError> {
        let mut transport = Self::new(pipe);
        transport.connect()?;
        Ok(transport)
    }

    fn next_seq(&mut self) -> u8 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn log_apdu(&self, stage: &str, elapsed_ms: u128, apdu: &[u8], sw: Option<u16>) {
        let line = format_sanitized_apdu_log(stage, elapsed_ms, apdu, sw);
        if let Some(hook) = &self.log_hook {
            hook(&line);
        }
    }

    fn map_io_err(&mut self, err: UsbIoError) -> WalletError {
        if matches!(err, UsbIoError::Disconnected) {
            self.disconnected = true;
            self.powered_on = false;
        }
        WalletError::from(err)
    }

    fn ccid_exchange_frame(
        &mut self,
        stage: &str,
        msg_type: u8,
        payload: &[u8],
        w_level_param: u16,
        expected_resp_type: u8,
        allow_inactive_icc: bool,
    ) -> Result<Vec<u8>, WalletError> {
        let desc = self.desc.as_ref().ok_or(WalletError::UsbDisconnected)?.clone();
        if payload.len() > desc.dw_max_ccid_message_length as usize {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: format!(
                    "CCID payload length {} exceeds dwMaxCCIDMessageLength {}",
                    payload.len(),
                    desc.dw_max_ccid_message_length
                ),
            });
        }

        let seq = self.next_seq();
        let len_le = (payload.len() as u32).to_le_bytes();
        let level_le = w_level_param.to_le_bytes();
        let b_power_select_or_bwi = 0u8;

        let mut frame = Vec::with_capacity(10 + payload.len());
        frame.push(msg_type);
        frame.extend_from_slice(&len_le);
        frame.push(0x00); // bSlot
        frame.push(seq);
        frame.push(b_power_select_or_bwi);
        frame.extend_from_slice(&level_le);
        frame.extend_from_slice(payload);

        if let Err(e) = self.pipe.bulk_out(&frame, CCID_WRITE_TIMEOUT_MS) {
            return Err(self.map_io_err(e));
        }

        let deadline = Instant::now() + CCID_TOTAL_TIMEOUT;
        let mut wtx_count: u32 = 0;

        loop {
            let mut buf: Vec<u8> = Vec::new();
            let mut expected_total: Option<usize> = None;

            loop {
                if self.pipe.is_cancelled() {
                    return Err(WalletError::UsbCancelled);
                }
                if Instant::now() >= deadline {
                    return Err(WalletError::UsbTimeout);
                }

                let ask_len = match expected_total {
                    Some(total) => (total - buf.len()) as u32,
                    None => desc
                        .dw_max_ccid_message_length
                        .saturating_add(10)
                        .max(desc.w_max_packet_size as u32)
                        .max(64),
                };

                let chunk = match self.pipe.bulk_in(ask_len, CCID_SLICE_TIMEOUT_MS) {
                    Ok(c) => c,
                    Err(UsbIoError::Timeout) => {
                        if self.pipe.is_cancelled() {
                            return Err(WalletError::UsbCancelled);
                        }
                        if Instant::now() >= deadline {
                            return Err(WalletError::UsbTimeout);
                        }
                        continue;
                    }
                    Err(e) => return Err(self.map_io_err(e)),
                };

                // 首包按需跳过 0 字节 ZLP
                if buf.is_empty() && chunk.is_empty() {
                    continue;
                }
                buf.extend_from_slice(&chunk);

                if expected_total.is_none() && buf.len() >= 10 {
                    let resp_type = buf[0];
                    let dw_len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    let resp_seq = buf[6];
                    if resp_type != expected_resp_type {
                        return Err(WalletError::ProtocolError {
                            stage: stage.into(),
                            sw: None,
                            message: format!(
                                "Unexpected CCID response type 0x{:02X} (expected 0x{:02X})",
                                resp_type, expected_resp_type
                            ),
                        });
                    }
                    if resp_seq != seq {
                        return Err(WalletError::ProtocolError {
                            stage: stage.into(),
                            sw: None,
                            message: format!("CCID sequence mismatch: got {}, expected {}", resp_seq, seq),
                        });
                    }
                    if dw_len > desc.dw_max_ccid_message_length {
                        return Err(WalletError::ProtocolError {
                            stage: stage.into(),
                            sw: None,
                            message: format!(
                                "CCID dwLength {} exceeds dwMaxCCIDMessageLength {}",
                                dw_len, desc.dw_max_ccid_message_length
                            ),
                        });
                    }
                    expected_total = Some(10 + dw_len as usize);
                }

                if let Some(total) = expected_total {
                    if buf.len() >= total {
                        break;
                    }
                }
            }

            let total = expected_total.unwrap_or(10);
            let b_status = buf[7];
            let b_error = buf[8];
            // 严禁在解码 bmCommandStatus 前无条件检查 bError == 0
            let bm_command_status = b_status & 0xC0;

            match bm_command_status {
                0x80 => {
                    // Time extension (WTX): bError 携带等待倍率，不重发命令，继续读取下一响应帧
                    wtx_count += 1;
                    if wtx_count > MAX_WTX_FRAMES {
                        return Err(WalletError::UsbTimeout);
                    }
                    continue;
                }
                0x40 => {
                    return Err(WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: None,
                        message: format!(
                            "CCID command error (bStatus=0x{:02X}, bError=0x{:02X})",
                            b_status, b_error
                        ),
                    });
                }
                0x00 => {
                    let icc_status = b_status & 0x03;
                    if (!allow_inactive_icc && icc_status != 0x00) || (allow_inactive_icc && icc_status == 0x02) {
                        return Err(WalletError::ProtocolError {
                            stage: stage.into(),
                            sw: None,
                            message: format!(
                                "Unexpected ICC status in bStatus=0x{:02X}",
                                b_status
                            ),
                        });
                    }
                    if b_error != 0x00 {
                        return Err(WalletError::ProtocolError {
                            stage: stage.into(),
                            sw: None,
                            message: format!(
                                "Non-zero CCID bError=0x{:02X} on success status",
                                b_error
                            ),
                        });
                    }
                    return Ok(buf[10..total].to_vec());
                }
                _ => {
                    return Err(WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: None,
                        message: format!("Reserved CCID bmCommandStatus in bStatus=0x{:02X}", b_status),
                    });
                }
            }
        }
    }

    /// Drop / 异常退出时发送短超时 IccPowerOff (0x63)，不检查 pipe.is_cancelled()，仅在 Disconnected 时跳过
    fn send_power_off_best_effort(&mut self) {
        if !self.powered_on || self.disconnected {
            return;
        }
        let seq = self.next_seq();
        let cmd = [CCID_CMD_ICC_POWER_OFF, 0, 0, 0, 0, 0, seq, 0, 0, 0];
        match self.pipe.bulk_out(&cmd, CCID_POWER_OFF_TIMEOUT_MS) {
            Ok(()) => {
                let ask = self
                    .desc
                    .as_ref()
                    .map(|d| d.w_max_packet_size.max(10) as u32)
                    .unwrap_or(64);
                if let Err(UsbIoError::Disconnected) = self.pipe.bulk_in(ask, CCID_POWER_OFF_TIMEOUT_MS) {
                    self.disconnected = true;
                }
            }
            Err(UsbIoError::Disconnected) => {
                self.disconnected = true;
            }
            Err(_) => {}
        }
        self.powered_on = false;
    }

    fn t1_max_ifsc(&self) -> usize {
        self.desc
            .as_ref()
            .map(|d| (d.dw_max_ccid_message_length.saturating_sub(14) as usize).clamp(16, 254))
            .unwrap_or(254)
    }

    fn t1_build_block(pcb: u8, inf: &[u8]) -> Vec<u8> {
        let mut blk = Vec::with_capacity(4 + inf.len());
        blk.push(0x00); // NAD
        blk.push(pcb);
        blk.push(inf.len() as u8);
        blk.extend_from_slice(inf);
        let lrc = blk.iter().fold(0u8, |acc, &b| acc ^ b);
        blk.push(lrc);
        blk
    }

    fn t1_parse_block<'a>(stage: &str, raw: &'a [u8]) -> Result<(u8, &'a [u8]), WalletError> {
        if raw.len() < 4 {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: format!("T=1 block too short ({} bytes)", raw.len()),
            });
        }
        let inf_len = raw[2] as usize;
        if raw.len() != 3 + inf_len + 1 {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: format!(
                    "T=1 block length mismatch: LEN={}, total={}",
                    inf_len,
                    raw.len()
                ),
            });
        }
        let lrc = raw.iter().fold(0u8, |acc, &b| acc ^ b);
        if lrc != 0 {
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: "T=1 LRC checksum mismatch".into(),
            });
        }
        Ok((raw[1], &raw[3..3 + inf_len]))
    }

    fn t1_negotiate_ifsd(&mut self) -> Result<(), WalletError> {
        let ifsd = self.t1_max_ifsc() as u8;
        let req = Self::t1_build_block(0xC1, &[ifsd]);
        let resp = self.ccid_exchange_frame(
            "STAGE_CCID_IFSD",
            CCID_CMD_XFR_BLOCK,
            &req,
            0,
            CCID_RESP_DATA_BLOCK,
            false,
        )?;
        let (pcb, inf) = Self::t1_parse_block("STAGE_CCID_IFSD", &resp)?;
        if pcb != 0xE1 || inf != [ifsd] {
            return Err(WalletError::ProtocolError {
                stage: "STAGE_CCID_IFSD".into(),
                sw: None,
                message: format!("Unexpected T=1 IFSD response PCB=0x{:02X}", pcb),
            });
        }
        Ok(())
    }

    fn tpdu_t1_exchange(&mut self, stage: &str, apdu: &[u8]) -> Result<Vec<u8>, WalletError> {
        let is_verify = apdu.len() >= 2 && apdu[1] == INS_VERIFY;
        let max_ifsc = self.t1_max_ifsc();
        let chunks: Vec<&[u8]> = if apdu.is_empty() {
            vec![&[]]
        } else {
            apdu.chunks(max_ifsc).collect()
        };

        let mut wtx_total: u32 = 0;
        let mut resp_block = Vec::new();

        for (idx, chunk) in chunks.iter().enumerate() {
            let more = idx + 1 < chunks.len();
            let ns_bit = (self.t1_host_ns & 1) << 6;
            let m_bit = if more { 0x20 } else { 0x00 };
            let iblock = Self::t1_build_block(ns_bit | m_bit, chunk);
            self.t1_host_ns ^= 1;

            let mut raw = self.ccid_exchange_frame(
                stage,
                CCID_CMD_XFR_BLOCK,
                &iblock,
                0,
                CCID_RESP_DATA_BLOCK,
                false,
            )?;

            if more {
                // 等待 R-block ACK（含处理 WTX）
                let mut retries = 0usize;
                loop {
                    match Self::t1_parse_block(stage, &raw) {
                        Ok((pcb, inf)) if pcb == 0xC3 && inf.len() == 1 => {
                            wtx_total += 1;
                            if wtx_total > MAX_WTX_FRAMES {
                                return Err(WalletError::UsbTimeout);
                            }
                            let wtx_resp = Self::t1_build_block(0xE3, inf);
                            raw = self.ccid_exchange_frame(
                                stage,
                                CCID_CMD_XFR_BLOCK,
                                &wtx_resp,
                                0,
                                CCID_RESP_DATA_BLOCK,
                                false,
                            )?;
                        }
                        Ok((pcb, _)) if (pcb & 0xE0) == 0x80 && (pcb & 0x0F) == 0x00 => break,
                        Ok((pcb, _)) if (pcb & 0xE0) == 0x80 => {
                            if is_verify || retries >= MAX_T1_RETRIES {
                                return Err(WalletError::ProtocolError {
                                    stage: stage.into(),
                                    sw: None,
                                    message: format!("T=1 R-block error PCB=0x{:02X}", pcb),
                                });
                            }
                            retries += 1;
                            raw = self.ccid_exchange_frame(
                                stage,
                                CCID_CMD_XFR_BLOCK,
                                &iblock,
                                0,
                                CCID_RESP_DATA_BLOCK,
                                false,
                            )?;
                        }
                        Ok((pcb, _)) => {
                            return Err(WalletError::ProtocolError {
                                stage: stage.into(),
                                sw: None,
                                message: format!("Expected T=1 R-block ACK, got PCB=0x{:02X}", pcb),
                            });
                        }
                        Err(e) => {
                            if is_verify || retries >= MAX_T1_RETRIES {
                                return Err(e);
                            }
                            retries += 1;
                            let nack = Self::t1_build_block(0x81 | ((self.t1_card_ns & 1) << 4), &[]);
                            raw = self.ccid_exchange_frame(
                                stage,
                                CCID_CMD_XFR_BLOCK,
                                &nack,
                                0,
                                CCID_RESP_DATA_BLOCK,
                                false,
                            )?;
                        }
                    }
                }
            } else {
                resp_block = raw;
            }
        }

        // 接收卡片响应（支持 S-block WTX 0xC3/0xE3 与 I-block chaining）
        let mut out_apdu = Vec::new();
        let mut retries = 0usize;
        loop {
            match Self::t1_parse_block(stage, &resp_block) {
                Ok((pcb, inf)) if pcb == 0xC3 && inf.len() == 1 => {
                    wtx_total += 1;
                    if wtx_total > MAX_WTX_FRAMES {
                        return Err(WalletError::UsbTimeout);
                    }
                    let wtx_resp = Self::t1_build_block(0xE3, inf);
                    resp_block = self.ccid_exchange_frame(
                        stage,
                        CCID_CMD_XFR_BLOCK,
                        &wtx_resp,
                        0,
                        CCID_RESP_DATA_BLOCK,
                        false,
                    )?;
                }
                Ok((pcb, inf)) if (pcb & 0x80) == 0x00 => {
                    out_apdu.extend_from_slice(inf);
                    self.t1_card_ns ^= 1;
                    if (pcb & 0x20) != 0 {
                        let ack = Self::t1_build_block(0x80 | ((self.t1_card_ns & 1) << 4), &[]);
                        resp_block = self.ccid_exchange_frame(
                            stage,
                            CCID_CMD_XFR_BLOCK,
                            &ack,
                            0,
                            CCID_RESP_DATA_BLOCK,
                            false,
                        )?;
                    } else {
                        return Ok(out_apdu);
                    }
                }
                Ok((pcb, _)) if (pcb & 0xE0) == 0x80 => {
                    return Err(WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: None,
                        message: format!("Unexpected T=1 R-block PCB=0x{:02X}", pcb),
                    });
                }
                Ok((pcb, _)) => {
                    return Err(WalletError::ProtocolError {
                        stage: stage.into(),
                        sw: None,
                        message: format!("Unexpected T=1 PCB=0x{:02X}", pcb),
                    });
                }
                Err(e) => {
                    if is_verify || retries >= MAX_T1_RETRIES {
                        return Err(e);
                    }
                    retries += 1;
                    let nack = Self::t1_build_block(0x81 | ((self.t1_card_ns & 1) << 4), &[]);
                    resp_block = self.ccid_exchange_frame(
                        stage,
                        CCID_CMD_XFR_BLOCK,
                        &nack,
                        0,
                        CCID_RESP_DATA_BLOCK,
                        false,
                    )?;
                }
            }
        }
    }

    fn exchange_raw_apdu(&mut self, stage: &str, apdu: &[u8]) -> Result<Vec<u8>, WalletError> {
        let mode = self.mode.ok_or(WalletError::UsbDisconnected)?;
        match mode {
            CcidExchangeMode::TpduT1 => self.tpdu_t1_exchange(stage, apdu),
            CcidExchangeMode::ShortApdu | CcidExchangeMode::ExtendedApdu => self.ccid_exchange_frame(
                stage,
                CCID_CMD_XFR_BLOCK,
                apdu,
                0,
                CCID_RESP_DATA_BLOCK,
                false,
            ),
        }
    }
}

impl<P: RawUsbBulkPipe> Drop for CcidTransport<P> {
    fn drop(&mut self) {
        self.send_power_off_best_effort();
        self.pipe.close();
    }
}

impl<P: RawUsbBulkPipe> Transport for CcidTransport<P> {
    fn name(&self) -> &str {
        "Rust-USB-CCID"
    }

    fn connect(&mut self) -> Result<(), WalletError> {
        if self.powered_on {
            return Ok(());
        }
        let desc = self.pipe.descriptors().map_err(|e| self.map_io_err(e))?;
        if desc.dw_max_ccid_message_length < 10 || desc.w_max_packet_size == 0 {
            return Err(WalletError::ProtocolError {
                stage: "STAGE_CCID_INIT".into(),
                sw: None,
                message: "Invalid CCID descriptor lengths".into(),
            });
        }
        let mode = CcidExchangeMode::from_dw_features(desc.dw_features)?;
        self.desc = Some(desc.clone());
        self.mode = Some(mode);
        self.t1_host_ns = 0;
        self.t1_card_ns = 0;

        let atr = self.ccid_exchange_frame(
            "STAGE_CCID_POWER_ON",
            CCID_CMD_ICC_POWER_ON,
            &[],
            0,
            CCID_RESP_DATA_BLOCK,
            false,
        )?;
        self.powered_on = true;
        self.atr = atr;

        if mode == CcidExchangeMode::TpduT1 && (desc.dw_features & CCID_FEATURE_AUTO_IFSD) == 0 {
            if let Err(e) = self.t1_negotiate_ifsd() {
                self.send_power_off_best_effort();
                return Err(e);
            }
        }
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), WalletError> {
        self.send_power_off_best_effort();
        self.pipe.close();
        Ok(())
    }

    fn transmit_stage(&mut self, stage: &str, apdu: &[u8]) -> Result<Vec<u8>, WalletError> {
        if !self.powered_on {
            return Err(WalletError::UsbDisconnected);
        }
        let start = Instant::now();
        let is_verify = apdu.len() >= 2 && apdu[1] == INS_VERIFY;

        let mut resp = match self.exchange_raw_apdu(stage, apdu) {
            Ok(r) => r,
            Err(e) => {
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, None);
                return Err(e);
            }
        };

        if resp.len() < 2 {
            self.log_apdu(stage, start.elapsed().as_millis(), apdu, None);
            return Err(WalletError::ProtocolError {
                stage: stage.into(),
                sw: None,
                message: "Response APDU shorter than 2 bytes".into(),
            });
        }

        // ISO 7816 6C XX：仅只读 APDU 重发正确 Le，严禁对 INS_VERIFY 重试
        if resp[resp.len() - 2] == 0x6C {
            if is_verify {
                let sw = u16::from_be_bytes([resp[resp.len() - 2], resp[resp.len() - 1]]);
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, Some(sw));
                return Err(WalletError::ProtocolError {
                    stage: stage.into(),
                    sw: Some(sw),
                    message: "Refused 6C retry on INS_VERIFY".into(),
                });
            }
            let exact_le = resp[resp.len() - 1];
            let mut retry_apdu = apdu.to_vec();
            if retry_apdu.len() == 4 {
                retry_apdu.push(exact_le);
            } else {
                let last = retry_apdu.len() - 1;
                retry_apdu[last] = exact_le;
            }
            resp = self.exchange_raw_apdu(stage, &retry_apdu)?;
            if resp.len() < 2 {
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, None);
                return Err(WalletError::ProtocolError {
                    stage: stage.into(),
                    sw: None,
                    message: "Response APDU shorter than 2 bytes after 6C retry".into(),
                });
            }
        }

        // ISO 7816 61 XX (含 61 00 -> 00 C0 00 00 00)
        let mut combined = Vec::new();
        let mut iters = 0usize;
        loop {
            let sw1 = resp[resp.len() - 2];
            let sw2 = resp[resp.len() - 1];
            combined.extend_from_slice(&resp[..resp.len() - 2]);
            if sw1 != 0x61 {
                let sw = u16::from_be_bytes([sw1, sw2]);
                combined.push(sw1);
                combined.push(sw2);
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, Some(sw));
                return Ok(combined);
            }
            iters += 1;
            if iters > MAX_GET_RESPONSE_ITERS {
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, Some(0x6100));
                return Err(WalletError::ProtocolError {
                    stage: stage.into(),
                    sw: Some(0x6100),
                    message: "Exceeded maximum GET RESPONSE chaining iterations".into(),
                });
            }
            let get_resp = [0x00, 0xC0, 0x00, 0x00, sw2];
            resp = self.exchange_raw_apdu(stage, &get_resp)?;
            if resp.len() < 2 {
                self.log_apdu(stage, start.elapsed().as_millis(), apdu, None);
                return Err(WalletError::ProtocolError {
                    stage: stage.into(),
                    sw: None,
                    message: "GET RESPONSE returned fewer than 2 bytes".into(),
                });
            }
        }
    }

    fn is_connected(&self) -> bool {
        self.powered_on && !self.disconnected
    }

    fn atr(&self) -> &[u8] {
        &self.atr
    }

    fn ccid_info(&self) -> Option<&CcidDescriptorInfo> {
        self.desc.as_ref()
    }

    fn exchange_mode_name(&self) -> &str {
        self.mode.map(|m| m.as_str()).unwrap_or("Unknown")
    }
}
