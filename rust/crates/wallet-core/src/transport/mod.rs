pub mod ccid;
pub mod mock;

use std::sync::Arc;
use crate::types::{CcidDescriptorInfo, UsbIoError, WalletError};

/// 脱敏 APDU 日志回调：仅允许输出 stage、耗时、CLA INS P1 P2 Lc 与 SW1 SW2，严禁输出任何载荷字节
pub type ApduLogHook = Arc<dyn Fn(&str) + Send + Sync>;

/// 构造严格脱敏的 APDU 交换日志行（绝不包含 PIN、CKA_LABEL 或任何命令/响应载荷字节）
pub fn format_sanitized_apdu_log(stage: &str, elapsed_ms: u128, apdu: &[u8], sw: Option<u16>) -> String {
    let cla = apdu.first().copied().unwrap_or(0);
    let ins = apdu.get(1).copied().unwrap_or(0);
    let p1 = apdu.get(2).copied().unwrap_or(0);
    let p2 = apdu.get(3).copied().unwrap_or(0);
    let lc = if apdu.len() > 4 { apdu[4] } else { 0 };
    match sw {
        Some(sw_val) => format!(
            "[APDU] stage={} elapsed={}ms hdr={:02X} {:02X} {:02X} {:02X} lc={:02X} sw={:04X}",
            stage, elapsed_ms, cla, ins, p1, p2, lc, sw_val
        ),
        None => format!(
            "[APDU] stage={} elapsed={}ms hdr={:02X} {:02X} {:02X} {:02X} lc={:02X} sw=ERR",
            stage, elapsed_ms, cla, ins, p1, p2, lc
        ),
    }
}

/// 底层 USB Bulk 管道抽象（由 Android Kotlin UsbCcidBridge 或离线 MockPipe 实现）
pub trait RawUsbBulkPipe: Send + Sync {
    fn descriptors(&self) -> Result<CcidDescriptorInfo, UsbIoError>;
    fn bulk_out(&mut self, data: &[u8], timeout_ms: u32) -> Result<(), UsbIoError>;
    fn bulk_in(&mut self, max_len: u32, timeout_ms: u32) -> Result<Vec<u8>, UsbIoError>;
    fn is_cancelled(&self) -> bool;
    fn close(&mut self);
}

/// 跨端硬件通信抽象（内置阶段化脱敏日志语义与 Typed WalletError）
pub trait Transport: Send + Sync {
    fn name(&self) -> &str;
    fn connect(&mut self) -> Result<(), WalletError>;
    fn disconnect(&mut self) -> Result<(), WalletError>;
    fn transmit_stage(&mut self, stage: &str, apdu: &[u8]) -> Result<Vec<u8>, WalletError>;
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, WalletError> {
        self.transmit_stage("STAGE_APDU", apdu)
    }
    fn is_connected(&self) -> bool;
    fn atr(&self) -> &[u8] {
        &[]
    }
    fn ccid_info(&self) -> Option<&CcidDescriptorInfo> {
        None
    }
    fn exchange_mode_name(&self) -> &str {
        "Mock"
    }
}
