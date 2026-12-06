pub mod eth;
pub mod tron;

pub use eth::*;
pub use tron::*;

use anyhow::{anyhow, Result};
use crate::types::{AssetKind, ChainKind, WalletError};

pub const ETH_DECIMALS: u8 = 18;
pub const ETH_USDT_DECIMALS: u8 = 6;
pub const BNB_DECIMALS: u8 = 18;
pub const BSC_USDT_DECIMALS: u8 = 18;
pub const TRX_DECIMALS: u8 = 6;
pub const TRON_USDT_DECIMALS: u8 = 6;

pub fn asset_decimals(chain: ChainKind, asset: AssetKind) -> u8 {
    match (chain, asset) {
        (ChainKind::Eth, AssetKind::Native) => ETH_DECIMALS,
        (ChainKind::Eth, AssetKind::Usdt) => ETH_USDT_DECIMALS,
        (ChainKind::Bsc, AssetKind::Native) => BNB_DECIMALS,
        (ChainKind::Bsc, AssetKind::Usdt) => BSC_USDT_DECIMALS,
        (ChainKind::Tron, AssetKind::Native) => TRX_DECIMALS,
        (ChainKind::Tron, AssetKind::Usdt) => TRON_USDT_DECIMALS,
    }
}

/// 校验并规范化对应链的收款地址（ETH/BSC 返回 EIP-55 校验和地址；TRON 返回校验后的 Base58Check 地址）
pub fn validate_address(chain: ChainKind, addr: &str) -> std::result::Result<String, WalletError> {
    match chain {
        ChainKind::Eth | ChainKind::Bsc => {
            let bytes = parse_eth_address(addr).map_err(|e| WalletError::InvalidInput {
                message: e.to_string(),
            })?;
            Ok(crate::crypto::address::to_checksum_address(&hex::encode(bytes)))
        }
        ChainKind::Tron => {
            let _ = parse_tron_address(addr).map_err(|e| WalletError::InvalidInput {
                message: e.to_string(),
            })?;
            Ok(addr.trim().to_string())
        }
    }
}

/// 解析十六进制 ("0x"/"0X") 或十进制 u64 字符串
pub fn parse_u64_hex_or_dec(s: &str) -> Result<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => s.parse::<u64>(),
    }
    .map_err(|_| anyhow!("数值格式无效: {}", s))
}

/// 解析十六进制 ("0x"/"0X") 或十进制 u128 字符串
pub fn parse_u128_hex_or_dec(s: &str) -> Result<u128> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u128::from_str_radix(hex, 16),
        None => s.parse::<u128>(),
    }
    .map_err(|_| anyhow!("数值格式无效: {}", s))
}

/// 当前 Unix 毫秒时间戳
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 解析用户输入的金额字符串（支持小数），转换为最小单位整数
///
/// decimals: 小数位数 (ETH=18, USDT=6, TRX=6)
/// 拒绝负数、空串、非数字、前导零（"01.0"）、超过精度的小数位
pub fn parse_amount(input: &str, decimals: u8) -> Result<u128> {
    let s = input.trim();
    if s.is_empty() {
        return Err(anyhow!("请输入金额"));
    }
    if s.starts_with('-') {
        return Err(anyhow!("金额不能为负数"));
    }
    if s.starts_with('0') && s.len() > 1 && s.chars().nth(1) != Some('.') {
        return Err(anyhow!("金额格式错误：不允许前导零"));
    }

    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 2 {
        return Err(anyhow!("金额格式错误：多个小数点"));
    }

    let integer_part = parts[0];
    if !integer_part.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!("金额包含非法字符"));
    }

    let mut result_str = integer_part.to_string();

    if parts.len() == 2 {
        let frac = parts[1];
        if frac.len() > decimals as usize {
            return Err(anyhow!("小数位超过 {} 位精度", decimals));
        }
        if !frac.chars().all(|c| c.is_ascii_digit()) {
            return Err(anyhow!("小数部分包含非法字符"));
        }
        result_str.push_str(frac);
        result_str.push_str(&"0".repeat(decimals as usize - frac.len()));
    } else {
        result_str.push_str(&"0".repeat(decimals as usize));
    }

    let value = result_str
        .parse::<u128>()
        .map_err(|_| anyhow!("金额格式错误或超出范围"))?;
    if value == 0 {
        return Err(anyhow!("金额必须大于 0"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_amount() {
        assert_eq!(parse_amount("1", 6).unwrap(), 1_000_000);
        assert_eq!(parse_amount("0.1", 6).unwrap(), 100_000);
        assert_eq!(parse_amount("10.5", 6).unwrap(), 10_500_000);
        assert_eq!(parse_amount("0.000001", 6).unwrap(), 1);

        assert_eq!(parse_amount("1.", 6).unwrap(), 1_000_000);
        assert_eq!(parse_amount("0.000000000000000001", 18).unwrap(), 1);
        assert!(parse_amount("0", 6).is_err());
        assert!(parse_amount("0.000", 6).is_err());
        assert!(parse_amount(".", 6).is_err());
        assert!(parse_amount("1e5", 6).is_err());
        assert!(parse_amount("1,5", 6).is_err());
        assert!(parse_amount("", 6).is_err());
        assert!(parse_amount("-1", 6).is_err());
        assert!(parse_amount("01.5", 6).is_err());
        assert!(parse_amount("1.0000001", 6).is_err());
    }

    #[test]
    fn test_parse_hex_or_dec() {
        assert_eq!(parse_u64_hex_or_dec("42").unwrap(), 42);
        assert_eq!(parse_u64_hex_or_dec(" 0x2a ").unwrap(), 42);
        assert_eq!(parse_u64_hex_or_dec("0X2A").unwrap(), 42);
        assert!(parse_u64_hex_or_dec("0x").is_err());

        assert_eq!(parse_u128_hex_or_dec("1000000000000000000").unwrap(), 1_000_000_000_000_000_000);
        assert_eq!(parse_u128_hex_or_dec("0xde0b6b3a7640000").unwrap(), 1_000_000_000_000_000_000);
        assert_eq!(parse_u128_hex_or_dec("0XDE0B6B3A7640000").unwrap(), 1_000_000_000_000_000_000);
        assert!(parse_u128_hex_or_dec("").is_err());
    }
}
