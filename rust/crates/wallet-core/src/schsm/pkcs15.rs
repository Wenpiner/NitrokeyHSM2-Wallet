use std::collections::BTreeMap;
use k256::ecdsa::VerifyingKey;
use zeroize::Zeroizing;
use crate::types::{WalletError, MAX_KEY_ID};

/// secp256k1 素数域 p = 2^256 - 2^32 - 977
pub const SECP256K1_PRIME_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectTriplet {
    pub key_ref: u8,
    pub has_cc: bool,
    pub has_c4: bool,
    pub has_ce: bool,
}

pub struct PrkdEntry {
    pub label_bytes: Zeroizing<Vec<u8>>,
    pub key_id: u8,
}

/// 安全解析单个 ASN.1 BER/DER TLV（支持 1 字节和 2 字节 Tag，拒绝不定长与越界，绝不 panic）
pub fn parse_tlv(input: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    if input.is_empty() {
        return None;
    }
    let first = input[0];
    let (tag, mut idx) = if (first & 0x1F) == 0x1F {
        if input.len() < 2 {
            return None;
        }
        // 仅支持标准 2 字节 Tag (如 7F21, 7F4E, 5F20, 7F49)
        if (input[1] & 0x80) != 0 {
            return None;
        }
        (u16::from_be_bytes([first, input[1]]), 2usize)
    } else {
        (first as u16, 1usize)
    };

    if idx >= input.len() {
        return None;
    }
    let len_byte = input[idx];
    idx += 1;

    let len = if (len_byte & 0x80) == 0 {
        len_byte as usize
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 3 || idx + num_octets > input.len() {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[idx..idx + num_octets] {
            l = (l << 8) | (b as usize);
        }
        idx += num_octets;
        l
    };

    let end = idx.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[idx..end], &input[end..]))
}

fn find_child_tlv(container: &[u8], target_tag: u16) -> Option<&[u8]> {
    let mut rest = container;
    while !rest.is_empty() {
        let (tag, val, next) = parse_tlv(rest)?;
        if tag == target_tag {
            return Some(val);
        }
        rest = next;
    }
    None
}

/// 解析 EF.2F02 (EF.C_DevAut)：严格读取首个 CVC 的 7F21 -> 7F4E -> 5F20，截去末尾 5 字节得到 device_id
pub fn parse_ef_2f02_device_id(data: &[u8]) -> Result<String, WalletError> {
    let err = |msg: &str| WalletError::ProtocolError {
        stage: "STAGE_DEV_AUT".into(),
        sw: None,
        message: msg.into(),
    };
    let (tag, cvc_val, _) = parse_tlv(data).ok_or_else(|| err("EF.2F02 TLV 解析失败"))?;
    if tag != 0x7F21 {
        return Err(err("EF.2F02 首个对象不是 CVC (0x7F21)"));
    }
    let cert_body = find_child_tlv(cvc_val, 0x7F4E)
        .ok_or_else(|| err("EF.2F02 首个 CVC 缺少 7F4E"))?;
    let chr = find_child_tlv(cert_body, 0x5F20)
        .ok_or_else(|| err("EF.2F02 首个 CVC 缺少 5F20 (CHR)"))?;
    if chr.len() <= 5 {
        return Err(err("EF.2F02 5F20 长度不足 6 字节"));
    }
    let raw_sn = &chr[..chr.len() - 5];
    let sn = std::str::from_utf8(raw_sn)
        .map_err(|_| err("EF.2F02 设备序列号不是有效 UTF-8"))?
        .trim()
        .to_string();
    if sn.is_empty() {
        return Err(err("EF.2F02 设备序列号为空"));
    }
    Ok(sn)
}

/// 解析 `80 58 00 00 00` 枚举结果（按每 2 字节 FID），收集存在 `CC<ref>` 与 `C4<ref>` 的候选 `key_ref` (1..=254)
pub fn parse_object_list_triplets(raw: &[u8]) -> Result<Vec<ObjectTriplet>, WalletError> {
    if !raw.len().is_multiple_of(2) {
        return Err(WalletError::ProtocolError {
            stage: "STAGE_ENUMERATE".into(),
            sw: None,
            message: format!("Object enumeration length {} is not even", raw.len()),
        });
    }

    let mut map: BTreeMap<u8, ObjectTriplet> = BTreeMap::new();
    for pair in raw.as_chunks::<2>().0 {
        let prefix = pair[0];
        let key_ref = pair[1];
        if key_ref == 0 || key_ref > MAX_KEY_ID {
            continue;
        }
        let entry = map.entry(key_ref).or_insert(ObjectTriplet {
            key_ref,
            has_cc: false,
            has_c4: false,
            has_ce: false,
        });
        match prefix {
            0xCC => entry.has_cc = true,
            0xC4 => entry.has_c4 = true,
            0xCE => entry.has_ce = true,
            _ => {}
        }
    }

    Ok(map
        .into_values()
        .filter(|t| t.has_cc && t.has_c4)
        .collect())
}

/// 解析 PKCS#15 PRKD (`EF.C4xx`)：仅筛选 Tag `0xA0` (privateECKey) 且 1 字节 `CKA_ID` (0..=254) 的 UTF-8 标签对象；
/// 安全跳过非 EC / 多字节 ID / 非 UTF-8 / 畸形对象，不在 EF.C4 中强求 namedCurve OID。
pub fn parse_ef_c4_prkd(data: &[u8]) -> Option<PrkdEntry> {
    let (outer_tag, outer_val, _) = parse_tlv(data)?;
    if outer_tag != 0xA0 {
        return None;
    }

    // 1. CommonObjectAttributes (第一个 0x30) -> label (0x0C UTF8String)
    let (coa_tag, coa_val, rest) = parse_tlv(outer_val)?;
    if coa_tag != 0x30 {
        return None;
    }
    let raw_label = find_child_tlv(coa_val, 0x0C)?;
    let label_str = std::str::from_utf8(raw_label).ok()?;
    if label_str.is_empty() {
        return None;
    }
    let label_bytes = Zeroizing::new(label_str.as_bytes().to_vec());

    // 2. CommonKeyAttributes (第二个 0x30) -> id (0x04 OCTET STRING, 单字节 0..=254)
    let (cka_tag, cka_val, _) = parse_tlv(rest)?;
    if cka_tag != 0x30 {
        return None;
    }
    let raw_id = find_child_tlv(cka_val, 0x04)?;
    if raw_id.len() != 1 {
        return None;
    }
    let key_id = raw_id[0];
    if key_id > MAX_KEY_ID {
        return None;
    }

    Some(PrkdEntry {
        label_bytes,
        key_id,
    })
}

/// 解析 EE CVC (`EF.CExx`) 公钥：`7F21 -> 7F4E -> 7F49`；
/// 若包含 Tag `81` 素数 `p` 且不等于 secp256k1 素数则返回 `Ok(None)`（安全跳过非 secp256k1）；
/// 提取 Tag `86` 65 字节未压缩点并通过 `k256` 验证。
pub fn parse_ef_ce_pubkey(data: &[u8]) -> Result<Option<Vec<u8>>, WalletError> {
    let err = |msg: &str| WalletError::ProtocolError {
        stage: "STAGE_PK15_PUBKEY".into(),
        sw: None,
        message: msg.into(),
    };
    let (tag, cvc_val, _) = parse_tlv(data).ok_or_else(|| err("EF.CE CVC TLV 解析失败"))?;
    if tag != 0x7F21 {
        return Err(err("EF.CE 不是 CVC (0x7F21)"));
    }
    let cert_body = find_child_tlv(cvc_val, 0x7F4E)
        .ok_or_else(|| err("EF.CE CVC 缺少 7F4E"))?;
    let pub_tmpl = find_child_tlv(cert_body, 0x7F49)
        .ok_or_else(|| err("EF.CE CVC 缺少 7F49 公钥模板"))?;

    if let Some(prime_p) = find_child_tlv(pub_tmpl, 0x81) {
        let normalized_p = if prime_p.len() == 33 && prime_p[0] == 0x00 {
            &prime_p[1..]
        } else {
            prime_p
        };
        if normalized_p != SECP256K1_PRIME_P {
            return Ok(None);
        }
    }

    let raw_point = find_child_tlv(pub_tmpl, 0x86)
        .ok_or_else(|| err("EF.CE 7F49 缺少公钥点 Tag 86"))?;
    if raw_point.len() != 65 || raw_point[0] != 0x04 {
        return Err(err("EF.CE 公钥点不是 65 字节未压缩格式"));
    }
    VerifyingKey::from_sec1_bytes(raw_point)
        .map_err(|_| err("EF.CE 公钥点不在 secp256k1 曲线上"))?;

    Ok(Some(raw_point.to_vec()))
}
