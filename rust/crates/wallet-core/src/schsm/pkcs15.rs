use std::collections::BTreeMap;
use k256::ecdsa::VerifyingKey;
use zeroize::Zeroizing;
use crate::types::{WalletError, MAX_KEY_ID};

/// secp256k1 素数域 p = 2^256 - 2^32 - 977
pub const SECP256K1_PRIME_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

/// X.509 SubjectPublicKeyInfo 算法 OID 值: id-ecPublicKey (1.2.840.10045.2.1)
const OID_EC_PUBLIC_KEY_VAL: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// X.509 EC 曲线 OID 值: secp256k1 (1.3.132.0.10)
const OID_SECP256K1_VAL: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x0A];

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

fn pk15_pubkey_err(msg: impl Into<String>) -> WalletError {
    WalletError::ProtocolError {
        stage: "STAGE_PK15_PUBKEY".into(),
        sw: None,
        message: msg.into(),
    }
}

/// 解析 `EF.CExx` 公钥（统一返回 65 字节未压缩 secp256k1 公钥点）：
/// - `0x67`: BSI TR-03110 Authenticated CVC Request（内部包含 `0x7F21 -> 0x7F4E -> 0x7F49`）；
/// - `0x7F21`: Plain CVC（`0x7F4E -> 0x7F49`）；
/// - `0x30`: DER 编码 X.509 证书（`tbsCertificate -> subjectPublicKeyInfo`）。
///
/// 非 secp256k1（如其他椭圆曲线、RSA/Ed25519 等）安全返回 `Ok(None)` 跳过。
pub fn parse_ef_ce_pubkey(data: &[u8]) -> Result<Option<Vec<u8>>, WalletError> {
    let (tag, val, _) = parse_tlv(data).ok_or_else(|| pk15_pubkey_err("EF.CE TLV 解析失败"))?;
    match tag {
        0x67 => {
            let inner_cvc = find_child_tlv(val, 0x7F21).ok_or_else(|| {
                pk15_pubkey_err("EF.CE 认证 CVC 请求 (0x67) 缺少内部 CVC (0x7F21)")
            })?;
            parse_cvc_body_pubkey(inner_cvc)
        }
        0x7F21 => parse_cvc_body_pubkey(val),
        0x30 => parse_x509_ec_pubkey(val),
        _ => Err(pk15_pubkey_err(format!(
            "EF.CE 不是支持的 CVC (0x67/0x7F21) 或 X.509 (0x30) 格式 (实际 Tag=0x{:02X})",
            tag
        ))),
    }
}

/// 解析 CVC 载荷 (`7F21` 内容)：`7F4E -> 7F49`；
/// 若包含 Tag `81` 素数 `p` 且不等于 secp256k1 素数则返回 `Ok(None)`；
/// 提取 Tag `86` 65 字节未压缩点并通过 `k256` 验证。
fn parse_cvc_body_pubkey(cvc_val: &[u8]) -> Result<Option<Vec<u8>>, WalletError> {
    let cert_body = find_child_tlv(cvc_val, 0x7F4E)
        .ok_or_else(|| pk15_pubkey_err("EF.CE CVC 缺少 7F4E"))?;
    let pub_tmpl = find_child_tlv(cert_body, 0x7F49)
        .ok_or_else(|| pk15_pubkey_err("EF.CE CVC 缺少 7F49 公钥模板"))?;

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
        .ok_or_else(|| pk15_pubkey_err("EF.CE 7F49 缺少公钥点 Tag 86"))?;
    if raw_point.len() != 65 || raw_point[0] != 0x04 {
        return Err(pk15_pubkey_err("EF.CE 公钥点不是 65 字节未压缩格式"));
    }
    VerifyingKey::from_sec1_bytes(raw_point)
        .map_err(|_| pk15_pubkey_err("EF.CE 公钥点不在 secp256k1 曲线上"))?;

    Ok(Some(raw_point.to_vec()))
}

/// 解析 DER X.509 证书载荷 (`0x30` 内容)：`tbsCertificate -> subjectPublicKeyInfo`；
/// 非 `id-ecPublicKey` 或非 `secp256k1` 曲线安全返回 `Ok(None)`，支持压缩/未压缩 SEC1 公钥点并统一输出 65 字节未压缩格式。
fn parse_x509_ec_pubkey(cert_seq_val: &[u8]) -> Result<Option<Vec<u8>>, WalletError> {
    let (tbs_tag, tbs_val, _) = parse_tlv(cert_seq_val)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 tbsCertificate TLV 解析失败"))?;
    if tbs_tag != 0x30 {
        return Err(pk15_pubkey_err("EF.CE X.509 缺少 tbsCertificate (0x30)"));
    }

    // 1. version [0] EXPLICIT (0xA0, 可选) + serialNumber INTEGER (0x02)
    let (first_tag, _, mut rest) = parse_tlv(tbs_val)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 tbsCertificate 首字段解析失败"))?;
    if first_tag == 0xA0 {
        let (serial_tag, _, next_rest) = parse_tlv(rest)
            .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 缺少 serialNumber"))?;
        if serial_tag != 0x02 {
            return Err(pk15_pubkey_err("EF.CE X.509 serialNumber 不是 INTEGER (0x02)"));
        }
        rest = next_rest;
    } else if first_tag != 0x02 {
        return Err(pk15_pubkey_err("EF.CE X.509 缺少 version/serialNumber"));
    }

    // 2. 跳过 signature, issuer, validity, subject 四个必需的 SEQUENCE (0x30)
    for _ in 0..4 {
        let (tag, _, next_rest) = parse_tlv(rest)
            .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 tbsCertificate 字段不完整"))?;
        if tag != 0x30 {
            return Err(pk15_pubkey_err("EF.CE X.509 tbsCertificate 结构无效"));
        }
        rest = next_rest;
    }

    // 3. subjectPublicKeyInfo SEQUENCE (0x30)
    let (spki_tag, spki_val, _) = parse_tlv(rest)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 缺少 subjectPublicKeyInfo"))?;
    if spki_tag != 0x30 {
        return Err(pk15_pubkey_err("EF.CE X.509 subjectPublicKeyInfo 不是 SEQUENCE (0x30)"));
    }

    // 4. algorithm AlgorithmIdentifier SEQUENCE (0x30) -> (algorithm OID, namedCurve OID)
    let (alg_tag, alg_val, spki_rest) = parse_tlv(spki_val)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 SPKI algorithm 解析失败"))?;
    if alg_tag != 0x30 {
        return Err(pk15_pubkey_err("EF.CE X.509 SPKI algorithm 不是 SEQUENCE (0x30)"));
    }
    let (oid_tag, oid_val, alg_rest) = parse_tlv(alg_val)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 缺少算法 OID"))?;
    if oid_tag != 0x06 {
        return Err(pk15_pubkey_err("EF.CE X.509 算法标识不是 OID (0x06)"));
    }
    if oid_val != OID_EC_PUBLIC_KEY_VAL {
        return Ok(None);
    }
    let Some((curve_tag, curve_val, _)) = parse_tlv(alg_rest) else {
        return Ok(None);
    };
    if curve_tag != 0x06 || curve_val != OID_SECP256K1_VAL {
        return Ok(None);
    }

    // 5. subjectPublicKey BIT STRING (0x03)
    let (bit_tag, bit_val, _) = parse_tlv(spki_rest)
        .ok_or_else(|| pk15_pubkey_err("EF.CE X.509 缺少 subjectPublicKey"))?;
    if bit_tag != 0x03 {
        return Err(pk15_pubkey_err("EF.CE X.509 subjectPublicKey 不是 BIT STRING (0x03)"));
    }
    if bit_val.len() < 2 || bit_val[0] != 0x00 {
        return Err(pk15_pubkey_err("EF.CE X.509 公钥 BIT STRING 格式无效"));
    }

    let raw_point = &bit_val[1..];
    if raw_point.len() != 65 && raw_point.len() != 33 {
        return Err(pk15_pubkey_err("EF.CE X.509 公钥点长度不是 65 或 33 字节"));
    }
    let vk = VerifyingKey::from_sec1_bytes(raw_point)
        .map_err(|_| pk15_pubkey_err("EF.CE X.509 公钥点不在 secp256k1 曲线上"))?;

    Ok(Some(vk.to_encoded_point(false).as_bytes().to_vec()))
}
