use anyhow::{anyhow, Result};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use crate::types::EcdsaSignatureResult;

/// secp256k1 OID: 1.3.132.0.10 -> 06 05 2B 81 04 00 0A
pub const OID_SECP256K1: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];

/// 解析 SmartCard-HSM / PKCS#11 输出的 ECDSA 签名（支持 64 字节裸 r || s 与 ASN.1 DER），
/// 执行 Low-s 规范化，并通过目标公钥比对穷举恢复出准确的 Recovery ID (v)
pub fn process_hsm_signature(
    sig_bytes: &[u8],
    msg_hash: &[u8; 32],
    expected_public_key: &[u8], // 65 字节 SEC1 未压缩公钥 (04 || X || Y)
) -> Result<EcdsaSignatureResult> {
    // 1. 解析签名：同时支持 64 字节裸 r || s 与 ASN.1 DER
    let sig = if sig_bytes.len() == 64 {
        Signature::from_der(sig_bytes)
            .or_else(|_| Signature::from_slice(sig_bytes))
            .map_err(|e| anyhow!("Failed to parse 64-byte ECDSA signature: {:?}", e))?
    } else {
        Signature::from_der(sig_bytes)
            .map_err(|e| anyhow!("Failed to parse ASN.1 DER signature: {:?}", e))?
    };

    // 2. 规范化 Low-s (EIP-2 / TRON 强制要求)
    let sig_low_s = sig.normalize_s().unwrap_or(sig);

    // 3. 解析目标公钥
    let expected_key = VerifyingKey::from_sec1_bytes(expected_public_key)
        .map_err(|e| anyhow!("Invalid expected public key: {:?}", e))?;

    // 4. 穷举 v ∈ {0, 1}
    for v_candidate in 0..=1 {
        let rec_id = RecoveryId::from_byte(v_candidate)
            .ok_or_else(|| anyhow!("Invalid recovery id candidate"))?;

        if let Ok(recovered_key) = VerifyingKey::recover_from_prehash(msg_hash, &sig_low_s, rec_id) {
            if recovered_key == expected_key {
                let r_bytes = sig_low_s.r().to_bytes();
                let s_bytes = sig_low_s.s().to_bytes();

                let mut r = [0u8; 32];
                let mut s = [0u8; 32];
                r.copy_from_slice(&r_bytes);
                s.copy_from_slice(&s_bytes);

                return Ok(EcdsaSignatureResult {
                    r,
                    s,
                    v: v_candidate,
                });
            }
        }
    }

    Err(anyhow!("Failed to recover public key: none of recovery IDs {{0, 1}} matched the expected key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    #[test]
    fn process_hsm_signature_accepts_der_and_raw_64() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let pubkey = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let msg_hash = [0x42u8; 32];
        let (sig, _) = sk.sign_prehash_recoverable(&msg_hash).unwrap();

        let der = sig.to_der();
        let raw_64: [u8; 64] = sig.to_bytes().into();

        let res_der = process_hsm_signature(der.as_bytes(), &msg_hash, &pubkey).unwrap();
        let res_raw = process_hsm_signature(&raw_64, &msg_hash, &pubkey).unwrap();
        assert_eq!(res_der, res_raw);
    }
}
