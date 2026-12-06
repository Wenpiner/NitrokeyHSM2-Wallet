use std::path::Path;
use sha2::{Digest, Sha256};
use crate::backend::HsmBackend;
use crate::chains::{
    asset_decimals, eth_legacy_finalize, eth_legacy_signing_hash, parse_amount, parse_eth_address,
    parse_tron_address, parse_u128_hex_or_dec, tron_build_raw_data, tron_finalize_tx,
    validate_address, validate_evm_fee_caps, validate_tron_ref_block, BSC_MAINNET_CHAIN_ID,
    BSC_USDT_CONTRACT, ETH_MAINNET_CHAIN_ID, ETH_USDT_CONTRACT, TRON_FEE_LIMIT_SUN,
    TRON_USDT_CONTRACT, EthLegacyTx, TronRefBlock, TronTransfer, TronTx,
};
use crate::storage::WalletStore;
use crate::types::{
    AccountSlot, AssetKind, ChainKind, SignTxRequest, SignedTxResult, WalletError, WalletView,
    ZeroizingLabel, MAX_KEY_ID,
};

/// 跨端业务编排层：围绕「锁外执行 USB I/O、离线校验先行」设计
pub struct WalletService;

enum PreparedTx {
    Eth {
        tx: EthLegacyTx,
        signing_hash: [u8; 32],
    },
    Tron {
        raw_data: Vec<u8>,
        signing_hash: [u8; 32],
        expiration_ms: u64,
    },
}

impl WalletService {
    pub fn validate_address(chain: ChainKind, addr: &str) -> Result<String, WalletError> {
        validate_address(chain, addr)
    }

    pub fn parse_and_validate_amount(amount: &str, decimals: u8) -> Result<String, WalletError> {
        let val = parse_amount(amount, decimals).map_err(|e| WalletError::InvalidInput {
            message: e.to_string(),
        })?;
        Ok(val.to_string())
    }

    /// 锁外执行：从已鉴权的硬件后端读取 `(device_id, 65字节未压缩公钥)`
    pub fn read_import_account(
        backend: &mut impl HsmBackend,
        key_id: u8,
        label: &ZeroizingLabel,
    ) -> Result<(String, Vec<u8>), WalletError> {
        if key_id > MAX_KEY_ID {
            return Err(WalletError::InvalidInput {
                message: format!("CKA_ID 超出范围 (0-{})", MAX_KEY_ID),
            });
        }
        let device_id = backend.device_id()?;
        let pubkey = backend.get_public_key_by_label_id(label, key_id)?;
        Ok((device_id, pubkey))
    }

    /// 短锁执行：写入并原子持久化已导入账户，返回最新 `WalletView`
    pub fn save_imported_account(
        store: &mut WalletStore,
        cache_path: &Path,
        device_id: &str,
        key_id: u8,
        pubkey: &[u8],
        nickname: Option<&str>,
    ) -> Result<WalletView, WalletError> {
        store.upsert_account(device_id, key_id, pubkey, nickname)?;
        store.save(cache_path).map_err(|e| WalletError::StorageError {
            message: e.to_string(),
        })?;
        let cache = store.get_device_cache(device_id).ok_or_else(|| WalletError::StorageError {
            message: "写入缓存后读取失败".into(),
        })?;
        Ok(WalletView::from_cache(cache))
    }

    /// 交易签名：先离线校验参数并构造摘要，全部通过后才调用 `open_backend()` 触发 PIN 鉴权与片上签名
    pub fn sign_tx<B: HsmBackend>(
        slot: &AccountSlot,
        expected_device_id: &str,
        params: &SignTxRequest,
        label: &ZeroizingLabel,
        open_backend: impl FnOnce() -> Result<B, WalletError>,
    ) -> Result<SignedTxResult, WalletError> {
        let expected_pubkey = hex::decode(&slot.public_key_hex).map_err(|e| WalletError::StorageError {
            message: format!("本地缓存公钥 hex 无效: {}", e),
        })?;

        let prepared = match params {
            SignTxRequest::Eth {
                chain_id,
                key_id,
                to,
                asset,
                amount,
                nonce,
                gas_price_wei,
                gas_limit,
            } => {
                if *key_id != slot.key_id {
                    return Err(WalletError::InvalidInput {
                        message: "请求的 key_id 与账户不匹配".into(),
                    });
                }
                let (chain_kind, usdt_contract) = match *chain_id {
                    ETH_MAINNET_CHAIN_ID => (ChainKind::Eth, ETH_USDT_CONTRACT),
                    BSC_MAINNET_CHAIN_ID => (ChainKind::Bsc, BSC_USDT_CONTRACT),
                    other => {
                        return Err(WalletError::InvalidInput {
                            message: format!("不支持的 EVM chain_id: {}", other),
                        })
                    }
                };
                let gas_price = parse_u128_hex_or_dec(gas_price_wei).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;
                validate_evm_fee_caps(*gas_limit, gas_price).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;

                let decimals = asset_decimals(chain_kind, *asset);
                let parsed_amount = parse_amount(amount, decimals).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;
                let to_addr = parse_eth_address(to).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;

                let (tx_to, value_wei, data) = match asset {
                    AssetKind::Native => (to_addr, parsed_amount, Vec::new()),
                    AssetKind::Usdt => {
                        let contract = parse_eth_address(usdt_contract).map_err(|e| {
                            WalletError::InvalidInput {
                                message: e.to_string(),
                            }
                        })?;
                        let data = crate::chains::erc20_transfer_data(&to_addr, parsed_amount);
                        (contract, 0, data)
                    }
                };

                let tx = EthLegacyTx {
                    nonce: *nonce,
                    gas_price_wei: gas_price,
                    gas_limit: *gas_limit,
                    to: tx_to,
                    value_wei,
                    data,
                    chain_id: *chain_id,
                };
                let signing_hash = eth_legacy_signing_hash(&tx);
                PreparedTx::Eth { tx, signing_hash }
            }
            SignTxRequest::Tron {
                key_id,
                to,
                asset,
                amount,
                block_number,
                block_id_hex,
                block_timestamp_ms,
            } => {
                if *key_id != slot.key_id {
                    return Err(WalletError::InvalidInput {
                        message: "请求的 key_id 与账户不匹配".into(),
                    });
                }
                validate_tron_ref_block(*block_number, block_id_hex, *block_timestamp_ms).map_err(
                    |e| WalletError::InvalidInput {
                        message: e.to_string(),
                    },
                )?;
                let to_addr = parse_tron_address(to).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;
                let owner_addr = parse_tron_address(&slot.tron_address).map_err(|e| {
                    WalletError::StorageError {
                        message: format!("本地缓存 TRON 地址无效: {}", e),
                    }
                })?;
                let decimals = asset_decimals(ChainKind::Tron, *asset);
                let parsed_amount = parse_amount(amount, decimals).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;

                let transfer = match asset {
                    AssetKind::Native => {
                        let amount_sun = u64::try_from(parsed_amount).map_err(|_| {
                            WalletError::InvalidInput {
                                message: "TRX 金额超出 u64 范围".into(),
                            }
                        })?;
                        TronTransfer::Native {
                            to: to_addr,
                            amount_sun,
                        }
                    }
                    AssetKind::Usdt => {
                        let contract = parse_tron_address(TRON_USDT_CONTRACT).map_err(|e| {
                            WalletError::InvalidInput {
                                message: e.to_string(),
                            }
                        })?;
                        TronTransfer::Trc20 {
                            contract,
                            to: to_addr,
                            amount: parsed_amount,
                        }
                    }
                };

                let expiration_ms = block_timestamp_ms.saturating_add(600_000);
                let tx = TronTx {
                    ref_block: TronRefBlock {
                        block_number: *block_number,
                        block_id: block_id_hex.clone(),
                        timestamp_ms: *block_timestamp_ms,
                    },
                    expiration_ms,
                    timestamp_ms: crate::chains::now_ms(),
                    transfer,
                    fee_limit_sun: TRON_FEE_LIMIT_SUN,
                };
                let raw_data = tron_build_raw_data(&tx, &owner_addr).map_err(|e| WalletError::InvalidInput {
                    message: e.to_string(),
                })?;
                let signing_hash: [u8; 32] = Sha256::digest(&raw_data).into();
                PreparedTx::Tron {
                    raw_data,
                    signing_hash,
                    expiration_ms,
                }
            }
        };

        // 所有离线校验通过后才打开硬件会话并触发 PIN 验证
        let mut backend = open_backend()?;
        let actual_device_id = backend.device_id()?;
        let device_sn_mismatch_warning = if !expected_device_id.is_empty()
            && actual_device_id != expected_device_id
        {
            Some(format!(
                "当前连接的硬件序列号 ({}) 与本地缓存 ({}) 不同；若为 DKEK 备卡且公钥一致可继续签名",
                actual_device_id, expected_device_id
            ))
        } else {
            None
        };

        let digest = match &prepared {
            PreparedTx::Eth { signing_hash, .. } => signing_hash,
            PreparedTx::Tron { signing_hash, .. } => signing_hash,
        };

        let sig = backend.sign_by_label_id(label, slot.key_id, digest, &expected_pubkey)?;
        drop(backend);

        match prepared {
            PreparedTx::Eth { tx, .. } => {
                let res = eth_legacy_finalize(&tx, &sig, &slot.eth_address).map_err(|e| {
                    WalletError::ProtocolError {
                        stage: "STAGE_FINALIZE".into(),
                        sw: None,
                        message: e.to_string(),
                    }
                })?;
                Ok(SignedTxResult {
                    raw_tx_hex: res.raw_tx_hex,
                    tx_id: res.tx_hash,
                    from: res.from,
                    device_sn_mismatch_warning,
                    tron_expiration_ms: None,
                })
            }
            PreparedTx::Tron {
                raw_data,
                expiration_ms,
                ..
            } => {
                let res = tron_finalize_tx(&raw_data, &sig, &slot.tron_address).map_err(|e| {
                    WalletError::ProtocolError {
                        stage: "STAGE_FINALIZE".into(),
                        sw: None,
                        message: e.to_string(),
                    }
                })?;
                Ok(SignedTxResult {
                    raw_tx_hex: res.signed_tx_hex,
                    tx_id: res.tx_id,
                    from: res.from,
                    device_sn_mismatch_warning,
                    tron_expiration_ms: Some(expiration_ms),
                })
            }
        }
    }
}
