use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use k256::ecdsa::SigningKey;
use wallet_core::*;
use wallet_core::backend::{probe_hsm_diagnostics, HsmBackend, SchsmReadSignBackend};
use wallet_core::schsm::pkcs15::{
    parse_ef_2f02_device_id, parse_ef_c4_prkd, parse_ef_ce_pubkey, parse_object_list_triplets,
    SECP256K1_PRIME_P,
};
use wallet_core::transport::ccid::CcidTransport;
use wallet_core::transport::mock::{
    build_synthetic_authenticated_cvc_req, build_synthetic_cvc, build_synthetic_ec_prkd,
    MockTransport,
};
use wallet_core::transport::{RawUsbBulkPipe, Transport};

fn decode_hex_fixture(s: &str) -> Vec<u8> {
    hex::decode(s.trim()).expect("valid fixture hex")
}

// ---------------------------------------------------------------------------
// 1. OpenSC 脱敏黄金向量测试
// ---------------------------------------------------------------------------

#[test]
fn opensc_golden_vectors_ef2f02_efc4_efce() {
    let ef_2f02 = decode_hex_fixture(include_str!("fixtures/opensc/ef_2f02.hex"));
    let ef_c4_id0 = decode_hex_fixture(include_str!("fixtures/opensc/ef_c4_id0.hex"));
    let ef_ce_id0 = decode_hex_fixture(include_str!("fixtures/opensc/ef_ce_id0.hex"));
    let ef_c4_id20 = decode_hex_fixture(include_str!("fixtures/opensc/ef_c4_id20_utf8.hex"));
    let ef_ce_id20 = decode_hex_fixture(include_str!("fixtures/opensc/ef_ce_id20_utf8.hex"));
    let ef_c4_non = decode_hex_fixture(include_str!("fixtures/opensc/ef_c4_non_secp256k1.hex"));
    let ef_ce_non = decode_hex_fixture(include_str!("fixtures/opensc/ef_ce_non_secp256k1.hex"));

    // EF.2F02: 双 CVC 严格读取首个 5F20 并截去末尾 5 字节
    assert_eq!(parse_ef_2f02_device_id(&ef_2f02).unwrap(), "DENK0200123");

    // 长度 <= 5 的 5F20 必须报错
    let short_2f02 = build_synthetic_cvc(
        b"12345",
        SigningKey::from_bytes(&[0x11u8; 32].into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
        &[0xFF; 32],
    );
    assert!(parse_ef_2f02_device_id(&short_2f02).is_err());

    // EF.C4xx: CKA_ID=0 与 CKA_ID=20 (UTF-8 中文标签 + key_ref != CKA_ID)
    let p0 = parse_ef_c4_prkd(&ef_c4_id0).unwrap();
    assert_eq!(p0.key_id, 0);
    assert_eq!(p0.label_bytes.as_slice(), b"ETH-Main");

    let p20 = parse_ef_c4_prkd(&ef_c4_id20).unwrap();
    assert_eq!(p20.key_id, 20);
    assert_eq!(p20.label_bytes.as_slice(), "主钱包🔑".as_bytes());

    // 非 EC (0x30 RSA) 安全跳过
    assert!(parse_ef_c4_prkd(&ef_c4_non).is_none());

    // 多字节 CKA_ID / 非 UTF-8 标签 / 截断畸形 ASN.1 安全跳过（绝不 panic）
    assert!(parse_ef_c4_prkd(&[]).is_none());
    assert!(parse_ef_c4_prkd(&ef_c4_id0[..ef_c4_id0.len() - 3]).is_none());
    assert!(parse_ef_c4_prkd(&[0xA0, 0x80, 0x00, 0x00]).is_none());
    let non_utf8 = build_synthetic_ec_prkd(&[0xFF, 0xFE], 5, 5);
    assert!(parse_ef_c4_prkd(&non_utf8).is_none());

    // EF.CExx: secp256k1 素数 p 与 k256 点校验，非 secp256k1 p 不匹配安全跳过
    let pub0 = parse_ef_ce_pubkey(&ef_ce_id0).unwrap().unwrap();
    assert_eq!(pub0.len(), 65);
    let pub20 = parse_ef_ce_pubkey(&ef_ce_id20).unwrap().unwrap();
    assert_eq!(pub20.len(), 65);
    assert!(parse_ef_ce_pubkey(&ef_ce_non).unwrap().is_none());

    // 截断 EF.CE 拒绝不 panic
    assert!(parse_ef_ce_pubkey(&ef_ce_id0[..12]).is_err());

    // (CC, C4, CE) 三元组解析与奇数长度拒绝
    assert!(parse_object_list_triplets(&[0xCC, 0x01, 0xC4]).is_err());
    let triplets = parse_object_list_triplets(&[
        0xCC, 0x01, 0xC4, 0x01, 0xCE, 0x01, // 完整
        0xCC, 0x02, 0xC4, 0x02,             // 缺少 CE02
        0xCE, 0x09,                         // 孤儿 CE09（无 CC/C4）
    ])
    .unwrap();
    assert_eq!(triplets.len(), 2);
    assert!(triplets[0].has_ce);
    assert!(!triplets[1].has_ce);
}

#[test]
fn missing_ce_for_matching_key_maps_to_stage_pk15_pubkey() {
    let mut mock = MockTransport::new("DENK0200123", "648219");
    mock.remove_ce_file(2); // 移除 key_ref=2 (CKA_ID=20) 的 CE02
    let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
    let mut backend = SchsmReadSignBackend::open(mock, &pin, false).unwrap();
    let label = ZeroizingLabel::from_str_trimmed("主钱包🔑").unwrap();
    let err = backend.get_public_key_by_label_id(&label, 20).unwrap_err();
    assert!(matches!(
        err,
        WalletError::ProtocolError { ref stage, .. } if stage == "STAGE_PK15_PUBKEY"
    ));
}

// ---------------------------------------------------------------------------
// 2. SchsmReadSignBackend, MockTransport 协议与安全边界测试
// ---------------------------------------------------------------------------

#[test]
fn schsm_import_sign_and_final_try_power_off_invariants() {
    // 1. 剩余 1 次且 !allow_final_try: 不发 INS_VERIFY，先断电并返回 FinalTryConfirmationRequired
    let mut mock1 = MockTransport::new("DENK0200123", "648219");
    mock1.pin_retry_count = 1;
    let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
    let err = match SchsmReadSignBackend::open(mock1, &pin, false) {
        Ok(_) => panic!("expected FinalTryConfirmationRequired"),
        Err(e) => e,
    };
    assert_eq!(err, WalletError::FinalTryConfirmationRequired);

    // 2. allow_final_try = true 允许验证并通过，且支持 CKA_ID=0 与 CKA_ID=20 (key_ref != CKA_ID) + 64 字节签名
    let mut mock2 = MockTransport::new("DENK0200123", "648219");
    mock2.pin_retry_count = 1;
    mock2.enumerate_page_size = 6; // 强制触发 80 58 61 XX 分页
    mock2.read_binary_chunk_size = 32; // 强制触发 00 B1 分块与 62 82
    mock2.return_raw_64_sig = true;
    mock2.add_non_ec_object(3, 3, b"RSA-Legacy");

    let mut backend = SchsmReadSignBackend::open(mock2, &pin, true).unwrap();
    let label_utf8 = ZeroizingLabel::from_str_trimmed("  主钱包🔑  ").unwrap();
    let (dev_id, pubkey20) = WalletService::read_import_account(&mut backend, 20, &label_utf8).unwrap();
    assert_eq!(dev_id, "DENK0200123");
    assert_eq!(pubkey20.len(), 65);

    let hash = [0x55u8; 32];
    let sig = backend.sign_by_label_id(&label_utf8, 20, &hash, &pubkey20).unwrap();
    assert!(sig.v <= 1);

    // 签名前公钥不一致阻断
    let mut bad_pub = pubkey20.clone();
    bad_pub[1] ^= 0xFF;
    assert_eq!(
        backend.sign_by_label_id(&label_utf8, 20, &hash, &bad_pub).unwrap_err(),
        WalletError::PublicKeyMismatch
    );
}

#[test]
fn schsm_error_status_words_and_diagnostics() {
    // 6A 82 Applet 未找到 -> diagnostics 返回 applet_selected: false
    let mut m_no_app = MockTransport::new("DENK0200123", "648219");
    m_no_app.applet_missing = true;
    let d_no_app = probe_hsm_diagnostics(m_no_app).unwrap();
    assert!(!d_no_app.applet_selected);
    assert_eq!(d_no_app.pin_retries_remaining, None);

    // 69 83 PIN 锁死 -> diagnostics Some(0), open -> PinLocked
    let mut m_locked = MockTransport::new("DENK0200123", "648219");
    m_locked.pin_retry_count = 0;
    assert_eq!(probe_hsm_diagnostics(m_locked).unwrap().pin_retries_remaining, Some(0));

    let mut m_locked2 = MockTransport::new("DENK0200123", "648219");
    m_locked2.pin_retry_count = 0;
    let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
    assert!(matches!(SchsmReadSignBackend::open(m_locked2, &pin, true), Err(WalletError::PinLocked)));

    // 69 84 PIN 未初始化 -> diagnostics None, open -> PinNotInitialized
    let mut m_uninit = MockTransport::new("DENK0200123", "648219");
    m_uninit.pin_not_initialized = true;
    assert_eq!(probe_hsm_diagnostics(m_uninit).unwrap().pin_retries_remaining, None);

    // 上电即返回 90 00 -> 报错 ProtocolError
    let mut m_weird = MockTransport::new("DENK0200123", "648219");
    m_weird.power_on_already_verified = true;
    assert!(matches!(
        probe_hsm_diagnostics(m_weird),
        Err(WalletError::ProtocolError { sw: Some(0x9000), .. })
    ));

    // 中途断连 -> UsbDisconnected
    let mut m_drop = MockTransport::new("DENK0200123", "648219");
    m_drop.disconnect_after_apdus = Some(2);
    assert!(matches!(SchsmReadSignBackend::open(m_drop, &pin, false), Err(WalletError::UsbDisconnected)));
}

#[test]
fn wallet_service_offline_validation_precedes_hw_open_and_dkek_warning() {
    let mut store = WalletStore::new();
    let sk = SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
    let pub1 = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let slot = store.upsert_account("DENK-PRIMARY", 0, &pub1, Some("Primary")).unwrap();
    let label = ZeroizingLabel::from_str_trimmed("ETH-Main").unwrap();

    // 1. 无效地址应在调用 open_backend 之前就失败
    let open_called = AtomicBool::new(false);
    let bad_req = SignTxRequest::Eth {
        chain_id: ETH_MAINNET_CHAIN_ID,
        key_id: 0,
        to: "0xinvalid".into(),
        asset: AssetKind::Native,
        amount: "1".into(),
        nonce: 0,
        gas_price_wei: "1000000000".into(),
        gas_limit: 21_000,
    };
    let res = WalletService::sign_tx(&slot, "DENK-PRIMARY", &bad_req, &label, || {
        open_called.store(true, Ordering::SeqCst);
        let pin = SafePin::from_bytes(b"648219".to_vec())?;
        SchsmReadSignBackend::open(MockTransport::new("DENK-PRIMARY", "648219"), &pin, false)
    });
    assert!(matches!(res, Err(WalletError::InvalidInput { .. })));
    assert!(!open_called.load(Ordering::SeqCst));

    // 2. DKEK 备卡 (不同 device_id 但相同公钥) 允许签名并返回 device_sn_mismatch_warning
    let now = now_ms();
    let tron_req = SignTxRequest::Tron {
        key_id: 0,
        to: slot.tron_address.clone(),
        asset: AssetKind::Native,
        amount: "1.5".into(),
        block_number: 0x2222,
        block_id_hex: format!("{:016x}0102030405060708{}", 0x2222u64, "0".repeat(32)),
        block_timestamp_ms: now,
    };
    let signed = WalletService::sign_tx(&slot, "DENK-PRIMARY", &tron_req, &label, || {
        let pin = SafePin::from_bytes(b"648219".to_vec())?;
        SchsmReadSignBackend::open(MockTransport::new("DENK-BACKUP-DKEK", "648219"), &pin, false)
    })
    .unwrap();
    assert!(signed.device_sn_mismatch_warning.is_some());
    assert_eq!(signed.tron_expiration_ms, Some(now + 600_000));
}

// ---------------------------------------------------------------------------
// 3. CCID 状态机双模式 (T=1 TPDU & Short/Extended APDU) + 脱敏日志测试
// ---------------------------------------------------------------------------

struct PipeState {
    desc: CcidDescriptorInfo,
    out_frames: Vec<Vec<u8>>,
    in_chunks: VecDeque<Result<Vec<u8>, UsbIoError>>,
    closed: bool,
    mock: MockTransport,
    t1_card_ns: u8,
    inject_wtx_once: bool,
    inject_zlp_once: bool,
    inject_6c_once: bool,
    inject_6100_once: bool,
    disconnect_on_next_in: bool,
}

impl PipeState {
    fn new(dw_features: u32, dw_max: u32) -> Self {
        let mut mock = MockTransport::new("DENK0200123", "648219");
        mock.connect().unwrap();
        Self {
            desc: CcidDescriptorInfo {
                usb_vid: 0x20A0,
                usb_pid: 0x4230,
                dw_features,
                dw_max_ccid_message_length: dw_max,
                w_max_packet_size: 64,
            },
            out_frames: Vec::new(),
            in_chunks: VecDeque::new(),
            closed: false,
            mock,
            t1_card_ns: 0,
            inject_wtx_once: false,
            inject_zlp_once: false,
            inject_6c_once: false,
            inject_6100_once: false,
            disconnect_on_next_in: false,
        }
    }

    fn push_ccid_resp(&mut self, msg_type: u8, seq: u8, b_status: u8, b_error: u8, payload: &[u8]) {
        let mut frame = Vec::with_capacity(10 + payload.len());
        frame.push(msg_type);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.push(0x00); // bSlot
        frame.push(seq);  // bSeq
        frame.push(b_status); // bStatus
        frame.push(b_error);  // bError
        frame.push(0x00); // bChainParameter
        frame.extend_from_slice(payload);

        if self.inject_zlp_once {
            self.inject_zlp_once = false;
            self.in_chunks.push_back(Ok(Vec::new()));
        }
        // 分片模拟 64 字节 USB 包（精确到达 10 + dwLength 即停止）
        for chunk in frame.chunks(64) {
            self.in_chunks.push_back(Ok(chunk.to_vec()));
        }
    }

    fn t1_block(pcb: u8, inf: &[u8]) -> Vec<u8> {
        let mut blk = vec![0x00, pcb, inf.len() as u8];
        blk.extend_from_slice(inf);
        let lrc = blk.iter().fold(0u8, |a, &b| a ^ b);
        blk.push(lrc);
        blk
    }
}

#[derive(Clone)]
struct MockUsbPipe {
    state: Arc<Mutex<PipeState>>,
    cancelled: Arc<AtomicBool>,
}

impl RawUsbBulkPipe for MockUsbPipe {
    fn descriptors(&self) -> Result<CcidDescriptorInfo, UsbIoError> {
        Ok(self.state.lock().unwrap().desc.clone())
    }

    fn bulk_out(&mut self, data: &[u8], _timeout_ms: u32) -> Result<(), UsbIoError> {
        let mut st = self.state.lock().unwrap();
        st.out_frames.push(data.to_vec());
        let msg_type = data[0];
        let seq = data[6];
        let payload = &data[10..];

        match msg_type {
            0x62 => {
                // IccPowerOn -> ATR
                let atr = st.mock.atr().to_vec();
                st.push_ccid_resp(0x80, seq, 0x00, 0x00, &atr);
            }
            0x63 => {
                // IccPowerOff
                let _ = st.mock.disconnect();
                st.push_ccid_resp(0x81, seq, 0x01, 0x00, &[]);
            }
            0x6F => {
                if st.disconnect_on_next_in {
                    st.in_chunks.push_back(Err(UsbIoError::Disconnected));
                    return Ok(());
                }
                if st.inject_wtx_once {
                    st.inject_wtx_once = false;
                    // bmCommandStatus = 0x80, 非零 bError = 0x03 (必须先解码 bmCommandStatus)
                    st.push_ccid_resp(0x80, seq, 0x80, 0x03, &[]);
                }

                let is_tpdu = (st.desc.dw_features & 0x0007_0000) == 0x0001_0000;
                if is_tpdu {
                    let pcb = payload[1];
                    let len = payload[2] as usize;
                    let inf = &payload[3..3 + len];
                    if pcb == 0xC1 {
                        // S-block IFSD request -> E1 response
                        let resp_blk = PipeState::t1_block(0xE1, inf);
                        st.push_ccid_resp(0x80, seq, 0x00, 0x00, &resp_blk);
                    } else {
                        let apdu_resp = if st.inject_6c_once {
                            st.inject_6c_once = false;
                            vec![0x6C, 0x00]
                        } else if st.inject_6100_once {
                            st.inject_6100_once = false;
                            let mut r = vec![0xAA; 4];
                            r.extend_from_slice(&[0x61, 0x00]);
                            r
                        } else {
                            st.mock.transmit_stage("STAGE_PIPE", inf).unwrap()
                        };
                        let ns = (st.t1_card_ns & 1) << 6;
                        st.t1_card_ns ^= 1;
                        let resp_blk = PipeState::t1_block(ns, &apdu_resp);
                        st.push_ccid_resp(0x80, seq, 0x00, 0x00, &resp_blk);
                    }
                } else {
                    let apdu_resp = if st.inject_6c_once {
                        st.inject_6c_once = false;
                        vec![0x6C, 0x00]
                    } else if st.inject_6100_once {
                        st.inject_6100_once = false;
                        let mut r = vec![0xBB; 4];
                        r.extend_from_slice(&[0x61, 0x00]);
                        r
                    } else {
                        st.mock.transmit_stage("STAGE_PIPE", payload).unwrap()
                    };
                    st.push_ccid_resp(0x80, seq, 0x00, 0x00, &apdu_resp);
                }
            }
            _ => {
                st.push_ccid_resp(0x80, seq, 0x40, 0xFE, &[]);
            }
        }
        Ok(())
    }

    fn bulk_in(&mut self, _max_len: u32, _timeout_ms: u32) -> Result<Vec<u8>, UsbIoError> {
        let mut st = self.state.lock().unwrap();
        st.in_chunks.pop_front().unwrap_or(Err(UsbIoError::Timeout))
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn close(&mut self) {
        self.state.lock().unwrap().closed = true;
    }
}

#[test]
fn ccid_tpdu_and_apdu_modes_wtx_zlp_6100_6cxx_and_sanitized_logs() {
    // 1. 不支持的交换模式 -> UnsupportedCcidExchangeMode
    let bad_pipe = MockUsbPipe {
        state: Arc::new(Mutex::new(PipeState::new(0x0000_00BA, 271))),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    assert!(matches!(
        CcidTransport::open(bad_pipe),
        Err(WalletError::UnsupportedCcidExchangeMode { dw_features: 0x0000_00BA })
    ));

    // 2. T=1 TPDU (0x0001_00BA, 无 AUTO_IFSD -> 验证显式 S-block 0xC1/0xE1) + WTX + ZLP + 脱敏日志
    let tpdu_state = Arc::new(Mutex::new(PipeState::new(0x0001_00BA, 271)));
    {
        let mut st = tpdu_state.lock().unwrap();
        st.inject_wtx_once = true;
        st.inject_zlp_once = true;
    }
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_clone = Arc::clone(&logs);
    let tpdu_pipe = MockUsbPipe {
        state: Arc::clone(&tpdu_state),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut ccid = CcidTransport::new(tpdu_pipe).with_log_hook(Arc::new(move |line| {
        logs_clone.lock().unwrap().push(line.to_string());
    }));
    ccid.connect().unwrap();

    let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
    let label = ZeroizingLabel::from_str_trimmed("主钱包🔑").unwrap();
    let mut backend = SchsmReadSignBackend::open(ccid, &pin, false).unwrap();
    let (dev_id, pk) = WalletService::read_import_account(&mut backend, 20, &label).unwrap();
    assert_eq!(dev_id, "DENK0200123");
    assert_eq!(pk.len(), 65);
    drop(backend);

    // 验证发送了 IccPowerOn(0x62)、S-block IFSD(0xC1) 与 Drop 时的 IccPowerOff(0x63)
    {
        let st = tpdu_state.lock().unwrap();
        assert!(st.closed);
        assert_eq!(st.out_frames[0][0], 0x62);
        assert_eq!(st.out_frames[1][10 + 1], 0xC1);
        assert_eq!(st.out_frames.last().unwrap()[0], 0x63);
    }

    // 验证日志脱敏：包含阶段和状态字，绝不包含 PIN 或 CKA_LABEL
    let log_text = logs.lock().unwrap().join("\n");
    assert!(log_text.contains("STAGE_PIN_VERIFY"));
    assert!(!log_text.contains("648219"));
    assert!(!log_text.contains("363438323139"));
    assert!(!log_text.contains("主钱包"));

    // 3. Short APDU 模式 (0x0002_00BA): 测试 6C XX 只读重试 与 INS_VERIFY 严禁 6C 重试
    let apdu_state = Arc::new(Mutex::new(PipeState::new(0x0002_00BA, 271)));
    let apdu_pipe = MockUsbPipe {
        state: Arc::clone(&apdu_state),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut apdu_ccid = CcidTransport::open(apdu_pipe).unwrap();
    // SELECT
    let mut sel = vec![0x00, 0xA4, 0x04, 0x0C, 0x0B];
    sel.extend_from_slice(&wallet_core::schsm::constants::SCHSM_AID);
    apdu_ccid.transmit_stage("STAGE_SELECT", &sel).unwrap();

    // 只读 APDU 收到 6C 00 自动以 Le=0x00 重试
    apdu_state.lock().unwrap().inject_6c_once = true;
    let mut sel_le = sel.clone();
    sel_le.push(0x10);
    let ro_resp = apdu_ccid.transmit_stage("STAGE_SELECT_6C", &sel_le).unwrap();
    assert_eq!(ro_resp, vec![0x90, 0x00]);

    // 61 00 -> 00 C0 00 00 00 取回后续数据
    apdu_state.lock().unwrap().inject_6100_once = true;
    let resp_6100 = apdu_ccid.transmit_stage("STAGE_SELECT_6100", &sel).unwrap();
    assert_eq!(resp_6100, vec![0xBB, 0xBB, 0xBB, 0xBB, 0x90, 0x00]);

    // 对 INS_VERIFY 返回 6C 00 时严禁自动重试
    apdu_state.lock().unwrap().inject_6c_once = true;
    let verify_err = apdu_ccid
        .transmit_stage("STAGE_PIN_VERIFY", &[0x00, 0x20, 0x00, 0x81, 0x06, b'6', b'4', b'8', b'2', b'1', b'9'])
        .unwrap_err();
    assert!(matches!(verify_err, WalletError::ProtocolError { sw: Some(0x6C00), .. }));

    // 4. 业务取消标志置位后，Drop 依然发送短超时 IccPowerOff (绕过 is_cancelled)
    let cancel_state = Arc::new(Mutex::new(PipeState::new(0x0004_00BA, 4096)));
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_pipe = MockUsbPipe {
        state: Arc::clone(&cancel_state),
        cancelled: Arc::clone(&cancelled),
    };
    let mut cancel_ccid = CcidTransport::open(cancel_pipe).unwrap();
    cancelled.store(true, Ordering::SeqCst);
    assert_eq!(
        cancel_ccid.transmit_stage("STAGE_SELECT", &sel).unwrap_err(),
        WalletError::UsbCancelled
    );
    drop(cancel_ccid);
    assert_eq!(cancel_state.lock().unwrap().out_frames.last().unwrap()[0], 0x63);
}

#[test]
fn ccid_wtx_cap_20_frames_returns_timeout() {
    struct WtxSpamPipe {
        seq: u8,
        closed: bool,
    }
    impl RawUsbBulkPipe for WtxSpamPipe {
        fn descriptors(&self) -> Result<CcidDescriptorInfo, UsbIoError> {
            Ok(CcidDescriptorInfo {
                usb_vid: 0x20A0,
                usb_pid: 0x4230,
                dw_features: 0x0002_00BA,
                dw_max_ccid_message_length: 271,
                w_max_packet_size: 64,
            })
        }
        fn bulk_out(&mut self, data: &[u8], _timeout_ms: u32) -> Result<(), UsbIoError> {
            self.seq = data[6];
            Ok(())
        }
        fn bulk_in(&mut self, _max_len: u32, _timeout_ms: u32) -> Result<Vec<u8>, UsbIoError> {
            let b_status = if self.seq == 1 { 0x00 } else { 0x80 };
            let b_error = if self.seq == 1 { 0x00 } else { 0x05 };
            let payload: &[u8] = if self.seq == 1 { &[0x3B, 0xFE] } else { &[] };
            let mut f = vec![0x80];
            f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            f.push(0); // bSlot
            f.push(self.seq);
            f.push(b_status);
            f.push(b_error);
            f.push(0); // bChainParameter
            f.extend_from_slice(payload);
            Ok(f)
        }
        fn is_cancelled(&self) -> bool {
            false
        }
        fn close(&mut self) {
            self.closed = true;
        }
    }

    let mut ccid = CcidTransport::open(WtxSpamPipe { seq: 0, closed: false }).unwrap();
    let err = ccid.transmit_stage("STAGE_WTX", &[0x00, 0xA4, 0x04, 0x0C, 0x00]).unwrap_err();
    assert_eq!(err, WalletError::UsbTimeout);
}

// ---------------------------------------------------------------------------
// 4. EF.CE 0x67 (Authenticated CVC Request) & 0x30 (X.509) 兼容性测试
// ---------------------------------------------------------------------------

fn test_der_tlv(tag: &[u8], val: &[u8]) -> Vec<u8> {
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

fn build_synthetic_x509_cert(
    include_version: bool,
    alg_oid: &[u8],
    curve_oid: Option<&[u8]>,
    pub_point: &[u8],
) -> Vec<u8> {
    let mut tbs = Vec::new();
    if include_version {
        tbs.extend_from_slice(&test_der_tlv(&[0xA0], &test_der_tlv(&[0x02], &[0x02]))); // v3
    }
    tbs.extend_from_slice(&test_der_tlv(&[0x02], &[0x01])); // serialNumber
    tbs.extend_from_slice(&test_der_tlv(&[0x30], &test_der_tlv(&[0x06], &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]))); // signature
    tbs.extend_from_slice(&test_der_tlv(&[0x30], &[])); // issuer
    tbs.extend_from_slice(&test_der_tlv(&[0x30], &[])); // validity
    tbs.extend_from_slice(&test_der_tlv(&[0x30], &[])); // subject

    let mut alg_inner = test_der_tlv(&[0x06], alg_oid);
    if let Some(c) = curve_oid {
        alg_inner.extend_from_slice(&test_der_tlv(&[0x06], c));
    }
    let mut bit_val = Vec::with_capacity(1 + pub_point.len());
    bit_val.push(0x00); // unused bits = 0
    bit_val.extend_from_slice(pub_point);

    let mut spki_inner = test_der_tlv(&[0x30], &alg_inner);
    spki_inner.extend_from_slice(&test_der_tlv(&[0x03], &bit_val));
    tbs.extend_from_slice(&test_der_tlv(&[0x30], &spki_inner));

    let mut cert_inner = test_der_tlv(&[0x30], &tbs);
    cert_inner.extend_from_slice(&test_der_tlv(&[0x30], &[])); // signatureAlgorithm
    cert_inner.extend_from_slice(&test_der_tlv(&[0x03], &[0x00, 0xAA])); // signatureValue
    test_der_tlv(&[0x30], &cert_inner)
}

#[test]
fn ef_ce_authenticated_cvc_req_0x67_and_x509_0x30_and_error_cases() {
    let sk = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    let pub_65 = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let pub_33 = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();

    // 1. 0x67 Authenticated CVC Request (真实 Nitrokey HSM 2 生成密钥后的 EF.CExx 格式)
    let ce_67 = build_synthetic_authenticated_cvc_req(b"DENK020012300002", &pub_65, &SECP256K1_PRIME_P);
    assert_eq!(parse_ef_ce_pubkey(&ce_67).unwrap(), Some(pub_65.clone()));

    // 0x67 非 secp256k1 素数 p -> Ok(None) 安全跳过
    let ce_67_non = build_synthetic_authenticated_cvc_req(b"DENK020012300003", &pub_65, &[0xFF; 32]);
    assert_eq!(parse_ef_ce_pubkey(&ce_67_non).unwrap(), None);

    // 0x67 缺少内层 0x7F21 -> STAGE_PK15_PUBKEY 协议错误
    let ce_67_missing_cvc = test_der_tlv(&[0x67], &test_der_tlv(&[0x42], b"UTDICA00001"));
    let err_missing = parse_ef_ce_pubkey(&ce_67_missing_cvc).unwrap_err();
    assert!(matches!(
        err_missing,
        WalletError::ProtocolError { ref stage, .. } if stage == "STAGE_PK15_PUBKEY"
    ));

    // 0x67 截断 -> Err 且不 panic
    assert!(parse_ef_ce_pubkey(&ce_67[..16]).is_err());

    // 2. 0x30 DER X.509 证书
    let oid_ec = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let oid_secp256k1 = [0x2B, 0x81, 0x04, 0x00, 0x0A];
    let oid_p256 = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let oid_rsa = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

    // v3 + 未压缩公钥
    let x509_v3_uncomp = build_synthetic_x509_cert(true, &oid_ec, Some(&oid_secp256k1), &pub_65);
    assert_eq!(parse_ef_ce_pubkey(&x509_v3_uncomp).unwrap(), Some(pub_65.clone()));

    // v3 + 压缩公钥 -> 自动解压为 65 字节未压缩点
    let x509_v3_comp = build_synthetic_x509_cert(true, &oid_ec, Some(&oid_secp256k1), &pub_33);
    assert_eq!(parse_ef_ce_pubkey(&x509_v3_comp).unwrap(), Some(pub_65.clone()));

    // v1 (无 [0] EXPLICIT version)
    let x509_v1 = build_synthetic_x509_cert(false, &oid_ec, Some(&oid_secp256k1), &pub_65);
    assert_eq!(parse_ef_ce_pubkey(&x509_v1).unwrap(), Some(pub_65.clone()));

    // P-256 与 RSA -> Ok(None) 安全跳过
    let x509_p256 = build_synthetic_x509_cert(true, &oid_ec, Some(&oid_p256), &pub_65);
    assert_eq!(parse_ef_ce_pubkey(&x509_p256).unwrap(), None);
    let x509_rsa = build_synthetic_x509_cert(true, &oid_rsa, None, &[0x01, 0x02, 0x03]);
    assert_eq!(parse_ef_ce_pubkey(&x509_rsa).unwrap(), None);

    // 截断 / 畸形 X.509 -> Err 且不 panic
    assert!(parse_ef_ce_pubkey(&x509_v3_uncomp[..20]).is_err());
    let malformed_x509 = test_der_tlv(&[0x30], &test_der_tlv(&[0x04], &[0x00]));
    assert!(parse_ef_ce_pubkey(&malformed_x509).is_err());

    // 3. 未知外层 Tag (如 0x55) -> 返回包含实际 Tag 提示的 STAGE_PK15_PUBKEY 错误
    let unknown_ce = test_der_tlv(&[0x55], &[0x01, 0x02]);
    let err_unknown = parse_ef_ce_pubkey(&unknown_ce).unwrap_err();
    assert!(matches!(
        err_unknown,
        WalletError::ProtocolError { ref stage, ref message, .. }
            if stage == "STAGE_PK15_PUBKEY" && message.contains("0x55")
    ));
}

#[test]
fn schsm_import_and_sign_supports_0x67_and_0x30_ef_ce() {
    let mut mock = MockTransport::new("DENK0200123", "648219");
    let priv4 = [0x44u8; 32];
    let sk4 = SigningKey::from_bytes(&priv4.into()).unwrap();
    let pub4 = sk4.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let x509_ce4 = build_synthetic_x509_cert(
        true,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01],
        Some(&[0x2B, 0x81, 0x04, 0x00, 0x0A]),
        &pub4,
    );
    mock.add_secp256k1_key_with_ce(4, 40, b"X509-Key", priv4, x509_ce4);

    let pin = SafePin::from_bytes(b"648219".to_vec()).unwrap();
    let mut backend = SchsmReadSignBackend::open(mock, &pin, false).unwrap();

    // key_ref=2 (CKA_ID=20, 0x67 Authenticated CVC Request)
    let label_67 = ZeroizingLabel::from_str_trimmed("主钱包🔑").unwrap();
    let (_, pk_67) = WalletService::read_import_account(&mut backend, 20, &label_67).unwrap();
    let sig_67 = backend.sign_by_label_id(&label_67, 20, &[0x11u8; 32], &pk_67).unwrap();
    assert!(sig_67.v <= 1);

    // key_ref=4 (CKA_ID=40, 0x30 X.509 Certificate)
    let label_x509 = ZeroizingLabel::from_str_trimmed("X509-Key").unwrap();
    let (_, pk_x509) = WalletService::read_import_account(&mut backend, 40, &label_x509).unwrap();
    assert_eq!(pk_x509, pub4);
    let sig_x509 = backend.sign_by_label_id(&label_x509, 40, &[0x22u8; 32], &pk_x509).unwrap();
    assert!(sig_x509.v <= 1);
}
