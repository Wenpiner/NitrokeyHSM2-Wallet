use std::path::PathBuf;
use wallet_core::backend::{probe_hsm_diagnostics, SchsmReadSignBackend};
use wallet_core::chains::{
    estimate_tron_fee, now_ms, parse_eth_address, parse_tron_address, ETH_MAINNET_CHAIN_ID,
};
use wallet_core::service::WalletService;
use wallet_core::storage::WalletStore;
use wallet_core::transport::mock::MockTransport;
use wallet_core::types::{
    AssetKind, SafePin, SignTxRequest, TronFeeInput, ZeroizingLabel,
};

fn main() -> anyhow::Result<()> {
    println!("╔════════════════════════════════════════════════════════════════════════════╗");
    println!("║       Nitrokey HSM 2 硬件钱包 (ETH / BSC / TRON) Phase 2 核心演练          ║");
    println!("╚════════════════════════════════════════════════════════════════════════════╝\n");

    let demo_cache_path = PathBuf::from(format!(
        "{}/nk-wallet-demo-{}.json",
        std::env::temp_dir().display(),
        std::process::id()
    ));
    let (mut store, _) = WalletStore::load_or_quarantine(&demo_cache_path)?;

    // 1. 免 PIN 只读诊断探测
    println!("🔌 [1] 检测到 USB 设备插入: 执行免 PIN 只读连接诊断...");
    let diag = probe_hsm_diagnostics(MockTransport::new("DENK0200123", "648219"))?;
    println!(
        "   ✅ VID=0x{:04X} PID=0x{:04X} 模式={} Applet={} 剩余PIN次数={:?}\n",
        diag.usb_vid,
        diag.usb_pid,
        diag.ccid_exchange_mode,
        diag.applet_selected,
        diag.pin_retries_remaining
    );

    // 2. 通过 SchsmReadSignBackend + WalletService 导入账户 (CKA_ID=0 与 CKA_ID=20 UTF-8)
    println!("🔍 [2] 正在验证 PIN 并读取 PKCS#15 (EF.2F02 / EF.C4xx / EF.CExx) 导入账户...");
    let (dev1, pub1, dev2, pub2) = {
        let pin = SafePin::from_bytes(b"648219".to_vec())?;
        let mut backend = SchsmReadSignBackend::open(
            MockTransport::new("DENK0200123", "648219"),
            &pin,
            false,
        )?;
        let l1 = ZeroizingLabel::from_str_trimmed("ETH-Main")?;
        let (d1, p1) = WalletService::read_import_account(&mut backend, 0, &l1)?;
        let l2 = ZeroizingLabel::from_str_trimmed("主钱包🔑")?;
        let (d2, p2) = WalletService::read_import_account(&mut backend, 20, &l2)?;
        (d1, p1, d2, p2)
    };

    WalletService::save_imported_account(&mut store, &demo_cache_path, &dev1, 0, &pub1, Some("主账户"))?;
    let view = WalletService::save_imported_account(
        &mut store,
        &demo_cache_path,
        &dev2,
        20,
        &pub2,
        Some("金库账户"),
    )?;

    for acc in &view.accounts {
        println!("   📁 账户 [{}] (CKA_ID={})", acc.account_name, acc.key_id);
        println!("      🔹 ETH/BSC 地址: {}", acc.eth_address);
        println!("      🔹 TRON    地址: {}", acc.tron_address);
    }
    println!();

    // 3. 拔卡后的 Watch-only 观察与 TRON SUN 整数手续费估算
    let cache = store.latest_device().expect("cache populated");
    let slot0 = cache.slots[0].clone();
    let slot20 = cache.slots[1].clone();
    println!("🚀 [3] 在 [{}] 发起 TRC-20 USDT 转账预估 (纯 u64 SUN)", slot0.account_name);
    let fee = estimate_tron_fee(&TronFeeInput {
        sim_energy_used: 65_000,
        account_energy_remaining: 15_000,
        energy_fee_sun: 420,
        net_fee_sun: 1_000,
        free_net_remaining: 600,
        staked_net_remaining: 0,
        trx_balance_sun: 30_000_000,
        transfer_amount_sun: 0,
        to_activated: true,
        is_usdt: true,
    });
    println!(
        "   📊 带宽={} bytes, 燃烧={} SUN, 超限阻断={}, 余额不足={}\n",
        fee.estimated_bandwidth,
        fee.total_fee_sun,
        fee.exceeds_fee_limit_block,
        fee.insufficient_trx_for_fee
    );

    // 4. WalletService 签名流水线（离线校验先行 -> 再开启硬件鉴权与片上签名）
    println!("🔐 [4] 执行 WalletService::sign_tx (ETH + TRON)...");
    let label0 = ZeroizingLabel::from_str_trimmed("ETH-Main")?;
    let eth_req = SignTxRequest::Eth {
        chain_id: ETH_MAINNET_CHAIN_ID,
        key_id: slot0.key_id,
        to: slot20.eth_address.clone(),
        asset: AssetKind::Native,
        amount: "0.25".into(),
        nonce: 1,
        gas_price_wei: "20000000000".into(),
        gas_limit: 21_000,
    };
    let eth_signed = WalletService::sign_tx(&slot0, &dev1, &eth_req, &label0, || {
        let pin = SafePin::from_bytes(b"648219".to_vec())?;
        SchsmReadSignBackend::open(MockTransport::new("DENK0200123", "648219"), &pin, false)
    })?;
    assert_eq!(
        parse_eth_address(&eth_signed.from)?,
        parse_eth_address(&slot0.eth_address)?
    );
    println!("   ✅ ETH 签名完成 TxID: {}", eth_signed.tx_id);

    let now = now_ms();
    let tron_req = SignTxRequest::Tron {
        key_id: slot0.key_id,
        to: slot20.tron_address.clone(),
        asset: AssetKind::Usdt,
        amount: "200".into(),
        block_number: 0x1234,
        block_id_hex: format!("{:016x}0102030405060708{}", 0x1234u64, "0".repeat(32)),
        block_timestamp_ms: now,
    };
    let tron_signed = WalletService::sign_tx(&slot0, &dev1, &tron_req, &label0, || {
        let pin = SafePin::from_bytes(b"648219".to_vec())?;
        SchsmReadSignBackend::open(MockTransport::new("DENK0200123", "648219"), &pin, false)
    })?;
    assert_eq!(
        parse_tron_address(&tron_signed.from)?,
        parse_tron_address(&slot0.tron_address)?
    );
    println!(
        "   ✅ TRON TRC-20 签名完成 TxID: {} (过期时间戳 {:?})",
        tron_signed.tx_id, tron_signed.tron_expiration_ms
    );

    let _ = std::fs::remove_file(&demo_cache_path);
    println!("\n🎉 Phase 2 Rust 核心演练完成！");
    Ok(())
}
