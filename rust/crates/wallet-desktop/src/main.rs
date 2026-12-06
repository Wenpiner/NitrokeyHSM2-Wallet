mod pkcs11;

use anyhow::{anyhow, Result};
use pkcs11::{Pkcs11Backend, Pkcs11Hsm};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use tao::{
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wallet_core::*;
use wry::WebViewBuilder;
use zeroize::{Zeroize, Zeroizing};

const INDEX_HTML: &str = include_str!("ui/index.html");

/// 读取 IPC 中的 key_id（CKA_ID）：整数 0-254，也接受 "20" / "0x14" 字符串
fn parse_ipc_key_id(v: &Value) -> Result<u8> {
    match v.get("key_id") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&n| n <= MAX_KEY_ID)
            .ok_or_else(|| anyhow!("CKA_ID 超出范围 (0-{})", MAX_KEY_ID)),
        Some(Value::String(s)) => parse_key_id(s),
        _ => Err(anyhow!("请输入 CKA_ID (0-{})", MAX_KEY_ID)),
    }
}

fn find_account(store: &WalletStore, key_id: u8) -> Result<(String, AccountSlot)> {
    let cache = store
        .latest_device()
        .ok_or_else(|| anyhow!("本地没有钱包缓存，请先导入账户"))?;
    let slot = cache
        .slots
        .iter()
        .find(|s| s.key_id == key_id)
        .cloned()
        .ok_or_else(|| anyhow!("ID {} 的账户未找到，请先导入或创建", fmt_key_id(key_id)))?;
    Ok((cache.device_id.clone(), slot))
}

/// 导入账户：设备中必须存在 CKA_LABEL 与 CKA_ID 同时匹配的密钥，读取公钥后写入缓存（保留已有备注名与标签）
fn import_account(
    store: &mut WalletStore,
    cache_path: &Path,
    key_id: u8,
    label: &ZeroizingLabel,
    pin: &SafePin,
) -> Result<WalletView> {
    let mut backend = Pkcs11Backend::open(label, pin)?;
    let (device_id, pubkey) = WalletService::read_import_account(&mut backend, key_id, label)?;
    drop(backend);
    Ok(WalletService::save_imported_account(
        store,
        cache_path,
        &device_id,
        key_id,
        &pubkey,
        None,
    )?)
}

/// 创建账户：标签与 CKA_ID 都未被占用时，才在 HSM 上用指定的 标签 + ID 生成密钥对
fn create_account(
    store: &mut WalletStore,
    cache_path: &Path,
    key_id: u8,
    label: &ZeroizingLabel,
    pin: &SafePin,
) -> Result<WalletView> {
    let mut hsm = Pkcs11Hsm::new(label.as_str())?;
    let pin_str = std::str::from_utf8(pin.as_bytes()).map_err(|_| anyhow!("PIN 必须是有效 UTF-8"))?;
    let secret = SecretString::from(pin_str.to_string());
    let conn = hsm.connect(&secret);
    drop(secret);
    conn?;

    let device_id = hsm.device_sn().to_string();
    let cached = store
        .get_device_cache(&device_id)
        .is_some_and(|c| c.slots.iter().any(|s| s.key_id == key_id));
    if cached {
        return Err(anyhow!(
            "创建失败：本地已有 ID {} 的账户，如需刷新请使用「导入」",
            fmt_key_id(key_id)
        ));
    }
    let pubkey = hsm.generate_key_pair_with_id(label.as_str(), key_id)?;
    drop(hsm);

    store.upsert_account(&device_id, key_id, &pubkey, None)?;
    store.save(cache_path)?;
    store
        .get_device_cache(&device_id)
        .map(WalletView::from_cache)
        .ok_or_else(|| anyhow!("写入缓存后读取失败"))
}

#[derive(Deserialize)]
struct SignTxParams {
    #[serde(alias = "slot_id")]
    key_id: u8,
    chain: String,
    asset: String,
    to: String,
    amount: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    gas_price: Option<String>,
    #[serde(default)]
    gas_limit: Option<String>,
    #[serde(default)]
    block_number: Option<String>,
    #[serde(default)]
    block_id: Option<String>,
    #[serde(default)]
    block_timestamp: Option<String>,
}

/// 签名交易：构建 `SignTxRequest` 后交由 `WalletService::sign_tx` 执行离线校验与片上签名
fn sign_tx(
    store: &WalletStore,
    label: &ZeroizingLabel,
    pin: &SafePin,
    params: SignTxParams,
) -> Result<SignedTxResult> {
    let (expected_device_id, slot) = find_account(store, params.key_id)?;

    let req = match params.chain.as_str() {
        "ETH" | "BSC" => {
            let is_bsc = params.chain == "BSC";
            let (chain_id, native_symbol) = if is_bsc {
                (BSC_MAINNET_CHAIN_ID, "BNB")
            } else {
                (ETH_MAINNET_CHAIN_ID, "ETH")
            };
            let asset = match params.asset.as_str() {
                a if a == native_symbol => AssetKind::Native,
                "USDT" => AssetKind::Usdt,
                other => return Err(anyhow!("不支持的 {} 资产: {}", params.chain, other)),
            };
            let nonce = parse_u64_hex_or_dec(
                params.nonce.as_ref().ok_or_else(|| anyhow!("缺少 nonce"))?,
            )?;
            let gas_price_wei = params
                .gas_price
                .ok_or_else(|| anyhow!("缺少 gas_price"))?;
            let gas_limit = parse_u64_hex_or_dec(
                params
                    .gas_limit
                    .as_ref()
                    .ok_or_else(|| anyhow!("缺少 gas_limit"))?,
            )?;
            SignTxRequest::Eth {
                chain_id,
                key_id: params.key_id,
                to: params.to.clone(),
                asset,
                amount: params.amount.clone(),
                nonce,
                gas_price_wei,
                gas_limit,
            }
        }
        "TRON" => {
            let asset = match params.asset.as_str() {
                "TRX" => AssetKind::Native,
                "USDT" => AssetKind::Usdt,
                other => return Err(anyhow!("不支持的 TRON 资产: {}", other)),
            };
            let block_number = parse_u64_hex_or_dec(
                params
                    .block_number
                    .as_ref()
                    .ok_or_else(|| anyhow!("缺少 block_number"))?,
            )?;
            let block_id_hex = params
                .block_id
                .ok_or_else(|| anyhow!("缺少 block_id"))?;
            let block_timestamp_ms = parse_u64_hex_or_dec(
                params
                    .block_timestamp
                    .as_ref()
                    .ok_or_else(|| anyhow!("缺少 block_timestamp"))?,
            )?;
            SignTxRequest::Tron {
                key_id: params.key_id,
                to: params.to.clone(),
                asset,
                amount: params.amount.clone(),
                block_number,
                block_id_hex,
                block_timestamp_ms,
            }
        }
        other => return Err(anyhow!("不支持的链: {}", other)),
    };

    let result = WalletService::sign_tx(&slot, &expected_device_id, &req, label, || {
        Pkcs11Backend::open(label, pin)
    })?;

    println!(
        "✅ [{} 签名] {} {} → {}",
        params.chain, params.amount, params.asset, params.to
    );
    println!("   TxID: {}", result.tx_id);

    Ok(result)
}

fn take_pin(v: &mut Value) -> Option<std::result::Result<SafePin, WalletError>> {
    match v.get_mut("pin").map(Value::take) {
        Some(Value::String(mut s)) => {
            let bytes = s.as_bytes().to_vec();
            s.zeroize();
            if bytes.is_empty() {
                None
            } else {
                Some(SafePin::from_bytes(bytes))
            }
        }
        _ => None,
    }
}

/// 取出 key_label（从 JSON 中移除并封装为 ZeroizingLabel）
fn take_label(v: &mut Value) -> std::result::Result<ZeroizingLabel, WalletError> {
    match v.get_mut("key_label").map(Value::take) {
        Some(Value::String(mut s)) => {
            let bytes = Zeroizing::new(s.as_bytes().to_vec());
            s.zeroize();
            ZeroizingLabel::from_bytes(bytes.to_vec())
        }
        _ => ZeroizingLabel::from_bytes(Vec::new()),
    }
}

fn emit(webview: &RefCell<Option<wry::WebView>>, callback: &str, payload: &Value) {
    if let Ok(guard) = webview.try_borrow() {
        if let Some(wv) = guard.as_ref() {
            let js = format!("if(window.{0}) window.{0}({1});", callback, payload);
            let _ = wv.evaluate_script(&js);
        }
    }
}

/// 安装 macOS 原生菜单栏（tao 0.37 不再提供默认菜单）
/// 提供 Cmd+H 隐藏、Cmd+Q 退出，以及 WebView 内的复制/粘贴/全选快捷键
#[cfg(target_os = "macos")]
fn install_macos_menu() {
    use objc2::rc::Retained;
    use objc2::runtime::Sel;
    use objc2::{sel, MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{NSApplication, NSMenu, NSMenuItem};
    use objc2_foundation::NSString;

    let Some(mtm) = MainThreadMarker::new() else { return };
    let app = NSApplication::sharedApplication(mtm);

    let item = |title: &str, action: Option<Sel>, key: &str| unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(title),
            action,
            &NSString::from_str(key),
        )
    };
    let submenu = |title: &str, items: Vec<Retained<NSMenuItem>>| {
        let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(title));
        for i in &items {
            menu.addItem(i);
        }
        let top = item(title, None, "");
        top.setSubmenu(Some(&menu));
        top
    };

    let app_menu = submenu(
        "Nitrokey Wallet",
        vec![
            item("隐藏 Nitrokey Wallet", Some(sel!(hide:)), "h"),
            NSMenuItem::separatorItem(mtm),
            item("退出 Nitrokey Wallet", Some(sel!(terminate:)), "q"),
        ],
    );
    let edit_menu = submenu(
        "编辑",
        vec![
            item("撤销", Some(sel!(undo:)), "z"),
            item("重做", Some(sel!(redo:)), "Z"),
            NSMenuItem::separatorItem(mtm),
            item("剪切", Some(sel!(cut:)), "x"),
            item("复制", Some(sel!(copy:)), "c"),
            item("粘贴", Some(sel!(paste:)), "v"),
            item("全选", Some(sel!(selectAll:)), "a"),
        ],
    );
    let window_menu = submenu(
        "窗口",
        vec![
            item("最小化", Some(sel!(performMiniaturize:)), "m"),
            item("关闭窗口", Some(sel!(performClose:)), "w"),
        ],
    );

    let main_menu = NSMenu::new(mtm);
    main_menu.addItem(&app_menu);
    main_menu.addItem(&edit_menu);
    main_menu.addItem(&window_menu);
    app.setMainMenu(Some(&main_menu));
}

fn main() -> anyhow::Result<()> {
    let event_loop = EventLoop::new();
    #[cfg(target_os = "macos")]
    install_macos_menu();
    let window = WindowBuilder::new()
        .with_title("Nitrokey HSM 2 硬件钱包")
        .with_inner_size(tao::dpi::LogicalSize::new(1100.0, 780.0))
        .with_resizable(true)
        .build(&event_loop)?;

    let cache_path = WalletStore::default_path();
    let store = WalletStore::load(&cache_path).unwrap_or_else(|e| {
        eprintln!("⚠️ {}，将使用空缓存", e);
        WalletStore::new()
    });
    println!("📂 [缓存] {}", cache_path.display());
    let store = Arc::new(Mutex::new(store));

    let webview_holder = Rc::new(RefCell::new(None::<wry::WebView>));
    let webview_clone = Rc::clone(&webview_holder);
    let store_clone = Arc::clone(&store);

    let webview = WebViewBuilder::new()
        .with_html(INDEX_HTML)
        .with_ipc_handler(move |req: wry::http::Request<String>| {
            let mut body = req.into_body();
            let parsed = serde_json::from_str::<Value>(&body);
            body.zeroize();
            let Ok(mut v) = parsed else { return };

            let action = v.get("action").and_then(|a| a.as_str()).unwrap_or("").to_string();
            let key_id = parse_ipc_key_id(&v);
            let key_label = take_label(&mut v);
            let pin = take_pin(&mut v);

            let Ok(mut store) = store_clone.lock() else { return };

            match action.as_str() {
                "load_cache" => {
                    let view = store.latest_device().map(WalletView::from_cache);
                    emit(&webview_clone, "onWalletLoaded", &json!(view));
                }

                // 导入 / 创建都要求 标签 + CKA_ID 双重校验；sync_wallet 为旧名称
                "import_account" | "sync_wallet" | "create_account" => {
                    let creating = action == "create_account";
                    let result = match (key_id, key_label, pin) {
                        (Err(e), _, _) => Err(e),
                        (_, Err(e), _) => Err(e.into()),
                        (_, _, None) => Err(anyhow!("请输入 PIN")),
                        (_, _, Some(Err(e))) => Err(e.into()),
                        (Ok(id), Ok(label), Some(Ok(pin))) => {
                            let r = if creating {
                                create_account(&mut store, &cache_path, id, &label, &pin)
                            } else {
                                import_account(&mut store, &cache_path, id, &label, &pin)
                            };
                            drop(pin);
                            drop(label);
                            r.map(|view| (id, view))
                        }
                    };
                    let tag = if creating { "创建" } else { "导入" };
                    let payload = match result {
                        Ok((id, view)) => {
                            println!("✅ [{}] ID {} 公钥已缓存", tag, fmt_key_id(id));
                            json!({ "ok": true, "wallet": view, "key_id": id })
                        }
                        Err(e) => {
                            eprintln!("❌ [{}] {:#}", tag, e);
                            json!({ "ok": false, "error": format!("{:#}", e) })
                        }
                    };
                    let mode = if creating { "create" } else { "import" };
                    emit(
                        &webview_clone,
                        "onAuthCompleted",
                        &json!({ "mode": mode, "result": payload }),
                    );
                }

                // 仅删除本地缓存的公钥/地址，不需要设备和 PIN；之后可通过「导入」重新添加
                "remove_account" => {
                    let result = key_id.and_then(|id| {
                        store.remove_account(id)?;
                        store.save(&cache_path)?;
                        Ok((id, store.latest_device().map(WalletView::from_cache)))
                    });
                    let payload = match result {
                        Ok((id, view)) => {
                            println!("🗑️ [移除] ID {} 已从本地缓存删除", fmt_key_id(id));
                            json!({ "ok": true, "wallet": view, "key_id": id })
                        }
                        Err(e) => {
                            eprintln!("❌ [移除] {:#}", e);
                            json!({ "ok": false, "error": format!("{:#}", e) })
                        }
                    };
                    emit(&webview_clone, "onAccountRemoved", &payload);
                }

                // 设置本地账户级标签或链级标签（不需要设备和 PIN）
                "set_account_tags" | "set_chain_tags" => {
                    let tags: Vec<String> = v
                        .get("tags")
                        .and_then(|t| serde_json::from_value(t.clone()).ok())
                        .unwrap_or_default();
                    let chain = v.get("chain").and_then(|c| c.as_str()).unwrap_or("").to_string();
                    let is_chain = action == "set_chain_tags";
                    let result = key_id.and_then(|id| {
                        if is_chain {
                            store.set_chain_tags(id, &chain, tags)?;
                        } else {
                            store.set_account_tags(id, tags)?;
                        }
                        store.save(&cache_path)?;
                        Ok((id, store.latest_device().map(WalletView::from_cache)))
                    });
                    let payload = match result {
                        Ok((id, view)) => json!({
                            "ok": true,
                            "wallet": view,
                            "key_id": id,
                            "chain": if is_chain { Some(chain) } else { None }
                        }),
                        Err(e) => {
                            eprintln!("❌ [标签] {:#}", e);
                            json!({ "ok": false, "error": format!("{:#}", e) })
                        }
                    };
                    emit(&webview_clone, "onTagsUpdated", &payload);
                }

                "sign_tx" => {
                    let params: Result<SignTxParams> = serde_json::from_value(v.clone())
                        .map_err(|e| anyhow!("参数解析失败: {}", e));

                    let result = match (params, key_label, pin) {
                        (Err(e), _, _) => Err(e),
                        (_, Err(e), _) => Err(e.into()),
                        (_, _, None) => Err(anyhow!("请输入 PIN")),
                        (_, _, Some(Err(e))) => Err(e.into()),
                        (Ok(p), Ok(label), Some(Ok(pin))) => {
                            let r = sign_tx(&store, &label, &pin, p);
                            drop(pin);
                            drop(label);
                            r
                        }
                    };

                    let payload = match result {
                        Ok(signed) => json!({ "ok": true, "signed": signed }),
                        Err(e) => {
                            eprintln!("❌ [签名] {:#}", e);
                            json!({ "ok": false, "error": format!("{:#}", e) })
                        }
                    };
                    emit(
                        &webview_clone,
                        "onAuthCompleted",
                        &json!({ "mode": "sign", "result": payload }),
                    );
                }

                _ => {}
            }
        })
        .build(&window)?;

    if let Ok(mut guard) = webview_holder.try_borrow_mut() {
        *guard = Some(webview);
    }

    println!("🚀 钱包客户端启动完成");

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {}
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            _ => (),
        }
    });
}
