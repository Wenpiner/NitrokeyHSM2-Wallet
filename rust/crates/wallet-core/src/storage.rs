use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use crate::crypto::address::{public_key_to_eth_address, public_key_to_tron_address};
use crate::types::{AccountSlot, DeviceWalletCache, WalletError};

/// Watch-only 钱包缓存：只保存公钥与派生地址，不保存 PIN 与密钥标签
#[derive(Default, Serialize, Deserialize)]
pub struct WalletStore {
    devices: HashMap<String, DeviceWalletCache>,
}

impl WalletStore {
    pub fn new() -> Self {
        Self {
            devices: HashMap::new(),
        }
    }

    /// 默认缓存文件路径，可通过 WALLET_CACHE_PATH 覆盖（仅桌面端使用；移动端须显式传入 context.filesDir 路径）
    pub fn default_path() -> PathBuf {
        if let Ok(p) = std::env::var("WALLET_CACHE_PATH") {
            return PathBuf::from(p);
        }
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."));
        let base = if cfg!(target_os = "macos") {
            home.join("Library/Application Support")
        } else {
            std::env::var("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| home.join(".local/share"))
        };
        base.join("nitrokey-wallet").join("wallet_cache.json")
    }

    /// 从磁盘加载缓存，文件不存在时返回空缓存
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("解析钱包缓存失败 ({}): {}", path.display(), e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(anyhow!("读取钱包缓存失败 ({}): {}", path.display(), e)),
        }
    }

    /// 非致命加载：若 JSON 损坏则重命名为 `wallet_cache.json.corrupt.<unix_ts>` 并以空缓存初始化
    pub fn load_or_quarantine(path: &Path) -> std::result::Result<(Self, Option<String>), WalletError> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Self::new(), None)),
            Err(e) => {
                return Err(WalletError::StorageError {
                    message: format!("读取钱包缓存失败: {}", e),
                })
            }
        };

        match serde_json::from_slice::<Self>(&bytes) {
            Ok(store) => Ok((store, None)),
            Err(_) => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let base_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("wallet_cache.json");
                let mut quarantine_name = format!("{}.corrupt.{}", base_name, ts);
                let mut quarantine_path = path.with_file_name(&quarantine_name);
                let mut seq = 1u32;
                while quarantine_path.exists() {
                    quarantine_name = format!("{}.corrupt.{}.{}", base_name, ts, seq);
                    quarantine_path = path.with_file_name(&quarantine_name);
                    seq += 1;
                }
                fs::rename(path, &quarantine_path).map_err(|e| WalletError::StorageError {
                    message: format!("隔离损坏缓存文件失败: {}", e),
                })?;
                if let Some(parent) = path.parent() {
                    sync_dir_best_effort(parent);
                }
                Ok((Self::new(), Some(quarantine_name)))
            }
        }
    }

    /// 写入磁盘：OpenOptions(0600) 写 .tmp -> write_all -> file.sync_all() -> rename -> parent_dir.sync_all()
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;

        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                sync_dir_best_effort(parent);
            }
        }
        Ok(())
    }

    pub fn get_device_cache(&self, device_id: &str) -> Option<&DeviceWalletCache> {
        self.devices.get(device_id)
    }

    /// 最近一次同步的设备缓存
    pub fn latest_device(&self) -> Option<&DeviceWalletCache> {
        self.devices.values().max_by_key(|d| d.last_sync_timestamp)
    }

    fn latest_device_mut(&mut self) -> std::result::Result<&mut DeviceWalletCache, WalletError> {
        let device_id = self
            .latest_device()
            .map(|d| d.device_id.clone())
            .ok_or_else(|| WalletError::StorageError {
                message: "本地没有钱包缓存".into(),
            })?;
        self.devices
            .get_mut(&device_id)
            .ok_or_else(|| WalletError::StorageError {
                message: "本地没有钱包缓存".into(),
            })
    }

    /// 写入 / 更新一个账户（按 CKA_ID 去重），列表按 ID 升序
    ///
    /// 语义：
    /// - 同设备内其他 key_id 已存在相同公钥 -> `DuplicatePublicKey`
    /// - 同设备同 key_id 已存在但公钥不同 -> `PublicKeyMismatch`
    /// - 同设备同 key_id 且公钥一致：nickname 为 `None` 或空白时保留原 `account_name`；`Some(非空)` 时更新
    /// - 新增 key_id：nickname 为 `None` 或空白时默认 `"账户 #<key_id>"`
    pub fn upsert_account(
        &mut self,
        device_id: &str,
        key_id: u8,
        uncompressed_pubkey: &[u8],
        nickname: Option<&str>,
    ) -> std::result::Result<AccountSlot, WalletError> {
        let eth_addr = public_key_to_eth_address(uncompressed_pubkey)
            .map_err(|e| WalletError::InvalidInput { message: e.to_string() })?;
        let tron_addr = public_key_to_tron_address(uncompressed_pubkey)
            .map_err(|e| WalletError::InvalidInput { message: e.to_string() })?;
        let pubkey_hex = hex::encode(uncompressed_pubkey);

        // 同一设备内相同公钥禁止以两个不同 key_id 重复导入（允许不同设备如 DKEK 备卡）
        if let Some(existing_dev) = self.devices.get(device_id) {
            if let Some(dup) = existing_dev
                .slots
                .iter()
                .find(|s| s.key_id != key_id && s.public_key_hex == pubkey_hex)
            {
                return Err(WalletError::DuplicatePublicKey {
                    existing_key_id: dup.key_id,
                });
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let device_tail: String = {
            let chars: Vec<char> = device_id.chars().collect();
            chars[chars.len().saturating_sub(6)..].iter().collect()
        };

        let cache = self.devices.entry(device_id.to_string()).or_insert_with(|| {
            DeviceWalletCache {
                device_id: device_id.to_string(),
                device_name: format!("Nitrokey HSM 2 ({})", device_tail),
                last_sync_timestamp: now,
                slots: Vec::new(),
            }
        });
        cache.last_sync_timestamp = now;

        let trimmed_nick = nickname.map(str::trim).filter(|s| !s.is_empty());
        let existing_pos = cache.slots.iter().position(|s| s.key_id == key_id);

        if let Some(pos) = existing_pos {
            let existing = &cache.slots[pos];
            if existing.public_key_hex != pubkey_hex {
                return Err(WalletError::PublicKeyMismatch);
            }
            let account_name = trimmed_nick
                .map(str::to_string)
                .unwrap_or_else(|| existing.account_name.clone());
            let slot = AccountSlot {
                key_id,
                account_name,
                public_key_hex: pubkey_hex,
                eth_address: eth_addr,
                tron_address: tron_addr,
                tags: existing.tags.clone(),
                chain_tags: existing.chain_tags.clone(),
            };
            cache.slots[pos] = slot.clone();
            cache.slots.sort_by_key(|s| s.key_id);
            Ok(slot)
        } else {
            let account_name = trimmed_nick
                .map(str::to_string)
                .unwrap_or_else(|| format!("账户 #{}", key_id));
            let slot = AccountSlot {
                key_id,
                account_name,
                public_key_hex: pubkey_hex,
                eth_address: eth_addr,
                tron_address: tron_addr,
                tags: Vec::new(),
                chain_tags: BTreeMap::new(),
            };
            cache.slots.push(slot.clone());
            cache.slots.sort_by_key(|s| s.key_id);
            Ok(slot)
        }
    }

    /// 离线修改指定账户的本地备注名（去首尾空白并拒绝空串）
    pub fn set_account_name(
        &mut self,
        key_id: u8,
        nickname: &str,
    ) -> std::result::Result<AccountSlot, WalletError> {
        let trimmed = nickname.trim();
        if trimmed.is_empty() {
            return Err(WalletError::InvalidInput {
                message: "账户备注名不能为空".into(),
            });
        }
        let cache = self.latest_device_mut()?;
        let slot = cache
            .slots
            .iter_mut()
            .find(|s| s.key_id == key_id)
            .ok_or(WalletError::KeyNotFound)?;
        slot.account_name = trimmed.to_string();
        Ok(slot.clone())
    }

    /// 设置指定账户的本地账户级标签
    pub fn set_account_tags(&mut self, key_id: u8, tags: Vec<String>) -> Result<AccountSlot> {
        let cache = self.latest_device_mut()?;
        let slot = cache
            .slots
            .iter_mut()
            .find(|s| s.key_id == key_id)
            .ok_or_else(|| anyhow!("ID {} 没有账户", key_id))?;
        slot.tags = normalize_tags(tags);
        Ok(slot.clone())
    }

    /// 设置指定账户下某条链的本地标签
    pub fn set_chain_tags(&mut self, key_id: u8, chain: &str, tags: Vec<String>) -> Result<AccountSlot> {
        let chain = normalize_chain_name(chain)?;
        let cache = self.latest_device_mut()?;
        let slot = cache
            .slots
            .iter_mut()
            .find(|s| s.key_id == key_id)
            .ok_or_else(|| anyhow!("ID {} 没有账户", key_id))?;
        let normalized = normalize_tags(tags);
        if normalized.is_empty() {
            slot.chain_tags.remove(&chain);
        } else {
            slot.chain_tags.insert(chain, normalized);
        }
        Ok(slot.clone())
    }

    /// 从最近同步的设备缓存中移除指定 CKA_ID 的账户（只删除本地公钥缓存，不触碰设备上的私钥）
    pub fn remove_account(&mut self, key_id: u8) -> std::result::Result<(), WalletError> {
        let cache = self.latest_device_mut()?;
        let before = cache.slots.len();
        cache.slots.retain(|s| s.key_id != key_id);
        if cache.slots.len() == before {
            return Err(WalletError::KeyNotFound);
        }
        Ok(())
    }
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in tags {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn normalize_chain_name(chain: &str) -> Result<String> {
    match chain.trim().to_ascii_uppercase().as_str() {
        "ETH" | "BSC" | "TRON" => Ok(chain.trim().to_ascii_uppercase()),
        other => Err(anyhow!("不支持的链: {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::sec1::ToEncodedPoint;

    fn pubkey(seed: u8) -> Vec<u8> {
        let sk = k256::SecretKey::from_slice(&[seed; 32]).unwrap();
        sk.public_key().to_encoded_point(false).as_bytes().to_vec()
    }

    #[test]
    fn remove_account_only_drops_target() {
        let mut store = WalletStore::new();
        store.upsert_account("DEV123456", 20, &pubkey(1), None).unwrap();
        store.upsert_account("DEV123456", 3, &pubkey(2), None).unwrap();
        // 按 CKA_ID 升序
        let ids: Vec<u8> = store.latest_device().unwrap().slots.iter().map(|s| s.key_id).collect();
        assert_eq!(ids, vec![3, 20]);

        store.remove_account(20).unwrap();
        let dev = store.latest_device().unwrap();
        assert_eq!(dev.slots.len(), 1);
        assert_eq!(dev.slots[0].key_id, 3);

        // 再次删除同一个账户应报错
        assert!(store.remove_account(20).is_err());
        // 删完最后一个，设备条目保留，slots 为空
        store.remove_account(3).unwrap();
        assert!(store.latest_device().unwrap().slots.is_empty());
    }

    #[test]
    fn remove_account_without_cache_errors() {
        assert!(WalletStore::new().remove_account(0).is_err());
    }

    #[test]
    fn legacy_slot_id_cache_still_loads() {
        let mut store = WalletStore::new();
        store.upsert_account("DEV123456", 1, &pubkey(3), None).unwrap();
        let json = serde_json::to_string(&store).unwrap().replace("\"key_id\"", "\"slot_id\"");
        assert!(json.contains("slot_id"));
        let loaded: WalletStore = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.latest_device().unwrap().slots[0].key_id, 1);
        assert!(loaded.latest_device().unwrap().slots[0].tags.is_empty());
        assert!(loaded.latest_device().unwrap().slots[0].chain_tags.is_empty());
    }

    #[test]
    fn account_and_chain_tags_persist_and_survive_upsert() {
        let mut store = WalletStore::new();
        store.upsert_account("DEV123456", 1, &pubkey(1), Some("主账户")).unwrap();

        let slot = store
            .set_account_tags(1, vec![" 冷存储 ".into(), "".into(), "主力".into(), "冷存储".into()])
            .unwrap();
        assert_eq!(slot.tags, vec!["冷存储", "主力"]);

        let slot = store
            .set_chain_tags(1, "eth", vec!["DeFi".into(), "Gas".into(), "DeFi".into()])
            .unwrap();
        assert_eq!(slot.chain_tags.get("ETH").unwrap(), &vec!["DeFi", "Gas"]);

        store
            .set_chain_tags(1, "TRON", vec!["USDT 收款".into()])
            .unwrap();

        // 序列化后再加载
        let json = serde_json::to_string(&store).unwrap();
        let mut loaded: WalletStore = serde_json::from_str(&json).unwrap();

        // 重新 upsert 同一 key_id 时保留本地标签与原 account_name
        let updated = loaded.upsert_account("DEV123456", 1, &pubkey(1), None).unwrap();
        assert_eq!(updated.account_name, "主账户");
        assert_eq!(updated.tags, vec!["冷存储", "主力"]);
        assert_eq!(updated.chain_tags.get("ETH").unwrap(), &vec!["DeFi", "Gas"]);
        assert_eq!(updated.chain_tags.get("TRON").unwrap(), &vec!["USDT 收款"]);

        // 清空某条链的标签应移除该链的 map 条目
        let cleared = loaded.set_chain_tags(1, "ETH", vec!["  ".into()]).unwrap();
        assert!(!cleared.chain_tags.contains_key("ETH"));
        assert!(cleared.chain_tags.contains_key("TRON"));
    }

    #[test]
    fn set_tags_validates_account_and_chain() {
        let mut store = WalletStore::new();
        assert!(store.set_account_tags(1, vec!["a".into()]).is_err());

        store.upsert_account("DEV123456", 1, &pubkey(1), None).unwrap();
        assert!(store.set_account_tags(2, vec!["a".into()]).is_err());
        assert!(store.set_chain_tags(1, "SOL", vec!["a".into()]).is_err());
    }

    #[test]
    fn upsert_preservation_mismatch_and_device_scoped_duplicates() {
        let mut store = WalletStore::new();
        // 默认命名
        let s0 = store.upsert_account("中文设备序列号🔑", 0, &pubkey(1), Some("  ")).unwrap();
        assert_eq!(s0.account_name, "账户 #0");
        assert!(store
            .get_device_cache("中文设备序列号🔑")
            .unwrap()
            .device_name
            .contains("序列号🔑"));

        // 重导入相同公钥：None / 空白保留原名；Some(非空) 更新名称
        store.set_account_name(0, "  冷钱包  ").unwrap();
        let s0_keep = store.upsert_account("中文设备序列号🔑", 0, &pubkey(1), None).unwrap();
        assert_eq!(s0_keep.account_name, "冷钱包");
        let s0_keep_blank = store.upsert_account("中文设备序列号🔑", 0, &pubkey(1), Some("   ")).unwrap();
        assert_eq!(s0_keep_blank.account_name, "冷钱包");

        // 同设备同 key_id 公钥变更 -> PublicKeyMismatch
        assert_eq!(
            store.upsert_account("中文设备序列号🔑", 0, &pubkey(2), None).unwrap_err(),
            WalletError::PublicKeyMismatch
        );

        // 同设备不同 key_id 使用同一公钥 -> DuplicatePublicKey
        assert_eq!(
            store.upsert_account("中文设备序列号🔑", 1, &pubkey(1), None).unwrap_err(),
            WalletError::DuplicatePublicKey { existing_key_id: 0 }
        );

        // 不同设备 (DKEK 备卡) 允许导入同一公钥
        let backup = store.upsert_account("BACKUP-DEV-2", 0, &pubkey(1), Some("备卡")).unwrap();
        assert_eq!(backup.account_name, "备卡");

        // set_account_name 拒绝空串
        assert!(matches!(
            store.set_account_name(0, "   "),
            Err(WalletError::InvalidInput { .. })
        ));
    }

    #[test]
    fn corrupt_cache_quarantined_and_zero_credentials_serialized() {
        let dir = std::env::temp_dir().join(format!("nk-quarantine-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet_cache.json");

        fs::write(&path, b"{not valid json").unwrap();
        let (store, quarantined) = WalletStore::load_or_quarantine(&path).unwrap();
        assert!(store.latest_device().is_none());
        let q_name = quarantined.unwrap();
        assert!(q_name.starts_with("wallet_cache.json.corrupt."));
        assert!(dir.join(&q_name).exists());
        assert!(!path.exists());

        // 正常保存后 JSON 不含 pin / cka_label，且 load_or_quarantine 返回 None
        let mut s2 = WalletStore::new();
        s2.upsert_account("DEV-1", 1, &pubkey(5), Some("My Wallet")).unwrap();
        s2.save(&path).unwrap();
        let raw_json = fs::read_to_string(&path).unwrap();
        let lower = raw_json.to_lowercase();
        assert!(!lower.contains("\"pin\""));
        assert!(!lower.contains("cka_label"));

        let (loaded, q2) = WalletStore::load_or_quarantine(&path).unwrap();
        assert!(q2.is_none());
        assert_eq!(loaded.latest_device().unwrap().slots[0].account_name, "My Wallet");

        let _ = fs::remove_dir_all(&dir);
    }
}
