use crate::clash_api::ClashClient;
use crate::core::manager::CoreManager;
use crate::models::{Node, RuntimeFlags, SecuritySettings, Subscription};
use crate::platform::proxy::SystemProxy;
use crate::vault::{Vault, VaultData};
use parking_lot::Mutex;
use rand::RngCore;
use std::path::PathBuf;

pub struct AppState {
    pub data_dir: PathBuf,
    pub vault: Vault,
    pub proxy: SystemProxy,
    pub cores: CoreManager,
    pub nodes: Mutex<Vec<Node>>,
    pub subscriptions: Mutex<Vec<Subscription>>,
    pub settings: Mutex<SecuritySettings>,
    pub flags: Mutex<RuntimeFlags>,
    pub clash_secret: Mutex<String>,
    pub logs: Mutex<Vec<String>>,
    pub traffic_history: Mutex<Vec<(i64, u64, u64)>>,
    pub last_traffic: Mutex<Option<(i64, u64, u64)>>,
    pub unload_webview: Mutex<bool>,
    pub locked: Mutex<bool>,
    pub lock_hash: Mutex<Option<String>>,
    pub duress_hash: Mutex<Option<String>>,
    pub profiles_json: Mutex<String>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&data_dir);
        let vault = Vault::new(&data_dir);
        let proxy = SystemProxy::new(&data_dir);
        // Crash recovery: restore leftover system proxy backup from an unclean exit.
        if proxy.has_backup() {
            let _ = proxy.disable_restore();
        }
        let mut nodes = Vec::new();
        let mut subscriptions = Vec::new();
        let mut settings = SecuritySettings::default();
        let mut profiles_json = "[]".to_string();
        let mut lock_hash = None;
        let mut duress_hash = None;
        if let Ok(data) = vault.load() {
            if let Ok(v) = serde_json::from_str(&data.nodes_json) {
                nodes = v;
            }
            if let Ok(v) = serde_json::from_str(&data.subscriptions_json) {
                subscriptions = v;
            }
            if let Ok(v) = serde_json::from_str(&data.settings_json) {
                settings = v;
            }
            if !data.profiles_json.is_empty() {
                profiles_json = data.profiles_json;
            }
            lock_hash = data.lock_hash;
            duress_hash = data.duress_hash;
        }
        let locked = lock_hash.is_some();
        Self {
            proxy,
            cores: CoreManager::new(data_dir.clone()),
            vault,
            data_dir,
            nodes: Mutex::new(nodes),
            subscriptions: Mutex::new(subscriptions),
            settings: Mutex::new(settings),
            flags: Mutex::new(RuntimeFlags::default()),
            clash_secret: Mutex::new(random_secret()),
            logs: Mutex::new(Vec::new()),
            traffic_history: Mutex::new(Vec::new()),
            last_traffic: Mutex::new(None),
            unload_webview: Mutex::new(true),
            locked: Mutex::new(locked),
            lock_hash: Mutex::new(lock_hash),
            duress_hash: Mutex::new(duress_hash),
            profiles_json: Mutex::new(profiles_json),
        }
    }

    pub fn persist(&self) {
        let data = VaultData {
            nodes_json: serde_json::to_string(&*self.nodes.lock()).unwrap_or_else(|_| "[]".into()),
            subscriptions_json: serde_json::to_string(&*self.subscriptions.lock())
                .unwrap_or_else(|_| "[]".into()),
            settings_json: serde_json::to_string(&*self.settings.lock())
                .unwrap_or_else(|_| "{}".into()),
            profiles_json: self.profiles_json.lock().clone(),
            lock_hash: self.lock_hash.lock().clone(),
            duress_hash: self.duress_hash.lock().clone(),
        };
        let _ = self.vault.save(&data);
    }

    pub fn push_log(&self, line: String) {
        let redacted = crate::redact::redact(&line);
        let mut logs = self.logs.lock();
        logs.push(redacted);
        if logs.len() > 2000 {
            let drain = logs.len() - 2000;
            logs.drain(0..drain);
        }
    }

    pub fn clash(&self) -> Option<ClashClient> {
        if !self.cores.is_alive() {
            return None;
        }
        let port = self.settings.lock().clash_port;
        ClashClient::new(port, self.clash_secret.lock().clone()).ok()
    }

    pub fn local_proxy_url(&self) -> Option<String> {
        if self.cores.is_alive() {
            let port = self.settings.lock().mixed_port;
            Some(format!("http://127.0.0.1:{port}"))
        } else {
            None
        }
    }
}

pub fn random_secret() -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn default_data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Hangxian")
}

pub fn service_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(program_data).join("Hangxian")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/tmp/hangxian-service-data")
    }
}
