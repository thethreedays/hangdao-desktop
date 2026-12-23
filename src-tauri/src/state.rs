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
    pub unload_webview: Mutex<bool>,
    pub locked: Mutex<bool>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&data_dir);
        let vault = Vault::new(&data_dir);
        let mut nodes = Vec::new();
        let mut subscriptions = Vec::new();
        let mut settings = SecuritySettings::default();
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
        }
        Self {
            proxy: SystemProxy::new(&data_dir),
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
            unload_webview: Mutex::new(true),
            locked: Mutex::new(false),
        }
    }

    pub fn persist(&self) {
        let data = VaultData {
            nodes_json: serde_json::to_string(&*self.nodes.lock()).unwrap_or_else(|_| "[]".into()),
            subscriptions_json: serde_json::to_string(&*self.subscriptions.lock())
                .unwrap_or_else(|_| "[]".into()),
            settings_json: serde_json::to_string(&*self.settings.lock()).unwrap_or_else(|_| "{}".into()),
            profiles_json: "[]".into(),
            lock_hash: None,
            duress_hash: None,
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
        let port = self.settings.lock().clash_port;
        ClashClient::new(port, self.clash_secret.lock().clone()).ok()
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
