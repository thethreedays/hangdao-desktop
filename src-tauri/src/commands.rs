use crate::diagnostics::{dns_leak_hint, lookup_exit_ip, run_local_checks};
use crate::download::{download_and_verify, extract_zip_member, load_manifest};
use crate::models::{CoreKind, FetchRoute, Node, ProxyMode, Subscription};
use crate::platform::service;
use crate::state::AppState;
use crate::subscription::{
    decode_subscription_body, dedupe_nodes, encode_share_link, parse_any, parse_subscription_userinfo,
};
use crate::subscription::encode::assert_share_allowed;
use crate::vault::{hash_password, verify_password};
use serde::Serialize;
use tauri::State;
use uuid::Uuid;

#[derive(Serialize)]
pub struct Snapshot {
    pub nodes: Vec<Node>,
    pub subscriptions: Vec<Subscription>,
    pub settings: crate::models::SecuritySettings,
    pub flags: crate::models::RuntimeFlags,
    pub logs: Vec<String>,
    pub service: service::ServiceStatus,
    pub unload_webview: bool,
}

#[tauri::command]
pub fn get_snapshot(state: State<AppState>) -> Snapshot {
    Snapshot {
        nodes: state.nodes.lock().clone(),
        subscriptions: state.subscriptions.lock().clone(),
        settings: state.settings.lock().clone(),
        flags: state.flags.lock().clone(),
        logs: state.logs.lock().clone(),
        service: service::query(),
        unload_webview: *state.unload_webview.lock(),
    }
}

#[tauri::command]
pub fn import_text(state: State<AppState>, text: String, subscription_id: Option<String>) -> Result<usize, String> {
    let mut nodes = parse_any(&text).map_err(|e| e.to_string())?;
    if let Some(id) = subscription_id {
        for n in &mut nodes {
            n.subscription_id = Some(id.clone());
        }
    }
    let mut guard = state.nodes.lock();
    let merged = crate::subscription::dedupe::incremental_merge(&guard, nodes);
    let count = merged.len();
    *guard = merged;
    drop(guard);
    state.persist();
    state.push_log(format!("导入节点完成，当前 {count} 个"));
    Ok(count)
}

#[tauri::command]
pub fn add_subscription(state: State<AppState>, name: String, url: String) -> Result<Subscription, String> {
    if !url.starts_with("https://") {
        return Err("订阅地址必须是 HTTPS".into());
    }
    let sub = Subscription {
        id: Uuid::new_v4().to_string(),
        name,
        url,
        user_agent: Some("HangxianDesktop/0.1".into()),
        upload: None,
        download: None,
        total: None,
        expire: None,
        updated_at: None,
        fetch_route: FetchRoute::Auto,
    };
    state.subscriptions.lock().push(sub.clone());
    state.persist();
    Ok(sub)
}

#[tauri::command]
pub fn refresh_subscription(state: State<AppState>, id: String) -> Result<usize, String> {
    let sub = state
        .subscriptions
        .lock()
        .iter()
        .find(|s| s.id == id)
        .cloned()
        .ok_or_else(|| "订阅不存在".to_string())?;
    let ua = sub
        .user_agent
        .clone()
        .unwrap_or_else(|| "HangxianDesktop/0.1".into());
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&sub.url)
        .header("User-Agent", ua)
        .send()
        .map_err(|e| crate::redact::redact(&e.to_string()))?;
    let userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo);
    let body = resp.text().map_err(|e| e.to_string())?;
    let decoded = decode_subscription_body(&body);
    let count = import_text(state.clone(), decoded, Some(id.clone()))?;
    if let Some(info) = userinfo {
        let mut subs = state.subscriptions.lock();
        if let Some(s) = subs.iter_mut().find(|s| s.id == id) {
            s.upload = info.upload;
            s.download = info.download;
            s.total = info.total;
            s.expire = info.expire;
            s.updated_at = Some(chrono::Utc::now().timestamp());
        }
    }
    state.persist();
    Ok(count)
}

#[tauri::command]
pub fn set_system_proxy(state: State<AppState>, enabled: bool) -> Result<(), String> {
    set_system_proxy_inner(&state, enabled)
}

pub fn set_system_proxy_inner(state: &AppState, enabled: bool) -> Result<(), String> {
    let port = state.settings.lock().mixed_port;
    if enabled {
        ensure_core_running(state)?;
        state
            .proxy
            .enable("127.0.0.1", port)
            .map_err(|e| e.to_string())?;
    } else {
        state.proxy.disable_restore().map_err(|e| e.to_string())?;
    }
    state.flags.lock().system_proxy = enabled;
    state.push_log(format!("系统代理 => {enabled}"));
    Ok(())
}

#[tauri::command]
pub fn set_tun(state: State<AppState>, enabled: bool) -> Result<(), String> {
    set_tun_inner(&state, enabled)
}

pub fn set_tun_inner(state: &AppState, enabled: bool) -> Result<(), String> {
    if enabled {
        let st = service::query();
        if !st.installed {
            return Err("提权服务未安装。请先安装 hangxian-service，之后切换 TUN 无需重复 UAC。".into());
        }
    }
    state.flags.lock().tun = enabled;
    restart_core(state)?;
    state.push_log(format!("TUN => {enabled}"));
    Ok(())
}

#[tauri::command]
pub fn switch_core(state: State<AppState>, core: CoreKind) -> Result<(), String> {
    state.cores.stop().map_err(|e| e.to_string())?;
    state.flags.lock().core = core;
    restart_core(&state)?;
    Ok(())
}

#[tauri::command]
pub fn set_mode(state: State<AppState>, mode: ProxyMode) -> Result<(), String> {
    state.flags.lock().mode = mode;
    if let Some(c) = state.clash() {
        let m = match mode {
            ProxyMode::Rule => "rule",
            ProxyMode::Global => "global",
            ProxyMode::Direct => "direct",
        };
        let _ = c.set_mode(m);
    }
    Ok(())
}

#[tauri::command]
pub fn select_node(state: State<AppState>, name: String) -> Result<(), String> {
    state.flags.lock().selected_node = Some(name.clone());
    if let Some(c) = state.clash() {
        let group = match state.flags.lock().core {
            CoreKind::SingBox => "proxy",
            CoreKind::Mihomo => "PROXY",
        };
        let _ = c.select(group, &name);
    }
    Ok(())
}

#[tauri::command]
pub fn test_latency(state: State<AppState>, name: String) -> Result<u32, String> {
    let c = state.clash().ok_or_else(|| "Clash API 不可用".to_string())?;
    c.delay(&name, "https://www.gstatic.com/generate_204", 3000)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_connections(state: State<AppState>) -> Result<serde_json::Value, String> {
    let c = state.clash().ok_or_else(|| "Clash API 不可用".to_string())?;
    c.connections().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_traffic(state: State<AppState>) -> Result<crate::clash_api::TrafficSample, String> {
    if let Some(c) = state.clash() {
        if let Ok(t) = c.traffic() {
            let now = chrono::Utc::now().timestamp();
            state.traffic_history.lock().push((now, t.up, t.down));
            return Ok(t);
        }
    }
    Ok(crate::clash_api::TrafficSample::default())
}

#[tauri::command]
pub fn share_node(state: State<AppState>, id: String, confirmed: bool, hide_name: bool) -> Result<String, String> {
    if !confirmed {
        return Err("生成分享链接或二维码前需要明确安全确认".into());
    }
    let mut node = state
        .nodes
        .lock()
        .iter()
        .find(|n| n.id == id)
        .cloned()
        .ok_or_else(|| "节点不存在".to_string())?;
    assert_share_allowed(&node, false, false).map_err(|e| e.to_string())?;
    if hide_name {
        node.name = "node".into();
    }
    encode_share_link(&node).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_settings(state: State<AppState>, settings: crate::models::SecuritySettings) -> Result<(), String> {
    crate::dns::reject_plaintext_dns(&settings.dns_servers).map_err(|e| e.to_string())?;
    *state.settings.lock() = settings;
    state.persist();
    Ok(())
}

#[tauri::command]
pub fn diagnostics(state: State<AppState>) -> crate::diagnostics::DiagnosticsReport {
    let settings = state.settings.lock().clone();
    run_local_checks(&settings, true, state.clash().is_some())
}

#[tauri::command]
pub fn leak_check(state: State<AppState>) -> crate::diagnostics::CheckItem {
    dns_leak_hint(&state.settings.lock())
}

#[tauri::command]
pub fn manual_exit_lookup() -> Result<crate::diagnostics::ExitInfo, String> {
    lookup_exit_ip().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn download_core(state: State<AppState>, core: CoreKind) -> Result<String, String> {
    let manifest_path = state.data_dir.join("cores-manifest.json");
    let bundled = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/cores-manifest.json");
    let path = if manifest_path.exists() {
        manifest_path
    } else {
        bundled
    };
    let manifest = load_manifest(&path).map_err(|e| e.to_string())?;
    let (artifact, dest_name) = match core {
        CoreKind::SingBox => (&manifest.sing_box.windows_amd64, "sing-box.exe"),
        CoreKind::Mihomo => (&manifest.mihomo.windows_amd64, "mihomo.exe"),
    };
    let zip = download_and_verify(&artifact.url, &artifact.sha256).map_err(|e| e.to_string())?;
    let dest = state.cores.cores_dir().join(dest_name);
    extract_zip_member(&zip, &artifact.archive_member, &dest).map_err(|e| e.to_string())?;
    Ok(dest.to_string_lossy().into())
}

#[tauri::command]
pub fn raw_config(state: State<AppState>) -> Result<String, String> {
    let flags = state.flags.lock().clone();
    let settings = state.settings.lock().clone();
    let nodes = state.nodes.lock().clone();
    let secret = state.clash_secret.lock().clone();
    crate::config::build_config(
        flags.core,
        &crate::config::BuildInput {
            nodes: &nodes,
            selected: flags.selected_node.as_deref(),
            settings: &settings,
            tun: flags.tun,
            mode: flags.mode,
            clash_secret: &secret,
        },
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_unload_webview(state: State<AppState>, enabled: bool) {
    *state.unload_webview.lock() = enabled;
}

#[tauri::command]
pub fn duress_wipe(state: State<AppState>) -> Result<(), String> {
    let _ = state.cores.stop();
    let _ = state.proxy.disable_restore();
    state.nodes.lock().clear();
    state.subscriptions.lock().clear();
    state.vault.wipe().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn set_app_lock(state: State<AppState>, password: String) -> Result<(), String> {
    let hash = hash_password(&password).map_err(|e| e.to_string())?;
    let mut data = state.vault.load().unwrap_or_default();
    data.lock_hash = Some(hash);
    state.vault.save(&data).map_err(|e| e.to_string())?;
    *state.locked.lock() = true;
    Ok(())
}

#[tauri::command]
pub fn unlock_app(state: State<AppState>, password: String) -> Result<bool, String> {
    let data = state.vault.load().map_err(|e| e.to_string())?;
    if let Some(duress) = &data.duress_hash {
        if verify_password(&password, duress) {
            duress_wipe(state)?;
            return Ok(true);
        }
    }
    if let Some(lock) = &data.lock_hash {
        if verify_password(&password, lock) {
            *state.locked.lock() = false;
            return Ok(true);
        }
        return Ok(false);
    }
    Ok(true)
}

#[tauri::command]
pub fn pin_node(state: State<AppState>, id: String, pinned: bool) {
    if let Some(n) = state.nodes.lock().iter_mut().find(|n| n.id == id) {
        n.pinned = pinned;
    }
    state.persist();
}

#[tauri::command]
pub fn favorite_node(state: State<AppState>, id: String, favorite: bool) {
    if let Some(n) = state.nodes.lock().iter_mut().find(|n| n.id == id) {
        n.favorite = favorite;
    }
    state.persist();
}

#[tauri::command]
pub fn add_manual_node(state: State<AppState>, node: Node) {
    state.nodes.lock().push(node);
    let deduped = dedupe_nodes(state.nodes.lock().clone());
    *state.nodes.lock() = deduped;
    state.persist();
}

fn ensure_core_running(state: &AppState) -> Result<(), String> {
    if state.cores.active().is_none() {
        restart_core(state)?;
    }
    Ok(())
}

fn restart_core(state: &AppState) -> Result<(), String> {
    let flags = state.flags.lock().clone();
    let settings = state.settings.lock().clone();
    let nodes = state.nodes.lock().clone();
    let secret = {
        let mut s = state.clash_secret.lock();
        *s = crate::state::random_secret();
        s.clone()
    };
    state
        .cores
        .start(
            flags.core,
            &crate::config::BuildInput {
                nodes: &nodes,
                selected: flags.selected_node.as_deref(),
                settings: &settings,
                tun: flags.tun,
                mode: flags.mode,
                clash_secret: &secret,
            },
        )
        .map_err(|e| e.to_string())
}
