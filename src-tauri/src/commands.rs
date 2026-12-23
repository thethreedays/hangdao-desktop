use crate::diagnostics::{dns_leak_hint, lookup_exit_ip, probe_tcp_local, run_local_checks};
use crate::download::{download_and_verify, extract_zip_member, load_manifest};
use crate::models::{CoreKind, FetchRoute, Node, ProxyMode, Subscription};
use crate::platform::service;
use crate::redact::redact;
use crate::state::AppState;
use crate::subscription::dedupe::replace_subscription_nodes;
use crate::subscription::encode::assert_share_allowed;
use crate::subscription::{
    decode_subscription_body, dedupe_nodes, encode_share_link, parse_any,
    parse_subscription_userinfo,
};
use crate::vault::{hash_password, verify_password};
use serde::Serialize;
use tauri::{Manager, State};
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
    pub locked: bool,
    pub has_lock: bool,
    pub traffic_history: Vec<(i64, u64, u64)>,
}

fn ensure_unlocked(state: &AppState) -> Result<(), String> {
    if *state.locked.lock() {
        return Err("应用已锁定，请先解锁".into());
    }
    Ok(())
}

#[tauri::command]
pub fn get_snapshot(state: State<'_, AppState>) -> Snapshot {
    let locked = *state.locked.lock();
    let has_lock = state.lock_hash.lock().is_some();
    if locked {
        return Snapshot {
            nodes: vec![],
            subscriptions: vec![],
            settings: crate::models::SecuritySettings::default(),
            flags: state.flags.lock().clone(),
            logs: vec![],
            service: service::query(),
            unload_webview: *state.unload_webview.lock(),
            locked: true,
            has_lock,
            traffic_history: vec![],
        };
    }
    Snapshot {
        nodes: state.nodes.lock().clone(),
        subscriptions: state.subscriptions.lock().clone(),
        settings: state.settings.lock().clone(),
        flags: state.flags.lock().clone(),
        logs: state.logs.lock().clone(),
        service: service::query(),
        unload_webview: *state.unload_webview.lock(),
        locked: false,
        has_lock,
        traffic_history: state.traffic_history.lock().clone(),
    }
}

#[tauri::command]
pub fn import_text(
    state: State<'_, AppState>,
    text: String,
    subscription_id: Option<String>,
) -> Result<usize, String> {
    ensure_unlocked(&state)?;
    import_text_inner(&state, &text, subscription_id)
}

fn import_text_inner(
    state: &AppState,
    text: &str,
    subscription_id: Option<String>,
) -> Result<usize, String> {
    let mut nodes = parse_any(text).map_err(|e| e.to_string())?;
    let (count, first_name) = {
        let mut guard = state.nodes.lock();
        let merged = if let Some(id) = subscription_id {
            replace_subscription_nodes(&guard, &id, nodes)
        } else {
            for n in &mut nodes {
                n.subscription_id = None;
            }
            crate::subscription::dedupe::incremental_merge(&guard, nodes)
        };
        let first = merged.first().map(|n| n.name.clone());
        let len = merged.len();
        *guard = merged;
        (len, first)
    };
    {
        let mut flags = state.flags.lock();
        if flags.selected_node.is_none() {
            flags.selected_node = first_name;
        }
    }
    state.persist();
    state.push_log(format!("导入节点完成，当前 {count} 个"));
    if state.cores.is_alive() {
        let _ = restart_core(state);
    }
    Ok(count)
}

#[tauri::command]
pub fn add_subscription(
    state: State<'_, AppState>,
    name: String,
    url: String,
) -> Result<Subscription, String> {
    ensure_unlocked(&state)?;
    let parsed = url::Url::parse(url.trim()).map_err(|_| "订阅地址格式无效".to_string())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err("订阅地址必须是有效的 HTTPS URL".into());
    }
    let sub = Subscription {
        id: Uuid::new_v4().to_string(),
        name,
        url: parsed.to_string(),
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

fn fetch_url_text(url: &str, ua: &str, proxy_url: Option<&str>) -> Result<(String, Option<String>), String> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30));
    if let Some(proxy) = proxy_url.and_then(|p| reqwest::Proxy::all(p).ok()) {
        builder = builder.proxy(proxy);
    }
    let client = builder.build().map_err(|e| redact(&e.to_string()))?;
    let resp = client
        .get(url)
        .header("User-Agent", ua)
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| redact(&e.to_string()))?;
    let userinfo_hdr = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp.text().map_err(|e| redact(&e.to_string()))?;
    Ok((body, userinfo_hdr))
}

#[tauri::command]
pub async fn refresh_subscription(state: State<'_, AppState>, id: String) -> Result<usize, String> {
    ensure_unlocked(&state)?;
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
    let local_proxy = state.local_proxy_url();
    let url = sub.url.clone();
    let route = sub.fetch_route;

    let (body, userinfo_hdr) = tauri::async_runtime::spawn_blocking(move || match route {
        FetchRoute::Direct => fetch_url_text(&url, &ua, None),
        FetchRoute::Proxy => {
            let p = local_proxy
                .as_deref()
                .ok_or_else(|| "仅代理模式需要核心已启动".to_string())?;
            fetch_url_text(&url, &ua, Some(p))
        }
        FetchRoute::Auto => match fetch_url_text(&url, &ua, None) {
            Ok(res) => Ok(res),
            Err(first_err) => {
                if let Some(p) = local_proxy.as_deref() {
                    fetch_url_text(&url, &ua, Some(p))
                } else {
                    Err(first_err)
                }
            }
        },
    })
    .await
    .map_err(|e| e.to_string())??;

    let decoded = decode_subscription_body(&body);
    let count = import_text_inner(&state, &decoded, Some(id.clone()))?;
    let info = userinfo_hdr.as_deref().map(parse_subscription_userinfo);
    {
        let mut subs = state.subscriptions.lock();
        if let Some(s) = subs.iter_mut().find(|s| s.id == id) {
            if let Some(info) = info {
                s.upload = info.upload;
                s.download = info.download;
                s.total = info.total;
                s.expire = info.expire;
            }
            s.updated_at = Some(chrono::Utc::now().timestamp());
        }
    }
    state.persist();
    Ok(count)
}

#[tauri::command]
pub async fn set_system_proxy(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    ensure_unlocked(&state)?;
    set_system_proxy_inner(&state, enabled)
}

pub fn set_system_proxy_inner(state: &AppState, enabled: bool) -> Result<(), String> {
    let (port, extra_bypass) = {
        let s = state.settings.lock();
        (s.mixed_port, s.intranet_domains.clone())
    };
    if enabled {
        ensure_core_running(state)?;
        state
            .proxy
            .enable("127.0.0.1", port, &extra_bypass)
            .map_err(|e| e.to_string())?;
    } else {
        state.proxy.disable_restore().map_err(|e| e.to_string())?;
    }
    state.flags.lock().system_proxy = enabled;
    state.push_log(format!("系统代理 => {enabled}"));
    Ok(())
}

#[tauri::command]
pub async fn set_tun(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    ensure_unlocked(&state)?;
    set_tun_inner(&state, enabled)
}

pub fn set_tun_inner(state: &AppState, enabled: bool) -> Result<(), String> {
    if enabled {
        let st = service::query();
        if !st.installed {
            return Err("提权服务未安装。请先安装 hangxian-service，之后切换 TUN 无需重复 UAC。".into());
        }
    }
    let prev = state.flags.lock().tun;
    state.flags.lock().tun = enabled;
    if let Err(e) = restart_core(state) {
        state.flags.lock().tun = prev;
        return Err(e);
    }
    state.push_log(format!("TUN => {enabled}"));
    Ok(())
}

#[tauri::command]
pub async fn switch_core(state: State<'_, AppState>, core: CoreKind) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let prev = state.flags.lock().core;
    state.flags.lock().core = core;
    if let Err(e) = restart_core(&state) {
        state.flags.lock().core = prev;
        return Err(e);
    }
    state.push_log(format!("切换核心 => {core:?}"));
    Ok(())
}

#[tauri::command]
pub async fn set_mode(state: State<'_, AppState>, mode: ProxyMode) -> Result<(), String> {
    ensure_unlocked(&state)?;
    state.flags.lock().mode = mode;
    if let Some(c) = state.clash() {
        let m = match mode {
            ProxyMode::Rule => "rule",
            ProxyMode::Global => "global",
            ProxyMode::Direct => "direct",
        };
        let res = tauri::async_runtime::spawn_blocking(move || c.set_mode(m))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(e) = res {
            state.push_log(format!("切换模式同步核心失败: {e}"));
            return Err(e.to_string());
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn select_node(state: State<'_, AppState>, name: String) -> Result<(), String> {
    ensure_unlocked(&state)?;
    state.flags.lock().selected_node = Some(name.clone());
    if let Some(c) = state.clash() {
        let group = match state.flags.lock().core {
            CoreKind::SingBox => "proxy",
            CoreKind::Mihomo => "PROXY",
        };
        let sel = name.clone();
        let res = tauri::async_runtime::spawn_blocking(move || c.select(group, &sel))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(first_err) = res {
            // Core may be running a stale config before the node was imported; restart once with the updated config.
            if let Err(restart_err) = restart_core(&state) {
                state.push_log(format!("切换节点失败: {first_err}; 重启内核失败: {restart_err}"));
                return Err(format!("切换节点失败: {first_err}"));
            }
            state.push_log(format!("已通过重启内核切换节点: {name}"));
        }
    } else {
        state.push_log(format!("已选择节点: {name}（启动代理后生效）"));
    }
    Ok(())
}

#[tauri::command]
pub async fn test_latency(state: State<'_, AppState>, name: String) -> Result<u32, String> {
    ensure_unlocked(&state)?;
    if !state.cores.is_alive() {
        if state.nodes.lock().is_empty() {
            return Err("暂无节点可测速".into());
        }
        ensure_core_running(&state)?;
        wait_clash_ready(&state)?;
    }
    let c = state.clash().ok_or_else(|| "Clash API 不可用".to_string())?;
    let probe_name = name.clone();
    let ms = tauri::async_runtime::spawn_blocking(move || {
        c.delay(&probe_name, "https://www.gstatic.com/generate_204", 3000)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    {
        let mut nodes = state.nodes.lock();
        if let Some(n) = nodes.iter_mut().find(|n| n.name == name) {
            n.latency_ms = Some(ms);
        }
    }
    state.persist();
    Ok(ms)
}

#[tauri::command]
pub async fn get_connections(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    ensure_unlocked(&state)?;
    let Some(c) = state.clash() else {
        return Ok(serde_json::json!({ "connections": [] }));
    };
    tauri::async_runtime::spawn_blocking(move || c.connections().map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn close_connection(state: State<'_, AppState>, id: String) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let c = state.clash().ok_or_else(|| "Clash API 不可用".to_string())?;
    tauri::async_runtime::spawn_blocking(move || c.close_connection(&id).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn close_all_connections(state: State<'_, AppState>) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let c = state.clash().ok_or_else(|| "Clash API 不可用".to_string())?;
    tauri::async_runtime::spawn_blocking(move || c.close_all_connections().map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_traffic(
    state: State<'_, AppState>,
) -> Result<crate::clash_api::TrafficSample, String> {
    if *state.locked.lock() {
        return Ok(crate::clash_api::TrafficSample::default());
    }
    let Some(c) = state.clash() else {
        return Ok(crate::clash_api::TrafficSample::default());
    };
    let sample = tauri::async_runtime::spawn_blocking(move || c.traffic().ok())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(total) = sample {
        let now = chrono::Utc::now().timestamp();
        let (up_rate, down_rate) = {
            let mut last = state.last_traffic.lock();
            let rates = if let Some((prev_ts, prev_up, prev_down)) = *last {
                let dt = (now - prev_ts).max(1) as u64;
                (
                    total.up.saturating_sub(prev_up) / dt,
                    total.down.saturating_sub(prev_down) / dt,
                )
            } else {
                (0, 0)
            };
            *last = Some((now, total.up, total.down));
            rates
        };
        let mut hist = state.traffic_history.lock();
        hist.push((now, up_rate, down_rate));
        if hist.len() > 120 {
            let drain = hist.len() - 120;
            hist.drain(0..drain);
        }
        return Ok(crate::clash_api::TrafficSample {
            up: up_rate,
            down: down_rate,
        });
    }
    Ok(crate::clash_api::TrafficSample::default())
}

#[tauri::command]
pub fn share_node(
    state: State<'_, AppState>,
    id: String,
    confirmed: bool,
    hide_name: bool,
) -> Result<String, String> {
    ensure_unlocked(&state)?;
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
pub async fn update_settings(
    state: State<'_, AppState>,
    settings: crate::models::SecuritySettings,
) -> Result<(), String> {
    ensure_unlocked(&state)?;
    crate::dns::reject_plaintext_dns(&settings.dns_servers).map_err(|e| e.to_string())?;
    *state.settings.lock() = settings;
    state.persist();
    if state.cores.is_alive() {
        restart_core(&state)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn diagnostics(state: State<'_, AppState>) -> Result<crate::diagnostics::DiagnosticsReport, String> {
    let settings = state.settings.lock().clone();
    let clash = state.clash();
    let report = tauri::async_runtime::spawn_blocking(move || {
        let mixed_ok = probe_tcp_local(settings.mixed_port);
        let clash_ok = clash.and_then(|c| c.version().ok()).is_some();
        run_local_checks(&settings, mixed_ok, clash_ok)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(report)
}

#[tauri::command]
pub fn leak_check(state: State<'_, AppState>) -> crate::diagnostics::CheckItem {
    dns_leak_hint(&state.settings.lock())
}

#[tauri::command]
pub async fn manual_exit_lookup(
    state: State<'_, AppState>,
) -> Result<crate::diagnostics::ExitInfo, String> {
    let proxy = state.local_proxy_url();
    tauri::async_runtime::spawn_blocking(move || {
        lookup_exit_ip(proxy.as_deref()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn download_core(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    core: CoreKind,
) -> Result<String, String> {
    ensure_unlocked(&state)?;
    let manifest_path = state.data_dir.join("cores-manifest.json");
    let bundled = app
        .path()
        .resource_dir()
        .ok()
        .map(|d| d.join("resources/cores-manifest.json"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/cores-manifest.json")
        });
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
    let url = artifact.url.clone();
    let sha = artifact.sha256.clone();
    let member = artifact.archive_member.clone();
    let dest = state.cores.cores_dir().join(dest_name);
    let proxy = state.local_proxy_url();
    let out = tauri::async_runtime::spawn_blocking(move || {
        let zip = download_and_verify(&url, &sha, proxy.as_deref()).map_err(|e| e.to_string())?;
        extract_zip_member(&zip, &member, &dest).map_err(|e| e.to_string())?;
        Ok::<String, String>(dest.to_string_lossy().into())
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(out)
}

#[tauri::command]
pub fn raw_config(state: State<'_, AppState>) -> Result<String, String> {
    ensure_unlocked(&state)?;
    let flags = state.flags.lock().clone();
    let settings = state.settings.lock().clone();
    let nodes = state.nodes.lock().clone();
    let raw = crate::config::build_config(
        flags.core,
        &crate::config::BuildInput {
            nodes: &nodes,
            selected: flags.selected_node.as_deref(),
            settings: &settings,
            tun: flags.tun,
            mode: flags.mode,
            clash_secret: "***",
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(redact(&raw))
}

#[tauri::command]
pub fn set_unload_webview(state: State<'_, AppState>, enabled: bool) {
    *state.unload_webview.lock() = enabled;
}

#[tauri::command]
pub fn duress_wipe(state: State<'_, AppState>) -> Result<(), String> {
    let _ = state.cores.stop();
    let _ = state.proxy.disable_restore();
    state.cores.remove_runtime_configs();
    state.nodes.lock().clear();
    state.subscriptions.lock().clear();
    state.logs.lock().clear();
    state.traffic_history.lock().clear();
    *state.last_traffic.lock() = None;
    *state.lock_hash.lock() = None;
    *state.duress_hash.lock() = None;
    *state.profiles_json.lock() = "[]".into();
    *state.settings.lock() = crate::models::SecuritySettings::default();
    *state.flags.lock() = crate::models::RuntimeFlags::default();
    *state.locked.lock() = false;
    state.vault.wipe().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn set_app_lock(state: State<'_, AppState>, password: String) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let hash = hash_password(&password).map_err(|e| e.to_string())?;
    *state.lock_hash.lock() = Some(hash);
    state.persist();
    *state.locked.lock() = true;
    Ok(())
}

#[tauri::command]
pub fn set_duress_password(state: State<'_, AppState>, password: String) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let hash = hash_password(&password).map_err(|e| e.to_string())?;
    *state.duress_hash.lock() = Some(hash);
    state.persist();
    Ok(())
}

#[tauri::command]
pub fn unlock_app(state: State<'_, AppState>, password: String) -> Result<bool, String> {
    let duress = state.duress_hash.lock().clone();
    if duress
        .as_deref()
        .is_some_and(|d_hash| verify_password(&password, d_hash))
    {
        duress_wipe(state)?;
        return Ok(true);
    }
    let lock = state.lock_hash.lock().clone();
    if let Some(l_hash) = lock {
        if verify_password(&password, &l_hash) {
            *state.locked.lock() = false;
            return Ok(true);
        }
        return Ok(false);
    }
    *state.locked.lock() = false;
    Ok(true)
}

#[tauri::command]
pub fn pin_node(state: State<'_, AppState>, id: String, pinned: bool) -> Result<(), String> {
    ensure_unlocked(&state)?;
    if let Some(n) = state.nodes.lock().iter_mut().find(|n| n.id == id) {
        n.pinned = pinned;
    }
    state.persist();
    Ok(())
}

#[tauri::command]
pub fn favorite_node(state: State<'_, AppState>, id: String, favorite: bool) -> Result<(), String> {
    ensure_unlocked(&state)?;
    if let Some(n) = state.nodes.lock().iter_mut().find(|n| n.id == id) {
        n.favorite = favorite;
    }
    state.persist();
    Ok(())
}

#[tauri::command]
pub fn delete_node(state: State<'_, AppState>, id: String) -> Result<(), String> {
    ensure_unlocked(&state)?;
    state.nodes.lock().retain(|n| n.id != id);
    state.persist();
    Ok(())
}

#[tauri::command]
pub fn add_manual_node(state: State<'_, AppState>, node: Node) -> Result<(), String> {
    ensure_unlocked(&state)?;
    let mut guard = state.nodes.lock();
    guard.push(node);
    let deduped = dedupe_nodes(std::mem::take(&mut *guard));
    *guard = deduped;
    drop(guard);
    state.persist();
    Ok(())
}

#[tauri::command]
pub async fn install_service(state: State<'_, AppState>) -> Result<service::ServiceStatus, String> {
    ensure_unlocked(&state)?;
    let status = tauri::async_runtime::spawn_blocking(service::install_elevated)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    state.push_log(format!("提权服务安装结果: {}", status.message));
    Ok(status)
}

#[tauri::command]
pub async fn uninstall_service(state: State<'_, AppState>) -> Result<service::ServiceStatus, String> {
    ensure_unlocked(&state)?;
    let status = tauri::async_runtime::spawn_blocking(service::uninstall_elevated)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    state.push_log(format!("提权服务卸载结果: {}", status.message));
    Ok(status)
}

fn ensure_core_running(state: &AppState) -> Result<(), String> {
    if !state.cores.is_alive() {
        restart_core(state)?;
    }
    Ok(())
}

fn wait_clash_ready(state: &AppState) -> Result<(), String> {
    let port = state.settings.lock().clash_port;
    for _ in 0..15 {
        if probe_tcp_local(port) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!("等待 Clash API (127.0.0.1:{port}) 就绪超时"))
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
        .map_err(|e| e.to_string())?;
    let _ = wait_clash_ready(state);
    Ok(())
}
