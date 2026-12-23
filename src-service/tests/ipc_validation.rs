use hangxian_service::protocol::{is_allowed_command, CoreKind, IpcRequest};
use hangxian_service::runtime::ServiceRuntime;
use hangxian_service::validate::{validate_request, ValidateError};
use std::fs;
use std::path::PathBuf;

#[test]
fn allowlist_is_strict() {
    assert!(is_allowed_command("ping"));
    assert!(is_allowed_command("start_tun"));
    assert!(!is_allowed_command("shell"));
    assert!(!is_allowed_command("eval"));
}

#[test]
fn runtime_rejects_disallowed_command() {
    let rt = ServiceRuntime::new(PathBuf::from("/tmp/hx-data"), PathBuf::from("/tmp/hx-cores"));
    let resp = rt.handle(IpcRequest {
        cmd: "rm -rf /".into(),
        core: None,
        config_path: None,
        core_path: None,
        core_sha256: None,
    });
    assert!(!resp.ok);
}

#[test]
fn ping_and_status_work_without_paths() {
    let rt = ServiceRuntime::new(PathBuf::from("/tmp/hx-data"), PathBuf::from("/tmp/hx-cores"));
    let ping = rt.handle(IpcRequest {
        cmd: "ping".into(),
        core: None,
        config_path: None,
        core_path: None,
        core_sha256: None,
    });
    assert!(ping.ok);
    let st = rt.handle(IpcRequest {
        cmd: "status".into(),
        core: None,
        config_path: None,
        core_path: None,
        core_sha256: None,
    });
    assert!(st.ok);
    assert_eq!(st.running, Some(false));
}

#[test]
fn config_must_be_json_or_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let cores = dir.path().join("cores");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&cores).unwrap();
    let cfg = data.join("note.txt");
    fs::write(&cfg, b"x").unwrap();
    let core = cores.join("sing-box");
    fs::write(&core, b"bin").unwrap();
    let req = IpcRequest {
        cmd: "start_tun".into(),
        core: Some(CoreKind::Mihomo),
        config_path: Some(cfg.to_string_lossy().into()),
        core_path: Some(core.to_string_lossy().into()),
        core_sha256: Some("ab".repeat(32)),
    };
    assert_eq!(
        validate_request(&req, &data, &cores).unwrap_err(),
        ValidateError::BadExtension
    );
}
