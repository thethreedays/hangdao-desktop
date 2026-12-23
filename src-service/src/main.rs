use hangxian_service::install;
use hangxian_service::pipe::serve_loop;
use hangxian_service::runtime::{default_roots, ServiceRuntime};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--install") {
        let exe = env::current_exe().expect("exe");
        match install::install(&exe.to_string_lossy()) {
            Ok(()) => println!("installed"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--uninstall") {
        match install::uninstall() {
            Ok(()) => println!("uninstalled"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--status") {
        println!("{:?}", install::query_status());
        return;
    }

    #[cfg(windows)]
    {
        if args.iter().any(|a| a == "--service") {
            if let Err(e) = windows_service_main() {
                eprintln!("service error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    let (data, cores) = default_roots();
    let _ = std::fs::create_dir_all(&data);
    let _ = std::fs::create_dir_all(&cores);
    let runtime = ServiceRuntime::new(data, cores);
    if let Err(e) = serve_loop(&runtime) {
        eprintln!("ipc serve failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn windows_service_main() -> windows_service::Result<()> {
    windows_service::service_dispatcher::start(install::SERVICE_NAME, ffi_service_main)
}

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, hangxian_service_main);

#[cfg(windows)]
fn hangxian_service_main(_args: Vec<std::ffi::OsString>) {
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let event_handler = move |control| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle =
        service_control_handler::register(install::SERVICE_NAME, event_handler).unwrap();
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    let (data, cores) = default_roots();
    let _ = std::fs::create_dir_all(&data);
    let _ = std::fs::create_dir_all(&cores);
    let runtime = std::sync::Arc::new(ServiceRuntime::new(data, cores));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rt_thread = std::sync::Arc::clone(&runtime);
    let stop_thread = std::sync::Arc::clone(&stop);
    std::thread::spawn(move || {
        let _ = hangxian_service::pipe::serve_loop_until(&rt_thread, stop_thread);
    });
    let _ = shutdown_rx.recv();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    runtime.stop_child();
    // Unblock pending ConnectNamedPipe with a quick self-ping.
    let _ = hangxian_service::pipe::client_roundtrip(r#"{"cmd":"ping"}"#);
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
