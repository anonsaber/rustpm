#![allow(non_snake_case)]

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Mutex, OnceLock,
    },
};

use anyhow::{anyhow, Result};
use tokio::sync::watch;
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{ERROR_SUCCESS, NO_ERROR},
        System::Services::{
            ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW,
            DeleteService, OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW,
            SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION,
            SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN,
            SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONFIG_FAILURE_ACTIONS,
            SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_START_PENDING,
            SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
            SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        },
    },
};

pub const SERVICE_NAME: &str = "rustpm";

static SERVICE_HANDLE: AtomicUsize = AtomicUsize::new(0);
static SERVICE_CHECKPOINT: AtomicU32 = AtomicU32::new(1);
static SERVICE_STOPPED_REPORTED: AtomicBool = AtomicBool::new(false);
static SERVICE_STATUS_LOCK: Mutex<()> = Mutex::new(());
static ACTIVE_SERVICE_NAME: OnceLock<&'static str> = OnceLock::new();
static SERVICE_STOP_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
static DAEMON_RUNNER: OnceLock<Mutex<Option<Box<dyn FnOnce() -> Result<()> + Send>>>> =
    OnceLock::new();

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_service_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
    let _guard = match SERVICE_STATUS_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if SERVICE_STOPPED_REPORTED.load(Ordering::SeqCst) {
        return;
    }
    let raw_handle = SERVICE_HANDLE.load(Ordering::SeqCst);
    if raw_handle == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw_handle as *mut std::ffi::c_void);
    let is_pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let checkpoint = if is_pending {
        SERVICE_CHECKPOINT.fetch_add(1, Ordering::SeqCst)
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: if is_pending { 30_000 } else { 0 },
    };
    if let Err(err) = unsafe { SetServiceStatus(handle, &status) } {
        tracing::warn!(error = %err, state = state.0, "SetServiceStatus failed");
    }
    if state == SERVICE_STOPPED {
        SERVICE_STOPPED_REPORTED.store(true, Ordering::SeqCst);
    }
}

fn start_progress_reporter() {
    if SERVICE_HANDLE.load(Ordering::SeqCst) == 0 {
        return;
    }
    std::thread::spawn(|| {
        while !SERVICE_STOPPED_REPORTED.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if SERVICE_STOPPED_REPORTED.load(Ordering::SeqCst) {
                break;
            }
            set_service_status(SERVICE_STOP_PENDING, 0);
        }
    });
}

unsafe extern "system" fn service_ctrl_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut std::ffi::c_void,
    _lp_context: *mut std::ffi::c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_service_status(SERVICE_STOP_PENDING, 0);
            start_progress_reporter();
            if let Some(tx) = SERVICE_STOP_TX.get() {
                let _ = tx.send(true);
            }
            NO_ERROR.0
        }
        _ => ERROR_SUCCESS.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // Create watch channel BEFORE registering the handler, so the handler can
    // always signal the daemon even if STOP arrives during initialization.
    let (stop_tx, _) = watch::channel(false);
    let _ = SERVICE_STOP_TX.set(stop_tx);
    SERVICE_STOPPED_REPORTED.store(false, Ordering::SeqCst);

    let active_name = ACTIVE_SERVICE_NAME.get().copied().unwrap_or(SERVICE_NAME);
    let name_wide = to_wide(active_name);
    let handle = match RegisterServiceCtrlHandlerExW(
        PCWSTR(name_wide.as_ptr()),
        Some(service_ctrl_handler),
        None,
    ) {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(service = active_name, error = %err, "RegisterServiceCtrlHandlerExW failed");
            return;
        }
    };
    SERVICE_HANDLE.store(handle.0 as usize, Ordering::SeqCst);

    set_service_status(SERVICE_START_PENDING, 0);

    let runner = {
        let cell = DAEMON_RUNNER.get_or_init(|| Mutex::new(None));
        let mut guard = match cell.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.take()
    };

    let result = match runner {
        Some(runner) => runner(),
        None => Err(anyhow!("no daemon runner registered")),
    };

    let exit_code = match &result {
        Ok(_) => 0,
        Err(e) => {
            tracing::error!(service = active_name, error = %e, "service daemon exited with error");
            1
        }
    };

    set_service_status(SERVICE_STOPPED, exit_code);
}

/// Marks the Windows service as RUNNING once core daemon initialization succeeds.
pub fn notify_service_running() {
    set_service_status(SERVICE_RUNNING, 0);
}

pub fn run_as_service<F>(service_name: &'static str, daemon_fn: F) -> Result<()>
where
    F: FnOnce() -> Result<()> + Send + 'static,
{
    let _ = ACTIVE_SERVICE_NAME.set(service_name);
    {
        let cell = DAEMON_RUNNER.get_or_init(|| Mutex::new(None));
        let mut guard = match cell.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(Box::new(daemon_fn));
    }

    let mut name_wide = to_wide(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_wide.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .map_err(|err| anyhow!("StartServiceCtrlDispatcherW failed for {}: {}", service_name, err))
    }
}

pub fn service_stop_receiver() -> Option<watch::Receiver<bool>> {
    SERVICE_STOP_TX.get().map(|tx| tx.subscribe())
}

pub fn stop_service() -> Result<()> {
    unsafe {
        let sc_manager = ScHandleGuard(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open SC Manager: {}", e))?,
        );
        let service_name_wide = to_wide(SERVICE_NAME);
        let service_handle = ScHandleGuard(
            OpenServiceW(sc_manager.0, PCWSTR(service_name_wide.as_ptr()), SERVICE_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open service {}: {}", SERVICE_NAME, e))?,
        );

        let mut status = SERVICE_STATUS::default();
        ControlService(service_handle.0, SERVICE_CONTROL_STOP, &mut status)
            .map_err(|e| anyhow!("failed to stop service {}: {}", SERVICE_NAME, e))?;
        tracing::info!(service = SERVICE_NAME, "Windows Service stopped");
        Ok(())
    }
}

pub fn configure_service_failure_actions() -> Result<()> {
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5000,
    }];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };

    unsafe {
        let sc_manager = ScHandleGuard(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open SC Manager for failure actions: {}", e))?,
        );
        let service_name_wide = to_wide(SERVICE_NAME);
        let service_handle = ScHandleGuard(
            OpenServiceW(sc_manager.0, PCWSTR(service_name_wide.as_ptr()), SERVICE_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open service for failure actions: {}", e))?,
        );

        ChangeServiceConfig2W(
            service_handle.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(&failure_actions as *const _ as *const std::ffi::c_void),
        )
        .map_err(|e| anyhow!("ChangeServiceConfig2W failed: {}", e))?;

        tracing::info!(service = SERVICE_NAME, "SCM failure actions configured (auto-restart)");
        Ok(())
    }
}

pub fn install_service(config_path: &PathBuf) -> Result<()> {
    let exe_path = super::get_current_exe_path()?;
    let exe_path_str = exe_path.to_string_lossy();
    let binary_path = format!("\"{}\" run --config \"{}\"", exe_path_str, config_path.to_string_lossy());

    unsafe {
        let sc_manager = ScHandleGuard(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open SC Manager: {}", e))?,
        );
        let service_name_wide = to_wide(SERVICE_NAME);
        let display_name_wide = to_wide("rustpm");
        let binary_path_wide = to_wide(&binary_path);

        let service_handle = ScHandleGuard(
            CreateServiceW(
                sc_manager.0,
                PCWSTR(service_name_wide.as_ptr()),
                PCWSTR(display_name_wide.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(binary_path_wide.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
            .map_err(|e| anyhow!("failed to create service: {}", e))?,
        );
        drop(service_handle);
    }

    tracing::info!(service = SERVICE_NAME, "Windows Service installed successfully");

    if let Err(e) = configure_service_failure_actions() {
        tracing::warn!(error = %e, "failed to configure SCM failure actions (non-fatal)");
    }

    Ok(())
}

pub fn uninstall_service() -> Result<()> {
    unsafe {
        let sc_manager = ScHandleGuard(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open SC Manager: {}", e))?,
        );
        let service_name_wide = to_wide(SERVICE_NAME);
        let service_handle = ScHandleGuard(
            OpenServiceW(sc_manager.0, PCWSTR(service_name_wide.as_ptr()), SERVICE_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open service: {}", e))?,
        );

        DeleteService(service_handle.0).map_err(|e| anyhow!("failed to delete service: {}", e))?;
        tracing::info!(service = SERVICE_NAME, "Windows Service uninstalled successfully");
        Ok(())
    }
}

pub fn start_service() -> Result<()> {
    unsafe {
        let sc_manager = ScHandleGuard(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open SC Manager: {}", e))?,
        );
        let service_name_wide = to_wide(SERVICE_NAME);
        let service_handle = ScHandleGuard(
            OpenServiceW(sc_manager.0, PCWSTR(service_name_wide.as_ptr()), SERVICE_ALL_ACCESS)
                .map_err(|e| anyhow!("failed to open service: {}", e))?,
        );

        StartServiceW(service_handle.0, None).map_err(|e| anyhow!("failed to start service: {}", e))?;
        tracing::info!(service = SERVICE_NAME, "Windows Service started");
        Ok(())
    }
}

pub fn service_exists() -> bool {
    unsafe {
        let Ok(sc_manager) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) else {
            return false;
        };
        let sc_manager = ScHandleGuard(sc_manager);
        let service_name_wide = to_wide(SERVICE_NAME);
        let Ok(service_handle) = OpenServiceW(sc_manager.0, PCWSTR(service_name_wide.as_ptr()), SERVICE_ALL_ACCESS) else {
            return false;
        };
        let _service_handle = ScHandleGuard(service_handle);
        true
    }
}
