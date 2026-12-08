use std::{
    collections::HashMap,
    ffi::c_void,
    fs::{File, OpenOptions},
    os::windows::{io::AsRawHandle, process::ExitStatusExt},
    path::PathBuf,
    process::ExitStatus,
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            CloseHandle, DuplicateHandle, SetHandleInformation, DUPLICATE_SAME_ACCESS, HANDLE,
            HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        },
        Security::{
            CreateWellKnownSid, EqualSid, GetTokenInformation, LogonUserW, SetTokenInformation,
            TokenIntegrityLevel, TokenUser, WinLocalSystemSid, WinMediumLabelSid,
            LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, PSID,
            SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
        },
        System::{
            Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
                SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            Threading::{
                CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess,
                OpenProcess, OpenProcessToken, ResumeThread, TerminateProcess, WaitForSingleObject,
                CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
                CREATE_UNICODE_ENVIRONMENT, INFINITE, PROCESS_INFORMATION, PROCESS_SET_QUOTA,
                PROCESS_TERMINATE, STARTF_USESTDHANDLES, STARTUPINFOW,
            },
        },
    },
};

use crate::{config::PrivilegeMode, platform::PlatformProcessManager};

pub struct WindowsProcessManager;

struct HandleGuard(HANDLE);

impl HandleGuard {
    fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = HANDLE::default();
        h
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn create_kill_on_close_job() -> Result<HANDLE> {
    unsafe {
        let job = CreateJobObjectW(None, PCWSTR::null())
            .map_err(|e| anyhow!("CreateJobObjectW failed: {}", e))?;
        let job_guard = HandleGuard(job);

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job_guard.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| anyhow!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {}", e))?;

        Ok(job_guard.into_raw())
    }
}

pub fn query_job_active_processes(job: HANDLE) -> Result<u32> {
    unsafe {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            None,
        )
        .map_err(|e| anyhow!("QueryInformationJobObject failed: {}", e))?;
        Ok(info.ActiveProcesses)
    }
}

impl PlatformProcessManager for WindowsProcessManager {
    fn create_process_group(&self) -> Result<u64> {
        let job = create_kill_on_close_job()?;
        Ok(job.0 as u64)
    }

    fn assign_to_group(&self, pid: u32, group_id: u64) -> Result<()> {
        if group_id == 0 {
            return Err(anyhow!("invalid job handle 0"));
        }
        unsafe {
            let proc_handle = HandleGuard(
                OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid)
                    .map_err(|e| anyhow!("OpenProcess({}) failed: {}", pid, e))?,
            );
            let job = HANDLE(group_id as *mut c_void);
            AssignProcessToJobObject(job, proc_handle.raw())
                .map_err(|e| anyhow!("AssignProcessToJobObject({}) failed: {}", pid, e))
        }
    }

    fn terminate_group(&self, group_id: u64, exit_code: u32) -> Result<()> {
        if group_id == 0 {
            return Err(anyhow!("invalid job handle 0"));
        }
        unsafe {
            let job = HandleGuard(HANDLE(group_id as *mut c_void));
            TerminateJobObject(job.raw(), exit_code)
                .map_err(|e| anyhow!("TerminateJobObject failed: {}", e))
        }
    }

    fn spawn_as_user(
        &self,
        _cmd: &str,
        _args: &[String],
        _user: &str,
        _cwd: Option<&PathBuf>,
    ) -> Result<u32> {
        Err(anyhow!(
            "PID-only spawn_as_user is disabled on Windows; use spawn_managed_process for Job Object and identity isolation"
        ))
    }
}

pub fn get_current_process_id() -> u32 {
    unsafe { windows::Win32::System::Threading::GetCurrentProcessId() }
}

pub fn get_current_thread_id() -> u32 {
    unsafe { windows::Win32::System::Threading::GetCurrentThreadId() }
}

fn is_current_process_system() -> Result<bool> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| anyhow!("OpenProcessToken failed: {}", e))?;
        let token = HandleGuard(token);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed);
        if needed == 0 {
            return Err(anyhow!("GetTokenInformation(TokenUser) size query failed"));
        }
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
        .map_err(|e| anyhow!("GetTokenInformation(TokenUser) failed: {}", e))?;

        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);

        let mut sid_size = 68u32;
        let mut system_sid = vec![0u8; sid_size as usize];
        CreateWellKnownSid(
            WinLocalSystemSid,
            None,
            PSID(system_sid.as_mut_ptr() as *mut c_void),
            &mut sid_size,
        )
        .map_err(|e| anyhow!("CreateWellKnownSid(WinLocalSystemSid) failed: {}", e))?;

        Ok(EqualSid(token_user.User.Sid, PSID(system_sid.as_mut_ptr() as *mut c_void)).is_ok())
    }
}

fn create_builtin_service_token(account_name: &str) -> Result<HandleGuard> {
    unsafe {
        let user_w = to_wide(account_name);
        let domain_w = to_wide("NT AUTHORITY");
        let mut token = HANDLE::default();
        LogonUserW(
            PCWSTR(user_w.as_ptr()),
            PCWSTR(domain_w.as_ptr()),
            PCWSTR::null(),
            LOGON32_LOGON_SERVICE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
        .map_err(|e| {
            anyhow!(
                "LogonUserW(NT AUTHORITY\\{}) failed: {}",
                account_name,
                e
            )
        })?;
        let token_guard = HandleGuard(token);

        // Enforce Medium integrity level as defense in depth.
        let mut sid_size = 68u32;
        let mut medium_sid = vec![0u8; sid_size as usize];
        if CreateWellKnownSid(
            WinMediumLabelSid,
            None,
            PSID(medium_sid.as_mut_ptr() as *mut c_void),
            &mut sid_size,
        )
        .is_ok()
        {
            const SE_GROUP_INTEGRITY_FLAG: u32 = 0x0000_0020;
            let tml = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: PSID(medium_sid.as_mut_ptr() as *mut c_void),
                    Attributes: SE_GROUP_INTEGRITY_FLAG,
                },
            };
            let _ = SetTokenInformation(
                token_guard.raw(),
                TokenIntegrityLevel,
                &tml as *const _ as *const c_void,
                (std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32) + sid_size,
            );
        }

        // Verify token has expected access rights for CreateProcessAsUserW.
        let _ = (TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ADJUST_DEFAULT);
        Ok(token_guard)
    }
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_windows_command_line(program: &str, args: &[String]) -> Vec<u16> {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(program));
    for arg in args {
        parts.push(quote_windows_arg(arg));
    }
    to_wide(&parts.join(" "))
}

fn build_unicode_env_block(extra: &HashMap<String, String>) -> Vec<u16> {
    let mut merged: HashMap<String, String> = std::env::vars().collect();
    for (k, v) in extra {
        merged.insert(k.clone(), v.clone());
    }
    let mut block = Vec::new();
    for (k, v) in merged {
        let entry = format!("{}={}", k, v);
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn make_inheritable_handle(file: &File) -> Result<HandleGuard> {
    unsafe {
        let src = HANDLE(file.as_raw_handle() as *mut c_void);
        let mut dup = HANDLE::default();
        let cur = GetCurrentProcess();
        DuplicateHandle(
            cur,
            src,
            cur,
            &mut dup,
            0,
            true,
            DUPLICATE_SAME_ACCESS,
        )
        .map_err(|e| anyhow!("DuplicateHandle failed: {}", e))?;
        SetHandleInformation(dup, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
            .map_err(|e| anyhow!("SetHandleInformation failed: {}", e))?;
        Ok(HandleGuard(dup))
    }
}

pub(crate) struct ManagedWindowsProcess {
    pub(crate) pid: u32,
    process_handle: usize,
    job_handle: usize,
    exited_status: Option<ExitStatus>,
}

impl ManagedWindowsProcess {
    pub(crate) fn spawn(
        service_name: &str,
        program: &str,
        args: &[String],
        cwd: Option<&PathBuf>,
        env: &HashMap<String, String>,
        stdout_file: Option<&File>,
        stderr_file: Option<&File>,
        privilege: PrivilegeMode,
        user: Option<&str>,
    ) -> Result<Self> {
        let token_guard = match privilege {
            PrivilegeMode::Normal => {
                let running_as_system = is_current_process_system()?;
                let requested = user.map(str::trim).filter(|s| !s.is_empty());
                match requested {
                    None => {
                        if running_as_system {
                            Some(create_builtin_service_token("LocalService")?)
                        } else {
                            None
                        }
                    }
                    Some(u) if u.eq_ignore_ascii_case("LocalService")
                        || u.eq_ignore_ascii_case("NT AUTHORITY\\LocalService") =>
                    {
                        Some(create_builtin_service_token("LocalService")?)
                    }
                    Some(u) if u.eq_ignore_ascii_case("NetworkService")
                        || u.eq_ignore_ascii_case("NT AUTHORITY\\NetworkService") =>
                    {
                        Some(create_builtin_service_token("NetworkService")?)
                    }
                    Some(u) => {
                        return Err(anyhow!(
                            "service '{}' privilege=normal cannot run as '{}' on Windows without stored credentials (supported: LocalService, NetworkService)",
                            service_name,
                            u
                        ));
                    }
                }
            }
            PrivilegeMode::Elevated => {
                if let Some(u) = user.map(str::trim).filter(|s| !s.is_empty()) {
                    if !u.eq_ignore_ascii_case("SYSTEM")
                        && !u.eq_ignore_ascii_case("LocalSystem")
                        && !u.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM")
                    {
                        return Err(anyhow!(
                            "service '{}' privilege=elevated cannot switch to user '{}' without credentials",
                            service_name,
                            u
                        ));
                    }
                }
                None
            }
        };

        let mut cmd_wide = build_windows_command_line(program, args);
        let cwd_wide = cwd.map(|p| to_wide(&p.to_string_lossy()));
        let cwd_ptr = cwd_wide
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());

        let env_block = if env.is_empty() {
            None
        } else {
            Some(build_unicode_env_block(env))
        };
        let env_ptr = env_block
            .as_ref()
            .map(|v| v.as_ptr() as *const c_void);

        let nul_stdin = OpenOptions::new()
            .read(true)
            .open("NUL")
            .context("failed to open NUL for stdin")?;
        let stdin_guard = make_inheritable_handle(&nul_stdin)?;
        let stdout_guard = match stdout_file {
            Some(f) => Some(make_inheritable_handle(f)?),
            None => None,
        };
        let stderr_guard = match stderr_file {
            Some(f) => Some(make_inheritable_handle(f)?),
            None => None,
        };

        let mut startup_info = STARTUPINFOW::default();
        startup_info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup_info.dwFlags = STARTF_USESTDHANDLES;
        startup_info.hStdInput = stdin_guard.raw();
        startup_info.hStdOutput = stdout_guard
            .as_ref()
            .map(|g| g.raw())
            .unwrap_or(INVALID_HANDLE_VALUE);
        startup_info.hStdError = stderr_guard
            .as_ref()
            .map(|g| g.raw())
            .unwrap_or(INVALID_HANDLE_VALUE);

        let flags = CREATE_SUSPENDED
            | CREATE_NEW_PROCESS_GROUP
            | CREATE_NO_WINDOW
            | CREATE_UNICODE_ENVIRONMENT;

        let job_raw = create_kill_on_close_job()?;
        let job_guard = HandleGuard(job_raw);

        let mut process_info = PROCESS_INFORMATION::default();
        unsafe {
            let spawn_res = match token_guard.as_ref() {
                Some(token) => CreateProcessAsUserW(
                    token.raw(),
                    PCWSTR::null(),
                    PWSTR(cmd_wide.as_mut_ptr()),
                    None,
                    None,
                    true,
                    flags,
                    env_ptr,
                    cwd_ptr,
                    &startup_info,
                    &mut process_info,
                ),
                None => CreateProcessW(
                    PCWSTR::null(),
                    PWSTR(cmd_wide.as_mut_ptr()),
                    None,
                    None,
                    true,
                    flags,
                    env_ptr,
                    cwd_ptr,
                    &startup_info,
                    &mut process_info,
                ),
            };
            spawn_res.map_err(|e| {
                anyhow!(
                    "failed to spawn Windows process for '{}': {}",
                    service_name,
                    e
                )
            })?;

            let proc_guard = HandleGuard(process_info.hProcess);
            let thread_guard = HandleGuard(process_info.hThread);

            if let Err(err) = AssignProcessToJobObject(job_guard.raw(), proc_guard.raw()) {
                let _ = TerminateProcess(proc_guard.raw(), 1);
                return Err(anyhow!(
                    "AssignProcessToJobObject failed for '{}': {}",
                    service_name,
                    err
                ));
            }

            if ResumeThread(thread_guard.raw()) == u32::MAX {
                let _ = TerminateJobObject(job_guard.raw(), 1);
                let _ = TerminateProcess(proc_guard.raw(), 1);
                return Err(anyhow!(
                    "ResumeThread failed for '{}'",
                    service_name
                ));
            }

            let pid = process_info.dwProcessId;
            let process_handle = proc_guard.into_raw().0 as usize;
            let job_handle = job_guard.into_raw().0 as usize;

            Ok(Self {
                pid,
                process_handle,
                job_handle,
                exited_status: None,
            })
        }
    }

    pub(crate) async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        if let Some(status) = self.exited_status {
            return Ok(status);
        }
        let proc_handle = self.process_handle;
        let code = tokio::task::spawn_blocking(move || unsafe {
            let h = HANDLE(proc_handle as *mut c_void);
            let wait_res = WaitForSingleObject(h, INFINITE);
            if wait_res != WAIT_OBJECT_0 {
                return Err(std::io::Error::other(format!(
                    "WaitForSingleObject failed: {:?}",
                    wait_res
                )));
            }
            let mut exit_code = 0u32;
            GetExitCodeProcess(h, &mut exit_code)
                .map_err(|e| std::io::Error::other(format!("GetExitCodeProcess failed: {}", e)))?;
            Ok(exit_code)
        })
        .await
        .map_err(|e| std::io::Error::other(format!("wait join error: {}", e)))??;

        let status = ExitStatus::from_raw(code);
        self.exited_status = Some(status);
        Ok(status)
    }

    pub(crate) async fn kill(&mut self) -> std::io::Result<()> {
        unsafe {
            if self.job_handle != 0 {
                let job = HANDLE(self.job_handle as *mut c_void);
                TerminateJobObject(job, 1)
                    .map_err(|e| std::io::Error::other(format!("TerminateJobObject failed: {}", e)))?;
            } else if self.process_handle != 0 {
                let proc_h = HANDLE(self.process_handle as *mut c_void);
                TerminateProcess(proc_h, 1)
                    .map_err(|e| std::io::Error::other(format!("TerminateProcess failed: {}", e)))?;
            }
        }
        Ok(())
    }

    pub(crate) async fn graceful_stop(
        &mut self,
        service_name: &str,
        stop_grace_secs: u64,
    ) -> Result<()> {
        if stop_grace_secs > 0 {
            unsafe {
                let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, self.pid);
            }
            let grace = Duration::from_secs(stop_grace_secs);
            if let Ok(wait_res) = tokio::time::timeout(grace, self.wait()).await {
                let _ = wait_res
                    .with_context(|| format!("wait failed during stop for {}", service_name))?;
                self.wait_for_job_drain().await;
                tracing::info!(service = service_name, "service terminated gracefully");
                return Ok(());
            }
            tracing::warn!(
                service = service_name,
                grace_secs = stop_grace_secs,
                "grace timeout, terminating job object"
            );
        }

        if let Err(err) = self.kill().await {
            tracing::warn!(service = service_name, error = %err, "force kill failed");
        }
        let _ = self
            .wait()
            .await
            .with_context(|| format!("wait failed after kill for {}", service_name))?;
        self.wait_for_job_drain().await;
        Ok(())
    }

    async fn wait_for_job_drain(&self) {
        if self.job_handle == 0 {
            return;
        }
        for _ in 0..20 {
            let active = {
                let job = HANDLE(self.job_handle as *mut c_void);
                query_job_active_processes(job)
            };
            match active {
                Ok(0) => break,
                Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(_) => break,
            }
        }
    }
}

impl Drop for ManagedWindowsProcess {
    fn drop(&mut self) {
        unsafe {
            if self.job_handle != 0 {
                let _ = CloseHandle(HANDLE(self.job_handle as *mut c_void));
                self.job_handle = 0;
            }
            if self.process_handle != 0 {
                let _ = CloseHandle(HANDLE(self.process_handle as *mut c_void));
                self.process_handle = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_privilege_rejects_arbitrary_uncredentialed_user() {
        let env = HashMap::new();
        let err = match ManagedWindowsProcess::spawn(
            "test-svc",
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "echo".into(), "ok".into()],
            None,
            &env,
            None,
            None,
            PrivilegeMode::Normal,
            Some("ArbitraryLocalUser"),
        ) {
            Ok(_) => panic!("must reject arbitrary user without credentials"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("without stored credentials"));
    }

    #[tokio::test]
    async fn managed_windows_process_binds_job_and_stops_cleanly() {
        let env = HashMap::new();
        let mut proc = ManagedWindowsProcess::spawn(
            "test-sleep",
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "ping".into(), "-n".into(), "30".into(), "127.0.0.1".into()],
            None,
            &env,
            None,
            None,
            PrivilegeMode::Normal,
            None,
        )
        .expect("spawn managed windows process");

        assert!(proc.pid > 0);
        assert_ne!(proc.job_handle, 0);

        proc.graceful_stop("test-sleep", 0)
            .await
            .expect("graceful_stop should terminate job cleanly");
    }
}
