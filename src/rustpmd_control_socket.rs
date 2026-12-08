use super::*;

#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::net::UnixStream;

pub(super) fn prepare_socket_path(socket_path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket parent {}", parent.display()))?;
    }
    #[cfg(windows)]
    {
        // Named pipes live in \\.\pipe\ virtual namespace, not the filesystem.
        // Only create parent dirs for filesystem paths.
        let path_str = socket_path.to_string_lossy();
        if !path_str.starts_with("\\\\.\\pipe\\") {
            if let Some(parent) = socket_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create socket parent {}", parent.display()))?;
            }
        }
    }
    #[cfg(unix)]
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove stale socket {}", socket_path.display()))?;
    }
    Ok(())
}

pub(super) fn set_socket_permissions(socket_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set socket permissions for {}", socket_path.display()))?;
    }
    #[cfg(windows)]
    {
        let _ = socket_path;
    }
    Ok(())
}

pub(super) fn cleanup_socket(socket_path: &Path) {
    if let Err(err) = std::fs::remove_file(socket_path) {
        warn!(path = %socket_path.display(), error = %err, "failed to cleanup socket");
    }
}

#[cfg(unix)]
pub(super) async fn run_control_server(
    listener: UnixListener,
    handles: HandleMap,
    state: SharedState,
    elevated: ElevatedSet,
    service_sources: ServiceSourceMap,
    service_meta: ServiceMetaMap,
    privd_socket: PathBuf,
    daemon_config_path: PathBuf,
    socket_path: PathBuf,
    startup_policy: ServiceStartupPolicy,
    policies: crate::runtime_policy::RuntimePolicies,
    contract: crate::runtime_contract::RuntimeContract,
    role: DaemonRole,
    shutdown_rx: &mut broadcast::Receiver<()>,
) -> Result<()> {
    let mut active_conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                break;
            }
            Some(res) = active_conns.join_next(), if !active_conns.is_empty() => {
                if let Err(err) = res {
                    warn!(error = %err, "control connection task panicked");
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("failed to accept control connection")?;
                let runtime = ControlRuntime {
                    handles: Arc::clone(&handles),
                    state: Arc::clone(&state),
                    elevated: Arc::clone(&elevated),
                    service_sources: Arc::clone(&service_sources),
                    service_meta: Arc::clone(&service_meta),
                    privd_socket: privd_socket.clone(),
                    daemon_config_path: daemon_config_path.clone(),
                    socket_path: socket_path.clone(),
                    startup_policy: startup_policy.clone(),
                    policies: policies.clone(),
                    contract: contract.clone(),
                    role,
                };
                active_conns.spawn(async move {
                    if let Err(err) = handle_control_connection(stream, runtime).await {
                        warn!(error = %err, "control request failed");
                    }
                });
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while active_conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(unix)]
async fn handle_control_connection(stream: UnixStream, runtime: ControlRuntime) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    process_control_message(reader, writer, runtime).await
}

#[cfg(windows)]
fn create_secure_named_pipe(
    pipe_name: &str,
    first_instance: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::{
        core::PCWSTR,
        Win32::{
            Foundation::{LocalFree, HLOCAL},
            Security::{
                Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
                PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
            },
        },
    };

    // Grant full access ONLY to LocalSystem (SY) and Built-in Administrators (BA).
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| std::io::Error::other(format!("SDDL parse failed: {}", e)))?;
    }

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance);
    unsafe {
        opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut c_void)
    }
}

#[cfg(windows)]
pub(super) async fn run_control_server(
    pipe_path: PathBuf,
    handles: HandleMap,
    state: SharedState,
    elevated: ElevatedSet,
    service_sources: ServiceSourceMap,
    service_meta: ServiceMetaMap,
    privd_socket: PathBuf,
    daemon_config_path: PathBuf,
    socket_path: PathBuf,
    startup_policy: ServiceStartupPolicy,
    policies: crate::runtime_policy::RuntimePolicies,
    contract: crate::runtime_contract::RuntimeContract,
    role: DaemonRole,
    shutdown_rx: &mut broadcast::Receiver<()>,
) -> Result<()> {
    let pipe_name = pipe_path.to_str()
        .ok_or_else(|| anyhow!("invalid named pipe path: {}", pipe_path.display()))?;

    let mut active_conns = tokio::task::JoinSet::new();
    let mut first_instance = true;

    loop {
        let server = match create_secure_named_pipe(pipe_name, first_instance) {
            Ok(s) => {
                first_instance = false;
                s
            }
            Err(e) => {
                if first_instance {
                    return Err(anyhow!(
                        "failed to bind first named pipe instance {}: {}",
                        pipe_name,
                        e
                    ));
                }
                warn!(error = %e, "failed to create named pipe instance, retrying in 1s");
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                }
            }
        };

        tokio::select! {
            _ = shutdown_rx.recv() => {
                break;
            }
            Some(res) = active_conns.join_next(), if !active_conns.is_empty() => {
                if let Err(err) = res {
                    warn!(error = %err, "control connection task panicked");
                }
            }
            result = server.connect() => {
                match result {
                    Ok(()) => {
                        let runtime = ControlRuntime {
                            handles: Arc::clone(&handles),
                            state: Arc::clone(&state),
                            elevated: Arc::clone(&elevated),
                            service_sources: Arc::clone(&service_sources),
                            service_meta: Arc::clone(&service_meta),
                            privd_socket: privd_socket.clone(),
                            daemon_config_path: daemon_config_path.clone(),
                            socket_path: socket_path.clone(),
                            startup_policy: startup_policy.clone(),
                            policies: policies.clone(),
                            contract: contract.clone(),
                            role,
                        };
                        active_conns.spawn(async move {
                            if let Err(err) = handle_control_connection(server, runtime).await {
                                warn!(error = %err, "control request failed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "named pipe connect failed, retrying");
                    }
                }
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while active_conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(windows)]
async fn handle_control_connection(
    stream: tokio::net::windows::named_pipe::NamedPipeServer,
    runtime: ControlRuntime,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(stream);
    process_control_message(reader, writer, runtime).await
}

async fn process_control_message<R, W>(
    reader: R,
    mut writer: W,
    runtime: ControlRuntime,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let reader = BufReader::new(reader);
    let mut limited_reader = AsyncReadExt::take(reader, (crate::ipc::MAX_CONTROL_MESSAGE_BYTES + 1) as u64);
    let mut buf = String::new();
    tokio::time::timeout(Duration::from_secs(5), limited_reader.read_line(&mut buf))
        .await
        .map_err(|_| anyhow!("control request read timed out"))?
        .context("failed to read control request")?;
    if buf.len() > crate::ipc::MAX_CONTROL_MESSAGE_BYTES {
        return Err(anyhow!(
            "control request too large (>{} bytes)",
            crate::ipc::MAX_CONTROL_MESSAGE_BYTES
        ));
    }
    if buf.trim().is_empty() {
        return Ok(());
    }

    let req: ControlRequest = serde_json::from_str(buf.trim()).context("invalid control request json")?;
    let resp = process_request(req, &runtime).await;
    let payload = serde_json::to_string(&resp).context("failed to encode response")?;
    tokio::time::timeout(Duration::from_secs(5), async {
        writer
            .write_all(payload.as_bytes())
            .await
            .context("failed to write response")?;
        writer.write_all(b"\n").await.context("failed to write newline")?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow!("control response write timed out"))??;
    Ok(())
}