//! Windows service host: `veil service install|uninstall|run`.
//!
//! `install` registers an auto-start `LocalSystem` service whose command line
//! is `veil.exe --log-file <file> service run --role <role> --config <file>`.
//! The SCM starts that command; `run` hands the main thread to the service
//! dispatcher, which calls [`service_main`], which runs exactly the same
//! engine as the console commands with a token cancelled on Stop/Shutdown.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::run::{self, Role};

const STOP_WAIT: Duration = Duration::from_secs(20);

/// `veil service ...` actions.
#[derive(Debug, clap::Subcommand)]
pub enum Action {
    /// Register and start an auto-start service (run as Administrator).
    Install {
        /// Engine to run.
        #[arg(long, value_enum)]
        role: Role,
        /// Config file (validated now; stored as an absolute path).
        #[arg(long, short)]
        config: PathBuf,
        /// Service name (default: `veil-<role>`).
        #[arg(long)]
        name: Option<String>,
        /// Log file (default: `%ProgramData%\veil\veil-<role>.log`).
        #[arg(long)]
        service_log: Option<PathBuf>,
    },
    /// Stop and remove the service.
    Uninstall {
        /// Engine the service runs (selects the default name).
        #[arg(long, value_enum)]
        role: Role,
        /// Service name (default: `veil-<role>`).
        #[arg(long)]
        name: Option<String>,
    },
    /// Entry point used by the Service Control Manager. Not for interactive use.
    #[command(hide = true)]
    Run {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        name: String,
    },
}

fn default_name(role: Role) -> String {
    format!("veil-{}", role.as_str())
}

pub fn dispatch(action: Action) -> Result<()> {
    match action {
        Action::Install {
            role,
            config,
            name,
            service_log,
        } => install(
            role,
            &config,
            &name.unwrap_or_else(|| default_name(role)),
            service_log,
        ),
        Action::Uninstall { role, name } => uninstall(&name.unwrap_or_else(|| default_name(role))),
        Action::Run { role, config, name } => run_dispatcher(role, config, name),
    }
}

fn default_log(role: Role) -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
    base.join("veil")
        .join(format!("veil-{}.log", role.as_str()))
}

fn install(role: Role, config: &Path, name: &str, log: Option<PathBuf>) -> Result<()> {
    let config = std::path::absolute(config).context("resolving config path")?;
    run::check_config(role, &config).context("refusing to install with an invalid config")?;
    let log = log.unwrap_or_else(|| default_log(role));
    let exe = std::env::current_exe().context("locating veil.exe")?;
    let args: Vec<OsString> = vec![
        "--log-file".into(),
        log.clone().into(),
        "service".into(),
        "run".into(),
        "--role".into(),
        role.as_str().into(),
        "--config".into(),
        config.into(),
        "--name".into(),
        name.into(),
    ];
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("opening the Service Control Manager (run as Administrator)")?;
    let info = ServiceInfo {
        name: name.into(),
        display_name: format!("veil {}", role.as_str()).into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: args,
        dependencies: vec![],
        account_name: None, // LocalSystem: required to create Wintun adapters
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = manager
        .create_service(&info, access)
        .context("creating service")?;
    service.set_description("veil QUIC tunnel")?;
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(10),
    };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    service.start::<&str>(&[]).context("starting service")?;
    tracing::info!(%name, log = %log.display(), "service installed and started");
    Ok(())
}

fn uninstall(name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("opening the Service Control Manager (run as Administrator)")?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let service = manager
        .open_service(name, access)
        .with_context(|| format!("opening service {name}"))?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop().context("stopping service")?;
        let deadline = Instant::now() + STOP_WAIT;
        while service.query_status()?.current_state != ServiceState::Stopped {
            if Instant::now() > deadline {
                bail!(
                    "service {name} did not stop within {}s",
                    STOP_WAIT.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    service.delete().context("deleting service")?;
    tracing::info!(%name, "service stopped and removed");
    Ok(())
}

struct Launch {
    role: Role,
    config: PathBuf,
    name: String,
}

static LAUNCH: OnceLock<Launch> = OnceLock::new();

fn run_dispatcher(role: Role, config: PathBuf, name: String) -> Result<()> {
    let name_for_dispatch = name.clone();
    if LAUNCH.set(Launch { role, config, name }).is_err() {
        bail!("service dispatcher already started");
    }
    ffi::start(&name_for_dispatch)
        .context("not started by the Service Control Manager (use `veil service install`)")
}

mod ffi {
    #![allow(
        unsafe_code,
        reason = "define_windows_service! expands to the extern \"system\" SCM callback (FFI boundary)"
    )]
    windows_service::define_windows_service!(service_entry, service_main);

    /// Blocks the calling thread in the SCM dispatcher until the service stops.
    pub(super) fn start(name: &str) -> windows_service::Result<()> {
        windows_service::service_dispatcher::start(name, service_entry)
    }

    fn service_main(_args: Vec<std::ffi::OsString>) {
        super::service_main();
    }
}

fn status(
    state: ServiceState,
    accept: ServiceControlAccept,
    exit: ServiceExitCode,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: exit,
        checkpoint: 0,
        wait_hint: if state == ServiceState::StopPending {
            STOP_WAIT
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

fn service_main() {
    let Some(launch) = LAUNCH.get() else { return };
    let cancel = CancellationToken::new();
    let handler = {
        let cancel = cancel.clone();
        move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                cancel.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let handle = match service_control_handler::register(&launch.name, handler) {
        Ok(h) => h,
        Err(e) => return tracing::error!(error = %e, "registering service control handler"),
    };
    let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
    let ok = ServiceExitCode::Win32(0);
    if let Err(e) = handle.set_service_status(status(ServiceState::Running, accept, ok)) {
        tracing::error!(error = %e, "reporting Running");
    }
    tracing::info!(role = launch.role.as_str(), config = %launch.config.display(), "service running");
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(run::run_role(launch.role, &launch.config, cancel)));
    let exit = match &result {
        Ok(()) => ok,
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "service failed");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    let _ = handle.set_service_status(status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ok,
    ));
    tracing::info!("service stopped");
    let _ = handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit,
    ));
}
