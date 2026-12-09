//! Integration with the Windows service control manager.

use std::ffi::OsString;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::core::{Core, default_data_dir};

const SERVICE_NAME: &str = "OxideGuard";
const DISPLAY_NAME: &str = "OxideGuard AV";
const DESCRIPTION: &str = "Protege el equipo frente a software malicioso.";

/// Delay before Windows restarts the service after a failure (RNF-10).
const RESTART_DELAY: Duration = Duration::from_secs(1);
/// After this long without failures, Windows forgets the earlier ones.
const FAILURE_RESET: Duration = Duration::from_secs(24 * 60 * 60);
/// Service-specific exit code reported when start-up fails. The reason is in
/// the service log.
const EXIT_START_FAILED: u32 = 1;
const ERROR_ACCESS_DENIED: i32 = 5;

define_windows_service!(ffi_service_main, service_main);

/// Hands the process over to the service control manager. Returns when the
/// service has stopped, or immediately with an error if the process was not
/// started by the system as a service.
pub fn run() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(describe)
}

fn service_main(_arguments: Vec<OsString>) {
    // There is nowhere to report this error: the service has no console and
    // the failure is in talking to the system itself. Start-up failures of
    // the service proper are written to its log by `Core::start`.
    let _ = run_service();
}

fn run_service() -> windows_service::Result<()> {
    let (stop_sender, stop_receiver) = mpsc::channel();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_sender.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;

    status.set_service_status(pending(ServiceState::StartPending))?;
    let Ok(core) = Core::start(&default_data_dir(), og_proto::PIPE_NAME, false, false) else {
        status.set_service_status(stopped(ServiceExitCode::ServiceSpecific(EXIT_START_FAILED)))?;
        return Ok(());
    };
    status.set_service_status(ServiceStatus {
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ..stopped(ServiceExitCode::Win32(0))
    })?;

    // Blocks until Windows asks the service to stop or the machine shuts down.
    let _ = stop_receiver.recv();

    status.set_service_status(pending(ServiceState::StopPending))?;
    core.stop();
    status.set_service_status(stopped(ServiceExitCode::Win32(0)))
}

fn stopped(exit_code: ServiceExitCode) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn pending(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        current_state: state,
        checkpoint: 1,
        wait_hint: Duration::from_secs(3),
        ..stopped(ServiceExitCode::Win32(0))
    }
}

/// Registers the service to start with Windows and starts it now.
pub fn install() -> Result<(), String> {
    let executable_path = std::env::current_exe()
        .map_err(|error| format!("no se pudo localizar el ejecutable: {error}"))?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(describe)?;

    let service = manager
        .create_service(
            &ServiceInfo {
                name: OsString::from(SERVICE_NAME),
                display_name: OsString::from(DISPLAY_NAME),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path,
                launch_arguments: Vec::new(),
                dependencies: Vec::new(),
                // No account means LocalSystem.
                account_name: None,
                account_password: None,
            },
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
        )
        .map_err(describe)?;

    service.set_description(DESCRIPTION).map_err(describe)?;

    // Restart after a crash, and also when the service stops reporting an
    // error (for example, a failed start).
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: RESTART_DELAY,
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(FAILURE_RESET),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })
        .map_err(describe)?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(describe)?;

    service.start::<&str>(&[]).map_err(describe)?;
    println!("Servicio {SERVICE_NAME} instalado e iniciado.");
    Ok(())
}

/// Stops the service if it is running and removes it.
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(describe)?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(describe)?;

    if service.query_status().map_err(describe)?.current_state != ServiceState::Stopped {
        service.stop().map_err(describe)?;

        let deadline = Instant::now() + Duration::from_secs(10);
        while service.query_status().map_err(describe)?.current_state != ServiceState::Stopped {
            if Instant::now() > deadline {
                return Err("el servicio no se detuvo en 10 segundos".to_owned());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    service.delete().map_err(describe)?;
    println!("Servicio {SERVICE_NAME} eliminado.");
    Ok(())
}

/// Turns a service control manager error into a message for the user.
fn describe(error: windows_service::Error) -> String {
    if let windows_service::Error::Winapi(io_error) = &error {
        if io_error.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
            return "acceso denegado: ejecuta este comando como administrador".to_owned();
        }
        return io_error.to_string();
    }
    error.to_string()
}
