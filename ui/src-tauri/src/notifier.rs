//! Windows notifications (HU-24, RF-13).
//!
//! The service runs as SYSTEM in session 0 and cannot show anything on the
//! desktop, so this same program runs with `--notifier` in each user session
//! (started at sign-in by the installer). It opens no window and loads no
//! WebView: it asks the service every few seconds what happened and shows
//! at most one notification per minute, grouping detections.

use std::time::{Duration, Instant};

use og_proto::{GetStatus, ListEvents, ScanProgress, request, response};

use crate::commands::{call_blocking, connect};

/// Same as the bundle identifier: the installer gives it to the Start menu
/// shortcut, and Windows only shows notifications for a known shortcut.
pub const APP_ID: &str = "com.oxideguard.av";
/// The argument that starts this mode.
pub const ARGUMENT: &str = "--notifier";

const POLL: Duration = Duration::from_secs(5);
const MIN_GAP: Duration = Duration::from_secs(60);
const STALE_REMINDER: Duration = Duration::from_secs(24 * 60 * 60);
/// Detections read per poll; more than this in 5 seconds are still counted
/// on the next polls.
const PAGE: u32 = 100;

/// Where a click on the notification takes the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Home,
    Quarantine,
}

impl Target {
    /// The `oxideguard:` link the installer registers; the window opens the
    /// matching view (see `launch_view`).
    pub fn link(self) -> &'static str {
        match self {
            Target::Home => "oxideguard:home",
            Target::Quarantine => "oxideguard:quarantine",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub title: String,
    pub body: String,
    pub target: Target,
}

/// A detection seen and not yet announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub threat: String,
    pub file_name: String,
}

/// Decides what to announce and when. Holds no connection, so it is tested
/// without a service.
#[derive(Debug, Default)]
pub struct Notifier {
    /// Newest detection event already seen; `None` until the first poll,
    /// which only takes note of what existed before.
    last_event: Option<i64>,
    /// The last scan seen and whether it was still going.
    last_scan: Option<(i64, bool)>,
    detections: Vec<Detection>,
    finished_scan: Option<Toast>,
    stale: bool,
    stale_shown: Option<Instant>,
    last_shown: Option<Instant>,
}

impl Notifier {
    /// Takes note of the newest detections (newest first, as the service
    /// lists them) and of the scan the status reports.
    pub fn observe(
        &mut self,
        detections: &[(i64, Detection)],
        scan: Option<&ScanProgress>,
        stale: bool,
    ) {
        let newest = detections.iter().map(|(id, _)| *id).max();
        if let Some(last) = self.last_event {
            self.detections.extend(
                detections
                    .iter()
                    .rev()
                    .filter(|(id, _)| *id > last)
                    .map(|(_, detection)| detection.clone()),
            );
        }
        self.last_event = newest.max(self.last_event).or(Some(0));

        if let Some(scan) = scan {
            let active = matches!(scan.status.as_str(), "running" | "paused");
            let was_active = match self.last_scan {
                Some((job, active)) if job == scan.job_id => active,
                // A scan that started and ended between two polls.
                Some(_) => true,
                None => false,
            };
            if was_active && !active && scan.status != "cancelled" {
                self.finished_scan = Some(scan_finished(scan));
            }
            self.last_scan = Some((scan.job_id, active));
        }
        self.stale = stale;
    }

    /// The notification to show now, if any. Detections go first; what is
    /// left waits for the next minute.
    pub fn next(&mut self, now: Instant) -> Option<Toast> {
        if self
            .last_shown
            .is_some_and(|shown| now.duration_since(shown) < MIN_GAP)
        {
            return None;
        }
        let toast = if !self.detections.is_empty() {
            let toast = detected(&self.detections);
            self.detections.clear();
            toast
        } else if let Some(toast) = self.finished_scan.take() {
            toast
        } else if self.stale
            && self
                .stale_shown
                .is_none_or(|shown| now.duration_since(shown) >= STALE_REMINDER)
        {
            self.stale_shown = Some(now);
            Toast {
                title: "Firmas antiguas".to_owned(),
                body: "Las firmas tienen más de 7 días.".to_owned(),
                target: Target::Home,
            }
        } else {
            return None;
        };
        self.last_shown = Some(now);
        Some(toast)
    }
}

fn detected(detections: &[Detection]) -> Toast {
    let last = &detections[detections.len() - 1];
    let body = format!("{} en {}", last.threat, last.file_name);
    match detections.len() {
        1 => Toast {
            title: "Amenaza detectada".to_owned(),
            body,
            target: Target::Quarantine,
        },
        count => Toast {
            title: format!("{count} amenazas detectadas"),
            body: format!("La última: {body}"),
            target: Target::Quarantine,
        },
    }
}

fn scan_finished(scan: &ScanProgress) -> Toast {
    let kind = match scan.kind.as_str() {
        "quick" => "rápido",
        "full" => "completo",
        _ => "personalizado",
    };
    let body = match (scan.status.as_str(), scan.threats_found) {
        ("failed", _) => "Se interrumpió antes de terminar.".to_owned(),
        (_, 0) => "No se encontraron amenazas.".to_owned(),
        (_, 1) => "1 amenaza encontrada.".to_owned(),
        (_, count) => format!("{count} amenazas encontradas."),
    };
    Toast {
        title: format!("Escaneo {kind} terminado"),
        body,
        target: if scan.threats_found > 0 {
            Target::Quarantine
        } else {
            Target::Home
        },
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The toast's XML. Names of files and threats come from outside, so they
/// are escaped.
pub fn toast_xml(toast: &Toast) -> String {
    format!(
        "<toast activationType=\"protocol\" launch=\"{}\"><visual><binding template=\"ToastGeneric\">\
         <text>{}</text><text>{}</text></binding></visual></toast>",
        toast.target.link(),
        escape(&toast.title),
        escape(&toast.body)
    )
}

/// One poll: what the service reports right now.
fn poll(notifier: &mut Notifier) -> Result<(), crate::commands::UiError> {
    let mut client = connect()?;
    let detections = match call_blocking(
        &mut client,
        request::Body::ListEvents(ListEvents {
            kind: Some("detection".to_owned()),
            limit: PAGE,
            ..ListEvents::default()
        }),
    )? {
        response::Body::Events(page) => page
            .events
            .into_iter()
            .map(|event| {
                let file_name = event
                    .file_path
                    .as_deref()
                    .map(|path| path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned())
                    .unwrap_or_default();
                (
                    event.id,
                    Detection {
                        threat: event.threat_name.unwrap_or_else(|| "Amenaza".to_owned()),
                        file_name,
                    },
                )
            })
            .collect(),
        _ => Vec::new(),
    };
    let (scan, stale) = match call_blocking(&mut client, request::Body::GetStatus(GetStatus {}))? {
        response::Body::Status(status) => (
            status.scan,
            status.signatures.is_some_and(|signatures| signatures.stale),
        ),
        _ => (None, false),
    };
    notifier.observe(&detections, scan.as_ref(), stale);
    Ok(())
}

#[cfg(windows)]
fn show(toast: &Toast) -> windows::core::Result<()> {
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::core::HSTRING;

    let xml = XmlDocument::new()?;
    xml.LoadXml(&HSTRING::from(toast_xml(toast)))?;
    let notification = ToastNotification::CreateToastNotification(&xml)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?.Show(&notification)
}

#[cfg(not(windows))]
fn show(_toast: &Toast) -> Result<(), String> {
    Ok(())
}

/// Runs until the session ends. While the service is unreachable it keeps
/// trying, without announcing anything.
pub fn run() -> ! {
    // One notifier per user: a second one (started by a reinstall while the
    // first runs) would repeat every notification.
    #[cfg(windows)]
    let _only_one = {
        use std::os::windows::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(std::env::temp_dir().join("oxideguard-notifier.lock"))
        {
            Ok(file) => file,
            Err(_) => std::process::exit(0),
        }
    };
    let mut notifier = Notifier::default();
    loop {
        if poll(&mut notifier).is_ok()
            && let Some(toast) = notifier.next(Instant::now())
        {
            // A notification that cannot be shown (notifications turned
            // off, no shortcut) is not worth stopping for.
            let _ = show(&toast);
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(id: i64, threat: &str) -> (i64, Detection) {
        (
            id,
            Detection {
                threat: threat.to_owned(),
                file_name: "setup.exe".to_owned(),
            },
        )
    }

    fn scan(job_id: i64, status: &str, threats: u64) -> ScanProgress {
        ScanProgress {
            job_id,
            kind: "full".to_owned(),
            status: status.to_owned(),
            threats_found: threats,
            ..ScanProgress::default()
        }
    }

    #[test]
    fn what_happened_before_the_notifier_started_is_not_announced() {
        let mut notifier = Notifier::default();
        let start = Instant::now();

        notifier.observe(&[detection(5, "Old")], Some(&scan(1, "done", 3)), false);

        assert_eq!(notifier.next(start), None);
    }

    #[test]
    fn detections_close_together_become_one_notification_a_minute() {
        let mut notifier = Notifier::default();
        let start = Instant::now();
        notifier.observe(&[], None, false);

        notifier.observe(&[detection(1, "Trojan.A")], None, false);
        let first = notifier.next(start).unwrap();
        notifier.observe(
            &[detection(3, "Trojan.C"), detection(2, "Trojan.B")],
            None,
            false,
        );
        let too_soon = notifier.next(start + Duration::from_secs(30));
        let grouped = notifier.next(start + Duration::from_secs(60)).unwrap();

        assert_eq!(first.title, "Amenaza detectada");
        assert_eq!(first.body, "Trojan.A en setup.exe");
        assert_eq!(first.target, Target::Quarantine);
        assert_eq!(too_soon, None);
        assert_eq!(grouped.title, "2 amenazas detectadas");
        assert_eq!(grouped.body, "La última: Trojan.C en setup.exe");
        assert_eq!(notifier.next(start + Duration::from_secs(200)), None);
    }

    #[test]
    fn the_end_of_a_scan_is_announced_once_but_not_a_cancellation() {
        let mut notifier = Notifier::default();
        let start = Instant::now();
        notifier.observe(&[], Some(&scan(1, "running", 0)), false);

        notifier.observe(&[], Some(&scan(1, "done", 2)), false);
        let done = notifier.next(start).unwrap();
        notifier.observe(&[], Some(&scan(1, "done", 2)), false);
        let again = notifier.next(start + Duration::from_secs(120));

        notifier.observe(&[], Some(&scan(2, "running", 0)), false);
        notifier.observe(&[], Some(&scan(2, "cancelled", 0)), false);
        let cancelled = notifier.next(start + Duration::from_secs(240));

        assert_eq!(done.title, "Escaneo completo terminado");
        assert_eq!(done.body, "2 amenazas encontradas.");
        assert_eq!(done.target, Target::Quarantine);
        assert_eq!(again, None);
        assert_eq!(cancelled, None);
    }

    #[test]
    fn a_scan_that_started_and_ended_between_polls_is_announced() {
        let mut notifier = Notifier::default();
        notifier.observe(&[], Some(&scan(1, "done", 0)), false);

        notifier.observe(&[], Some(&scan(2, "done", 0)), false);

        let toast = notifier.next(Instant::now()).unwrap();
        assert_eq!(toast.body, "No se encontraron amenazas.");
        assert_eq!(toast.target, Target::Home);
    }

    #[test]
    fn stale_signatures_are_recalled_once_a_day() {
        let mut notifier = Notifier::default();
        let start = Instant::now();
        notifier.observe(&[], None, true);

        let first = notifier.next(start).unwrap();
        let same_day = notifier.next(start + Duration::from_secs(3600));
        let next_day = notifier.next(start + STALE_REMINDER);

        assert_eq!(first.title, "Firmas antiguas");
        assert_eq!(same_day, None);
        assert!(next_day.is_some());
    }

    #[test]
    fn names_from_outside_cannot_change_the_toast() {
        let toast = Toast {
            title: "Amenaza detectada".to_owned(),
            body: "X en a<b>&\"c\".exe".to_owned(),
            target: Target::Quarantine,
        };

        let xml = toast_xml(&toast);

        assert!(xml.contains("X en a&lt;b&gt;&amp;&quot;c&quot;.exe"));
        assert!(xml.contains("launch=\"oxideguard:quarantine\""));
    }

    /// Windows accepts the XML and creates the notification, without
    /// showing it.
    #[cfg(windows)]
    #[test]
    fn windows_accepts_the_toast() {
        use windows::Data::Xml::Dom::XmlDocument;
        use windows::UI::Notifications::ToastNotification;

        let toast = detected(&[Detection {
            threat: "EICAR<&>".to_owned(),
            file_name: "eicar.com".to_owned(),
        }]);
        let xml = XmlDocument::new().unwrap();
        xml.LoadXml(&windows::core::HSTRING::from(toast_xml(&toast)))
            .unwrap();

        ToastNotification::CreateToastNotification(&xml).unwrap();
    }
}
