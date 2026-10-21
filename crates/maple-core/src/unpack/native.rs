//! Drive the bundled `maple-unpack-native` dumper as a subprocess. The native dumper runs the whole
//! packed-to-min flow itself (dump, clean, verify) and prints an [`UnpackReport`] as one JSON line on
//! stdout, with `[native-unpack] <stage>` progress on stderr. Centralizing the locate/spawn/parse
//! here keeps the CLI and GUI on one path and one report shape; maple-core stays Frida-free because
//! the dumper is a sibling binary, not a linked dependency, the same way [`super::dump`] shells out
//! to unlicense.

use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{CleanOptions, Progress, Stage, UnpackReport};

const NATIVE_NAMES: [&str; 2] = ["maple-unpack-native.exe", "maple-unpack-native"];

fn component_dir_in(base: Option<PathBuf>) -> Option<PathBuf> {
    base.map(|b| b.join("MapleDumper").join("bin"))
}

/// The stable per-user directory where the optional native dumper component is installed, kept
/// separate from the app install directory so it survives app updates and needs no admin rights.
/// Windows uses `%LOCALAPPDATA%\MapleDumper\bin`; other platforms (the dumper is Windows-only, but
/// the resolver stays portable) fall back to an XDG or home data directory. This is also where a
/// component installer or the desktop app's "locate" action places the binary.
pub fn component_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
        });
    component_dir_in(base)
}

fn locate_in_roots(explicit: Option<&Path>, roots: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = explicit
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }
    roots
        .iter()
        .flat_map(|dir| NATIVE_NAMES.iter().map(move |n| dir.join(n)))
        .find(|cand| cand.is_file())
}

/// Resolve the native dumper, most specific first: an explicit path, then beside `near` (the running
/// program), then the per-user [`component_dir`], then `PATH`. The component dir lets a user install
/// the dumper once, independent of the lean app, and have both the CLI and GUI find it.
pub fn locate_native_dumper(explicit: Option<&Path>, near: Option<&Path>) -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(dir) = near {
        roots.push(dir.to_path_buf());
    }
    if let Some(dir) = component_dir() {
        roots.push(dir);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        roots.extend(std::env::split_paths(&paths));
    }
    locate_in_roots(explicit, &roots)
}

/// How long the dumper may stay silent before it is treated as wedged. Its own waits (agent connect,
/// each RPC, the entry-point trace) are bounded well under this, so silence past it means a hang the
/// dumper cannot report, such as a stuck process spawn. Overridable via `MAPLE_UNPACK_TIMEOUT_SECS`.
fn silence_limit() -> Duration {
    let secs = std::env::var("MAPLE_UNPACK_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(DEFAULT_SILENCE_SECS);
    Duration::from_secs(secs)
}

const DEFAULT_SILENCE_SECS: u64 = 300;
const HEARTBEAT: Duration = Duration::from_secs(15);

fn spawned_pid(line: &str) -> Option<u32> {
    line.trim()
        .strip_prefix("spawned pid ")?
        .trim()
        .parse()
        .ok()
}

#[cfg(windows)]
fn terminate_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: the handle comes from OpenProcess, is checked for null, and is closed exactly once.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !handle.is_null() {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
fn terminate_pid(_pid: u32) {}

/// Stop the dumper and the client it spawned. Killing the dumper alone can leave the instrumented
/// client running, frozen at a breakpoint with nobody to resume it.
fn stop_run(child: &mut Child, client: Option<u32>) {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(pid) = client {
        terminate_pid(pid);
    }
}

/// Stream the dumper's stderr through `on` until it ends, reporting how long it has been quiet so a
/// long wait never looks frozen. Stops the dumper and its client when `cancel` is raised or it stays
/// silent for `limit`.
fn supervise(
    child: &mut Child,
    cancel: Option<&AtomicBool>,
    limit: Duration,
    on: &mut dyn FnMut(Progress),
) -> io::Result<()> {
    // The dumper writes its one stdout line only after the stderr stream ends, so draining stderr
    // first cannot deadlock on a full stdout pipe.
    let (tx, rx) = mpsc::channel::<String>();
    let reader = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        })
    });

    let started = Instant::now();
    let mut last_output = Instant::now();
    let mut last_beat = Instant::now();
    let mut client = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => {
                last_output = Instant::now();
                last_beat = last_output;
                client = client.or_else(|| spawned_pid(&line));
                match line.strip_prefix("[native-unpack] ") {
                    Some(rest) => match rest.split_whitespace().next() {
                        Some("clean") => on(Progress::Stage(Stage::Clean)),
                        Some("verify") => on(Progress::Stage(Stage::Verify)),
                        _ => on(Progress::Line(rest)),
                    },
                    None => on(Progress::Line(line.trim())),
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    stop_run(child, client);
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "unpack cancelled; the dumper and the client it started were stopped",
                    ));
                }
                let quiet = last_output.elapsed();
                if quiet >= limit {
                    stop_run(child, client);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "the native dumper produced no output for {}s and was stopped along with the client it started; no binary was written",
                            limit.as_secs()
                        ),
                    ));
                }
                if last_beat.elapsed() >= HEARTBEAT {
                    last_beat = Instant::now();
                    on(Progress::Line(&format!(
                        "still working: {}s elapsed, {}s since the dumper's last line (it is stopped after {}s of silence)",
                        started.elapsed().as_secs(),
                        quiet.as_secs(),
                        limit.as_secs()
                    )));
                }
            }
        }
    }
    if let Some(r) = reader {
        let _ = r.join();
    }
    Ok(())
}

/// Run the native dumper for the full packed-to-min flow and return its report. Locates the binary
/// (explicit, then beside this executable, then the per-user [`component_dir`], then `PATH`), streams
/// the `[native-unpack]` stages and lines through `on`, and parses the JSON report from stdout. Fails
/// loudly when the dumper is missing, fails to launch, exits non-zero, prints no report, goes silent
/// past [`silence_limit`], or is cancelled; in every failure case it writes no binary, matching the
/// static path. An input that is already a dump is cleaned directly instead, since the dumper can
/// only time out on it.
pub fn run_native_dumper(
    packed: &Path,
    out: &Path,
    native_bin: Option<&Path>,
    cancel: Option<&AtomicBool>,
    on: &mut dyn FnMut(Progress),
) -> io::Result<UnpackReport> {
    if let Some(done) = super::clean_if_already_unpacked(packed, out, &CleanOptions::default(), on)
    {
        return done;
    }
    on(Progress::Stage(Stage::Locate));
    let near = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    let bin = locate_native_dumper(native_bin, near.as_deref()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "maple-unpack-native not found; build it, place it beside this program, or pass its path",
        )
    })?;
    on(Progress::Line(&format!("native dumper: {}", bin.display())));

    let mut child = Command::new(&bin)
        .arg(packed)
        .arg(out)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            io::Error::new(e.kind(), format!("could not launch the native dumper: {e}"))
        })?;

    on(Progress::Stage(Stage::Dump));
    supervise(&mut child, cancel, silence_limit(), on)?;

    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_string(&mut stdout)?;
    }
    let status = child.wait()?;
    if !status.success() {
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into());
        return Err(io::Error::other(format!(
            "the native dumper failed (exit {code}); no verified binary was written"
        )));
    }

    let report_line = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| io::Error::other("the native dumper produced no report"))?;
    let report: UnpackReport = serde_json::from_str(report_line)
        .map_err(|e| io::Error::other(format!("could not read the native dumper report: {e}")))?;
    on(Progress::Stage(Stage::Done));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_prefers_explicit_then_near() {
        let dir = std::env::temp_dir().join(format!("mapledumper_nat_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let near = dir.join("maple-unpack-native.exe");
        std::fs::write(&near, b"stub").unwrap();
        let explicit = dir.join("custom-native.exe");
        std::fs::write(&explicit, b"stub").unwrap();

        assert_eq!(
            locate_native_dumper(Some(&explicit), Some(&dir)),
            Some(explicit.clone())
        );
        // a non-existent explicit path falls back to the near directory
        let missing = dir.join("nope.exe");
        assert_eq!(
            locate_native_dumper(Some(&missing), Some(&dir)),
            Some(near.clone())
        );
        assert_eq!(locate_native_dumper(None, Some(&dir)), Some(near));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn component_dir_appends_the_per_user_subpath() {
        let base = PathBuf::from("C:/Users/x/AppData/Local");
        assert_eq!(
            component_dir_in(Some(base.clone())),
            Some(base.join("MapleDumper").join("bin"))
        );
        assert_eq!(component_dir_in(None), None);
    }

    #[test]
    fn locate_searches_roots_in_order_after_explicit() {
        let dir = std::env::temp_dir().join(format!("mapledumper_roots_{}", std::process::id()));
        let near = dir.join("near");
        let component = dir.join("component");
        std::fs::create_dir_all(&near).unwrap();
        std::fs::create_dir_all(&component).unwrap();
        // Only the component root holds the binary; with near empty, the search falls through to it.
        let in_component = component.join("maple-unpack-native.exe");
        std::fs::write(&in_component, b"stub").unwrap();
        assert_eq!(
            locate_in_roots(None, &[near.clone(), component.clone()]),
            Some(in_component.clone())
        );
        // A present near root wins over a later root.
        let in_near = near.join("maple-unpack-native.exe");
        std::fs::write(&in_near, b"stub").unwrap();
        assert_eq!(
            locate_in_roots(None, &[near.clone(), component.clone()]),
            Some(in_near)
        );
        // An existing explicit path short-circuits every root.
        let explicit = dir.join("pick.exe");
        std::fs::write(&explicit, b"stub").unwrap();
        assert_eq!(
            locate_in_roots(Some(&explicit), &[near, component]),
            Some(explicit)
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(windows)]
    fn silent_child() -> Child {
        Command::new("cmd")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_silent_dumper_is_stopped_instead_of_hanging_the_caller() {
        let mut child = silent_child();
        let started = std::time::Instant::now();
        let err = supervise(&mut child, None, Duration::from_secs(1), &mut |_| {}).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            child.try_wait().unwrap().is_some(),
            "the dumper must be killed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn cancelling_stops_the_dumper_promptly() {
        let mut child = silent_child();
        let cancel = AtomicBool::new(true);
        let err = supervise(
            &mut child,
            Some(&cancel),
            Duration::from_secs(300),
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn the_spawned_client_pid_is_read_from_the_dumper_log() {
        assert_eq!(spawned_pid("    spawned pid 9712"), Some(9712));
        assert_eq!(spawned_pid("agent connected"), None);
    }
}
