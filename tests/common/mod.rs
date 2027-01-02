// This file is part of the shadow-rs package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

//! Shared test helpers for shadow-rs integration tests.
//!
//! Import with `#[path = "../common/mod.rs"] mod common;` in test files.

/// The variable that turns a root-only skip into a failure.
pub const REQUIRE_ROOT: &str = "SHADOW_TEST_REQUIRE_ROOT";

/// Skip the test when not running as root (euid != 0).
///
/// Returns `true` if the test should be skipped.
///
/// Roughly three quarters of this suite needs root, and a skipped test is
/// reported `ok`, so a run that exercised almost nothing looked exactly like a
/// run that exercised everything. Setting `SHADOW_TEST_REQUIRE_ROOT=1` makes
/// the skip a failure instead; the Docker images set it, so the root suite
/// cannot quietly stop running there.
#[must_use]
pub fn skip_unless_root() -> bool {
    if rustix::process::geteuid().is_root() {
        return false;
    }
    assert!(
        !require_root(),
        "{REQUIRE_ROOT} is set, but this test needs root and the suite is not \
         running as root"
    );
    true
}

/// Whether the run demands that root-only tests actually run.
///
/// An empty value counts as unset, so `-e SHADOW_TEST_REQUIRE_ROOT=` turns the
/// requirement off rather than leaving it mysteriously on.
#[must_use]
pub fn require_root() -> bool {
    std::env::var_os(REQUIRE_ROOT).is_some_and(|v| !v.is_empty())
}

/// A `Command` that runs the multicall binary as `argv[0] = <tool>`.
///
/// Tests that call `uumain` in-process assert on an exit code and nothing
/// else: no test in this suite has ever checked a byte of output, so
/// "bit-for-bit identical to upstream" was unverified. Running the real binary also
/// keeps `harden_process`, `setuid`, Landlock and umask changes from leaking
/// from one test into the next through a shared process.
#[must_use]
pub fn tool(name: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_shadow-rs"));
    cmd.arg(name);
    // A test must not inherit the developer's locale or PATH and then assert
    // on output shaped by them.
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    if require_root() {
        cmd.env(REQUIRE_ROOT, "1");
    }
    cmd
}

/// What a spawned tool did.
#[derive(Debug)]
pub struct Output {
    /// Exit status, or 1 if the process was killed by a signal.
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Assert the exit code, showing both streams when it does not match.
    pub fn assert_code(&self, expected: i32) -> &Self {
        assert_eq!(
            self.code, expected,
            "expected exit {expected}, got {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.code, self.stdout, self.stderr
        );
        self
    }

    /// Assert that stdout contains `needle`.
    pub fn assert_stdout_contains(&self, needle: &str) -> &Self {
        assert!(
            self.stdout.contains(needle),
            "stdout does not contain {needle:?}\n--- stdout ---\n{}",
            self.stdout
        );
        self
    }

    /// Assert that stderr contains `needle`.
    pub fn assert_stderr_contains(&self, needle: &str) -> &Self {
        assert!(
            self.stderr.contains(needle),
            "stderr does not contain {needle:?}\n--- stderr ---\n{}",
            self.stderr
        );
        self
    }

    /// Assert that stdout is exactly `expected`.
    pub fn assert_stdout_is(&self, expected: &str) -> &Self {
        assert_eq!(self.stdout, expected, "stderr was:\n{}", self.stderr);
        self
    }
}

/// Run a tool and capture what it produced.
///
/// # Panics
///
/// Panics if the binary cannot be spawned, which means the test setup is
/// broken rather than the tool.
#[must_use]
pub fn run(name: &str, args: &[&str]) -> Output {
    run_cmd(tool(name).args(args))
}

/// Run an already-configured command and capture what it produced.
///
/// # Panics
///
/// Panics if the binary cannot be spawned.
pub fn run_cmd(cmd: &mut std::process::Command) -> Output {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("cannot run the shadow-rs binary: {e}"));
    Output {
        // A signal leaves no exit code; report it as a generic failure rather
        // than unwrapping None.
        code: out.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Listens on `/dev/log` for the life of a test, and removes it afterwards.
///
/// Sending to a full datagram socket blocks, and every test in this process
/// that logs sends to this one while it exists, the test's own tool included.
/// So a thread keeps it drained the whole time.
///
/// There is one `/dev/log`, so tests that listen take turns: a second one
/// waits for the first to drop its listener, where it would otherwise find the
/// socket taken and skip.
pub struct SyslogListener {
    lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
    // Fields drop after `drop` has run, so the next test waits for the socket to go.
    _turn: std::sync::MutexGuard<'static, ()>,
}

impl SyslogListener {
    const PATH: &'static str = "/dev/log";

    /// `None` where a real syslog daemon already owns the socket: taking it
    /// over would lose that daemon's log, and its messages cannot be read here.
    #[must_use]
    pub fn bind() -> Option<Self> {
        use std::sync::atomic::Ordering;

        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        // A test that panicked while listening still removed the socket.
        let turn = TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if std::fs::symlink_metadata(Self::PATH).is_ok() {
            return None;
        }
        let socket = std::os::unix::net::UnixDatagram::bind(Self::PATH).expect("bind /dev/log");
        socket
            .set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .expect("set timeout");
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let lines = std::sync::Arc::clone(&lines);
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(n) = socket.recv(&mut buf) {
                        lines
                            .lock()
                            .expect("lines lock")
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    }
                }
            })
        };
        Some(Self {
            lines,
            stop,
            reader: Some(reader),
            _turn: turn,
        })
    }

    /// The first line about `login`. Tests run in parallel in this process and
    /// log too, so lines about other accounts are expected here.
    ///
    /// # Panics
    ///
    /// Panics if no such line arrives within ten seconds.
    #[must_use]
    pub fn line_about(&self, login: &str) -> String {
        let needle = format!("acct=\"{login}\"");
        for _ in 0..1000 {
            let lines = self.lines.lock().expect("lines lock");
            if let Some(line) = lines.iter().find(|line| line.contains(&needle)) {
                return line.clone();
            }
            drop(lines);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("no syslog line about {login}");
    }
}

impl Drop for SyslogListener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = std::fs::remove_file(Self::PATH);
    }
}
