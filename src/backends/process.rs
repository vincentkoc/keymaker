//! Bounded I/O and lifecycle for credential-provider commands.
use crate::error::KeymakerError;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DEFAULT_OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
pub const DOCUMENT_OUTPUT_LIMIT: usize = 128 * 1024 * 1024;

struct OwnedChild(Option<Child>);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Until wait reaps this child, its PID still identifies our process group.
            #[cfg(unix)]
            unsafe {
                let _ = libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

enum Event {
    Input(io::Result<()>),
    Output(io::Result<Zeroizing<Vec<u8>>>),
    Diagnostic(Option<KeymakerError>),
}

type DiagnosticClassifier = fn(&[u8]) -> Option<KeymakerError>;

pub fn capture(
    command: &mut Command,
    timeout: Duration,
    out_limit: usize,
    input: Option<&[u8]>,
    provider: &str,
    uncertain_after_launch: bool,
) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
    capture_classified(
        command,
        timeout,
        out_limit,
        input,
        provider,
        uncertain_after_launch,
        None,
    )
}

pub fn capture_classified(
    command: &mut Command,
    timeout: Duration,
    out_limit: usize,
    input: Option<&[u8]>,
    provider: &str,
    uncertain_after_launch: bool,
    classify: Option<DiagnosticClassifier>,
) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        KeymakerError::Backend(format!("{provider} command deadline is out of range"))
    })?;
    let post_launch_error = |reason: &str| {
        let message = format!("{provider} {reason} (provider output suppressed)");
        if uncertain_after_launch {
            KeymakerError::Uncertain(message)
        } else {
            KeymakerError::Backend(message)
        }
    };
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(if classify.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let child = command
        .spawn()
        .map_err(|e| KeymakerError::Backend(format!("failed to launch {provider}: {e}")))?;
    let mut child = OwnedChild(Some(child));
    let spawned = child.0.as_mut().expect("owned provider process");

    let (send, receive) = mpsc::channel();
    let mut input_done = input.is_none();
    if let Some(input) = input {
        let mut stdin = spawned.stdin.take().expect("piped provider stdin");
        let input = Zeroizing::new(input.to_vec());
        let send = send.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let result = stdin.write_all(&input);
                drop(stdin);
                let _ = send.send(Event::Input(result));
            })
            .map_err(|_| post_launch_error("could not start input worker"))?;
    }
    let mut diagnostics_done = classify.is_none();
    if let Some(classify) = classify {
        let stderr = spawned.stderr.take().expect("piped provider stderr");
        let send = send.clone();
        std::thread::Builder::new()
            .spawn(move || {
                const MAX_DIAGNOSTIC: usize = 8 * 1024;
                let mut bytes = Zeroizing::new(Vec::new());
                let diagnostic = match stderr
                    .take((MAX_DIAGNOSTIC + 1) as u64)
                    .read_to_end(&mut bytes)
                {
                    Ok(n) if n <= MAX_DIAGNOSTIC => classify(&bytes),
                    _ => None,
                };
                let _ = send.send(Event::Diagnostic(diagnostic));
            })
            .map_err(|_| post_launch_error("could not start diagnostic worker"))?;
    }
    let stdout = spawned.stdout.take().expect("piped provider stdout");
    std::thread::Builder::new()
        .spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            let result = stdout.take(out_limit as u64 + 1).read_to_end(&mut bytes);
            let _ = send.send(Event::Output(result.map(|_| bytes)));
        })
        .map_err(|_| post_launch_error("could not start output worker"))?;

    let mut output = None;
    let mut diagnostic = None;
    while !input_done || !diagnostics_done || output.is_none() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receive.recv_timeout(remaining) {
            Ok(Event::Input(Ok(()))) => input_done = true,
            Ok(Event::Diagnostic(result)) => {
                diagnostic = result;
                diagnostics_done = true;
            }
            Ok(Event::Input(Err(_))) => return Err(post_launch_error("input transfer failed")),
            Ok(Event::Output(Ok(bytes))) if bytes.len() <= out_limit => output = Some(bytes),
            Ok(Event::Output(Ok(_))) => return Err(post_launch_error("exceeded its output limit")),
            Ok(Event::Output(Err(_))) => return Err(post_launch_error("output transfer failed")),
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(post_launch_error("timed out")),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(post_launch_error("lost an I/O worker"))
            }
        }
    }
    loop {
        if let Some(status) = spawned
            .try_wait()
            .map_err(|_| post_launch_error("could not be reaped"))?
        {
            child.0.take();
            return if status.success() {
                Ok(output.expect("completed provider output"))
            } else {
                Err(diagnostic.unwrap_or_else(|| post_launch_error("exited non-zero")))
            };
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(post_launch_error("timed out"));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn pumps_input_and_output_without_waiting_for_process_exit() {
        let mut cmd = Command::new("cat");
        let input = vec![b'x'; 512 * 1024];
        let output = capture(
            &mut cmd,
            Duration::from_secs(5),
            input.len(),
            Some(&input),
            "fixture",
            false,
        )
        .unwrap();
        assert_eq!(*output, input);
    }

    #[test]
    fn bounds_command_duration_and_stdout() {
        let mut slow = Command::new("sleep");
        slow.arg("5");
        let err = capture(
            &mut slow,
            Duration::from_millis(40),
            100,
            None,
            "fixture",
            false,
        )
        .unwrap_err();
        assert!(matches!(err, KeymakerError::Backend(message) if message.contains("timed out")));

        let mut large = Command::new("printf");
        large.arg("1234");
        let err =
            capture(&mut large, Duration::from_secs(5), 2, None, "fixture", true).unwrap_err();
        assert!(
            matches!(err, KeymakerError::Uncertain(message) if message.contains("output limit"))
        );
    }
}
