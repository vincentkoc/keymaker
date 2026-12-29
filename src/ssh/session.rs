//! Ownership and terminal handling for a managed SSH transport.

use crate::error::KeymakerError;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGTSTP};
use signal_hook::iterator::Signals;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub(super) fn watch() -> io::Result<Signals> {
    Signals::new([SIGHUP, SIGINT, SIGTERM, SIGTSTP])
}

pub(super) fn run(
    command: &mut Command,
    env: BTreeMap<String, String>,
    signals: &mut Signals,
) -> Result<i32, KeymakerError> {
    if let Some(signal) = signals.pending().next() {
        return Ok(128 + signal);
    }
    let child = command.env_clear().envs(env).process_group(0).spawn()?;
    let mut group = TransportGroup::new(child);
    let mut terminal = Terminal::capture(group.pid)?;
    if terminal.is_some() {
        group.consume_stop()?;
        group.signal(libc::SIGCONT);
    }
    let mut stopping = None;
    loop {
        for signal in signals.pending() {
            if signal == SIGTSTP && stopping.is_none() {
                group.signal(signal);
            } else if signal != SIGTSTP && stopping.is_none() {
                group.signal(signal);
                group.signal(libc::SIGCONT);
                stopping = Some((signal, Instant::now() + Duration::from_secs(1)));
            }
        }
        if let Some((signal, deadline)) = stopping {
            if Instant::now() >= deadline {
                return Ok(128 + signal);
            }
        }
        match group.state()? {
            Some(libc::CLD_STOPPED | libc::CLD_TRAPPED) => {
                group.consume_stop()?;
                if stopping.is_some() {
                    group.signal(libc::SIGCONT);
                } else if let Some(terminal) = &mut terminal {
                    terminal.suspend()?;
                } else {
                    return Err(KeymakerError::Refusal(
                        "managed SSH transport stopped without a foreground terminal".into(),
                    ));
                }
            }
            Some(libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED) => {
                let code = group.finish()?;
                return Ok(stopping.map_or(code, |(signal, _)| 128 + signal));
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct TransportGroup {
    pid: libc::pid_t,
    child: Option<Child>,
}

impl TransportGroup {
    fn new(child: Child) -> Self {
        Self {
            pid: child.id() as libc::pid_t,
            child: Some(child),
        }
    }

    fn signal(&self, signal: libc::c_int) {
        if self.child.is_some() {
            // The original group leader remains our unreaped child.
            unsafe { libc::kill(-self.pid, signal) };
        }
    }

    fn wait_event(&mut self, flags: libc::c_int) -> io::Result<Option<libc::c_int>> {
        loop {
            let mut event = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let result =
                unsafe { libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut event, flags) };
            if result == 0 {
                return Ok((unsafe { event.si_pid() } == self.pid).then_some(event.si_code));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                // A caller that reaped the leader invalidated our process-group handle.
                self.child = None;
            }
            return Err(error);
        }
    }

    fn state(&mut self) -> io::Result<Option<libc::c_int>> {
        self.wait_event(libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT)
    }

    fn consume_stop(&mut self) -> io::Result<()> {
        self.wait_event(libc::WSTOPPED | libc::WNOHANG)?;
        Ok(())
    }

    fn finish(&mut self) -> io::Result<i32> {
        self.signal(libc::SIGKILL);
        let status = self.child.take().expect("owned SSH leader").wait()?;
        Ok(status
            .code()
            .unwrap_or_else(|| status.signal().map_or(1, |signal| 128 + signal)))
    }
}

impl Drop for TransportGroup {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.finish();
        }
    }
}

struct Terminal {
    owner: libc::pid_t,
    child: libc::pid_t,
    original: libc::termios,
}

impl Terminal {
    const FD: libc::c_int = libc::STDIN_FILENO;

    fn capture(child: libc::pid_t) -> io::Result<Option<Self>> {
        let owner = unsafe { libc::getpgrp() };
        if unsafe { libc::tcgetpgrp(Self::FD) } != owner {
            return Ok(None);
        }
        let terminal = Self {
            owner,
            child,
            original: Self::modes()?,
        };
        terminal.set_foreground(child, None)?;
        Ok(Some(terminal))
    }

    fn modes() -> io::Result<libc::termios> {
        let mut modes = unsafe { std::mem::zeroed::<libc::termios>() };
        check(unsafe { libc::tcgetattr(Self::FD, &mut modes) })?;
        Ok(modes)
    }

    fn set_foreground(&self, group: libc::pid_t, modes: Option<&libc::termios>) -> io::Result<()> {
        // Change the foreground group without stopping our own background thread.
        let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        let mut previous = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, libc::SIGTTOU);
        }
        let mask = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) };
        if mask != 0 {
            return Err(io::Error::from_raw_os_error(mask));
        }
        let result = check(unsafe { libc::tcsetpgrp(Self::FD, group) }).and_then(|()| {
            modes.map_or(Ok(()), |modes| {
                check(unsafe { libc::tcsetattr(Self::FD, libc::TCSANOW, modes) })
            })
        });
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) };
        result
    }

    fn suspend(&self) -> io::Result<()> {
        let child_modes = Self::modes()?;
        self.set_foreground(self.owner, Some(&self.original))?;
        check(unsafe { libc::raise(libc::SIGSTOP) })?;
        if unsafe { libc::tcgetpgrp(Self::FD) } != self.owner {
            return Err(io::Error::other("resume managed SSH in the foreground"));
        }
        self.set_foreground(self.child, Some(&child_modes))?;
        check(unsafe { libc::kill(-self.child, libc::SIGCONT) })
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if unsafe { libc::tcgetpgrp(Self::FD) } == self.child {
            let _ = self.set_foreground(self.owner, Some(&self.original));
            if io::stdout().is_terminal()
                && std::env::var("TERM").is_ok_and(|term| !term.is_empty() && term != "dumb")
            {
                let _ = io::stdout()
                    .write_all(b"\x1b[?9;1000;1001;1002;1003;1004;1005;1006;1015;1016;2004l");
                let _ = io::stdout().flush();
            }
        }
    }
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
