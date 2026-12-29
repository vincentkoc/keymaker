#!/usr/bin/env python3
"""Exercise suspend and resume on the managed SSH process with a controlling PTY."""

import errno
import os
import pty
import select
import signal
import sys
import time


def read_until(terminal, marker):
    deadline = time.monotonic() + 8
    received = bytearray()
    while time.monotonic() < deadline:
        if not select.select([terminal], [], [], 0.1)[0]:
            continue
        try:
            chunk = os.read(terminal, 4096)
        except OSError as error:
            if error.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        received.extend(chunk)
        if marker in received:
            return
    raise AssertionError("managed SSH PTY did not reach the expected state")


def wait_child(child, options, terminal=None):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        pid, status = os.waitpid(child, options | os.WNOHANG)
        if pid:
            return status
        if terminal is not None and select.select([terminal], [], [], 0.02)[0]:
            try:
                os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                terminal = None
        else:
            time.sleep(0.02)
    raise AssertionError("managed SSH did not report its expected process state")


def main():
    binary = sys.argv[1]
    command = 'printf "pty-ready\n"; IFS= read -r line; test "$line" = fixture; printf "pty-done\n"'
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv(binary, [binary, "ssh", "fixture", "--auth", "desktop", "--tty", "--", "sh", "-c", command])

    reaped = False
    try:
        read_until(terminal, b"pty-ready")
        os.kill(pid, signal.SIGTSTP)
        stopped = wait_child(pid, os.WUNTRACED)
        reaped = not os.WIFSTOPPED(stopped)
        assert not reaped, "managed SSH exited instead of returning the terminal"
        os.kill(pid, signal.SIGCONT)
        os.write(terminal, b"fixture\n")
        read_until(terminal, b"pty-done")
        status = wait_child(pid, 0)
        reaped = True
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        if not reaped:
            os.kill(pid, signal.SIGCONT)
            os.kill(pid, signal.SIGTERM)
            wait_child(pid, 0)
        os.close(terminal)


if __name__ == "__main__":
    main()
