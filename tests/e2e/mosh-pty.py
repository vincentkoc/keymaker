#!/usr/bin/env python3
"""Prove interactive input and output over the fixture's actual Mosh UDP session."""

import fcntl
import os
import pty
import signal
import socket
import struct
import sys
import termios

from pathlib import Path
from runpy import run_path

helpers = run_path(str(Path(__file__).with_name("ssh-pty.py")))
read_until = helpers["read_until"]
wait_child = helpers["wait_child"]

binary, target = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as port_socket:
    port_socket.bind(("127.0.0.1", 0))
    port = port_socket.getsockname()[1]

command = 'printf "udp-ready\n"; IFS= read -r line; test "$line" = fixture; printf "udp-done\n"; sleep 1'
pid, terminal = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.environ["TERM"] = "xterm-256color"
    os.execv(binary, [binary, "ssh", target, "--runtime-token", "--mosh",
                     "--mosh-ports", str(port), "--", "sh", "-c", command])

reaped = False
try:
    read_until(terminal, b"udp-ready")
    os.write(terminal, b"fixture\n")
    read_until(terminal, b"udp-done")
    status = wait_child(pid, 0, terminal)
    reaped = True
    assert os.waitstatus_to_exitcode(status) == 0
finally:
    os.close(terminal)
    if not reaped:
        os.kill(pid, signal.SIGCONT)
        os.kill(pid, signal.SIGTERM)
        wait_child(pid, 0)
