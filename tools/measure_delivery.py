#!/usr/bin/env python3
"""How many of the ESP32's messages arrive, and how long do they take?

Starts the official receiver (tools/sdk-receiver), restarts the board and watches both.
Times are measured with the computer's clock: from the board's "START n" line until the same
message shows up at the receiver. Flash the firmware's `messages` program to the board first.

    python3 tools/measure_delivery.py [serial port]
"""

import fcntl
import os
import queue
import re
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path

RECEIVER_DIR = Path(__file__).parent / "sdk-receiver"
CONNECT_LIMIT = 120  # s, for the receiver to connect
BOARD_LIMIT = 300  # s, for everything the board does
FINAL_WAIT = 20  # s, for messages still on their way when the board is done


def open_serial(port):
    """Opens the port at 115200 baud in raw mode and restarts the board."""
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    attrs = termios.tcgetattr(fd)
    attrs[0] = attrs[1] = attrs[3] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[4] = attrs[5] = termios.B115200
    attrs[6][termios.VMIN], attrs[6][termios.VTIME] = 1, 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    try:  # the RTS line is wired to the board's reset (EN) pin
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack("I", termios.TIOCM_DTR))
        fcntl.ioctl(fd, termios.TIOCMBIS, struct.pack("I", termios.TIOCM_RTS))
        time.sleep(0.2)
        termios.tcflush(fd, termios.TCIFLUSH)
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack("I", termios.TIOCM_RTS))
    except OSError:
        pass  # a fake port (pty) does not have these lines
    return os.fdopen(fd, "rb", buffering=0)


def read_lines(source, name, events):
    """Queues each line with the time it arrived. Queues None when the source closes."""
    buffer = b""
    try:
        while chunk := os.read(source.fileno(), 4096):
            now = time.monotonic()
            *lines, buffer = (buffer + chunk).split(b"\n")
            for line in lines:
                events.put((now, name, line.decode("utf-8", "replace").rstrip("\r")))
    except OSError:
        pass
    events.put((time.monotonic(), name, None))


def print_summary(started, sent, received, duplicates):
    print("\n=== RESULT ===")
    for n in sorted(started):
        if n in received:
            outcome = f"{received[n] - started[n]:.2f} s"
            if n in sent:
                outcome += f"  ({max(0, received[n] - sent[n]):.2f} s after the gateway took it)"
        else:
            outcome = "DID NOT ARRIVE" if n in sent else "BOARD COULD NOT SEND IT"
        print(f"  message {n:2}: {outcome}")
    times = [received[n] - started[n] for n in received if n in started]
    print(f"Delivered: {len(times)}/{len(started)}" + (f", received twice: {duplicates}" if duplicates else ""))
    if times:
        print(f"Time     : average {sum(times) / len(times):.2f} s, min {min(times):.2f}, max {max(times):.2f}")


def main():
    sys.stdout.reconfigure(line_buffering=True)  # keep the output live when it goes to a file
    port = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyUSB0"
    if not os.path.exists(port):
        sys.exit(f"{port} not found: is the board plugged in (and attached to WSL)?")
    events = queue.Queue()
    receiver = subprocess.Popen(
        ["cargo", "run", "--release", "--quiet", "--", "listen"],
        cwd=RECEIVER_DIR,
        stdout=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        threading.Thread(target=read_lines, args=(receiver.stdout, "RECEIVER", events), daemon=True).start()
        started, sent, received, duplicates, run_id = {}, {}, {}, 0, None
        board_open, deadline = False, time.monotonic() + CONNECT_LIMIT
        while True:
            try:
                now, who, line = events.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                print(f"{who} closed.")
                break
            if who == "RECEIVER":
                print(f"  [RECEIVER] {line}")
                if not board_open and "Listening" in line:
                    board = open_serial(port)
                    threading.Thread(target=read_lines, args=(board, "BOARD", events), daemon=True).start()
                    board_open, deadline = True, time.monotonic() + BOARD_LIMIT
                if m := re.search(r"ESP32 message (\d+)/\d+ \[(\w+)\]", line):
                    if m[2] == run_id:
                        n = int(m[1])
                        duplicates += n in received
                        received.setdefault(n, now)
            else:
                # Only our program's lines; ESP-IDF's own log is left out.
                if re.match(r"===|START|SENT|FAILED|TIME|MEMORY|STACK|WARN|ERROR|.*(panicked|Guru)", line):
                    print(f"[BOARD] {line}")
                if m := re.match(r"START (\d+) (\w+)", line):
                    started[int(m[1])], run_id = now, m[2]
                elif m := re.match(r"SENT (\d+)", line):
                    sent[int(m[1])] = now
                elif line.startswith("=== done"):
                    deadline = time.monotonic() + FINAL_WAIT
            if deadline - time.monotonic() <= FINAL_WAIT and set(received) >= set(started):
                break
        print_summary(started, sent, received, duplicates)
    finally:
        os.killpg(receiver.pid, signal.SIGINT)
        receiver.wait(timeout=20)


if __name__ == "__main__":
    main()
