#!/usr/bin/env python3
"""
HIL UART capture & flash/reset helper for nRF54L15 DK (default SNR 1057720622).
Uses stdlib termios/select so it works with any system Python (no pyserial required).
"""

import argparse
import os
import select
import subprocess
import sys
import termios
import time


def open_serial(port: str, baud: int = 115200) -> int:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    baud_const = getattr(termios, f"B{baud}")
    attrs[0] = 0  # iflag
    attrs[1] = 0  # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # cflag
    attrs[3] = 0  # lflag
    attrs[4] = baud_const
    attrs[5] = baud_const
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    termios.tcflush(fd, termios.TCIOFLUSH)
    return fd


def run_nrfutil(snr: str, *extra_args):
    cmd = ["/usr/local/bin/nrfutil", "device", *extra_args, "--serial-number", snr]
    print(f"[HIL] Running: {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[HIL] STDOUT: {res.stdout}", file=sys.stderr)
        print(f"[HIL] STDERR: {res.stderr}", file=sys.stderr)
        raise RuntimeError(f"nrfutil failed ({res.returncode})")
    return res.stdout


def main():
    ap = argparse.ArgumentParser(description="Capture UART from nRF54L15 DK after optional flash/reset")
    ap.add_argument("--snr", default="1057720622", help="J-Link serial number")
    ap.add_argument("--ports", nargs="+", default=["/dev/ttyACM1", "/dev/ttyACM0"], help="Serial ports to monitor")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--flash", nargs="+", help="One or more .hex files to flash in order before capture")
    ap.add_argument("--recover", action="store_true", help="Run nrfutil device recover before flashing (clears APPROTECT & erases)")
    ap.add_argument("--erase", action="store_true", help="Erase chip before flashing")
    ap.add_argument("--no-reset", action="store_true", help="Skip reset after opening UART")
    ap.add_argument("--timeout", type=float, default=5.0, help="Capture duration in seconds")
    ap.add_argument("--out", help="Optional log file to save captured output")
    args = ap.parse_args()

    if args.recover:
        run_nrfutil(args.snr, "recover")
    elif args.erase:
        run_nrfutil(args.snr, "erase", "--all")

    if args.flash:
        for hex_path in args.flash:
            run_nrfutil(
                args.snr,
                "program",
                "--firmware",
                hex_path,
                "--options",
                "chip_erase_mode=ERASE_RANGES_TOUCHED_BY_FIRMWARE",
            )

    fds = {}
    for p in args.ports:
        try:
            fds[open_serial(p, args.baud)] = p
        except OSError as e:
            print(f"[HIL] Warning: could not open {p}: {e}", file=sys.stderr)

    if not fds:
        print("[HIL] ERROR: No serial ports opened", file=sys.stderr)
        sys.exit(2)

    t0 = time.monotonic()
    if not args.no_reset:
        run_nrfutil(args.snr, "reset")
        t0 = time.monotonic()

    buffers = {fd: b"" for fd in fds}
    lines = []
    deadline = t0 + args.timeout

    try:
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            r, _, _ = select.select(list(fds.keys()), [], [], min(0.1, remaining))
            now_ms = (time.monotonic() - t0) * 1000.0
            for fd in r:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    continue
                buffers[fd] += chunk
                while b"\n" in buffers[fd]:
                    raw_line, buffers[fd] = buffers[fd].split(b"\n", 1)
                    text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                    entry = f"[{now_ms:7.1f} ms] [{fds[fd]}] {text}"
                    print(entry, flush=True)
                    lines.append(entry)
    finally:
        for fd, rem in buffers.items():
            if rem:
                text = rem.decode("utf-8", errors="replace").rstrip("\r")
                now_ms = (time.monotonic() - t0) * 1000.0
                entry = f"[{now_ms:7.1f} ms] [{fds[fd]}] {text}"
                print(entry, flush=True)
                lines.append(entry)
        for fd in fds:
            os.close(fd)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print(f"[HIL] Saved {len(lines)} lines to {args.out}")


if __name__ == "__main__":
    main()
