#!/usr/bin/env python3
"""Host side receiver for rplc.elf.

Connects to the payload's control socket (PS5:9997), optionally tells it which
mode to run, then saves any files it pushes and mirrors the log to the terminal.

    python3 rplc_recv.py --mode dump --host 10.42.0.2

Start this BEFORE sending rplc.elf to the PS5 (port 9021), it retries for a bit.
"""
import argparse
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def log(line, logfile):
    stamp = time.strftime("%H:%M:%S")
    text = f"[{stamp}] {line}"
    print(text, flush=True)
    if logfile:
        with open(logfile, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("PS5_HOST", "ps5"))
    ap.add_argument("--port", type=int, default=9997)
    ap.add_argument("--mode", default=None,
                    help="dump, nodisconnect, status, restore (comma separated ok)")
    ap.add_argument("--out", default=os.path.join(HERE, "dump"))
    ap.add_argument("--wait", type=float, default=25.0)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    logfile = os.path.join(args.out, "recv.log")
    log(f"waiting for {args.host}:{args.port} (mode={args.mode})", logfile)

    s = None
    deadline = time.time() + args.wait
    while time.time() < deadline:
        try:
            s = socket.create_connection((args.host, args.port), timeout=1)
            break
        except OSError:
            time.sleep(0.25)
    if s is None:
        log(f"could not connect to {args.host}:{args.port}", logfile)
        return 1

    log(f"connected to {args.host}:{args.port}", logfile)
    if args.mode:
        s.sendall(f"MODE {args.mode}\n".encode())

    # dumps can be sizeable, don't time out mid transfer
    s.settimeout(180)
    f = s.makefile("rb")
    files = 0
    try:
        while True:
            line = f.readline()
            if not line:
                log("peer closed", logfile)
                break
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if text.startswith("FILE "):
                parts = text.split()
                if len(parts) != 3:
                    log(f"bad FILE header: {text!r}", logfile)
                    continue
                name, size = os.path.basename(parts[1]), int(parts[2])
                path = os.path.join(args.out, name)
                log(f"receiving {name} ({size} bytes)", logfile)
                remaining = size
                with open(path + ".part", "wb") as out:
                    while remaining > 0:
                        chunk = f.read(min(65536, remaining))
                        if not chunk:
                            raise EOFError("short file")
                        out.write(chunk)
                        remaining -= len(chunk)
                os.replace(path + ".part", path)
                log(f"saved {path}", logfile)
                files += 1
                # sender sends ENDFILE right after the bytes. if it's missing
                # the stream is out of sync, stop instead of eating log lines.
                tail = f.readline()
                if tail != b"ENDFILE\n":
                    log(f"framing error after {name}: expected ENDFILE, got {tail!r}", logfile)
                    return 1
            elif text.startswith("FILEERR "):
                log(f"payload file error: {text}", logfile)
            elif text == "ENDFILE":
                log("file end", logfile)
            else:
                log(text, logfile)
    except Exception as e:
        log(f"receiver error: {e!r}", logfile)
    finally:
        try:
            f.close()
        except Exception:
            pass
        s.close()
    log(f"done, {files} file(s) saved to {args.out}", logfile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
