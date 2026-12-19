#!/usr/bin/env python3
"""Express HTTP timeouts: big bodies on slow links pass, stalls and dead nodes fail fast.

Runs express_timeout_test (one real http_do() of express.c) against
slow_server.py in several modes, all scenarios in parallel, and checks the
result and the elapsed time of each:

  post-15MiB-2Mbps   15 MiB POST, server reads at 2 Mbit/s      -> 201, ~63 s
  get-15MiB-2Mbps    15 MiB GET, server sends at 2 Mbit/s       -> 200, ~63 s
  post-small-stall   1 KiB POST, server never answers           -> fails at the 15 s ceiling (as before)
  post-big-stall     15 MiB POST, server stops reading at 2 MiB -> fails in the 30 s low-speed window
  get-stall          GET, server never answers                  -> fails in the 30 s low-speed window
  get-big-stall      15 MiB GET, server stops at 2 MiB          -> fails in the 30 s low-speed window
  post-tls-stall     TCP accepted, no TLS handshake             -> fails at the 15 s connect timeout
  get-tls-stall      same, GET                                  -> fails at the 15 s connect timeout
  post-blackhole     192.0.2.1:443 (TEST-NET-1, no answer)      -> fails within the 15 s connect timeout
  get-blackhole      same, GET                                  -> fails within the 15 s connect timeout
  post-refused       127.0.0.1:1                                -> fails at once

Usage: run_timeout_test.py [--build-dir build/macos-arm64] [--only name,name]
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
MiB = 1024 * 1024
RATE = 250_000          # bytes/s = 2.0 Mbit/s
BIG = 15 * MiB

# name: (server mode + args or None, (host, port) override, method, bytes, expect_ok, min_s, max_s)
SCENARIOS = {
    "post-15MiB-2Mbps": (["post-slow", "--rate", str(RATE)], None, "post", BIG, True, 55, 120),
    "get-15MiB-2Mbps":  (["get-slow", "--bytes", str(BIG), "--rate", str(RATE)], None, "get", 0, True, 55, 120),
    "post-small-stall": (["stall"], None, "post", 1024, False, 14, 17),
    "post-big-stall":   (["post-stall", "--after", str(2 * MiB)], None, "post", BIG, False, 29, 45),
    "get-stall":        (["stall"], None, "get", 0, False, 29, 40),
    "get-big-stall":    (["get-stall", "--bytes", str(BIG), "--after", str(2 * MiB)], None, "get", 0, False, 29, 40),
    "post-tls-stall":   (["tls-stall"], None, "post", 1024, False, 14, 17),
    "get-tls-stall":    (["tls-stall"], None, "get", 0, False, 14, 17),
    "post-blackhole":   (None, ("192.0.2.1", 443), "post", 1024, False, 0, 17),
    "get-blackhole":    (None, ("192.0.2.1", 443), "get", 0, False, 0, 17),
    "post-refused":     (None, ("127.0.0.1", 1), "post", 1024, False, 0, 2),
}


def make_cert(d):
    key, crt = os.path.join(d, "key.pem"), os.path.join(d, "cert.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "1", "-subj", "/CN=127.0.0.1"],
                   check=True, capture_output=True)
    return crt, key


def run_one(name, spec, driver, crt, key, workdir, results):
    mode, addr, method, nbytes, expect_ok, lo, hi = spec
    srv = None
    srv_log = []
    try:
        if mode:
            srv = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, "slow_server.py"), mode[0],
                                    "--cert", crt, "--key", key] + mode[1:],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            line = srv.stdout.readline()
            m = re.match(r"READY (\d+)", line)
            if not m:
                raise RuntimeError(f"server did not start: {line!r}")
            host, port = "127.0.0.1", int(m.group(1))
            threading.Thread(target=lambda: srv_log.extend(srv.stdout), daemon=True).start()
        else:
            host, port = addr
        cmd = [driver, method, host, str(port)] + ([str(nbytes)] if method == "post" else [])
        env = dict(os.environ, EXPRESS_TEST_WORKDIR=workdir)
        t0 = time.monotonic()
        out = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=hi + 60).stdout
        wall = time.monotonic() - t0
        m = re.search(r"RESULT rc=([0-9a-f]+) ms=(\d+)", out)
        if not m:
            results[name] = (False, f"no RESULT line; output: {out[-400:]!r}")
            return
        rc, secs = int(m.group(1), 16), int(m.group(2)) / 1000
        ok = (rc == 0) == expect_ok and lo <= secs <= hi
        time.sleep(0.2)
        results[name] = (ok, f"rc={rc:x} {'ok' if rc == 0 else 'failed'} in {secs:.1f} s "
                             f"(want {'success' if expect_ok else 'failure'} in {lo}-{hi} s; process {wall:.1f} s)"
                             + (f"; server: {' | '.join(l.strip() for l in srv_log if l.startswith('DONE'))}" if srv_log else ""))
    except Exception as e:
        results[name] = (False, f"{type(e).__name__}: {e}")
    finally:
        if srv:
            srv.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build", "macos-arm64"))
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    driver = os.path.join(a.build_dir, "tests", "express-multinode", "express_timeout_test")
    names = [n for n in SCENARIOS if not a.only or n in a.only.split(",")]
    with tempfile.TemporaryDirectory() as d:
        crt, key = make_cert(d)
        results = {}
        threads = [threading.Thread(target=run_one, args=(n, SCENARIOS[n], driver, crt, key, d, results))
                   for n in names]
        t0 = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    fails = 0
    for n in names:
        ok, msg = results.get(n, (False, "no result"))
        fails += not ok
        print(f"[{'ok  ' if ok else 'FAIL'}] {n}: {msg}")
    print(f"{len(names) - fails}/{len(names)} passed in {time.monotonic() - t0:.0f} s")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
