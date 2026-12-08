#!/usr/bin/env python3
"""WSL2 から serk-poc-bridge.exe を毎回起動して ping を往復させ、時間を測る。

使い方:
  python3 scripts/spawn_bench.py spawn  <bridge.exe> [N]   # 1 回ごとにブリッジを起動
  python3 scripts/spawn_bench.py stream <bridge.exe> [N]   # 1 本のブリッジに stdin で N 回流す
先に serk-poc-agent.exe を起動しておくこと。最初の数回はウォームアップとして捨てる。
"""

import json
import statistics
import subprocess
import sys
import time

PING = b'{"cmd":"ping"}\n'


def summarize(label, xs):
    print(json.dumps({
        "bench": label,
        "count": len(xs),
        "min_ms": round(min(xs), 3),
        "median_ms": round(statistics.median(xs), 3),
        "max_ms": round(max(xs), 3),
    }))


def spawn(exe, n, warmup=3):
    xs = []
    for i in range(n + warmup):
        t = time.perf_counter()
        r = subprocess.run([exe], input=PING, capture_output=True, timeout=30)
        dt = (time.perf_counter() - t) * 1000
        if r.returncode != 0 or b'"pong":true' not in r.stdout:
            sys.exit(f"bridge failed: rc={r.returncode} stderr={r.stderr[:200]!r}")
        if i >= warmup:
            xs.append(dt)
    summarize("spawn_bridge_per_request", xs)


def stream(exe, n, warmup=20):
    p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    xs = []
    for i in range(n + warmup):
        t = time.perf_counter()
        p.stdin.write(PING)
        p.stdin.flush()
        line = p.stdout.readline()
        dt = (time.perf_counter() - t) * 1000
        if b'"pong":true' not in line:
            sys.exit(f"unexpected reply: {line[:200]!r}")
        if i >= warmup:
            xs.append(dt)
    p.stdin.close()
    p.wait(timeout=10)
    summarize("stream_through_one_bridge", xs)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("spawn", "stream"):
        sys.exit(__doc__)
    count = int(sys.argv[3]) if len(sys.argv) > 3 else (50 if sys.argv[1] == "spawn" else 1000)
    (spawn if sys.argv[1] == "spawn" else stream)(sys.argv[2], count)
