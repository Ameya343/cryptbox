"""
Heavy concurrency and crash-resilience stress, run separately from the suite.

Light tests can pass on a broken lock purely by luck of scheduling, so this
pushes real contention through real processes:

  1. N processes x M writes to one account, then checks every write landed
  2. A process killed abruptly mid-write, then checks the account still loads
  3. Readers running while writers hammer the same file

Usage:  python tests/stress_concurrency.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox import vault
from cryptbox.vault import AccountStore

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "a long enough stress passphrase"

WRITER = """
import sys, time
sys.path.insert(0, {project!r})
from cryptbox import vault
vault.LOGIN_PROFILE = 'fast'
tag, count = sys.argv[1], int(sys.argv[2])
store = vault.AccountStore({directory!r})
session = store.get('stress').unlock({password!r})
for i in range(count):
    session.add_key('%s-%d' % (tag, i))
print('DONE', tag)
"""

KILLER = """
import sys, time
sys.path.insert(0, {project!r})
from cryptbox import vault
vault.LOGIN_PROFILE = 'fast'
store = vault.AccountStore({directory!r})
session = store.get('stress').unlock({password!r})
tag = sys.argv[1]
print('READY', flush=True)
i = 0
while True:
    # Unique per round: duplicate labels would be refused, so the process
    # would stop writing and the kill would hit an idle program.
    session.add_key('%s-%d' % (tag, i))
    i += 1
"""


def banner(text: str) -> None:
    print(f"\n{'=' * 68}\n{text}\n{'=' * 68}")


def make_store() -> tuple[str, AccountStore]:
    directory = tempfile.mkdtemp(prefix="cbx-stress-")
    vault.LOGIN_PROFILE = "fast"
    store = AccountStore(directory)
    store.create("stress", PASSWORD)
    return directory, store


def stress_parallel_writers(processes: int = 5, each: int = 8) -> bool:
    banner(f"1. {processes} processes x {each} writes to one account")
    directory, store = make_store()
    try:
        script = WRITER.format(project=PROJECT, directory=directory,
                               password=PASSWORD)
        started = time.time()
        running = [
            subprocess.Popen([sys.executable, "-c", script, f"p{n}", str(each)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
            for n in range(processes)
        ]
        failures = []
        for index, process in enumerate(running):
            out, err = process.communicate(timeout=300)
            if process.returncode != 0:
                failures.append(f"p{index} exited {process.returncode}: "
                                f"{err.strip()[:300]}")

        elapsed = time.time() - started
        session = store.get("stress").unlock(PASSWORD)
        labels = set(session.key_labels())
        expected = {f"p{n}-{i}" for n in range(processes) for i in range(each)}
        missing = expected - labels

        print(f"  wall time        {elapsed:.1f}s")
        print(f"  expected writes  {len(expected)}")
        print(f"  present in vault {len(expected & labels)}")
        print(f"  lost writes      {len(missing)}")
        for failure in failures:
            print(f"  worker error     {failure}")
        ok = not missing and not failures
        print(f"  -> {'PASS' if ok else 'FAIL'}")
        return ok
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def stress_kill_mid_write(rounds: int = 6) -> bool:
    banner(f"2. abrupt process kill mid-write x {rounds}")
    directory, store = make_store()
    try:
        script = KILLER.format(project=PROJECT, directory=directory,
                               password=PASSWORD)
        ok = True
        for round_index in range(rounds):
            process = subprocess.Popen(
                [sys.executable, "-c", script, f"victim{round_index}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            # Wait until it is actually writing, then kill without warning.
            process.stdout.readline()
            time.sleep(0.25 + round_index * 0.12)
            process.kill()
            process.communicate(timeout=60)

            try:
                session = store.get("stress").unlock(PASSWORD)
                count = len(session.key_labels())
                written = len([l for l in session.key_labels()
                               if l.startswith(f"victim{round_index}-")])
                print(f"  round {round_index + 1}: account loads, {count} keys "
                      f"({written} written before the kill)")
            except Exception as exc:  # noqa: BLE001
                print(f"  round {round_index + 1}: FAILED to load -> "
                      f"{type(exc).__name__}: {exc}")
                ok = False

        leftovers = [f for f in os.listdir(directory) if f.endswith(".part")]
        if leftovers:
            print(f"  note: {len(leftovers)} orphaned .part file(s) left behind")
        print(f"  -> {'PASS' if ok else 'FAIL'}")
        return ok
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def stress_readers_during_writes(writers: int = 3, readers: int = 3) -> bool:
    banner(f"3. {readers} readers while {writers} writers hammer the file")
    directory, store = make_store()
    try:
        write_script = WRITER.format(project=PROJECT, directory=directory,
                                     password=PASSWORD)
        read_script = f"""
import sys
sys.path.insert(0, {PROJECT!r})
from cryptbox import vault
vault.LOGIN_PROFILE = 'fast'
store = vault.AccountStore({directory!r})
bad = 0
for _ in range(12):
    try:
        s = store.get('stress').unlock({PASSWORD!r})
        s.key_labels()
    except Exception as e:
        bad += 1
        print('READ-ERROR', type(e).__name__, e)
print('BAD', bad)
"""
        running = [
            subprocess.Popen([sys.executable, "-c", write_script, f"w{n}", "6"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
            for n in range(writers)
        ] + [
            subprocess.Popen([sys.executable, "-c", read_script],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
            for _ in range(readers)
        ]
        read_errors = 0
        crashes = 0
        for process in running:
            out, err = process.communicate(timeout=300)
            if process.returncode != 0:
                crashes += 1
                print(f"  process exited {process.returncode}: {err.strip()[:200]}")
            for line in out.splitlines():
                if line.startswith("BAD"):
                    read_errors += int(line.split()[1])
                elif line.startswith("READ-ERROR"):
                    print(f"  {line}")

        session = store.get("stress").unlock(PASSWORD)
        expected = {f"w{n}-{i}" for n in range(writers) for i in range(6)}
        missing = expected - set(session.key_labels())
        print(f"  failed reads     {read_errors}")
        print(f"  crashed workers  {crashes}")
        print(f"  lost writes      {len(missing)}")
        ok = not read_errors and not crashes and not missing
        print(f"  -> {'PASS' if ok else 'FAIL'}")
        return ok
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def main() -> int:
    results = {
        "parallel writers": stress_parallel_writers(),
        "kill mid-write": stress_kill_mid_write(),
        "readers during writes": stress_readers_during_writes(),
    }
    banner("summary")
    for name, ok in results.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
