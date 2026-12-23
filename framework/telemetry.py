"""Import lab logs and completed sensor captures into the Windows database."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import msvcrt
from pathlib import Path
import tempfile
from threading import Event
import time
from types import SimpleNamespace

import paramiko

from .collect import HOSTS
from .packet_ingest import ingest
from .store import Store, stable


SOURCES = {"eve": "sensor", "archives": "wazuh", "alerts": "wazuh"}


def utc():
    return datetime.now(timezone.utc).isoformat()


def read_page(client, source, offset, start):
    request = {"source": source, "offset": offset, "start": start, "limit": 500}
    stdin, output, error = client.exec_command("sudo -n /usr/local/bin/thlab-export", timeout=20)
    stdin.write(json.dumps(request))
    stdin.channel.shutdown_write()
    raw = output.read()
    detail = error.read().decode(errors="replace").strip()
    if output.channel.recv_exit_status():
        raise RuntimeError(detail or f"Export failed for {source}")
    page = json.loads(raw)
    if not page.get("exists") or page.get("export_version") != 2 or page.get("source") != source:
        raise RuntimeError(f"Verified export unavailable for {source}")
    if page.get("malformed_lines_first20"):
        print(f"{utc()} {source}: malformed records skipped by exporter", flush=True)
    return page


def connect(host, key):
    address, account = HOSTS[host]
    client = paramiko.SSHClient()
    client.load_host_keys(str(Path.home() / ".ssh" / "known_hosts"))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(address, username=account, key_filename=str(key), timeout=6,
                   banner_timeout=6, auth_timeout=6, look_for_keys=False, allow_agent=False)
    return client


def collect_packets(store, key, get_model):
    with connect("sensor", key) as client:
        return ingest(store, client, get_model)


def collect_source(store, key, source, cursor, initial_start):
    created = 0
    with connect(SOURCES[source], key) as client:
        for _ in range(8):
            offset = cursor["offset"] if cursor else 0
            floor = cursor.get("floor", 0) if cursor else initial_start
            page = read_page(client, source, offset, floor)
            if cursor and (cursor["inode"] != page["inode"] or offset > page["file_size_at_open"]):
                page = read_page(client, source, 0, 0)
                floor = 0
            records = page["records"]
            if records:
                with tempfile.TemporaryDirectory() as folder:
                    (Path(folder) / f"{source}.jsonl").write_text(
                        "".join(stable(record) + "\n" for record in records), encoding="utf-8"
                    )
                    created += store.import_sources(folder, register_artifacts=False)
            cursor = {"offset": page["next_offset"], "inode": page["inode"],
                      "floor": floor if len(records) == 500 else 0}
            if len(records) < 500:
                return cursor, created, False
        return cursor, created, True


def publish(store, state):
    with store.connection() as conn:
        conn.execute("INSERT OR REPLACE INTO metadata VALUES (?,?)", ("live_telemetry", stable(state)))


def run(args, stop):
    store = Store(args.root, Path(__file__).parents[1])
    state = store.metadata().get("live_telemetry") or {}
    status = state.get("sources", {})
    cursors = {source: status.get(source, {}).get("cursor") for source in SOURCES}
    initial_start = time.time() - args.initial_lookback
    state = {"sources": status, "interval_s": args.interval, "started_at": utc(), "state": "starting"}
    model = None
    cycles = 0
    packets = None

    def get_model():
        nonlocal model
        if model is None:
            from .engine import FlowModel
            model = FlowModel(store.project)
        return model

    publish(store, state)
    try:
        with ThreadPoolExecutor(max_workers=len(SOURCES) + 1) as pool:
            while not stop.is_set():
                started = time.monotonic()
                pending = {source: pool.submit(collect_source, store, args.key, source, cursors[source], initial_start)
                           for source in SOURCES}
                if packets is None:
                    packets = pool.submit(collect_packets, store, args.key, get_model)
                for source, task in pending.items():
                    previous = status.get(source, {})
                    try:
                        cursor, inserted, backlog = task.result()
                    except (OSError, ValueError, KeyError, RuntimeError, paramiko.SSHException) as exc:
                        print(f"{utc()} {source}: {type(exc).__name__}", flush=True)
                        status[source] = {**previous, "state": "error", "checked_at": utc()}
                    else:
                        cursors[source] = cursor
                        status[source] = {
                            "cursor": cursor, "state": "catching_up" if backlog else "ok",
                            "checked_at": utc(), "last_success_at": utc(),
                            "inserted": inserted, "imported_total": previous.get("imported_total", 0) + inserted,
                        }
                if packets.done() or args.cycles:
                    try:
                        capture_status, failures = packets.result()
                    except (OSError, ValueError, KeyError, RuntimeError, ImportError, paramiko.SSHException) as exc:
                        print(f"{utc()} captures: {exc}", flush=True)
                        capture_status = {"state": "error"}
                    else:
                        for failure in failures:
                            print(f"{utc()} captures: {failure}", flush=True)
                    state["capture"] = {**capture_status, "checked_at": utc()}
                    packets = None
                state["checked_at"] = utc()
                state["state"] = "running"
                publish(store, state)
                print(stable({s: {"state": r["state"], "inserted": r.get("inserted", 0)}
                              for s, r in status.items()}), flush=True)
                cycles += 1
                if args.cycles and cycles >= args.cycles:
                    break
                stop.wait(max(.5, args.interval - (time.monotonic() - started)))
    finally:
        state["state"] = "stopped"
        publish(store, state)


def follow(root, key, *, stop=None, cycles=0, interval=10, initial_lookback=45):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    args = SimpleNamespace(root=root, key=key, interval=interval, initial_lookback=initial_lookback, cycles=cycles)
    with (root / "telemetry.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            print("Telemetry collector already running for this database", flush=True)
            return
        run(args, stop if stop is not None else Event())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", required=True, type=Path)
    cli.add_argument("--key", required=True, type=Path)
    cli.add_argument("--interval", type=int, default=10)
    cli.add_argument("--initial-lookback", type=int, default=45)
    cli.add_argument("--once", action="store_true")
    args = cli.parse_args()
    if args.interval < 3 or args.initial_lookback < 1:
        cli.error("Invalid interval or startup lookback")
    follow(args.root, args.key, interval=args.interval, initial_lookback=args.initial_lookback,
           cycles=1 if args.once else 0)


if __name__ == "__main__":
    main()
