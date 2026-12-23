"""Import completed sensor captures into the local investigation database."""

import hashlib
import json
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import time
import uuid


SPOOL = "/var/lib/threat-hunting-capture"
CAPTURE_NAME = re.compile(r"[0-9]{19}-[a-f0-9]{12}\.pcap")
CAPTURE_INTERVAL = 20
BATCH_SIZE = 8


def windows_for_flows(flows, capture_id):
    windows = {}
    for flow in flows:
        pair = {flow["src_ip"], flow["dst_ip"]}
        if "192.0.2.50" not in pair:
            continue
        other = next((ip for ip in pair if ip.startswith("198.51.100.")), None)
        if other is None:
            continue
        start = int(flow["start"] // 20) * 20
        uid = f"{capture_id}-{start}-{other.rsplit('.', 1)[1]}"
        windows[uid] = {
            "unit_id": uid, "start": start, "end": start + 20,
            "actor_ip": "192.0.2.50", "target_ip": other,
            "scenario": "unclassified", "label": None,
        }
    return list(windows.values())


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def cache_capture(sftp, root, name):
    directory = root / Path(name).stem
    directory.mkdir(exist_ok=True)
    pcap = directory / "traffic.pcap"
    if not pcap.is_file():
        partial = pcap.with_suffix(".part")
        sftp.get(f"{SPOOL}/{name}", str(partial))
        partial.replace(pcap)
    return {"path": pcap.resolve(), "sha256": sha256(pcap)}


def extract_batch(client, sftp, run, prior, names, watermark):
    remote = f"/home/labuser/thesis-cic/.stateful-{run.name}"
    sftp.mkdir(remote, mode=0o700)
    try:
        old = f"{remote}/prior.bin" if prior else "-"
        if prior:
            sftp.put(str(prior), old)
        next_state, output = f"{remote}/state.bin", f"{remote}/flows.csv"
        args = [old, next_state, output, str(watermark), *(f"{SPOOL}/{name}" for name in names)]
        command = (
            'cd /home/labuser/thesis-cic && LD_LIBRARY_PATH=$PWD/lib '
            'java -Xmx512m -Djava.library.path=lib -Dorg.slf4j.simpleLogger.defaultLogLevel=error '
            '-cp "classes:lib/*" CicStateful ' + shlex.join(args)
        )
        _, stdout, stderr = client.exec_command(command, timeout=90)
        summary = stdout.read().decode(errors="replace").strip()
        detail = stderr.read().decode(errors="replace").strip()
        if stdout.channel.recv_exit_status():
            raise RuntimeError(detail or "Stateful CICFlowMeter failed")
        sftp.get(output, str(run / "flows.csv"))
        sftp.get(next_state, str(run / "state.bin"))
        if not summary:
            raise RuntimeError("Stateful CICFlowMeter did not return a checkpoint summary")
        return json.loads(summary.splitlines()[-1])
    finally:
        for filename in ("prior.bin", "flows.csv", "state.bin"):
            try:
                sftp.remove(f"{remote}/{filename}")
            except FileNotFoundError:
                pass
        sftp.rmdir(remote)


def ingest(store, client, get_model):
    root = store.root / "sensor-captures"
    root.mkdir(exist_ok=True)
    batches = store.root / "sensor-batches"
    batches.mkdir(exist_ok=True)
    state = store.metadata().get("stateful_sensor") or {}
    imported = store.sensor_inputs()
    with client.open_sftp() as sftp:
        sftp.get_channel().settimeout(20)
        try:
            heartbeat = sftp.stat(f"{SPOOL}/heartbeat").st_mtime
        except FileNotFoundError:
            heartbeat = None
        entries = sftp.listdir_attr(SPOOL)
        files = sorted(
            item.filename for item in entries
            if CAPTURE_NAME.fullmatch(item.filename) and stat.S_ISREG(item.st_mode)
        )
        pending = [name for name in files if name not in imported
                   and not (root / Path(name).stem / "complete.json").is_file()]
        names = pending[:BATCH_SIZE]
        fresh = heartbeat is not None and time.time() - heartbeat <= 130
        # Leave the most recent boundary one interval behind the reader so that
        # packets queued during rotation are available before the timeout sweep.
        cutoff = ((heartbeat // CAPTURE_INTERVAL - 1) * CAPTURE_INTERVAL * 1_000_000
                  if fresh and len(names) == len(pending) else -1)
        expiry = state.get("next_expiry_us", 0)
        failures = []
        processed = 0
        if names or (expiry and cutoff >= expiry):
            prior = batches / state["batch"] / "state.bin" if state.get("batch") else None
            run = batches / uuid.uuid4().hex
            run.mkdir()
            try:
                captures = {name: cache_capture(sftp, root, name) for name in names}
                latest = extract_batch(client, sftp, run, prior, names, cutoff)
                latest["batch"] = run.name
                store.import_sensor_batch(run, get_model(), captures, latest, windows_for_flows)
                state = latest
                processed = len(names)
            except (OSError, ValueError, RuntimeError, KeyError, sqlite3.Error) as exc:
                failures.append(str(exc))
                for filename in ("flows.csv", "state.bin"):
                    (run / filename).unlink(missing_ok=True)
                run.rmdir()
            else:
                if prior:
                    prior.unlink(missing_ok=True)
    remaining = len(pending) - processed
    if not fresh:
        status = "inactive"
    elif failures:
        status = "error"
    elif remaining:
        status = "catching_up"
    else:
        status = "ok"
    return {"state": status, "pending": remaining, "active_flows": state.get("active_flows", 0)}, failures
