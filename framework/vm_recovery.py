"""Start configured VMware lab guests that are no longer running."""

import argparse
import json
import os
from pathlib import Path
import subprocess


def recover(vmrun, manifest):
    guests = [Path(item).resolve() for item in json.loads(manifest.read_text(encoding="utf-8-sig"))]

    def vmware(*args):
        return subprocess.run([str(vmrun), "-T", "ws", *args], capture_output=True,
                              text=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW)

    listing = vmware("list")
    listing.check_returncode()
    running = {os.path.normcase(line.strip()) for line in listing.stdout.splitlines()}
    failed = False
    for guest in guests:
        if guest.suffix.lower() != ".vmx" or not guest.is_file():
            failed = True
            continue
        if os.path.normcase(str(guest)) in running:
            continue
        try:
            result = vmware("start", str(guest), "nogui")
        except subprocess.TimeoutExpired:
            failed = True
        else:
            failed |= result.returncode != 0
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmrun", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(recover(args.vmrun, args.manifest))
