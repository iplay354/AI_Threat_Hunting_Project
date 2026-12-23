bô"""Read one tcpdump stream and publish complete PCAP files from the sensor."""

import os
from pathlib import Path
import selectors
import signal
import struct
import subprocess
import time
import uuid


SPOOL = Path("/var/lib/threat-hunting-capture")
INTERFACE = "ens35"
CAPTURE_FILTER = "host 192.0.2.50 and net 198.51.100.0/24"
INTERVAL = 20
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_SPOOL_SIZE = 2 * 1024 * 1024 * 1024
MAX_AGE = 24 * 60 * 60
PCAP_ENDIAN = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}


class Spool:
    def __init__(self, directory):
        self.directory = directory
        self.header = None
        self.file = None
        self.partial = None

    def packet(self, data):
        if self.file and self.file.tell() + len(data) > MAX_FILE_SIZE:
            self.publish()
        if self.file is None:
            identifier = f"{time.time_ns():019d}-{uuid.uuid4().hex[:12]}"
            self.partial = self.directory / f"{identifier}.part"
            self.file = self.partial.open("xb")
            self.file.write(self.header)
        self.file.write(data)

    def publish(self):
        if self.file:
            self.file.close()
            self.partial.rename(self.partial.with_suffix(".pcap"))
            self.file = None

    def sweep(self):
        remaining = MAX_SPOOL_SIZE
        cutoff = time.time() - MAX_AGE
        for path in sorted(self.directory.glob("*.pcap"), reverse=True):
            info = path.stat()
            if info.st_mtime < cutoff or info.st_size > remaining:
                path.unlink()
            else:
                remaining -= info.st_size


class PcapStream:
    def __init__(self, spool):
        self.spool = spool
        self.pending = bytearray()
        self.packet_header = None
        self.snaplen = None

    def feed(self, data):
        self.pending.extend(data)
        if self.packet_header is None:
            if len(self.pending) < 24:
                return
            endian = PCAP_ENDIAN.get(bytes(self.pending[:4]))
            if endian is None:
                raise ValueError("tcpdump did not return a classic PCAP stream")
            self.packet_header = struct.Struct(endian + "IIII")
            self.snaplen = struct.unpack_from(endian + "I", self.pending, 16)[0]
            self.spool.header = bytes(self.pending[:24])
            del self.pending[:24]
        offset = 0
        while len(self.pending) - offset >= self.packet_header.size:
            _, _, length, original = self.packet_header.unpack_from(self.pending, offset)
            if length > min(original, self.snaplen, 1024 * 1024):
                raise ValueError("Invalid PCAP packet length")
            end = offset + self.packet_header.size + length
            if len(self.pending) < end:
                break
            self.spool.packet(self.pending[offset:end])
            offset = end
        del self.pending[:offset]


def next_boundary():
    return (int(time.time()) // INTERVAL + 1) * INTERVAL


def main():
    for path in SPOOL.glob("*.part"):
        path.unlink()
    spool = Spool(SPOOL)
    spool.sweep()
    stream = PcapStream(spool)
    heartbeat = SPOOL / "heartbeat"
    heartbeat.unlink(missing_ok=True)
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    cmd = [
        "/usr/bin/tcpdump", "-i", INTERFACE, "-Z", "root", "--immediate-mode",
        "-U", "-s", "0", "-n", "-w", "-", CAPTURE_FILTER,
    ]
    deadline = next_boundary()
    shutdown_deadline = None
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as capture:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(capture.stdout, selectors.EVENT_READ)
                while True:
                    if stopping and shutdown_deadline is None:
                        if capture.poll() is None:
                            capture.send_signal(signal.SIGINT)
                        shutdown_deadline = time.monotonic() + 5
                    if shutdown_deadline is not None and time.monotonic() >= shutdown_deadline:
                        break
                    if time.time() >= deadline:
                        spool.publish()
                        spool.sweep()
                        heartbeat.touch()
                        deadline = next_boundary()
                    if selector.select(timeout=1):
                        data = os.read(capture.stdout.fileno(), 65536)
                        if not data:
                            break
                        stream.feed(data)
                    if not heartbeat.exists() and capture.poll() is None:
                        heartbeat.touch()
        finally:
            if capture.poll() is None:
                capture.terminate()
                try:
                    capture.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    capture.kill()
            spool.publish()
            heartbeat.unlink(missing_ok=True)
    if not stopping:
        raise RuntimeError(f"tcpdump ended unexpectedly ({capture.returncode})")


if __name__ == "__main__":
    main()
