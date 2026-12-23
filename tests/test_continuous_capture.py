import struct
from pathlib import Path
import tempfile
import unittest

from framework.packet_ingest import windows_for_flows
from lab.continuous_capture import PcapStream, Spool


class ContinuousCaptureTests(unittest.TestCase):
    def test_rotation_preserves_packets_split_across_pipe_reads(self):
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        first = struct.pack("<IIII", 1, 0, 3, 3) + b"abc"
        second = struct.pack("<IIII", 2, 0, 4, 4) + b"defg"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spool = Spool(root)
            stream = PcapStream(spool)
            stream.feed(header[:8])
            stream.feed(header[8:] + first + second[:17])
            self.assertEqual(list(root.glob("*.pcap")), [])
            spool.publish()
            stream.feed(second[17:])
            spool.publish()
            files = sorted(root.glob("*.pcap"))
            self.assertEqual([p.read_bytes() for p in files], [header + first, header + second])
            self.assertEqual(list(root.glob("*.part")), [])

    def test_single_connection_has_window_without_threshold_check(self):
        flow = {"src_ip": "192.0.2.50", "dst_ip": "198.51.100.10",
                "start": 101.5, "score": 0.0001}
        windows, = windows_for_flows([flow], "capture")
        self.assertEqual((windows["start"], windows["end"]), (100, 120))
        self.assertIsNone(windows["label"])
        self.assertEqual(windows["target_ip"], flow["dst_ip"])
