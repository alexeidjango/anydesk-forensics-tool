"""The most important behaviour of the tool. Run from the main folder:  python -m unittest"""
import shutil
import struct
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from analysis import checks, connection_logs, correlate, eventlogs, evidence, prefetch
from analysis.model import Incident
from common import custody, package
from common.times import FILETIME_START

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
WINDOW = Incident("sample", datetime(2026, 12, 18, 11, tzinfo=timezone.utc), datetime(2026, 12, 18, 17, tzinfo=timezone.utc))


class ToolTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def copy_sample(self, name: str) -> Path:
        return Path(shutil.copytree(SAMPLES / name, self.folder / name))

    def load_sample(self, name: str):
        package.verify(SAMPLES / name, self.folder / "work")
        loaded = evidence.load(self.folder / "work")
        correlate.confirm_sessions(loaded)
        return loaded

    def test_1_untouched_package_passes(self):
        self.assertTrue(package.verify(SAMPLES / "clean", self.folder / "work").ok)

    def test_2_one_changed_byte_is_found(self):
        case = self.copy_sample("clean")
        unpacked = self.folder / "unpacked"
        with zipfile.ZipFile(case / "package.zip") as archive:
            archive.extractall(unpacked)
        log = unpacked / "evidence/anydesk/appdata/ad.trace"
        content = bytearray(log.read_bytes())
        content[100] ^= 1
        log.write_bytes(content)
        package.seal(unpacked, case)  # even if somebody also replaces package.sha256
        result = package.verify(case, self.folder / "work")
        self.assertEqual(result.problems, ["evidence/anydesk/appdata/ad.trace: content changed"])

    def test_3_new_custody_entry_keeps_old_ones(self):
        case = self.copy_sample("clean")
        old = custody.load(case)["entries"]
        custody.add_entry(case, person="A", role="B", action="received", item="package.zip", location="C", size=1, sha256="d")
        self.assertEqual(custody.load(case)["entries"][:-1], old)

    def test_4_session_is_read_from_the_anydesk_log(self):
        session = self.load_sample("clean").sessions[1]
        self.assertEqual((session.direction, session.remote_id), ("incoming", "111222333"))
        self.assertEqual(f"{session.start:%H:%M:%S} {session.end:%H:%M:%S}", "14:03:05 14:21:40")

    def test_5_connection_log_line(self):
        path = self.folder / "connection_trace.txt"
        path.write_bytes("Incoming    2026-12-18, 14:03    User    bank-support    111222333\r\n".encode("utf-16-le"))
        event = connection_logs.parse_connections(path, "log")[0][0]
        self.assertEqual((event.data["remote_id"], event.data["accepted"]), ("111222333", "User"))

    def test_6_prefetch_run_count_and_times(self):
        run = datetime(2026, 12, 18, 14, tzinfo=timezone.utc)
        data = bytearray(512)
        struct.pack_into("<I4s", data, 0, 31, b"SCCA")
        struct.pack_into("<Q", data, 0x80, int((run - FILETIME_START).total_seconds()) * 10_000_000)
        struct.pack_into("<I", data, 0xC8, 7)
        self.assertEqual(prefetch.read_header(bytes(data))[1:], (7, [run]))

    def test_7_same_event_number_from_another_program_is_ignored(self):
        """The sample has event 104 from a smart card driver. Only 104 from 'Eventlog' means a cleared log."""
        self.assertNotIn("log_cleared", [e.kind for e in self.load_sample("clean").events])
        self.assertEqual(eventlogs.SIMPLE[eventlogs.EVENTLOG, 104][0], "log_cleared")

    def test_8_clean_sample_has_no_warnings(self):
        loaded = self.load_sample("clean")
        self.assertEqual(correlate.anchor_level(loaded, WINDOW), 1)
        self.assertEqual(checks.run(loaded, [WINDOW]), [])

    def test_9_wiped_sample_raises_a_warning_and_uses_a_weaker_anchor(self):
        loaded = self.load_sample("wiped")
        self.assertEqual(correlate.anchor_level(loaded, WINDOW), 3)
        self.assertEqual([flag.code for flag in checks.run(loaded, [WINDOW])], ["F1"])


if __name__ == "__main__":
    unittest.main()
