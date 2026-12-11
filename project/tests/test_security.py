"""Phase 3: request guard, deletion ledger, typed reset, job ids, offline default, upload checks."""
import io
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import geolocation
from src.capture_evidence import detect_upload_format
from src.webapp import app as app_module
from src.webapp import db_analysis, db_registry, job_queue

FIXTURES = Path(__file__).parent / "fixtures"


class SecurityRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.patches = [patch.object(db_registry, "REGISTRY_DB_PATH", str(root / "registry.db")),
                        patch.object(db_analysis, "ANALYSIS_DB_PATH", str(root / "analysis.db")),
                        patch.object(app_module, "flatten_evidence_storage_once")]
        for item in self.patches:
            item.start()
        self.app = app_module.create_app()
        # Destructive routes must only ever touch temporary evidence folders here.
        self.app.config.update(TESTING=True, RAW_PCAP_FOLDER=str(root / "raw"),
                               FILTERED_PCAP_FOLDER=str(root / "filtered"))
        self.client = self.app.test_client()
        self.raw = root / "raw" / "u1" / "capture.pcap"
        self.raw.parent.mkdir(parents=True)
        shutil.copy(FIXTURES / "sample.pcap", self.raw)
        db_registry.register_upload("capture.pcap", str(self.raw), upload_id="u1", batch_id="b1",
                                    capture_metadata={"capture_start_ts": 1.0, "capture_end_ts": 2.0})

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_dns_rebinding_host_is_refused(self):
        self.assertEqual(self.client.get("/api/uploads", headers={"Host": "attacker.example"}).status_code, 400)
        self.assertEqual(self.client.get("/api/uploads", headers={"Host": "127.0.0.1:5000"}).status_code, 200)

    def test_cross_site_writes_are_refused(self):
        for headers in ({"Origin": "http://attacker.example"}, {"Origin": "null"},
                        {"Referer": "http://attacker.example/page"}):
            with self.subTest(headers=headers):
                response = self.client.post("/api/delete/upload/u1", headers=headers)
                self.assertEqual(response.status_code, 403)
        self.assertTrue(self.raw.exists())
        same_site = self.client.post("/api/delete/upload/u1", headers={"Origin": "http://localhost"})
        self.assertEqual(same_site.status_code, 200)  # the app's own pages and non-browser tools still work
        self.assertFalse(self.raw.exists())

    def test_deletion_is_ledgered_with_hash_and_reason(self):
        digest = db_registry.get_upload("u1")["sha256_hash"]
        self.client.post("/api/delete/upload/u1", json={"reason": "case closed"})
        entry, = self.client.get("/api/evidence/deletions").get_json()["entries"]
        self.assertEqual((entry["action"], entry["upload_id"], entry["copy"], entry["sha256"], entry["reason"]),
                         ("delete_upload", "u1", "raw", digest, "case closed"))

    def test_ledger_is_append_only(self):
        self.client.post("/api/delete/upload/u1")
        conn = sqlite3.connect(db_registry.REGISTRY_DB_PATH)
        for statement in ("UPDATE evidence_deletion_ledger SET reason = 'x'", "DELETE FROM evidence_deletion_ledger"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.DatabaseError):
                conn.execute(statement)
        conn.close()

    def test_reset_needs_typed_confirmation(self):
        self.assertEqual(self.client.post("/api/reset/all").status_code, 400)
        self.assertEqual(self.client.post("/api/reset/all", json={"confirm": "yes"}).status_code, 400)
        self.assertTrue(self.raw.exists())
        response = self.client.post("/api/reset/all", json={"confirm": app_module.RESET_CONFIRMATION})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.raw.exists())
        actions = [e["action"] for e in self.client.get("/api/evidence/deletions").get_json()["entries"]]
        self.assertEqual(actions, ["reset_all"])

    def test_job_ids_cannot_reach_other_files(self):
        self.assertIsNone(job_queue.get_job_status("..\\..\\pcap_registry"))
        self.assertEqual(self.client.get("/api/jobs/..%5C..%5Csecret").status_code, 404)
        with self.assertRaises(ValueError):
            job_queue._write_job("../escape", {})

    def test_upload_without_capture_content_is_refused(self):
        response = self.client.post("/api/register/batch", data={
            "pcap_file": (io.BytesIO(b"RIFF\x00\x00\x00\x00WAVEfmt "), "voice.pcap")})
        receipt, = response.get_json()["receipts"]
        self.assertIn("Unsupported file", receipt["error"])


class UploadFormatTests(unittest.TestCase):
    def check(self, data: bytes, name: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            with open(path, "wb") as handle:
                handle.write(data)
            return detect_upload_format(path, name)

    def test_formats_come_from_content(self):
        self.assertEqual(self.check((FIXTURES / "sample.pcap").read_bytes(), "a.pcap"), "pcap")
        self.assertEqual(self.check((FIXTURES / "sample_wireshark.pcapng").read_bytes(), "misnamed.pcap"), "pcapng")
        self.assertEqual(self.check(b'\xef\xbb\xbf [{"src_ip": "10.0.0.1"}]', "x.json"), "json")
        self.assertEqual(self.check(b"timestamp,src_ip\n1,10.0.0.1\n", "x.csv"), "csv")
        self.assertIsNone(self.check(b"MZ\x90\x00\x03\x00", "tool.csv"))  # executable renamed
        self.assertIsNone(self.check(b"RIFF\x00\x00\x00\x00WAVE", "a.pcap"))
        self.assertIsNone(self.check(b"timestamp,src_ip\n", "notes.txt"))


class OfflineDefaultTests(unittest.TestCase):
    def test_reverse_dns_is_off_unless_enabled(self):
        env = {k: v for k, v in os.environ.items() if k not in ("WA_OFFLINE", "WA_ALLOW_NETWORK_LOOKUPS")}
        with patch.dict("os.environ", env, clear=True), patch.object(
                geolocation.socket, "gethostbyaddr", side_effect=AssertionError("network lookup attempted")):
            self.assertIsNone(geolocation.reverse_dns("8.8.8.8"))
        with patch.dict("os.environ", {"WA_ALLOW_NETWORK_LOOKUPS": "1"}):
            self.assertFalse(geolocation._offline_mode())


if __name__ == "__main__":
    unittest.main()
