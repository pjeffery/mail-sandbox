"""HLP-251 P4 static-only contract tests; no runtime or PostgreSQL/Dovecot."""
import base64
import hashlib
import importlib.util
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/"scripts/ops/build-hlp251-stage2b-p4-runner.py"
HOOK=ROOT/"scripts/ops/hlp251-stage2b-p4-sql-hook.sh"
ENTRY=ROOT/"scripts/ops/hlp251-stage2b-p4-disposable.sh"
TEST=ROOT/"tests/native-imap-writable/stage2b-p4-integrated.integration.ts"
REF="refs/remotes/origin/hlp251/stage2b-v5-disposable-delivery-20261028"
EXPECTED="f5e5aac1312c563375df36751a83c08dd799832fb9d8a837299bbf8bcb9e0310"
s=importlib.util.spec_from_file_location("p4_static_generator",BUILD)
mod=importlib.util.module_from_spec(s)
s.loader.exec_module(mod)

def baseline()->bytes:
    parts=[]
    for i in range(1,5):
        path="test-delivery/hlp251-stage2b-v5.xz.b64.part"+str(i)
        parts.append(subprocess.check_output(["git","show",REF+":"+path],cwd=ROOT))
    return lzma.decompress(base64.b64decode(b"".join(parts),validate=True))

class StaticOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v5=baseline()
        cls.hook=HOOK.read_bytes()
        cls.generated=mod.build(cls.v5,cls.hook)
    def test_baseline_source_hash(self):
        self.assertEqual(hashlib.sha256(self.v5).hexdigest(),mod.V5)
    def test_approved_generated_sha256(self):
        self.assertEqual(hashlib.sha256(self.generated).hexdigest(),EXPECTED)
    def test_accepted_v7_reconstruction_marker(self):
        self.assertIn(b"HLP251_STAGE2B_MIME_FIELD_STATUS",self.generated)
        self.assertIn(b"TrimEnd('\\r', '\\n')",self.generated)
    def test_source_tamper_refused(self):
        with self.assertRaises(ValueError):
            mod.build(self.v5.replace(b"NO Standalone",b"YES Standalone"),self.hook)
    def test_missing_hook_refused(self):
        with self.assertRaises(ValueError):mod.build(self.v5,b"")
    def test_bad_generator_anchor_refused(self):
        with self.assertRaises(ValueError):mod.once("abc","xyz","bad")
    def test_bash_parser_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"generated.sh";p.write_bytes(self.generated)
            subprocess.run(["bash","-n",str(p),str(HOOK),str(ENTRY)],check=True)
    def test_pg_owned_cleanup(self):
        self.assertIn(b'docker rm -f -v "$p4pg"',self.generated)
        self.assertIn(b'grep -Fxq "$p4pg"',self.generated)
    def test_independent_owner_authority(self):
        t=ENTRY.read_text()
        self.assertIn("HLP251_STAGE2B_P4_DISPOSABLE_AUTHORISATION",t)
        self.assertIn("HLP251_P4_APPROVED_GENERATED_SHA256",t)
        self.assertIn("HLP251_P4_VERDICT=HOLD_NOT_EXECUTED",t)
    def test_existing_three_real_sql_races(self):
        h=HOOK.read_text()
        for marker in ("HLP251_OUTBOX_DIRECT_INSERT_BEFORE_AND_AFTER_CAS_RACE_PASS",
           "HLP251_TENANT_DISABLE_BEFORE_AFTER_CAS_OBSERVER_HOLD_PASS",
           "HLP251_MULTIMAILBOX_HOLD_AND_INTERRUPTED_BATCH_ATOMIC_ROLLBACK_PASS"):
            self.assertIn(marker,h)
    def test_scope_bound_to_real_native_owners(self):
        t=TEST.read_text()
        for needle in ("HLP251_STAGE2B_MULTI_MAILBOX_V1","nativeEvidenceSha256",
            "quiesceInactiveDeliveryBatch","pending","leased","HOLD_INBOX_ONLY"):
            self.assertIn(needle,t)
    def test_loopback_sql_and_no_prod_commands(self):
        h=HOOK.read_text()
        self.assertIn("--publish 127.0.0.1::5432",h)
        self.assertIn("hlp251_stage2b_p4_test",h)
        for term in ("docker system prune","systemctl","docker compose up"):
            self.assertNotIn(term,h+ENTRY.read_text())
    def test_source_only_no_acceptance_run(self):
        t=ENTRY.read_text()
        self.assertLess(t.index('if [[ "$mode" == --prepare ]]'),
                        t.index("HLP251_P4_APPROVED_GENERATED_SHA256"))
        self.assertIn("HLP251_P4_PREPARATION_INSPECTED_ONLY_NO_ACCEPTANCE_EXECUTED",t)

if __name__=="__main__":unittest.main()
