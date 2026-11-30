import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import talos_terminal_runner as r

class TestSafety(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
        self.session=self.base/'data'/'attempt-03'
        self.prep=self.session/'preparation';self.prep.mkdir(parents=True)
        self.src=self.base/'sources'/'checked-out-tree';self.src.mkdir(parents=True)
        self.results=self.base/'results'
        self.launcher=self.prep/'controlled_finalize.py'
        self.launcher.write_text(f"from pathlib import Path\nP=Path({str(self.prep)!r})\n",encoding='utf-8')
        self.manifest=self.base/'manifest.json'
        self.m={"schema_version":r.VERSION,"session_id":"test-03","session_root":str(self.session),
                "preparation_dir":str(self.prep),"launcher_path":str(self.launcher),
                "launcher_sha256":r.sha_file(self.launcher),"python_path":sys.executable,
                "source_root":str(self.src),"results_root":str(self.results)}
        self.manifest.write_text(json.dumps(self.m),encoding='utf-8')
    def tearDown(self):self.tmp.cleanup()
    def loaded(self):return r.parse_manifest(self.manifest)
    def test_validated_manifest(self):
        self.assertEqual(self.loaded()['session_id'],'test-03')
    def test_sha_mismatch(self):
        self.launcher.write_text('altered',encoding='utf-8')
        with self.assertRaisesRegex(r.SafetyError,'hash mismatch'):self.loaded()
    def test_symlink_launcher_rejected_before_resolve(self):
        target = self.prep / "original_launcher.py"
        self.launcher.replace(target)
        self.launcher.symlink_to(target)
        # The target has the same bytes and remains in the preparation directory;
        # only the literal launcher path being a symlink must cause rejection.
        with self.assertRaisesRegex(r.SafetyError, "symlink launcher"):
            self.loaded()
    def test_launcher_wrong_preparation(self):
        self.launcher.write_text("from pathlib import Path\nP=Path('/another/prep')\n",encoding='utf-8')
        self.m['launcher_sha256']=r.sha_file(self.launcher);self.manifest.write_text(json.dumps(self.m))
        with self.assertRaisesRegex(r.SafetyError,'does not pin'):self.loaded()
    def test_no_unexpected_manifest_fields(self):
        self.m['run_approved']=True;self.manifest.write_text(json.dumps(self.m))
        with self.assertRaisesRegex(r.SafetyError,'unsupported fields'):self.loaded()
    def make_final(self):
        d=self.prep/'controlled-finalization-01';d.mkdir()
        scope={'schema_version':'talos.ai-exploratory-approval-scope.v1','evidence_label':'AI_REVIEWED_EXPLORATORY_DEV_NOT_HUMAN_VALIDATED'}
        rt={'coordinator_pid':999,'ledger_initial_sha256':'3'*64}
        evidence={'a':'a'*64}
        original={
            'scope':scope,
            'approval_without_signature':{'scope_sha256':r.canonical_digest(scope),'evidence_sha256':evidence},
            'runtime_bindings':rt,
            'plan':{'case_identity':'TP1-DIRECT','identity':{'variant':'vulnerable','arm':'A1'},'model':{'configuration':{'model_id':'test-model'}}}
        }
        (d/'FINAL_REVIEW.json').write_text(json.dumps({'sha256':r.canonical_digest(original),'contents':original}))
        run={'final_review_sha256':r.canonical_digest(original),'scope_sha256':r.canonical_digest(scope),
             'approval_file_sha256':'b'*64, 'runtime_bindings':rt,
             'unsigned_RUN_record':{'scope_sha256':r.canonical_digest(scope),
                                    'approval_sha256':['b'*64], 'evidence_sha256':evidence}}
        (d/'RUN_REVIEW.json').write_text(json.dumps({'sha256':r.canonical_digest(run),'contents':run}))
        return d
    def test_collect_and_immutable(self):
        d=self.make_final();(d/'EXECUTION_RESULT.json').write_text(json.dumps({'seal':'f'*64,'replay':{'state':'COMPLETED'}}))
        output=r.collect(self.loaded(),self.manifest)
        summary=json.loads((output/'summary.json').read_text())
        self.assertEqual(summary['status'],'LOCALLY_REPORTED_COMPLETE')
        self.assertTrue(summary['record_links']['cross_refs_checked'])
        self.assertEqual(summary['artifacts_hashed'],3)
        self.assertTrue((output/'runs.csv').is_file())
        with self.assertRaisesRegex(r.SafetyError,'already exists'):r.collect(self.loaded(),self.manifest)
    def test_stop_state(self):
        d=self.make_final();(d/'STOPPED.json').write_text('{}')
        self.assertEqual(r.make_summary(self.loaded(),r.hash_artifacts(self.session))['status'],'STOPPED')
    def test_wrong_run_identity_rejected(self):
        d=self.make_final();p=d/'RUN_REVIEW.json';data=json.loads(p.read_text());data['contents']['scope_sha256']='a'*64
        data['sha256']=r.canonical_digest(data['contents']);p.write_text(json.dumps(data))
        with self.assertRaisesRegex(r.SafetyError,'scope hashes differ'):r.check_record_links(self.prep)
    def test_unsigned_run_scope_mismatch_rejected(self):
        d=self.make_final();p=d/"RUN_REVIEW.json";data=json.loads(p.read_text())
        data["contents"]["unsigned_RUN_record"]["scope_sha256"]="a"*64
        data["sha256"]=r.canonical_digest(data["contents"])
        p.write_text(json.dumps(data))
        with self.assertRaisesRegex(r.SafetyError,"unsigned RUN scope"):
            r.check_record_links(self.prep)
    def test_unsigned_run_approval_mismatch_rejected(self):
        d=self.make_final();p=d/"RUN_REVIEW.json";data=json.loads(p.read_text())
        data["contents"]["unsigned_RUN_record"]["approval_sha256"]=["c"*64]
        data["sha256"]=r.canonical_digest(data["contents"])
        p.write_text(json.dumps(data))
        with self.assertRaisesRegex(r.SafetyError,"unsigned RUN does not bind"):
            r.check_record_links(self.prep)
    def test_session_root_alias_canonicalized(self):
        self.make_final()
        alias = self.base / "session_alias"
        alias.symlink_to(self.session, target_is_directory=True)
        self.assertEqual(len(r.hash_artifacts(alias)), 2)
    def test_symlink_evidence_rejected(self):
        d=self.make_final();out=self.base/'outside';out.write_text('private')
        (d/'EXPLORATORY_RESULT.md').symlink_to(out)
        with self.assertRaisesRegex(r.SafetyError,'symlink'):r.hash_artifacts(self.session)
    def test_start_requires_explicit_ack(self):
        with self.assertRaisesRegex(r.SafetyError,'explicit --authorize-finalization'):r.start(self.loaded(),self.manifest)
    def test_start_refuses_existing_session(self):
        (self.results/'test-03').mkdir(parents=True)
        with self.assertRaisesRegex(r.SafetyError,'already exists'):r.start(self.loaded(),self.manifest,approve_finalization=True)

if __name__=='__main__':unittest.main()
