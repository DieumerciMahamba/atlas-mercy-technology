import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from atlas.engine import Inventory, Policy
from atlas.maintenance import Maintenance, commands_for, run_job
from atlas.security import RecycleBin


class MultiRootTests(unittest.TestCase):
    def test_multiple_volumes_and_scope_for_second_volume(self):
        with tempfile.TemporaryDirectory(prefix="atlas-multi-") as tmp:
            root = Path(os.path.realpath(tmp))
            a,b=root/"disk-a",root/"disk-b"
            a.mkdir(); b.mkdir()
            (a/"first.txt").write_bytes(b"first")
            (b/"second.txt").write_bytes(b"second")
            engine=Inventory(Policy(temp_roots=[],cache_roots=[]))
            try:
                engine.start([str(a),str(b)])
                engine.worker.join(8)
                state=engine.snapshot()
                self.assertEqual(state["status"],"complete")
                self.assertEqual(state["bytes"],11)
                self.assertEqual(len(state["roots"]),2)
                self.assertEqual(len(engine.folders("")["items"]),2)
                row=next(r for r in engine.files({})["items"] if r["name"]=="second.txt")
                plan=engine.preview([row["id"]],"recycle")
                self.assertEqual(plan["count"],1)
                self.assertEqual(plan["files"][0]["path"],str(b/"second.txt"))
                engine.start([str(a),str(a),str(b),str(root)])
                engine.worker.join(8)
                self.assertEqual(engine.snapshot()["files"],2)
                self.assertEqual(engine.snapshot()["roots"],[str(root)])
            finally:
                engine.cancel.set()
                if engine.worker: engine.worker.join(8)
                engine.close()


class MaintenanceTests(unittest.TestCase):
    def test_only_allowlisted_commands_and_drives(self):
        with self.assertRaises(ValueError): commands_for("shell", "C:")
        for drive in ["C: & calc", "C:\\", "\\\\server\\share", "c:", ""]:
            with self.assertRaises(ValueError): commands_for("disk_check",drive)
        check=commands_for("disk_check","C:")[0]
        self.assertEqual(check[1:],["C:"])
        optimize=commands_for("disk_optimize","C:")[0]
        self.assertIn("/O",optimize)
        self.assertNotIn("/D",optimize)
        repair=commands_for("repair_windows")
        self.assertIn("/RestoreHealth",repair[0])
        self.assertIn("/scannow",repair[1])

    def test_helper_rejects_untrusted_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"request.json"
            p.write_text('{}')
            with self.assertRaises(ValueError): run_job(p)

    @unittest.skipUnless(os.name=="nt","Windows helper")
    def test_repair_pipeline_stops_after_failed_dism(self):
        for first_code,expected_calls in [(5,1),(3010,1),(0,2)]:
            with self.subTest(exit_code=first_code), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve()
                folder=root/".atlas"/"jobs"/("a"*32)
                folder.mkdir(parents=True)
                request=folder/"request.json"
                request.write_text(json.dumps({"action":"repair_windows","drive":""}))
                outputs=[SimpleNamespace(returncode=first_code),SimpleNamespace(returncode=0)]
                with patch('atlas.maintenance.APP_ROOT',root), patch('atlas.maintenance.ctypes.windll.shell32.IsUserAnAdmin',return_value=True), patch('atlas.maintenance.subprocess.run',side_effect=outputs) as run:
                    run_job(request)
                self.assertEqual(run.call_count,expected_calls)
                result=json.loads((folder/"status.json").read_text())
                self.assertEqual(result["status"],"finished" if first_code==0 else "reboot_required" if first_code==3010 else "review")

    def test_launch_requires_fresh_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            m=Maintenance(tmp)
            token='test'
            m.plans[token]={"action":"repair_windows","drive":"","expires":time.time()+10}
            with self.assertRaises(ValueError): m.launch(token,'yes')
            self.assertEqual(m.jobs,[])
            self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_finished_jobs_survive_application_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/('b'*32)
            folder.mkdir()
            (folder/'request.json').write_text(json.dumps({'action':'system_verify','created':time.time()-60}))
            (folder/'status.json').write_text(json.dumps({'status':'finished','results':[{'exit_code':0}]}))
            restored=Maintenance(tmp).snapshot()
            self.assertFalse(restored['active'])
            self.assertEqual(len(restored['jobs']),1)
            self.assertEqual(restored['jobs'][0]['status'],'finished')


class BinTests(unittest.TestCase):
    def test_bin_changed_after_preview_is_not_emptied(self):
        b=RecycleBin()
        snapshots=[{"available":True,"count":2,"bytes":10},{"available":True,"count":3,"bytes":20}]
        with patch.object(b,'snapshot',side_effect=snapshots):
            plan=b.preview()
            with self.assertRaises(ValueError): b.commit(plan["token"],'VIDER')

    def test_bin_confirmation_is_required_and_single_use(self):
        b=RecycleBin()
        with patch.object(b,'snapshot',return_value={"available":True,"count":2,"bytes":10}):
            plan=b.preview()
            with self.assertRaises(ValueError): b.commit(plan["token"],'yes')
            with self.assertRaises(ValueError): b.commit(plan["token"],'VIDER')


if __name__=='__main__': unittest.main(verbosity=2)
