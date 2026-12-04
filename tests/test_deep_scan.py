import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from atlas.engine import Inventory,Policy


class DeepScanTests(unittest.TestCase):
    def test_folder_pagination_reaches_all_children(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(os.path.realpath(tmp))
            for i in range(205):(root/f'folder-{i:03}').mkdir()
            engine=Inventory(Policy(temp_roots=[],cache_roots=[]))
            try:
                engine.start(str(root));engine.worker.join(30)
                self.assertEqual(engine.state['status'],'complete')
                first=engine.folders(str(root));last=engine.folders(str(root),200)
                self.assertEqual(first['total'],205)
                self.assertEqual(len(first['items']),200)
                self.assertEqual(len(last['items']),5)
                self.assertFalse({r['path'] for r in first['items']} & {r['path'] for r in last['items']})
            finally:engine.close()

    def test_pause_resume_and_cancellation_keep_partial_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=os.path.realpath(tmp)
            actual_stat=os.stat
            entered=threading.Event();release=threading.Event();progressed=threading.Event()
            class Entries:
                def __enter__(self):return self.generate()
                def __exit__(self,*args):pass
                def generate(self):
                    entered.set();release.wait(5)
                    for i in range(1000):
                        time.sleep(.001)
                        yield SimpleNamespace(name=f'f{i}.txt',path=os.path.join(root,f'f{i}.txt'))
            def mockstat(path,**kwargs):
                if str(path).startswith(root+os.sep+'f'):
                    progressed.set()
                    return SimpleNamespace(st_mode=0o100666,st_file_attributes=0,st_dev=1,st_ino=1,st_size=1,st_mtime=1,st_mtime_ns=1,st_nlink=1)
                return actual_stat(path,**kwargs)
            engine=Inventory(Policy(temp_roots=[],cache_roots=[]))
            try:
                with patch('atlas.engine.os.scandir',new=lambda _:Entries()),patch('atlas.engine.os.stat',new=mockstat):
                    engine.start(root);self.assertTrue(entered.wait(5))
                    engine.set_paused(True);release.set();time.sleep(.1)
                    self.assertTrue(engine.worker.is_alive());self.assertTrue(engine.state['paused'])
                    self.assertEqual(engine.state['files'],0)
                    engine.set_paused(False);self.assertTrue(progressed.wait(5));engine.cancel.set();engine.worker.join(10)
                state=engine.snapshot()
                self.assertEqual(state['status'],'cancelled')
                self.assertGreater(state['files'],0);self.assertLess(state['files'],1000)
            finally:release.set();engine.close()

    def test_excluded_root_cannot_be_forced_through_direct_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(os.path.realpath(tmp));win=root/'Windows';win.mkdir()
            (win/'kernel.txt').write_text('protected')
            policy=Policy(temp_roots=[],cache_roots=[]);policy.system_roots=[str(win)]
            engine=Inventory(policy)
            try:
                with patch('atlas.engine.os.scandir',new=lambda _:self.fail('Protected root was enumerated')):
                    engine.start(str(win));engine.worker.join(10)
                self.assertEqual(engine.state['status'],'complete');self.assertEqual(engine.state['files'],0)
                self.assertEqual(engine.exclusions()['total'],1)
            finally:engine.close()
