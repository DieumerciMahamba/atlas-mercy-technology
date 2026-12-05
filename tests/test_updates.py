import base64
import hashlib
import io
import json
import os
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from atlas.update_trust import canonical,verify_manifest,verify_installer,version_tuple,REPOSITORY
from atlas.updater import Updater,apply_update,wait_install_decision

TEST_KEY=json.loads((Path(__file__).with_name('fixtures')/'update-test-key.json').read_text())


def signed_document(content=b'installer'):
    payload={'schema':1,'version':'9.0.0','filename':'Atlas-Setup-9.0.0-x64.exe','size':len(content),'sha256':hashlib.sha256(content).hexdigest(),'url':f'https://github.com/{REPOSITORY}/releases/download/v9.0.0/Atlas-Setup-9.0.0-x64.exe'}
    return sign_payload(payload)


def sign_payload(payload):
    n=int(TEST_KEY['n'],16);d=int(TEST_KEY['d'],16);length=(n.bit_length()+7)//8
    digest=bytes.fromhex('3031300d060960864801650304020105000420')+hashlib.sha256(canonical(payload)).digest()
    block=b'\0\1'+b'\xff'*(length-len(digest)-3)+b'\0'+digest
    signature=pow(int.from_bytes(block,'big'),d,n).to_bytes(length,'big')
    return {'key_id':TEST_KEY['key_id'],'payload':payload,'signature':base64.b64encode(signature).decode()}


class TrustTests(unittest.TestCase):
    def test_valid_signature_and_tampered_manifest(self):
        document=signed_document();self.assertEqual(verify_manifest(document,TEST_KEY)['version'],'9.0.0')
        document['payload']['size']+=1
        with self.assertRaises(ValueError):verify_manifest(document,TEST_KEY)

    def test_signed_but_wrong_origin_is_refused(self):
        payload=signed_document()['payload'];payload['url']='https://example.invalid/installer.exe'
        with self.assertRaises(ValueError):verify_manifest(sign_payload(payload),TEST_KEY)

    def test_bad_signature_encoding_and_unknown_key(self):
        document=signed_document();document['signature']='AA=='
        with self.assertRaises(ValueError):verify_manifest(document,TEST_KEY)
        document=signed_document();document['key_id']='untrusted'
        with self.assertRaises(ValueError):verify_manifest(document,TEST_KEY)

    def test_installer_hash_and_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'installer.exe';target.write_bytes(b'installer')
            payload=signed_document()['payload'];self.assertTrue(verify_installer(target,payload))
            target.write_bytes(b'infected!')
            with self.assertRaises(ValueError):verify_installer(target,payload)
        self.assertGreater(version_tuple('2.10.0'),version_tuple('2.9.0'))
        for value in ['v2.0.0','2.0','2.0.0;calc','-1.0.0']:
            with self.assertRaises(ValueError):version_tuple(value)


class DownloadTests(unittest.TestCase):
    def manager(self,root):return Updater(root,lambda:{'autoUpdate':True},lambda:True,lambda:None,app_root=root,current_version='1.0.0')

    def test_signed_download_ready_then_wait_while_user_busy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'unins000.exe').touch()
            manager=self.manager(root);document=signed_document()
            release={'tag_name':'v9.0.0','assets':[{'name':'atlas-update.json','browser_download_url':f'https://github.com/{REPOSITORY}/releases/download/v9.0.0/atlas-update.json'}]}
            with patch('atlas.updater.read_release_json',side_effect=[release,document]),patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.open_release_url',return_value=io.BytesIO(b'installer')):
                manager._check()
                self.assertEqual(manager.snapshot()['status'],'ready')
                self.assertTrue(manager.snapshot()['signature_verified'])
                manager.activity(True,100)
                self.assertFalse(manager.try_install()['ok'])
                self.assertEqual(manager.snapshot()['status'],'waiting')
                manager.defer();self.assertGreater(manager.blocked_until,time.monotonic()+1000)

    def test_corrupt_download_cannot_be_applied(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager=self.manager(Path(tmp));document=signed_document()
            release={'tag_name':'v9.0.0','assets':[{'name':'atlas-update.json','browser_download_url':f'https://github.com/{REPOSITORY}/releases/download/v9.0.0/atlas-update.json'}]}
            with patch('atlas.updater.read_release_json',side_effect=[release,document]),patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.open_release_url',return_value=io.BytesIO(b'infected!')):
                manager._check()
            self.assertEqual(manager.snapshot()['status'],'error')
            self.assertIsNone(manager.installer)

    def test_older_release_does_not_trigger_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager=self.manager(Path(tmp))
            with patch('atlas.updater.read_release_json',return_value={'tag_name':'v0.9.0'}),patch('atlas.updater.open_release_url') as download:
                manager._check()
            self.assertEqual(manager.snapshot()['status'],'up_to_date');download.assert_not_called()


@unittest.skipUnless(os.name=='nt','Windows installation helper')
class HelperTests(unittest.TestCase):
    def job(self,root):
        directory=root/'.atlas/updates';directory.mkdir(parents=True)
        document=signed_document();installer=directory/document['payload']['filename'];installer.write_bytes(b'installer')
        (root/'Atlas.exe').write_bytes(b'placeholder')
        job=root/'job.json';job.write_text(json.dumps({'protocol':2,'nonce':'a'*48,'app':str(root),'installer':str(installer),'manifest':document,'wait_pid':0,'result':str(directory/'last-result.json')}))
        (root/'decision.json').write_text(json.dumps({'nonce':'a'*48,'install':True}))
        return job

    def test_silent_install_and_restart_only_after_verified_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();job=self.job(root)
            with patch('winreg.OpenKey'),patch('winreg.QueryValueEx',side_effect=[(str(root),1),('Mercy Technology',1),('8.0.0',1)]),patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.subprocess.run',return_value=SimpleNamespace(returncode=0)) as run,patch('atlas.updater.subprocess.Popen') as launch:
                apply_update(job)
            command=run.call_args.args[0]
            self.assertIn('/VERYSILENT',command);self.assertIn('/NORESTART',command)
            self.assertIn('/DIR='+str(root),command)
            self.assertEqual(launch.call_args.args[0],[str(root/'Atlas.exe')])
            self.assertEqual(json.loads((root/'.atlas/updates/last-result.json').read_text())['status'],'installed')

    def test_helper_refuses_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();job=self.job(root)
            with patch('winreg.OpenKey'),patch('winreg.QueryValueEx',side_effect=[(str(root),1),('Mercy Technology',1),('10.0.0',1)]),patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.subprocess.run') as run:
                with self.assertRaises(ValueError):apply_update(job)
                run.assert_not_called()

    def test_cancelled_or_missing_commit_never_installs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();job=self.job(root)
            (root/'decision.json').write_text(json.dumps({'nonce':'a'*48,'install':False}))
            with patch('winreg.OpenKey'),patch('winreg.QueryValueEx',side_effect=[(str(root),1),('Mercy Technology',1),('8.0.0',1)]),patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.subprocess.run') as run,patch('atlas.updater.subprocess.Popen') as launch:
                apply_update(job);run.assert_not_called();launch.assert_not_called()
            (root/'decision.json').unlink();self.assertFalse(wait_install_decision(job,'a'*48,timeout=.1))
            (root/'decision.json').write_text(json.dumps({'nonce':'wrong','install':True}))
            with self.assertRaises(ValueError):wait_install_decision(job,'a'*48)

    def test_slow_helper_reserves_once_and_keeps_state_accessible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'unins000.exe').touch();started=threading.Event();release=threading.Event()
            manager=Updater(root,lambda:{},lambda:True,lambda:None,app_root=root);manager.data['status']='ready'
            def slow():started.set();release.wait(3)
            with patch.object(manager,'_prepare_install',side_effect=slow) as prepare:
                self.assertTrue(manager.try_install(manual=True)['ok']);self.assertTrue(started.wait(1))
                self.assertEqual(manager.snapshot()['status'],'preparing');self.assertFalse(manager.try_install(manual=True)['ok'])
                with self.assertRaises(ValueError):manager.check()
                manager.defer();self.assertTrue(manager.prepare_cancel.is_set());release.set();manager.install_worker.join(2)
                prepare.assert_called_once()

    def test_parent_still_running_never_triggers_restart(self):
        from unittest.mock import MagicMock
        from atlas.updater import _apply_verified_update
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();job_path=self.job(root);job=json.loads(job_path.read_text());kernel=MagicMock();kernel.OpenProcess.return_value=123;kernel.WaitForSingleObject.return_value=258
            with patch('atlas.updater.verify_manifest',side_effect=lambda doc:verify_manifest(doc,TEST_KEY)),patch('atlas.updater.subprocess.run') as run,patch('atlas.updater.subprocess.Popen') as launch:
                _apply_verified_update(job_path,job,root,'8.0.0',kernel);run.assert_not_called();launch.assert_not_called()
            self.assertEqual(json.loads((root/'.atlas/updates/last-result.json').read_text())['status'],'error')

    def test_second_helper_cannot_enter_same_installation(self):
        import ctypes
        from ctypes import wintypes
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();job=self.job(root)
            kernel=ctypes.WinDLL('kernel32',use_last_error=True);kernel.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR];kernel.CreateMutexW.restype=wintypes.HANDLE;kernel.CloseHandle.argtypes=[wintypes.HANDLE]
            lease=kernel.CreateMutexW(None,False,'Local\\AtlasOta-'+hashlib.sha256(str(root).casefold().encode()).hexdigest()[:32])
            self.assertTrue(lease)
            try:
                with patch('winreg.OpenKey'),patch('winreg.QueryValueEx',side_effect=[(str(root),1),('Mercy Technology',1),('8.0.0',1)]),patch('atlas.updater.subprocess.run') as run:
                    with self.assertRaisesRegex(ValueError,'déjà active'):apply_update(job)
                    run.assert_not_called()
            finally:kernel.CloseHandle(lease)
