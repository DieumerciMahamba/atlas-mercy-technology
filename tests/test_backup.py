import json
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app  # Loads source-development cryptography dependencies when isolated.
from atlas.backup import Backups,database


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='atlas-backup-test-');self.root=Path(self.temp.name);self.source=self.root/'source';self.target=self.root/'target';self.source.mkdir();self.target.mkdir()
        (self.source/'document.txt').write_text('Version initiale confidentielle',encoding='utf-8');(self.source/'empty.txt').touch()
        self.manager=Backups(self.root/'settings');self.password='phrase de sauvegarde de test uniquement'
    def tearDown(self):self.manager.close();self.temp.cleanup()
    def configure(self,mode='backup',remember=False):return self.manager.configure({'name':'Entreprise test','source':str(self.source),'target':str(self.target),'mode':mode,'password':self.password,'interval':5,'remember_key':remember})['id']
    def run_plan(self,identifier):
        self.manager.run(identifier);self.manager.worker.join(20);self.assertIn(self.manager.state['status'],{'complete','review'},self.manager.state)

    def test_encrypted_versions_deduplicate_and_restore_without_overwrite(self):
        identifier=self.configure();self.run_plan(identifier);first=self.manager.versions(identifier)['items'][0]['id'];vault=Path(self.manager.plans[identifier]['vault'])
        self.assertEqual(len(list((vault/'objects').iterdir())),2)
        self.assertNotIn(hashlib.sha256((self.source/'document.txt').read_bytes()).hexdigest(),[p.name for p in (vault/'objects').iterdir()])
        self.run_plan(identifier);self.assertEqual(len(list((vault/'objects').iterdir())),2)
        (self.source/'document.txt').write_text('Version suivante',encoding='utf-8');self.run_plan(identifier)
        self.assertEqual(len(list((vault/'objects').iterdir())),3)
        for path in vault.rglob('*'):
            if path.is_file():self.assertNotIn(b'Version initiale confidentielle',path.read_bytes());self.assertNotIn(b'document.txt',path.read_bytes())
        destination=self.root/'restore';destination.mkdir();(destination/'document.txt').write_text('existant')
        result=self.manager.restore(identifier,first,str(destination),'RESTAURER');self.manager.worker.join(20)
        self.assertEqual(self.manager.state['status'],'complete',self.manager.state)
        self.assertEqual((Path(result['destination'])/'document.txt').read_text(encoding='utf-8'),'Version initiale confidentielle');self.assertEqual((destination/'document.txt').read_text(),'existant')

    def test_import_wrong_password_and_corruption_are_refused(self):
        identifier=self.configure();self.run_plan(identifier);vault=Path(self.manager.plans[identifier]['vault']);snapshot=self.manager.versions(identifier)['items'][0]['id']
        other=Backups(self.root/'other-settings')
        try:
            with self.assertRaises(ValueError):other.import_vault(str(vault),'une mauvaise phrase secrète')
            other.import_vault(str(vault),self.password)
            with database(vault/'catalog.sqlite3') as db:digest=db.execute('SELECT digest FROM files WHERE size>0').fetchone()[0]
            object_path=vault/'objects'/digest;data=bytearray(object_path.read_bytes());data[-1]^=1;object_path.write_bytes(data)
            destination=self.root/'restore';destination.mkdir();result=other.restore(identifier,snapshot,str(destination),'RESTAURER');other.worker.join(20)
            self.assertEqual(other.state['status'],'review');self.assertFalse((Path(result['destination'])/'document.txt').exists())
        finally:other.close()

    def test_sync_preserves_target_edits_deleted_sources_and_previous_versions(self):
        identifier=self.configure('sync');self.run_plan(identifier)
        (self.source/'document.txt').write_text('modification source');self.run_plan(identifier)
        self.assertEqual((self.target/'document.txt').read_text(),'modification source')
        self.assertTrue(any(p.name=='document.txt' for p in (self.target/'.atlas-sync-history').rglob('*')))
        (self.target/'document.txt').write_text('modification indépendante');(self.source/'document.txt').write_text('nouvelle source');self.run_plan(identifier)
        self.assertEqual((self.target/'document.txt').read_text(),'modification indépendante');self.assertEqual(self.manager.state['conflicts'],1)
        (self.source/'empty.txt').unlink();self.run_plan(identifier);self.assertTrue((self.target/'empty.txt').exists());self.assertGreaterEqual(self.manager.state['conflicts'],2)

    def test_source_changes_links_and_nested_targets_are_not_silently_backed_up(self):
        with self.assertRaises(ValueError):self.manager.configure({'name':'nested','mode':'sync','source':str(self.source),'target':str(self.source),'interval':5})
        (self.source/'.env').write_text('password=fixture');identifier=self.configure();self.run_plan(identifier)
        self.assertEqual(self.manager.state['excluded'],1);self.assertEqual(self.manager.state['status'],'review')
        rows=self.manager.version_files(identifier,self.manager.versions(identifier)['items'][0]['id'])['items'];self.assertNotIn('.env',[row['path'] for row in rows])

    @unittest.skipUnless(os.name=='nt','Windows DPAPI')
    def test_automatic_key_is_dpapi_protected_and_disabled_by_default(self):
        identifier=self.configure(remember=True);self.assertFalse(self.manager.plans[identifier]['enabled'])
        encrypted=(self.root/'settings/keys.dpapi').read_bytes();self.assertNotIn(self.manager.keys[identifier],encrypted);self.assertNotIn(self.password.encode(),encrypted)
        restored=Backups(self.root/'settings')
        try:self.assertEqual(restored.keys[identifier],self.manager.keys[identifier])
        finally:restored.close()
        self.manager.set_enabled(identifier,True);self.assertTrue(self.manager.plans[identifier]['enabled'])
        self.manager.set_enabled(identifier,False);self.assertFalse(self.manager.plans[identifier]['enabled'])

    def test_busy_operation_and_bad_restore_confirmation_are_refused(self):
        identifier=self.configure();self.manager.can_run=lambda:False
        with self.assertRaises(ValueError):self.manager.run(identifier)
        with self.assertRaises(ValueError):self.manager.restore(identifier,'a'*32,str(self.target),'wrong')

    def test_catalog_tampering_cannot_silently_restore_wrong_metadata(self):
        identifier=self.configure();self.run_plan(identifier);snapshot=self.manager.versions(identifier)['items'][0]['id'];vault=Path(self.manager.plans[identifier]['vault'])
        with database(vault/'catalog.sqlite3') as db:db.execute('UPDATE files SET size=size+1 WHERE snapshot=?',(snapshot,))
        with self.assertRaises(ValueError):self.manager.version_files(identifier,snapshot)
        destination=self.root/'restored';destination.mkdir()
        with self.assertRaises(ValueError):self.manager.restore(identifier,snapshot,str(destination),'RESTAURER')
        self.assertFalse(list(destination.iterdir()))

    def test_due_enabled_plan_runs_by_scheduler_without_touching_sources(self):
        identifier=self.configure();self.manager.set_enabled(identifier,True);self.manager.plans[identifier]['next_run']=0
        with patch.object(self.manager.stop,'wait',side_effect=[False,True]):
            self.manager.start_scheduler();self.manager.scheduler.join(5)
            self.assertIsNotNone(self.manager.worker);self.manager.worker.join(15)
        self.assertEqual(self.manager.state['status'],'complete',self.manager.state)
        self.assertEqual((self.source/'document.txt').read_text(encoding='utf-8'),'Version initiale confidentielle')
