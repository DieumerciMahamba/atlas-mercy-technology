import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from atlas.launch import LaunchSplash


class LaunchTests(unittest.TestCase):
    def splash(self,root):
        splash=LaunchSplash.__new__(LaunchSplash);splash.folder=root;splash.path=root/'status.json';splash.reduced=True
        return splash

    def test_windows_reader_lock_is_retried_without_interrupting_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);splash=self.splash(root);replace=os.replace;calls=[]
            def transient(source,target):
                calls.append(source)
                if len(calls)<3:raise PermissionError('WinError 5: reader still holds the status file')
                return replace(source,target)
            with patch('atlas.launch.os.replace',side_effect=transient),patch('atlas.launch.time.sleep'):
                self.assertTrue(splash.update('Connexion à votre espace de travail',2))
            self.assertEqual(json.loads(splash.path.read_text())['step'],2);self.assertEqual(len(calls),3);self.assertFalse(list(root.glob('*.tmp')))

    def test_permanent_lock_or_closed_scene_never_blocks_main_application(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);splash=self.splash(root)
            with patch('atlas.launch.os.replace',side_effect=PermissionError('Access denied')),patch('atlas.launch.time.sleep'):
                self.assertFalse(splash.update('Phase',2));splash.finish()
            self.assertFalse(list(root.glob('*.tmp')))
            splash.path=root/'already-closed/status.json';self.assertFalse(splash.update('Prêt',3))
