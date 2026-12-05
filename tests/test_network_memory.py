import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app
from atlas.memory import Memory,process_script
from atlas.network import Network,authorized_range
from atlas.technician import script


class DiscoveryTests(unittest.TestCase):
    def test_only_connected_private_ranges_and_explicit_authorization(self):
        interfaces=[{'network':'192.168.4.0/24'}]
        self.assertEqual(str(authorized_range('192.168.4.0/25',interfaces)),'192.168.4.0/25')
        for value in ['8.8.8.0/24','10.0.0.0/24','192.168.0.0/16','127.0.0.0/24','::1/128']:
            with self.assertRaises(ValueError):authorized_range(value,interfaces)
        with tempfile.TemporaryDirectory() as tmp:
            manager=Network(tmp);manager.interfaces=interfaces
            with self.assertRaises(ValueError):manager.start('192.168.4.0/30',False)
            with patch.object(manager,'_probe',side_effect=lambda address:{'address':address,'name':'Fixture','ports':[445],'services':['SMB / NAS']}):
                manager.start('192.168.4.0/30',True);manager.worker.join(5)
            self.assertEqual(manager.snapshot()['checked'],2);self.assertEqual(len(manager.snapshot()['items']),2)
    def test_rdp_requires_confirmation_and_disables_drive_redirection(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager=Network(tmp)
            with patch.object(manager,'_private_host',return_value={'192.168.4.2'}):
                plan=manager.preview_rdp('192.168.4.2',False)
                with self.assertRaises(ValueError):manager.launch_rdp(plan['token'],'wrong')
                plan=manager.preview_rdp('192.168.4.2',False)
                with patch('atlas.network.subprocess.Popen',return_value=SimpleNamespace(wait=lambda:None)) as launch,patch('pathlib.Path.unlink'):
                    manager.launch_rdp(plan['token'],'CONNECTER')
                    file=Path(launch.call_args.args[0][1]);text=file.read_text(encoding='utf-16')
                    self.assertIn('authentication level:i:2',text);self.assertIn('redirectclipboard:i:0',text);self.assertIn('drivestoredirect:s:',text);self.assertNotIn('password',text)
            with self.assertRaises(ValueError):manager.preview_rdp('server;calc',False)


class MemoryTests(unittest.TestCase):
    def manager(self):return Memory(SimpleNamespace(metrics=lambda:{'available':True,'memory_percent':85,'memory_available':1024}))
    def test_protected_and_expired_process_actions_are_refused(self):
        manager=self.manager();manager.data['processes']=[{'id':8,'name':'lsass','protected':True,'start':'123'}]
        with self.assertRaises(ValueError):manager.preview(8,'trim')
        manager.data['processes']=[{'id':987,'name':'Test editor','protected':False,'start':'123','window':True,'path':'C:/fixture/editor.exe'}]
        with patch('atlas.memory.powershell_json',return_value={'ok':True}):
            plan=manager.preview(987,'close')
            with self.assertRaises(ValueError):manager.commit(plan['token'],'wrong')
            plan=manager.preview(987,'close');manager.plans[plan['token']]['expires']=0
            with self.assertRaises(ValueError):manager.commit(plan['token'],'FERMER')
        self.assertTrue(manager.snapshot()['history'])
    def test_no_arbitrary_services_or_force_kill_commands(self):
        with self.assertRaises(ValueError):script('service_stop',{'action':'service_stop','service':'WinDefend','status':'Running'})
        command=script('service_stop',{'action':'service_stop','service':'WSearch','status':'Running'})
        self.assertIn('DependentServices',command);self.assertNotIn('-Force',command)
        command=process_script({'id':5,'start':'fixture'},'close')
        self.assertIn('CloseMainWindow',command);self.assertNotIn('Stop-Process',command);self.assertIn('GetOwner',command)
