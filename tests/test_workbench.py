import copy
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas.filesystem import FileManager,checked_path
from atlas.transfers import Transfers
from atlas.technician import validate_storage,script
from atlas.equipment import server_name
from atlas.equipment import ps_data
from atlas.diagnostics import powershell_json
from atlas.printing import Printing,PRINT_SCRIPT


class FilesTests(unittest.TestCase):
    def test_drag_drop_deposit_no_overwrite_and_incomplete_file_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager=FileManager();root=Path(tmp);(root/'sample.txt').write_text('original')
            result=manager.receive(io.BytesIO(b'new data'),8,str(root),'sample.txt')
            self.assertEqual(Path(result['path']).read_bytes(),b'new data');self.assertEqual((root/'sample.txt').read_text(),'original')
            with self.assertRaises(ValueError):manager.receive(io.BytesIO(b'a'),10,str(root),'incomplete.txt')
            self.assertFalse((root/'incomplete.txt').exists());self.assertFalse(list(root.glob('*.partial')))
    def test_text_preview_is_bounded_and_does_not_execute_markup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'document.html';path.write_text('<script>alert(1)</script>'+'a'*140000)
            manager=FileManager();detail=manager.detail(str(path))
            self.assertEqual(detail['preview'],'text');self.assertTrue(detail['truncated']);self.assertIn('<script>',detail['content']);self.assertFalse(detail['can_open'])
            with self.assertRaises(ValueError):manager.open(str(path))

    def test_browse_pagination_hidden_and_reserved_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for i in range(107):(root/f'file-{i:03}.txt').write_text('text')
            (root/'.atlas').mkdir();(root/'normal-folder').mkdir()
            manager=FileManager();a=manager.listing(str(root));b=manager.listing(str(root),100)
            self.assertEqual(a['total'],108);self.assertEqual(len(a['items']),100);self.assertEqual(len(b['items']),8)
            self.assertTrue(a['items'][0]['directory']);self.assertEqual(a['excluded'],1)
            with self.assertRaises(ValueError):checked_path(str(root/'.atlas'))


class TransferTests(unittest.TestCase):
    def setup_files(self,root):
        source=root/'source';source.mkdir();(source/'folder').mkdir();(source/'folder/a.txt').write_bytes(b'Atlas'*100000);(source/'b.txt').write_bytes(b'test')
        destination=root/'destination';destination.mkdir()
        return source,destination

    def ready(self,manager,source,destination,mode='copy'):
        identifier=manager.prepare([str(source)],str(destination),mode)['id'];manager.workers[identifier].join(15)
        self.assertEqual(manager.jobs[identifier]['status'],'ready',manager.jobs[identifier])
        return identifier

    def test_folder_copy_conflicts_are_renamed_and_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source,destination=self.setup_files(root);(destination/'source').mkdir();(destination/'source/keep.txt').write_text('keep')
            manager=Transfers(root/'jobs');identifier=self.ready(manager,source,destination)
            manager.launch(identifier,'COPIER');manager.workers[identifier].join(15)
            self.assertEqual(manager.jobs[identifier]['status'],'complete',manager.jobs[identifier]);self.assertEqual(manager.jobs[identifier]['done'],2)
            self.assertEqual((destination/'source (copie 2)/folder/a.txt').read_bytes(),(source/'folder/a.txt').read_bytes());self.assertEqual((destination/'source/keep.txt').read_text(),'keep')

    def test_move_checks_data_then_removes_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source,destination=self.setup_files(root);manager=Transfers(root/'jobs');identifier=self.ready(manager,source,destination,'move')
            with self.assertRaises(ValueError):manager.launch(identifier,'COPIER')
            manager.launch(identifier,'DEPLACER');manager.workers[identifier].join(15)
            self.assertEqual(manager.jobs[identifier]['status'],'complete',manager.jobs[identifier]);self.assertFalse(source.exists());self.assertTrue((destination/'source/folder/a.txt').is_file())

    def test_source_changes_and_late_destination_collisions_keep_originals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'source.txt';source.write_text('original');destination=root/'target';destination.mkdir();manager=Transfers(root/'jobs')
            identifier=self.ready(manager,source,destination,'move');source.write_text('changed')
            manager.launch(identifier,'DEPLACER');manager.workers[identifier].join(15)
            self.assertEqual(source.read_text(),'changed');self.assertEqual(manager.jobs[identifier]['errors'],1)
            identifier=self.ready(manager,source,destination,'move');(destination/'source.txt').write_text('existing')
            manager.launch(identifier,'DEPLACER');manager.workers[identifier].join(15)
            self.assertEqual(source.read_text(),'changed');self.assertEqual((destination/'source.txt').read_text(),'existing')

    def test_cancel_while_paused_never_deletes_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source,destination=self.setup_files(root);manager=Transfers(root/'jobs');identifier=self.ready(manager,source,destination,'move')
            manager.events[identifier][1].set();manager.launch(identifier,'DEPLACER');manager.control(identifier,'pause');manager.control(identifier,'cancel');manager.workers[identifier].join(15)
            self.assertEqual(manager.jobs[identifier]['status'],'cancelled');self.assertTrue((source/'folder/a.txt').exists())
            restored=Transfers(root/'jobs');self.assertEqual(restored.jobs[identifier]['status'],'cancelled')

    def test_recursive_target_and_application_data_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source,destination=self.setup_files(root);manager=Transfers(root/'jobs')
            with self.assertRaises(ValueError):manager.prepare([str(source)],str(source/'folder'))
            hidden=source/'.atlas';hidden.mkdir()
            with self.assertRaises(ValueError):manager.prepare([str(hidden)],str(destination))

    def test_changed_open_handle_cannot_copy_other_data_then_delete_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'source.txt';source.write_bytes(b'original');other=root/'other.txt';other.write_bytes(b'replaced');destination=root/'target';destination.mkdir()
            manager=Transfers(root/'jobs');identifier=self.ready(manager,source,destination,'move');original_open=Path.open
            def replaced(path,*args,**kwargs):
                return original_open(other,*args,**kwargs) if path==source and args and args[0]=='rb' else original_open(path,*args,**kwargs)
            with patch.object(Path,'open',new=replaced):
                manager.launch(identifier,'DEPLACER');manager.workers[identifier].join(15)
            self.assertTrue(source.exists());self.assertFalse((destination/source.name).exists());self.assertEqual(manager.jobs[identifier]['errors'],1)


class StorageSafetyTests(unittest.TestCase):
    def disk(self):
        return {'Number':4,'Name':'USB test','BusType':'USB','IsBoot':False,'IsSystem':False,'IsReadOnly':False,'IsOffline':False,'UniqueId':'USB-TEST-ONLY','Size':32*1024**3,'PartitionStyle':'GPT','Partitions':[{'Number':1,'Offset':1048576,'Size':16*1024**3,'DriveLetter':'R','Type':'Basic','IsBoot':False,'IsSystem':False,'IsHidden':False,'FileSystem':'NTFS','VolumeId':'volume-test'}]}

    def test_system_internal_and_nonempty_conversion_are_blocked(self):
        disk=self.disk()
        for key,value in [('IsBoot',True),('IsSystem',True),('BusType','NVMe'),('IsReadOnly',True),('IsOffline',True),('UniqueId','')]:
            bad=copy.deepcopy(disk);bad[key]=value
            with self.assertRaises(ValueError):validate_storage('usb_format',{'partition':1,'filesystem':'NTFS'},bad)
        with self.assertRaises(ValueError):validate_storage('usb_gpt',{},disk)
        disk['Partitions']=[];spec=validate_storage('usb_mbr',{},disk);command=script('usb_mbr',spec)
        self.assertIn('if($parts.Count)',command);self.assertNotIn('Clear-Disk',command)

    def test_format_and_resize_bind_disk_and_partition_identity(self):
        disk=self.disk();spec=validate_storage('usb_format',{'partition':1,'filesystem':'exFAT','label':'DATA'},disk);command=script('usb_format',spec)
        for guard in ['UniqueId','IsSystem','partition_offset','partition_size','volume_id','Get-BitLockerVolume','Win32_PageFileUsage']:self.assertIn(guard,command)
        disk['Partitions'][0]['Size']=40*1024**3
        with self.assertRaises(ValueError):validate_storage('usb_format',{'partition':1,'filesystem':'FAT32'},disk)
        with self.assertRaises(ValueError):validate_storage('usb_resize',{'partition':1,'size':'bad'},disk)

    def test_server_and_command_injection_are_rejected(self):
        for value in ['server;calc','\\\\server\\share','https://server','server\n','..','localhost & whoami']:
            with self.assertRaises(ValueError):server_name(value)
        with self.assertRaises(ValueError):script('anything',{})
        with self.assertRaises(ValueError):script('usb_format',{'action':'usb_format','disk':4})

    @unittest.skipUnless(os.name=='nt','Windows PowerShell parser')
    def test_generated_scripts_parse_without_executing_any_command(self):
        disk=self.disk();spec=validate_storage('usb_format',{'partition':1,'filesystem':'exFAT','label':'DATA'},disk)
        scripts={}
        for action in ['usb_format','usb_resize','usb_partition','usb_gpt','usb_mbr','rescan_devices']:
            scripts[action]=script(action,{**spec,'size':1024**3,'action':action})
        for action in ['share_printer','share_remove','print_suspend','print_resume','print_cancel']:
            scripts[action]=script(action,{'action':action,'printer':'Test','name':'Test','job':1,'submitted':'123','document':'Test','server':''})
        scripts['printing']=PRINT_SCRIPT
        scripts['connect_printer']=script('connect_printer',{'action':'connect_printer','name':'Test','driver':'Test','address':'192.168.1.50'})
        from atlas.memory import PROCESS_SCRIPT,process_script
        scripts['memory_inventory']=PROCESS_SCRIPT
        for action in ('check','close','trim'):
            scripts['process_'+action]=process_script({'id':12345,'start':'123'},action)
        for action in ('service_stop','service_start'):
            scripts[action]=script(action,{'action':action,'service':'MapsBroker'})
        for action in ('antivirus_full','antivirus_update','antivirus_custom'):
            scripts[action]=script(action,{'action':action,'path':str(Path(tempfile.gettempdir()))})
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'scripts.json';file.write_text(json.dumps(scripts),encoding='utf-8')
            result=powershell_json(ps_data({'path':str(file)})+"$out=@();$scripts=Get-Content -LiteralPath $a.path -Raw|ConvertFrom-Json;$scripts.PSObject.Properties|ForEach-Object {$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseInput([string]$_.Value,[ref]$tokens,[ref]$errors);$out+=@{action=$_.Name;errors=@($errors|ForEach-Object {$_.Message})}};@{results=$out}|ConvertTo-Json -Depth 5 -Compress",30)
        self.assertTrue(all(not value['errors'] for value in result['results']),result)


class PrintingTests(unittest.TestCase):
    def test_print_preview_confirmation_and_changed_document_do_not_submit(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'note.txt';file.write_text('fixture')
            manager=Printing()
            with patch('atlas.printing.powershell_json',return_value={'printers':[{'Name':'Test printer'}]}):
                plan=manager.preview(str(file),'Test printer')
                with self.assertRaises(ValueError):manager.launch(plan['token'],'wrong')
                plan=manager.preview(str(file),'Test printer');file.write_text('changed')
                with self.assertRaises(ValueError):manager.launch(plan['token'],'IMPRIMER')
            self.assertFalse(manager.snapshot()['jobs'])
            program=Path(tmp)/'program.exe';program.write_bytes(b'fixture')
            with self.assertRaises(ValueError):manager.preview(str(program),'Test printer')
