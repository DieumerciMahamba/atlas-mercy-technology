import base64
import hashlib
import http.client
import json
import ssl
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas.quickshare import QuickShare,private_ip,safe_name


class QuickShareTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='atlas-https-test-');self.root=Path(self.temp.name);self.inbox=self.root/'inbox';self.inbox.mkdir()
        self.patches=[patch('atlas.quickshare.private_ip',side_effect=lambda value:value),patch('atlas.quickshare.local_addresses',return_value=['127.0.0.1']),patch.object(QuickShare,'_advertise',return_value=None)]
        for item in self.patches:item.start()
        self.manager=QuickShare(self.root/'sessions');self.manager.start(str(self.inbox),'127.0.0.1',quota=1024**2)

    def tearDown(self):
        self.manager.stop()
        deadline=time.monotonic()+5
        while time.monotonic()<deadline and self.manager.session['folder'].exists():time.sleep(.1)
        for item in reversed(self.patches):item.stop()
        self.temp.cleanup()

    def request(self,method,path,body=None,token='',headers=None):
        connection=http.client.HTTPSConnection('127.0.0.1',self.manager.session['port'],context=ssl._create_unverified_context(),timeout=5)
        values={'X-Atlas-Share-Token':token,**(headers or {})}
        if isinstance(body,dict):body=json.dumps(body).encode();values['Content-Type']='application/json'
        connection.request(method,path,body,values);response=connection.getresponse();data=response.read();status=response.status;connection.close()
        try:data=json.loads(data)
        except (ValueError,UnicodeError):pass
        return status,data

    def pair(self):
        status,result=self.request('POST','/pair',{'pin':self.manager.session['pin'],'invite':self.manager.session['invite'],'name':'Test phone'})
        self.assertEqual(status,200);return result['token']

    def test_local_diagnostic_and_visited_page_are_distinct_from_authorization(self):
        self.manager.diagnose();self.manager.diagnostic_worker.join(8)
        state=self.manager.snapshot();self.assertTrue(state['diagnostic']['local_https']);self.assertFalse(state['visitors']);self.assertFalse(state['pairs'])
        self.assertEqual(self.request('GET','/')[0],200);self.assertTrue(self.manager.snapshot()['visitors']);self.assertFalse(self.manager.snapshot()['pairs'])

    def test_two_receivers_never_share_same_windows_listener(self):
        other=QuickShare(self.root/'other-receiver')
        try:
            other.start(str(self.inbox),'127.0.0.1',quota=1024**2)
            self.assertNotEqual(self.manager.session['port'],other.session['port'])
            self.manager.diagnose();other.diagnose();self.manager.diagnostic_worker.join(10);other.diagnostic_worker.join(10)
            self.assertTrue(self.manager.diagnostic['local_https'],self.manager.diagnostic);self.assertTrue(other.diagnostic['local_https'],other.diagnostic)
        finally:other.stop()

    def test_changed_adapter_withdraws_link_and_qr(self):
        self.manager.network.data.update(status='complete',interfaces=[],updated=time.time()+1)
        state=self.manager.snapshot();self.assertTrue(state['network_changed']);self.assertFalse(state['url'])
        with self.assertRaises(ValueError):self.manager.qr()

    def test_discovered_pc_needs_fingerprint_check_and_receiver_consent(self):
        url=self.manager.session['url'].split('/#')[0]+'/#fp='+self.manager.session['fingerprint']
        with self.assertRaises(ValueError):self.manager.send(url,self.manager.session['pin'],[],text='must not send')
        self.manager.send(url,self.manager.session['pin'],[],text='Receiver consent fixture',fingerprint_confirmed=True)
        deadline=time.monotonic()+25
        while not self.manager.snapshot()['pairs'] and time.monotonic()<deadline:time.sleep(.05)
        pairs=self.manager.snapshot()['pairs'];self.assertTrue(pairs,self.manager.sender);self.assertEqual(pairs[0]['status'],'pending');self.assertFalse(self.manager.session['texts'])
        self.manager.approve(pairs[0]['id'],True)
        while self.manager.sender['status']=='sending' and time.monotonic()<deadline:time.sleep(.05)
        self.assertEqual(self.manager.sender['status'],'complete',self.manager.sender);self.assertEqual(self.manager.session['texts'][0]['text'],'Receiver consent fixture')

    def test_https_pairing_file_unicode_conflicts_text_and_isolation(self):
        self.assertEqual(self.request('GET','/offer')[0],403)
        self.assertEqual(self.request('POST','/pair',{'pin':'WRONG'})[0],403)
        token=self.pair();content=b'Atlas transfer verified'
        headers={'X-File-Name':base64.b64encode('école.txt'.encode()).decode(),'X-File-SHA256':hashlib.sha256(content).hexdigest()}
        self.assertEqual(self.request('POST','/upload',content,token,headers)[0],200)
        self.assertEqual(self.request('POST','/upload',content,token,headers)[0],200)
        self.assertEqual((self.inbox/'école.txt').read_bytes(),content);self.assertEqual((self.inbox/'école (reçu 2).txt').read_bytes(),content)
        self.assertEqual(self.request('POST','/text',{'text':'A\tB\n1\t2'},token)[0],200)
        self.assertEqual(self.manager.snapshot()['texts'][0]['text'],'A\tB\n1\t2')
        self.assertEqual(self.request('GET','/api/system',token=token)[0],404)
        self.assertEqual(self.request('GET','/offer',token=token,headers={'Origin':'https://evil.invalid'})[0],403)

    def test_manual_pairing_requires_receiver_approval_and_pin_is_rate_limited(self):
        status,pair=self.request('POST','/pair',{'pin':self.manager.session['pin']})
        self.assertEqual(pair['status'],'pending');self.assertFalse(pair.get('token'))
        self.manager.approve(pair['id'],True)
        status,result=self.request('GET','/pair/status?id='+pair['id']);self.assertTrue(result['token'])
        for _ in range(5):self.request('POST','/pair',{'pin':'wrong'})
        self.assertEqual(self.request('POST','/pair',{'pin':'wrong'})[0],429)

    def test_quota_hash_and_unsafe_names_refuse_incomplete_publication(self):
        token=self.pair();header={'X-File-Name':base64.b64encode(b'bad.txt').decode(),'X-File-SHA256':'0'*64}
        self.assertEqual(self.request('POST','/upload',b'content',token,header)[0],400)
        self.assertFalse((self.inbox/'bad.txt').exists());self.assertFalse(list(self.inbox.glob('*.partial')))
        header={'X-File-Name':base64.b64encode(b'../outside.txt').decode()}
        self.assertEqual(self.request('POST','/upload',b'content',token,header)[0],400)
        header={'X-File-Name':base64.b64encode(b'oversized.txt').decode()}
        self.assertEqual(self.request('POST','/upload/check',{'name':'oversized.txt','size':1024**2+1},token)[0],400)
        self.assertFalse((self.inbox/'oversized.txt').exists());self.assertEqual(self.manager.session['streams'],0)

    def test_native_sender_checks_certificate_and_sends_file_and_text(self):
        file=self.root/'outgoing.txt';file.write_bytes(b'PC to PC')
        self.manager.send(self.manager.session['url'],self.manager.session['pin'],[str(file)],'Message entre ordinateurs')
        deadline=time.monotonic()+10
        while self.manager.sender['status']=='sending' and time.monotonic()<deadline:time.sleep(.1)
        self.assertEqual(self.manager.sender['status'],'complete',self.manager.sender);self.assertEqual((self.inbox/file.name).read_bytes(),file.read_bytes())
        wrong=self.manager.session['url'].split('&fp=')[0]+'&fp='+'0'*64
        self.manager.send(wrong,self.manager.session['pin'],[str(file)])
        while self.manager.sender['status']=='sending' and time.monotonic()<deadline:time.sleep(.1)
        self.assertEqual(self.manager.sender['status'],'error');self.assertIn('Certificat',self.manager.sender['error'])

    def test_stop_revokes_tokens_and_expired_sessions_refuse_access(self):
        token=self.pair();self.manager.session['expires']=time.time()-1
        self.assertEqual(self.request('GET','/offer',token=token)[0],410)
        self.manager.stop();self.assertFalse(self.manager.snapshot()['active']);self.assertFalse(self.manager.session['tokens'])

    def test_persistent_pairing_dpapi_restore_and_revocation(self):
        self.manager.stop();time.sleep(1)
        self.manager.start(str(self.inbox),'127.0.0.1',persistent=True)
        original_port=self.manager.session['port'];original_fingerprint=self.manager.session['fingerprint']
        status,pair=self.request('POST','/pair',{'pin':self.manager.session['pin'],'invite':self.manager.session['invite'],'name':'Trusted test device','remember':True})
        self.assertEqual(pair['status'],'pending');self.assertFalse(pair.get('token'))
        self.manager.approve(pair['id'],True);_,pair=self.request('GET','/pair/status?id='+pair['id']);credential=pair['credential']
        encrypted=(self.root/'sessions/approved-devices.dpapi').read_bytes();self.assertNotIn(credential['secret'].encode(),encrypted);self.assertNotIn(b'PRIVATE KEY',encrypted)
        self.manager.stop();time.sleep(1);self.manager=QuickShare(self.root/'sessions');self.manager.start(str(self.inbox),'127.0.0.1',persistent=True)
        self.assertEqual(self.manager.session['port'],original_port);self.assertEqual(self.manager.session['fingerprint'],original_fingerprint)
        status,result=self.request('POST','/device/auth',credential);self.assertEqual(status,200);self.assertTrue(result['token'])
        self.manager.revoke(credential['id']);self.assertEqual(self.request('GET','/offer',token=result['token'])[0],403);self.assertEqual(self.request('POST','/device/auth',credential)[0],403)

    def test_mobile_print_request_requires_received_supported_file(self):
        token=self.pair();header={'X-File-Name':base64.b64encode(b'note.txt').decode()}
        self.assertEqual(self.request('POST','/print-request',{'name':'note.txt'},token)[0],400)
        self.assertEqual(self.request('POST','/upload',b'Only a fixture',token,header)[0],200)
        self.assertEqual(self.request('POST','/print-request',{'name':'note.txt'},token)[0],200)
        self.assertEqual(self.manager.snapshot()['print_requests'][0]['status'],'pending')
        self.assertEqual(self.request('POST','/print-request',{'name':'program.exe'},token)[0],400)


class ShareValidationTests(unittest.TestCase):
    def test_private_lan_and_windows_filename_rules(self):
        self.assertEqual(private_ip('192.168.2.5'),'192.168.2.5')
        for address in ['8.8.8.8','127.0.0.1','169.254.169.254','example.com','::1']:
            with self.assertRaises(ValueError):private_ip(address)
        for name in ['../a','a:b.txt','CON','LPT1.txt','a.','.atlas-runtime','x\\y']:
            with self.assertRaises(ValueError):safe_name(name)
