"""Explicit, expiring HTTPS sharing. Separate from the loopback administration API."""
from __future__ import annotations

import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import shutil
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs,urlsplit,quote

from atlas.filesystem import checked_path,fingerprint,stat_fingerprint
from atlas.engine import APP_ROOT
from atlas.device_trust import DeviceTrust
from atlas.share_network import ShareNetwork

NETWORKS=tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
DISCOVERY_PORT=37947
SHARE_PORT=38443
WEB_ROOT=Path(getattr(sys,'_MEIPASS',APP_ROOT))/'web'


def private_ip(value):
    try:address=ipaddress.ip_address(value)
    except ValueError:raise ValueError('Adresse IPv4 privée requise.') from None
    if address.version!=4 or not any(address in network for network in NETWORKS):raise ValueError('Le partage rapide est réservé aux adresses IPv4 privées du réseau local.')
    return str(address)


def local_addresses():
    result=[]
    try:
        for record in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET):
            try:result.append(private_ip(record[4][0]))
            except ValueError:pass
    except OSError:pass
    return list(dict.fromkeys(result))


def safe_name(value):
    if not isinstance(value,str) or value!=Path(value).name or value in {'','.','..'} or len(value)>200 or any(ord(c)<32 or c in '/\\:*?"<>|' for c in value) or value.endswith((' ','.')):
        raise ValueError('Nom de fichier invalide.')
    if value.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(10)),*(f'LPT{i}' for i in range(10))}:
        raise ValueError('Nom Windows réservé.')
    if value.startswith('.atlas-'):raise ValueError('Nom réservé à Atlas.')
    return value


def certificate(folder,address,days=0):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Atlas temporary local sharing')])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+(datetime.timedelta(days=days) if days else datetime.timedelta(hours=1))).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]),False).sign(key,hashes.SHA256()))
    key_file=folder/'session.key';cert_file=folder/'session.crt'
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_file,key_file,cert.fingerprint(hashes.SHA256()).hex()


class ShareHandler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def setup(self):self.request.settimeout(30);super().setup()
    @property
    def session(self):return self.server.session

    def reply(self,data,status=200,mime='application/json; charset=utf-8'):
        body=json.dumps(data,ensure_ascii=False).encode() if isinstance(data,(dict,list)) else data
        self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");self.end_headers();self.wfile.write(body)

    def origin_valid(self):
        return self.headers.get('Host')==self.server.authority and self.headers.get('Origin',self.server.origin)==self.server.origin

    def valid(self):
        session=self.session
        if time.time()>=session['expires'] or session['stopped']:return False
        return self.origin_valid() and self.headers.get('X-Atlas-Share-Token','') in session['tokens']

    def body(self,limit=65536):
        length=int(self.headers.get('Content-Length','0'))
        if not 0<length<=limit or self.headers.get('Transfer-Encoding'):raise ValueError('Message trop volumineux ou incomplet.')
        return json.loads(self.rfile.read(length))

    def do_GET(self):
        sent_headers=False
        try:
            if not self.origin_valid():return self.reply({'error':'Origine refusée.'},403)
            if self.session['stopped'] or time.time()>=self.session['expires']:return self.reply({'error':'Session expirée.'},410)
            parsed=urlsplit(self.path)
            if parsed.path=='/health':return self.reply({'atlas':'share-v1'})
            if parsed.path=='/':
                with self.server.manager.lock:
                    self.session['visitors'][self.client_address[0]]=time.time()
                    if len(self.session['visitors'])>32:self.session['visitors'].pop(next(iter(self.session['visitors'])))
            if parsed.path in {'/','/phone.js','/phone.css'}:
                name={'/':'phone.html','/phone.js':'phone.js','/phone.css':'phone.css'}[parsed.path]
                return self.reply((WEB_ROOT/name).read_bytes(),mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}[Path(name).suffix])
            if parsed.path=='/pair/status':
                key=parse_qs(parsed.query).get('id',[''])[0]
                with self.server.manager.lock:pair=self.session['pairs'].get(key)
                if not pair or time.time()>pair['expires']:return self.reply({'status':'expired'})
                return self.reply({'status':pair['status'],'token':pair.get('token',''),'credential':pair.get('credential')})
            ticket=parse_qs(parsed.query).get('ticket',[''])[0]
            with self.server.manager.lock:download_ticket=self.session['tickets'].pop(ticket,None) if parsed.path=='/download' and ticket else None
            authorized_ticket=download_ticket and download_ticket['expires']>time.time() and download_ticket['peer']==self.client_address[0] and download_ticket['token'] in self.session['tokens']
            if not self.valid() and not authorized_ticket:return self.reply({'error':'Appareil non autorisé.'},403)
            if parsed.path=='/ticket':
                identifier=parse_qs(parsed.query).get('id',[''])[0]
                if identifier not in self.session['offers']:raise ValueError('Fichier non partagé.')
                ticket=secrets.token_urlsafe(32)
                with self.server.manager.lock:
                    self.session['tickets']={k:v for k,v in self.session['tickets'].items() if v['expires']>time.time()}
                    if len(self.session['tickets'])>=128:raise ValueError('Trop de téléchargements en attente.')
                    self.session['tickets'][ticket]={'id':identifier,'expires':time.time()+60,'peer':self.client_address[0],'token':self.headers.get('X-Atlas-Share-Token','')}
                return self.reply({'url':'/download?ticket='+ticket})
            if parsed.path=='/offer':
                with self.server.manager.lock:result={'text':self.session['offered_text'],'files':[{'id':key,'name':row['name'],'size':row['size']} for key,row in self.session['offers'].items()],'expires':self.session['expires'],'persistent':self.session.get('persistent',False),'fingerprint':self.session['fingerprint']}
                return self.reply(result)
            if parsed.path=='/download':
                identifier=download_ticket['id'] if authorized_ticket else parse_qs(parsed.query).get('id',[''])[0];row=self.session['offers'].get(identifier)
                if not row:raise ValueError('Fichier non partagé.')
                path=checked_path(row['path'],write=True)
                if fingerprint(path)!=row['identity']:raise ValueError('Le fichier partagé a changé ; demandez un nouveau partage.')
                if not self.server.slots.acquire(blocking=False):return self.reply({'error':'Deux échanges sont déjà actifs. Réessayez dans un instant.'},429)
                with self.server.manager.lock:self.session['streams']+=1
                try:
                    with path.open('rb') as file:
                        if stat_fingerprint(os.fstat(file.fileno()))!=row['identity']:raise ValueError('Le fichier ouvert a changé depuis le partage.')
                        self.send_response(200);self.send_header('Content-Type','application/octet-stream');self.send_header('Content-Disposition',"attachment; filename*=UTF-8''"+quote(path.name));self.send_header('Content-Length',str(row['size']));self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.end_headers();sent_headers=True
                        remaining=row['size']
                        while remaining:
                            if self.session['stopped'] or time.time()>=self.session['expires'] or (download_ticket['token'] if authorized_ticket else self.headers.get('X-Atlas-Share-Token','')) not in self.session['tokens']:raise InterruptedError('Session fermée ou accès révoqué.')
                            chunk=file.read(min(1024*1024,remaining))
                            if not chunk:raise ValueError('Fichier devenu incomplet.')
                            self.wfile.write(chunk);remaining-=len(chunk)
                    with self.server.manager.lock:self.session['sent']+=1
                finally:
                    with self.server.manager.lock:self.session['streams']-=1
                    self.server.slots.release()
                return
            return self.reply({'error':'Ressource inconnue.'},404)
        except (OSError,ValueError,KeyError) as exc:
            if sent_headers:self.close_connection=True;return
            try:self.reply({'error':str(exc)},400)
            except OSError:pass

    def do_POST(self):
        temporary=None;slot=False;reserved=0;counted=False
        def finish_upload():
            nonlocal temporary,slot
            if temporary:
                try:temporary.unlink(missing_ok=True);temporary=None
                except OSError:pass
            if slot:
                with self.server.manager.lock:
                    self.session['reserved']-=reserved
                    if counted:self.session['streams']-=1
                self.server.slots.release();slot=False
        try:
            manager=self.server.manager;session=self.session
            if not self.origin_valid():return self.reply({'error':'Origine refusée.'},403)
            if session['stopped'] or time.time()>=session['expires']:return self.reply({'error':'Session expirée.'},410)
            path=urlsplit(self.path).path
            if path=='/device/auth':
                if not session.get('persistent'):return self.reply({'error':'Cette session temporaire exige son propre code.'},403)
                data=self.body(2048);peer=self.client_address[0]
                with manager.lock:
                    if session['attempts'].get(peer,0)>=5:return self.reply({'error':'Trop de tentatives.'},429)
                    try:device=manager.trust.authenticate(data.get('id'),data.get('secret'))
                    except ValueError:
                        session['attempts'][peer]=session['attempts'].get(peer,0)+1
                        return self.reply({'error':'Accès mémorisé refusé ou révoqué.'},403)
                    for old,identifier in list(session['device_tokens'].items()):
                        if identifier==device['id']:session['tokens'].discard(old);session['device_tokens'].pop(old,None)
                    token=secrets.token_urlsafe(32);session['tokens'].add(token);session['device_tokens'][token]=device['id']
                return self.reply({'token':token})
            if path=='/pair':
                data=self.body(2048);ip=self.client_address[0]
                with manager.lock:
                    attempts=session['attempts'].get(ip,0)
                    if attempts>=5 or session['bad_attempts']>=40:return self.reply({'error':'Trop de tentatives ; créez une nouvelle session sur le PC.'},429)
                    if not hmac.compare_digest(str(data.get('pin','')),session['pin']):
                        session['attempts'][ip]=attempts+1;session['bad_attempts']+=1;return self.reply({'error':'Code d’accès incorrect.'},403)
                    session['pairs']={k:p for k,p in session['pairs'].items() if p['expires']>time.time()}
                    if len(session['pairs'])>=64 or len(session['tokens'])>=256:raise ValueError('Nombre maximal d’appareils pour cette session atteint.')
                    identifier=secrets.token_urlsafe(24)
                    remember=data.get('remember') is True and session.get('persistent',False)
                    trusted=hmac.compare_digest(str(data.get('invite','')),session['invite']) and not remember
                    pair={'id':identifier,'name':str(data.get('name','Navigateur'))[:64],'ip':ip,'status':'approved' if trusted else 'pending','remember':remember,'expires':time.time()+120}
                    if trusted:pair['token']=secrets.token_urlsafe(32);session['tokens'].add(pair['token'])
                    session['pairs'][identifier]=pair
                    return self.reply({'id':identifier,'status':pair['status'],'token':pair.get('token','')})
            if not self.valid():return self.reply({'error':'Appareil non autorisé.'},403)
            if path=='/print-request':
                data=self.body(4096);name=safe_name(data.get('name'))
                from atlas.printing import PRINTABLE
                if Path(name).suffix.lower() not in PRINTABLE:raise ValueError('Demandes d’impression : photos JPG/PNG/BMP ou texte TXT. Un PDF/Office doit être imprimé depuis son application sur le PC.')
                with manager.lock:
                    file=next((f for f in session['files'] if f['name']==name),None)
                    if not file:raise ValueError('Envoyez le fichier au PC avant de demander son impression.')
                    if len(session['print_requests'])>=50:raise ValueError('Trop de demandes d’impression.')
                    session['print_requests'].insert(0,{'id':secrets.token_hex(16),'name':name,'path':file['path'],'peer':self.client_address[0],'created':time.time(),'status':'pending'})
                return self.reply({'ok':True,'message':'Demande reçue. Le PC choisit l’imprimante et confirme avant impression.'})
            if path=='/upload/check':
                data=self.body(2048);safe_name(data.get('name'));size=data.get('size')
                if type(size) is not int or size<0:raise ValueError('Taille de fichier invalide.')
                with manager.lock:
                    if session['received_bytes']+session['reserved']+size>session['quota']:raise ValueError('Quota de réception insuffisant pour ce fichier.')
                if size+64*1024*1024>shutil.disk_usage(session['destination']).free:raise ValueError('Espace libre insuffisant sur le PC.')
                return self.reply({'ok':True})
            if path=='/text':
                text=self.body(129*1024).get('text')
                if not isinstance(text,str) or not 0<len(text)<=32000:raise ValueError('Texte vide ou trop long (32 000 caractères maximum).')
                with manager.lock:
                    session['texts'].insert(0,{'id':secrets.token_hex(8),'text':text,'received':time.time(),'peer':self.client_address[0]});session['texts']=session['texts'][:50]
                return self.reply({'ok':True})
            if path!='/upload':return self.reply({'error':'Ressource inconnue.'},404)
            length=int(self.headers.get('Content-Length','-1'))
            name=safe_name(base64.b64decode(self.headers.get('X-File-Name',''),validate=True).decode('utf-8'))
            if length<0 or self.headers.get('Transfer-Encoding'):raise ValueError('La taille du fichier doit être annoncée.')
            if not self.server.slots.acquire(blocking=False):return self.reply({'error':'Deux échanges sont déjà actifs. Réessayez dans un instant.'},429)
            slot=True
            with manager.lock:
                if session['received_bytes']+session['reserved']+length>session['quota']:raise ValueError('Quota de réception atteint.')
                session['reserved']+=length;reserved=length;session['streams']+=1;counted=True
            destination=checked_path(session['destination'],write=True)
            if length+64*1024*1024>shutil.disk_usage(destination).free:raise ValueError('Espace libre insuffisant sur le PC.')
            temporary=destination/('.atlas-transfer-'+secrets.token_hex(16)+'.partial')
            digest=hashlib.sha256();remaining=length
            with temporary.open('xb') as output:
                while remaining:
                    if not self.valid():raise InterruptedError('Réception arrêtée, accès révoqué ou session expirée.')
                    chunk=self.rfile.read(min(1024*1024,remaining))
                    if not chunk:raise ValueError('Fichier incomplet ; aucune copie publiée.')
                    output.write(chunk);digest.update(chunk);remaining-=len(chunk)
                    with manager.lock:session['in_flight_bytes']+=len(chunk)
                output.flush();os.fsync(output.fileno())
            expected=self.headers.get('X-File-SHA256')
            if expected and not hmac.compare_digest(expected,digest.hexdigest()):raise ValueError('Empreinte du fichier incorrecte.')
            if not self.valid():raise InterruptedError('Réception arrêtée avant publication du fichier.')
            checked_path(str(destination),write=True)
            target=destination/name;number=1
            while True:
                try:
                    if os.name=='nt':os.rename(temporary,target)
                    else:os.link(temporary,target);temporary.unlink()
                    break
                except FileExistsError:
                    number+=1;target=destination/(Path(name).stem+f' (reçu {number})'+Path(name).suffix)
            temporary=None
            with manager.lock:
                session['received_bytes']+=length;session['files'].insert(0,{'name':target.name,'path':str(target),'size':length,'sha256':digest.hexdigest(),'received':time.time()});session['files']=session['files'][:100]
            finish_upload()
            return self.reply({'ok':True,'name':target.name,'size':length,'sha256':digest.hexdigest()})
        except (OSError,ValueError,KeyError) as exc:
            finish_upload()
            try:self.reply({'error':str(exc)},400)
            except OSError:pass
        finally:
            finish_upload()


class ShareServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=os.name!='nt'
    request_queue_size=8
    def server_bind(self):
        if os.name=='nt':self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()
    def __init__(self,*args,**kwargs):
        self.connections=threading.BoundedSemaphore(24)
        self.clients=set();self.clients_lock=threading.Lock()
        super().__init__(*args,**kwargs)
    def process_request(self,request,client_address):
        if not self.connections.acquire(blocking=False):self.shutdown_request(request);return
        with self.clients_lock:self.clients.add(request)
        try:super().process_request(request,client_address)
        except Exception:
            with self.clients_lock:self.clients.discard(request)
            self.connections.release();raise
    def process_request_thread(self,request,client_address):
        try:super().process_request_thread(request,client_address)
        finally:
            with self.clients_lock:self.clients.discard(request)
            self.connections.release()
    def close_clients(self):
        with self.clients_lock:clients=list(self.clients)
        for client in clients:
            try:client.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            try:client.close()
            except OSError:pass
    def handle_error(self,request,client_address):
        with self.manager.lock:self.session['connection_failures']+=1


class QuickShare:
    def __init__(self,directory):
        self.directory=Path(directory);self.lock=threading.RLock();self.server=None;self.session=None;self.sender={'status':'idle'};self.peers=[];self.discovery=None;self.sender_cancel=threading.Event()
        self.trust=DeviceTrust(self.directory)
        self.network=ShareNetwork();self.discovery_state={'status':'idle','error':'','interfaces':0};self.diagnostic={'status':'idle'};self.diagnostic_worker=None

    def snapshot(self):
        with self.lock:
            session=self.session
            network=self.network.snapshot(autorefresh=bool(session and not session['stopped']))
            changed=bool(session and network['status']=='complete' and network.get('updated',0)>session.get('started',0) and not any(i['address']==session['address'] for i in network['interfaces']))
            common={'devices':self.trust.snapshot(),'trust_error':self.trust.error,'network':network,'network_changed':changed,'discovery':dict(self.discovery_state),'diagnostic':dict(self.diagnostic)}
            if session:common.update(address=session['address'],port=session['port'],visitors=[{'address':ip,'seen':seen} for ip,seen in session['visitors'].items()],connection_failures=session['connection_failures'])
            if changed:common['url']=''
            if not session:return {'active':False,'addresses':local_addresses(),'sender':dict(self.sender),'peers':self.peers,**common}
            active=not session['stopped'] and time.time()<session['expires']
            return {'active':active,'addresses':local_addresses(),'url':session['url'] if active else '', 'pin':session['pin'] if active else '', 'fingerprint':session['fingerprint'],'expires':session['expires'],'destination':session['destination'],'received_bytes':session['received_bytes'],'in_flight_bytes':session['in_flight_bytes'],'streams':session['streams'],'files':list(session['files']),'texts':list(session['texts']),'pairs':[{k:p[k] for k in ('id','name','ip','status','remember')} for p in session['pairs'].values() if p['status']=='approved' or p['expires']>time.time()],'offered_text':session['offered_text'],'offers':[{'name':v['name'],'size':v['size']} for v in session['offers'].values()],'sent':session['sent'],'quota':session['quota'],'sender':dict(self.sender),'peers':list(self.peers),'discovery_error':session.get('discovery_error',''),'persistent':session.get('persistent',False),'print_requests':list(session['print_requests']),**common}

    @staticmethod
    def components():
        """Verify bundled QR/TLS components without opening a network listener."""
        import qrcode
        import tempfile
        code=qrcode.QRCode();code.add_data('Atlas local component check');code.make(fit=True)
        with tempfile.TemporaryDirectory(prefix='atlas-component-check-') as tmp:
            cert,key,_=certificate(Path(tmp),'127.0.0.1')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
        return {'https':True,'qr':bool(code.get_matrix()),'network_listener_started':False}

    def start(self,destination,address=None,quota=10*1024**3,paths=None,persistent=False):
        network=self.network.snapshot()
        if not address:
            if network['status']!='complete' or not network['recommended']:raise ValueError('Actualisez les réseaux puis choisissez le Wi-Fi ou le point d’accès connecté.')
            address=network['recommended']
        address=private_ip(address)
        if address not in local_addresses() and not any(i['address']==address for i in network['interfaces']):raise ValueError('Cette adresse n’est plus celle de cet ordinateur. Actualisez les réseaux.')
        target=checked_path(destination,write=True)
        if not target.is_dir() or str(target).startswith('\\\\'):raise ValueError('Choisissez un dossier local personnel de réception.')
        if type(quota) is not int or not 1024**2<=quota<=100*1024**3:raise ValueError('Quota de session invalide (1 Mio à 100 Gio).')
        if type(persistent) is not bool:raise ValueError('Mode de réception invalide.')
        offers={}
        if paths:
            if not isinstance(paths,list) or len(paths)>500:raise ValueError('500 fichiers partagés au maximum par session.')
            for value in paths:
                path=checked_path(value,write=True);data=fingerprint(path);offers[secrets.token_hex(16)]={'path':str(path),'name':path.name,'size':data['size'],'identity':data}
        with self.lock:
            if self.snapshot()['active'] or self.session and self.session['streams']:raise ValueError('Arrêtez la session de partage actuelle avant d’en créer une autre.')
            folder=self.directory/secrets.token_hex(16);folder.mkdir(parents=True,exist_ok=False)
            identity=self.trust.data.get('identity',{}) if persistent else {}
            if identity.get('address')==address and identity.get('expires',0)>time.time()+3600:
                cert=folder/'session.crt';key=folder/'session.key';cert.write_bytes(base64.b64decode(identity['certificate']));key.write_bytes(base64.b64decode(identity['key']));digest=identity['fingerprint']
            else:
                cert,key,digest=certificate(folder,address,days=365 if persistent else 0)
                identity={}
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2;context.load_cert_chain(cert,key)
            try:server=ShareServer((address,identity.get('port',SHARE_PORT)),ShareHandler)
            except OSError as exc:
                if exc.errno not in {98,10048} and getattr(exc,'winerror',None)!=10048:raise
                server=ShareServer((address,0),ShareHandler)
            server.socket=context.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
            if persistent:
                self.trust.data['identity']={'address':address,'port':server.server_port,'certificate':base64.b64encode(cert.read_bytes()).decode(),'key':base64.b64encode(key.read_bytes()).decode(),'fingerprint':digest,'expires':identity.get('expires',time.time()+365*86400)}
                try:self.trust.save()
                except Exception:
                    server.server_close();key.unlink(missing_ok=True);cert.unlink(missing_ok=True)
                    raise
            key.unlink(missing_ok=True);cert.unlink(missing_ok=True)
            origin=f'https://{address}:{server.server_port}'
            session={'destination':str(target),'address':address,'port':server.server_port,'expires':time.time()+900,'pin':str(secrets.randbelow(1000000)).zfill(6),'invite':secrets.token_urlsafe(32),'fingerprint':digest,'tokens':set(),'pairs':{},'tickets':{},'attempts':{},'bad_attempts':0,'stopped':False,'reserved':0,'streams':0,'received_bytes':0,'in_flight_bytes':0,'quota':quota,'files':[],'texts':[],'offers':offers,'offered_text':'','sent':0,'folder':folder}
            session.update(persistent=persistent,device_tokens={},print_requests=[],visitors={},connection_failures=0,started=time.time())
            self.diagnostic={'status':'idle'}
            if persistent:session['expires']=self.trust.data['identity']['expires']
            session['url']=origin+'/#invite='+session['invite']+'&fp='+digest
            server.session=session;server.manager=self;server.slots=threading.BoundedSemaphore(2);server.origin=origin;server.authority=f'{address}:{server.server_port}'
            self.server=server;self.session=session
            threading.Thread(target=server.serve_forever,daemon=True).start()
            threading.Thread(target=self._expire,args=(server,session),daemon=True).start()
            threading.Thread(target=self._advertise,args=(session,),daemon=True).start()
        return self.snapshot()

    def _expire(self,server,session):
        while not session['stopped'] and time.time()<session['expires']:time.sleep(.5)
        session['stopped']=True;server.shutdown();server.close_clients();server.server_close()
        for name in ('session.key','session.crt'):
            try:(session['folder']/name).unlink(missing_ok=True)
            except OSError:pass
        try:session['folder'].rmdir()
        except OSError:pass

    def stop(self):
        with self.lock:
            if self.session:self.session['stopped']=True;self.session['tokens'].clear()
            server=self.server
        if server:server.shutdown();server.close_clients();server.server_close()
        return {'ok':True}

    def approve(self,identifier,approve):
        with self.lock:
            pair=(self.session or {}).get('pairs',{}).get(identifier)
            if not pair or pair['expires']<time.time() or pair['status']!='pending':raise ValueError('Demande expirée ou déjà traitée.')
            pair['status']='approved' if approve else 'denied'
            if approve:
                if pair.get('remember'):pair['credential']=self.trust.enroll(pair['name'])
                pair['token']=secrets.token_urlsafe(32);self.session['tokens'].add(pair['token'])
                if pair.get('credential'):self.session['device_tokens'][pair['token']]=pair['credential']['id']
        return {'ok':True}

    def revoke(self,identifier):
        with self.lock:
            self.trust.revoke(identifier)
            if self.session:
                for token,device in list(self.session['device_tokens'].items()):
                    if device==identifier:self.session['tokens'].discard(token);self.session['device_tokens'].pop(token,None)
        return {'ok':True}

    def dismiss_print(self,identifier):
        with self.lock:
            request=next((r for r in (self.session or {}).get('print_requests',[]) if r['id']==identifier),None)
            if not request:raise ValueError('Demande d’impression introuvable.')
            request['status']='reviewed'
        return {'ok':True}

    def publish_text(self,text):
        if not isinstance(text,str) or len(text)>32000:raise ValueError('32 000 caractères maximum.')
        with self.lock:
            if not self.snapshot()['active']:raise ValueError('Ouvrez d’abord une session de partage.')
            self.session['offered_text']=text
        return {'ok':True}

    def add_offers(self,paths):
        if not isinstance(paths,list) or not 1<=len(paths)<=500:raise ValueError('Choisissez de 1 à 500 fichiers.')
        rows=[]
        for value in paths:
            path=checked_path(value,write=True);identity=fingerprint(path);rows.append({'path':str(path),'name':path.name,'size':identity['size'],'identity':identity})
        with self.lock:
            if not self.snapshot()['active']:raise ValueError('Ouvrez d’abord une session de partage.')
            if len(self.session['offers'])+len(rows)>500:raise ValueError('500 fichiers proposés au maximum.')
            for row in rows:
                if not any(r['path']==row['path'] for r in self.session['offers'].values()):self.session['offers'][secrets.token_hex(16)]=row
        return {'ok':True}

    def qr(self):
        state=self.snapshot()
        if not state['active']:raise ValueError('Aucune session à scanner.')
        if state['network_changed']:raise ValueError('Le réseau a changé. Fermez cette session et créez un nouveau QR code sur le réseau connecté.')
        import qrcode
        code=qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,border=4);code.add_data(state['url']);code.make(fit=True)
        return {'matrix':code.get_matrix()}

    def _advertise(self,session):
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);sock.bind((session['address'],DISCOVERY_PORT));sock.settimeout(1)
                while not session['stopped'] and time.time()<session['expires']:
                    try:
                        packet,peer=sock.recvfrom(2048);request=json.loads(packet)
                        private_ip(peer[0])
                        if not isinstance(request,dict) or request.get('atlas')!='discover-v1' or not isinstance(request.get('nonce'),str) or len(request['nonce'])!=32:continue
                        answer={'atlas':'offer-v1','nonce':request['nonce'],'name':socket.gethostname(),'port':session['port'],'expires':session['expires'],'fingerprint':session['fingerprint']}
                        sock.sendto(json.dumps(answer).encode(),peer)
                    except (socket.timeout,ValueError,UnicodeError):continue
        except OSError as exc:
            with self.lock:session['discovery_error']='Découverte réseau indisponible ; utilisez le QR code ou le lien. '+str(exc)

    def discover(self):
        if self.discovery and self.discovery.is_alive():return {'ok':True}
        def work():
            try:
                interfaces=self.network.snapshot()['interfaces']
                if not interfaces:raise ValueError('Actualisez les réseaux connectés avant de chercher les sessions Atlas.')
                interfaces=interfaces[:16];found={};errors=[]
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    for items,error in pool.map(self._discover_interface,interfaces):
                        for item in items:found[(item['address'],item['port'])]=item
                        if error:errors.append(error)
                with self.lock:
                    self.peers=list(found.values())[:64];self.discovery_state={'status':'complete','interfaces':len(interfaces),'error':' / '.join(errors)[:400],'updated':time.time()}
            except Exception as exc:
                with self.lock:self.discovery_state={'status':'error','error':str(exc),'interfaces':0}
        with self.lock:self.discovery_state={'status':'searching','error':'','interfaces':0}
        self.discovery=threading.Thread(target=work,daemon=True);self.discovery.start();return {'ok':True}

    def _discover_interface(self,interface):
        found={};nonce=secrets.token_hex(16)
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1);sock.settimeout(.3);sock.bind((interface['address'],0))
                targets={x for x in (interface.get('broadcast'),interface.get('gateway')) if x and x!=interface['address']}
                for address in targets:sock.sendto(json.dumps({'atlas':'discover-v1','nonce':nonce}).encode(),(address,DISCOVERY_PORT))
                deadline=time.monotonic()+3
                while time.monotonic()<deadline:
                    try:
                        packet,peer=sock.recvfrom(2048);data=json.loads(packet);private_ip(peer[0]);fp=data.get('fingerprint','') if isinstance(data,dict) else ''
                        if ipaddress.ip_address(peer[0]) not in ipaddress.ip_network(interface['network']):continue
                        if isinstance(data,dict) and data.get('atlas')=='offer-v1' and data.get('nonce')==nonce and type(data.get('port')) is int and 1024<=data['port']<=65535 and type(data.get('expires')) in {int,float} and data['expires']>time.time() and isinstance(fp,str) and len(fp)==64 and all(c in '0123456789abcdef' for c in fp):
                            if self.session and peer[0]==self.session['address'] and data['port']==self.session['port']:continue
                            found[(peer[0],data['port'])]={'name':str(data.get('name','Atlas'))[:64],'address':peer[0],'port':data['port'],'interface':interface['name'],'url':f"https://{peer[0]}:{data['port']}/#fp={fp}",'fingerprint':fp}
                            if len(found)>=64:break
                    except (socket.timeout,ValueError,UnicodeError):continue
            return list(found.values()),''
        except OSError:return [],interface['name']+' : découverte UDP indisponible ; le QR code reste utilisable si HTTPS est accessible.'

    def diagnose(self):
        with self.lock:
            if self.diagnostic_worker and self.diagnostic_worker.is_alive():return {'ok':True}
            if not self.session or not self.snapshot()['active']:raise ValueError('Ouvrez une réception pour tester son lien exact.')
            session=self.session;self.diagnostic={'status':'running'}
        def work():
            result={'status':'complete','local_https':False,'time':time.time(),'error':''}
            connection=None
            try:
                context=ssl._create_unverified_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
                connection=http.client.HTTPSConnection(session['address'],session['port'],context=context,timeout=4);connection.connect()
                if not hmac.compare_digest(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest(),session['fingerprint']):raise ValueError('Le certificat local ne correspond pas à cette session.')
                connection.request('GET','/health');response=connection.getresponse()
                if response.status!=200 or json.loads(response.read(1024)).get('atlas')!='share-v1':raise ValueError('Le service de partage ne répond pas correctement.')
                result['local_https']=True
            except Exception as exc:result['error']=str(exc)
            finally:
                if connection:connection.close()
            with self.lock:
                if self.session is session:self.diagnostic=result
        self.diagnostic_worker=threading.Thread(target=work,daemon=True);self.diagnostic_worker.start();return {'ok':True}

    def send(self,url,pin,paths,text='',fingerprint_confirmed=False):
        parsed=urlsplit(url);host=private_ip(parsed.hostname or '')
        params=parse_qs(parsed.fragment);digest=params.get('fp',[''])[0];invite=params.get('invite',[''])[0]
        if parsed.scheme!='https' or parsed.username or parsed.password or not parsed.port or not 1024<=parsed.port<=65535 or parsed.path not in {'','/'} or parsed.query or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest) or invite and len(invite)<32:
            raise ValueError('Collez le lien complet du destinataire (avec empreinte et invitation), depuis son QR code ou son écran Atlas.')
        if not invite and fingerprint_confirmed is not True:raise ValueError('Comparez l’empreinte avec celle affichée par le destinataire, puis confirmez son identité. La découverte seule ne prouve pas son identité.')
        if not isinstance(pin,str) or len(pin)!=6 or not pin.isdigit() or not isinstance(paths,list) or len(paths)>500 or not isinstance(text,str) or len(text)>32000 or not(paths or text):raise ValueError('Choisissez des fichiers ou un texte, avec le code à six chiffres.')
        rows=[]
        for value in paths:
            path=checked_path(value,write=True);rows.append({'path':str(path),'name':path.name,**fingerprint(path)})
        with self.lock:
            if self.sender['status']=='sending':raise ValueError('Un envoi réseau est déjà actif.')
            self.sender_cancel.clear()
            self.sender={'status':'sending','files':len(rows),'done':0,'total':sum(row['size'] for row in rows),'bytes':0,'error':''}
        def connect():
            context=ssl._create_unverified_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
            connection=http.client.HTTPSConnection(host,parsed.port,context=context,timeout=30);connection.connect()
            if not hmac.compare_digest(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest(),digest):connection.close();raise ValueError('Certificat du destinataire différent de l’empreinte partagée ; envoi refusé.')
            return connection
        def json_post(path,data,token=''):
            connection=connect()
            try:
                connection.request('POST',path,json.dumps(data,ensure_ascii=False).encode(),{'Content-Type':'application/json','X-Atlas-Share-Token':token});response=connection.getresponse();body=response.read(65537)
                if response.status!=200:raise ValueError('Le destinataire a refusé la demande : '+body.decode('utf-8',errors='replace')[:300])
                return json.loads(body)
            finally:connection.close()
        def work():
            try:
                pair=json_post('/pair',{'pin':pin,'invite':invite,'name':socket.gethostname()});token=pair.get('token')
                if not token:
                    identifier=pair.get('id');deadline=time.monotonic()+120
                    with self.lock:self.sender['message']='En attente de l’autorisation sur le PC destinataire.'
                    while identifier and time.monotonic()<deadline and not self.sender_cancel.wait(1):
                        connection=connect()
                        try:
                            connection.request('GET','/pair/status?id='+quote(identifier));response=connection.getresponse();result=json.loads(response.read(65537))
                        finally:connection.close()
                        if result.get('token'):token=result['token'];break
                        if result.get('status') in {'denied','expired'}:raise ValueError('Le destinataire a refusé la connexion ou la demande a expiré.')
                    if self.sender_cancel.is_set():raise InterruptedError('Envoi arrêté avant autorisation.')
                    if not token:raise ValueError('Autorisation non reçue du destinataire dans les deux minutes.')
                    with self.lock:self.sender['message']='Appareil autorisé ; transfert en cours.'
                if text:json_post('/text',{'text':text},token)
                for row in rows:
                    if self.sender_cancel.is_set():raise InterruptedError('Envoi arrêté ; les sources sont conservées.')
                    path=checked_path(row['path'],write=True)
                    if fingerprint(path)!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Un fichier source a changé ; envoi arrêté.')
                    json_post('/upload/check',{'name':row['name'],'size':row['size']},token)
                    connection=connect()
                    try:
                        connection.putrequest('POST','/upload');connection.putheader('Content-Length',str(row['size']));connection.putheader('Content-Type','application/octet-stream');connection.putheader('X-Atlas-Share-Token',token);connection.putheader('X-File-Name',base64.b64encode(row['name'].encode()).decode());connection.endheaders()
                        remaining=row['size']
                        with path.open('rb') as source:
                            if stat_fingerprint(os.fstat(source.fileno()))!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Le fichier ouvert diffère de la sélection.')
                            while remaining:
                                if self.sender_cancel.is_set():raise InterruptedError('Envoi arrêté ; les sources sont conservées.')
                                chunk=source.read(min(1024*1024,remaining))
                                if not chunk:raise ValueError('Fichier source incomplet.')
                                connection.send(chunk);remaining-=len(chunk)
                                with self.lock:self.sender['bytes']+=len(chunk)
                            if stat_fingerprint(os.fstat(source.fileno()))!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('La source a changé pendant l’envoi ; vérifiez le fichier reçu.')
                        response=connection.getresponse();body=response.read(65537)
                        if response.status!=200:raise ValueError(body.decode('utf-8',errors='replace')[:300])
                        with self.lock:self.sender['done']+=1
                    finally:connection.close()
                with self.lock:self.sender['status']='complete'
            except InterruptedError as exc:
                with self.lock:self.sender.update(status='cancelled',error=str(exc))
            except Exception as exc:
                with self.lock:self.sender.update(status='error',error=str(exc))
        threading.Thread(target=work,daemon=True).start();return {'ok':True}

    def cancel_send(self):
        self.sender_cancel.set()
        return {'ok':True}
