"""Opt-in connected-LAN discovery, bounded probes, native Windows assistance."""
import concurrent.futures
import ctypes
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path

from atlas.diagnostics import powershell_json
from atlas.equipment import server_name

PRIVATE=tuple(ipaddress.ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
PORTS={445:'SMB / NAS',3389:'Bureau à distance',631:'Impression IPP',9100:'Impression RAW',443:'Interface HTTPS',80:'Interface HTTP'}


def local_interfaces():
    if os.name!='nt':return []
    data=powershell_json("$ErrorActionPreference='SilentlyContinue';@{items=@(Get-NetIPAddress -AddressFamily IPv4|Where-Object {$_.AddressState -eq 'Preferred'}|Select-Object InterfaceAlias,IPAddress,PrefixLength)}|ConvertTo-Json -Depth 3 -Compress",30)
    result=[]
    for item in data.get('items',[]):
        address=ipaddress.ip_address(item['IPAddress'])
        if any(address in scope for scope in PRIVATE):
            network=ipaddress.ip_network(f"{address}/{item['PrefixLength']}",strict=False)
            suggested=ipaddress.ip_network(f'{address}/{max(24,network.prefixlen)}',strict=False)
            result.append({'name':item['InterfaceAlias'],'address':str(address),'network':str(network),'suggested':str(suggested)})
    return result


def authorized_range(value,interfaces):
    try:network=ipaddress.ip_network(value,strict=False)
    except ValueError:raise ValueError('Indiquez une plage IPv4 CIDR valide.') from None
    if network.version!=4 or not any(network.subnet_of(scope) for scope in PRIVATE) or not any(network.subnet_of(ipaddress.ip_network(item['network'])) for item in interfaces):raise ValueError('La plage doit appartenir à un réseau IPv4 privé connecté à cet ordinateur.')
    if network.num_addresses>1024:raise ValueError('Choisissez un segment de 1 024 adresses maximum par analyse pour limiter la charge réseau. Analysez les autres segments séparément.')
    return network


def ping(address):
    if os.name!='nt':return False
    from ctypes import wintypes
    api=ctypes.WinDLL('iphlpapi',use_last_error=True);api.IcmpCreateFile.restype=wintypes.HANDLE
    api.IcmpSendEcho.argtypes=[wintypes.HANDLE,wintypes.ULONG,ctypes.c_void_p,wintypes.WORD,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD];api.IcmpSendEcho.restype=wintypes.DWORD;api.IcmpCloseHandle.argtypes=[wintypes.HANDLE]
    handle=api.IcmpCreateFile()
    if handle==ctypes.c_void_p(-1).value:return False
    try:
        data=ctypes.create_string_buffer(b'ATLS');reply=ctypes.create_string_buffer(256)
        count=api.IcmpSendEcho(handle,int.from_bytes(socket.inet_aton(address),'little'),data,4,None,reply,len(reply),200)
        return bool(count and int.from_bytes(reply.raw[4:8],'little')==0)
    finally:api.IcmpCloseHandle(handle)


class Network:
    def __init__(self,directory):
        self.directory=Path(directory);self.lock=threading.RLock();self.cancel=threading.Event();self.worker=None;self.interfaces=[];self.profiles=[];self.plans={}
        self.state={'status':'idle','range':'','total':0,'checked':0,'items':[],'current':'','started':None,'error':''}
        try:self.profiles=json.loads((self.directory/'profiles.json').read_text(encoding='utf-8'))
        except (OSError,ValueError):pass
    def inventory(self):
        self.interfaces=local_interfaces();return {'interfaces':self.interfaces}
    def snapshot(self):
        with self.lock:return {**self.state,'items':[dict(i) for i in self.state['items']],'profiles':list(self.profiles),'interfaces':self.interfaces}
    def start(self,value,authorized):
        if authorized is not True:raise ValueError('Confirmez que vous êtes autorisé à découvrir ce réseau.')
        network=authorized_range(value,self.interfaces or local_interfaces())
        with self.lock:
            if self.worker and self.worker.is_alive():raise ValueError('Une découverte réseau est déjà en cours.')
            addresses=[str(ip) for ip in network.hosts()];self.cancel.clear();self.state={'status':'scanning','range':str(network),'total':len(addresses),'checked':0,'items':[],'current':'','started':time.time(),'error':''}
            self.worker=threading.Thread(target=self._scan,args=(addresses,),daemon=True);self.worker.start()
        return {'ok':True}
    def _probe(self,address):
        ports=[]
        for port in PORTS:
            if self.cancel.is_set():return None
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as client:
                client.settimeout(.2)
                try:
                    if client.connect_ex((address,port))==0:ports.append(port)
                except OSError:pass
        alive=bool(ports) or ping(address)
        if not alive:return None
        name=''
        try:name=socket.gethostbyaddr(address)[0]
        except OSError:pass
        return {'address':address,'name':name,'ports':ports,'services':[PORTS[p] for p in ports],'discovered':time.time()}
    def _scan(self,addresses):
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                pending=set();iterator=iter(addresses)
                while not self.cancel.is_set():
                    while len(pending)<24:
                        try:address=next(iterator)
                        except StopIteration:break
                        pending.add(pool.submit(self._probe,address))
                    if not pending:break
                    done,pending=concurrent.futures.wait(pending,timeout=.4,return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in done:
                        item=future.result()
                        with self.lock:
                            self.state['checked']+=1
                            if item:self.state['items'].append(item);self.state['items'].sort(key=lambda x:ipaddress.ip_address(x['address']))
            with self.lock:self.state['status']='cancelled' if self.cancel.is_set() else 'complete'
        except Exception as exc:
            with self.lock:self.state.update(status='error',error=str(exc))
    def save_profile(self,label,host):
        host=server_name(host);self._private_host(host)
        if not isinstance(label,str) or not 1<=len(label.strip())<=100:raise ValueError('Nom de poste invalide.')
        with self.lock:
            if len(self.profiles)>=100:raise ValueError('100 postes mémorisés au maximum.')
            self.profiles.append({'id':secrets.token_hex(16),'name':label.strip(),'host':host});self.directory.mkdir(parents=True,exist_ok=True);(self.directory/'profiles.json').write_text(json.dumps(self.profiles,ensure_ascii=False),encoding='utf-8')
        return {'ok':True}
    def _private_host(self,host):
        host=server_name(host)
        try:addresses={item[4][0] for item in socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_STREAM)}
        except OSError:raise ValueError('Le poste ne peut pas être résolu. Vérifiez son adresse ou sa connexion VPN.') from None
        if not addresses or any(not any(ipaddress.ip_address(address) in scope for scope in PRIVATE) for address in addresses):raise ValueError('Pour cette connexion directe, choisissez un poste IPv4 privé du LAN ou du VPN. N’exposez pas RDP directement sur Internet.')
        return addresses
    def preview_rdp(self,host,clipboard=False):
        self._private_host(host)
        if type(clipboard) is not bool:raise ValueError('Option de presse-papiers invalide.')
        token=secrets.token_urlsafe(24)
        with self.lock:self.plans={token:{'host':host,'clipboard':clipboard,'expires':time.time()+120}}
        return {'token':token,'host':host,'word':'CONNECTER','clipboard':clipboard,'message':'Le client Bureau à distance Windows demandera les identifiants et vérifiera le serveur. Aucun mot de passe ni autorisation administrateur distante n’est enregistré par Atlas.'}
    def launch_rdp(self,token,word):
        with self.lock:plan=self.plans.pop(token,None)
        if not plan or plan['expires']<time.time() or word!='CONNECTER':raise ValueError('Aperçu expiré ou confirmation incorrecte.')
        self._private_host(plan['host'])
        if os.name!='nt':raise ValueError('Client Windows requis.')
        self.directory.mkdir(parents=True,exist_ok=True);file=self.directory/('session-'+secrets.token_hex(12)+'.rdp')
        lines=['full address:s:'+plan['host'],'prompt for credentials:i:1','authentication level:i:2','enablecredsspsupport:i:1','redirectclipboard:i:'+('1' if plan['clipboard'] else '0'),'drivestoredirect:s:','redirectprinters:i:0','redirectcomports:i:0','redirectsmartcards:i:0','administrative session:i:0']
        file.write_text('\r\n'.join(lines)+'\r\n',encoding='utf-16')
        system=Path(os.environ.get('WINDIR',r'C:\Windows'))/'System32'
        process=subprocess.Popen([str(system/'mstsc.exe'),str(file),'/prompt'],creationflags=subprocess.CREATE_NO_WINDOW)
        def clean():
            process.wait()
            try:file.unlink(missing_ok=True)
            except OSError:pass
        threading.Thread(target=clean,daemon=True).start();return {'ok':True}
    def assistance(self,kind):
        if os.name!='nt':raise ValueError('Outils Windows requis.')
        system=Path(os.environ.get('WINDIR',r'C:\Windows'))/'System32'
        if kind=='quick':os.startfile('ms-quick-assist:')
        elif kind=='remote-assistance':subprocess.Popen([str(system/'msra.exe')],creationflags=subprocess.CREATE_NO_WINDOW)
        elif kind=='settings':os.startfile('ms-settings:remotedesktop')
        else:raise ValueError('Outil d’assistance inconnu.')
        return {'ok':True}
    def host_status(self):
        if os.name!='nt':return {'available':False}
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SYSTEM\CurrentControlSet\Control\Terminal Server') as key:deny=winreg.QueryValueEx(key,'fDenyTSConnections')[0]
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp') as key:nla=winreg.QueryValueEx(key,'UserAuthentication')[0]
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows NT\CurrentVersion') as key:edition=winreg.QueryValueEx(key,'EditionID')[0]
            return {'available':True,'enabled':deny==0,'nla':nla==1,'edition':edition,'host_supported':edition not in {'Core','CoreN','CoreSingleLanguage','CoreCountrySpecific'},'machine':socket.gethostname()}
        except OSError:return {'available':False,'machine':socket.gethostname()}
