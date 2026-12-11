"""Read connected adapters, gateways and neighbour cache; never invent an IP."""
import ipaddress
import os
import socket
import threading
import time
from atlas.diagnostics import powershell_json
from atlas.iphelper import read_adapters

PRIVATE=tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
NETWORK_SCRIPT=r'''
$ErrorActionPreference='Stop'
$items=@(Get-NetIPConfiguration -All|ForEach-Object {
 $c=$_;$adapter=$c.NetAdapter
 $metric=9999;try {$metric=(Get-NetIPInterface -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop).InterfaceMetric} catch {}
 foreach($ip in @($c.IPv4Address)) {
  [pscustomobject]@{address=$ip.IPAddress;prefix=$ip.PrefixLength;name=$c.InterfaceAlias;index=$c.InterfaceIndex;status=[string]$adapter.Status;virtual=[bool]$adapter.Virtual;description=$adapter.InterfaceDescription;gateway=(@($c.IPv4DefaultGateway.NextHop)|Select-Object -First 1);profile=[string]$c.NetProfile.NetworkCategory;metric=$metric}
 }
})
$neighbors=@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object {[string]$_.State -in @('Reachable','Stale','Delay','Probe','Permanent')}|Select-Object IPAddress,InterfaceIndex,@{n='State';e={[string]$_.State}})
@{items=$items;neighbors=$neighbors}|ConvertTo-Json -Depth 5 -Compress
'''


def private(value):
    try:
        ip=ipaddress.ip_address(value)
        return ip.version==4 and any(ip in n for n in PRIVATE)
    except ValueError:return False


def normalize(data):
    interfaces=[];seen=set();warnings=[]
    for row in data.get('items',[]):
        address=row.get('address','')
        if str(row.get('status','')).lower()!='up' or not private(address) or address in seen:continue
        try:network=ipaddress.ip_network(f"{address}/{int(row['prefix'])}",strict=False)
        except (ValueError,KeyError,TypeError):continue
        if not any(network.subnet_of(n) for n in PRIVATE):continue
        seen.add(address);gateway=row.get('gateway') or '';gateway=gateway if private(gateway) and ipaddress.ip_address(gateway) in network else ''
        virtual=bool(row.get('virtual')) or any(v in str(row.get('description','')).lower() for v in ('vpn','hyper-v','virtual','wireguard','tap-windows','wintun','vmware'))
        metric=int(row.get('metric') or 9999)
        interfaces.append({'address':address,'name':str(row.get('name') or 'Réseau local'),'index':int(row.get('index') or 0),'network':str(network),'broadcast':str(network.broadcast_address) if network.prefixlen<31 else '', 'gateway':gateway,'profile':row.get('profile') or 'Unknown','virtual':virtual,'metric':metric,'verified':True})
    interfaces.sort(key=lambda i:(i['virtual'],not bool(i['gateway']),i['metric'],i['name'],i['address']))
    for index,row in enumerate(interfaces):row['recommended']=index==0
    known=[];local={i['address'] for i in interfaces};seen=set()
    for row in data.get('neighbors',[]):
        address=row.get('IPAddress','');index=row.get('InterfaceIndex')
        interface=next((i for i in interfaces if i['index']==index and private(address) and ipaddress.ip_address(address) in ipaddress.ip_network(i['network'])),None)
        if not interface or address in local or (address,index) in seen:continue
        network=ipaddress.ip_network(interface['network']);ip=ipaddress.ip_address(address)
        if ip in (network.network_address,network.broadcast_address):continue
        seen.add((address,index));known.append({'address':address,'interface':interface['name'],'index':index,'state':row.get('State',''),'gateway':address==interface['gateway']})
        if len(known)>=128:break
    if not interfaces:warnings.append('Aucune interface IPv4 privée connectée : connectez ce PC au Wi-Fi, au câble réseau ou au point d’accès du téléphone, puis actualisez.')
    return {'interfaces':interfaces,'neighbors':known,'recommended':interfaces[0]['address'] if interfaces else '', 'warnings':warnings}


class ShareNetwork:
    def __init__(self):
        self.lock=threading.RLock();self.worker=None;self.closed=False
        self.data={'status':'idle','interfaces':[],'neighbors':[],'recommended':'','warnings':[],'updated':None,'error':''}
    def snapshot(self,refresh=False,autorefresh=False):
        with self.lock:due=refresh or autorefresh and self.data['status']!='idle' and self.data.get('updated') and time.time()-self.data['updated']>20
        if due:self.start()
        with self.lock:return dict(self.data)
    def start(self):
        with self.lock:
            if self.closed or self.worker and self.worker.is_alive():return {'ok':True}
            self.data.update(status='loading',error='');self.worker=threading.Thread(target=self._read,daemon=True);self.worker.start()
        return {'ok':True}
    def _read(self):
        try:
            if os.name!='nt':raise OSError('Lecture détaillée disponible sous Windows.')
            try:data=read_adapters()
            except OSError:data=powershell_json(NETWORK_SCRIPT,30)
            result=normalize(data);result.update(status='complete',updated=time.time(),error='')
            with self.lock:self.data.update(result)
            # Profile metadata is optional; a slow CIM/PowerShell must not block the link.
            try:
                profiles=powershell_json("$ErrorActionPreference='Stop';@{items=@(Get-NetConnectionProfile|Select-Object InterfaceIndex,@{n='profile';e={[string]$_.NetworkCategory}})}|ConvertTo-Json -Depth 3 -Compress",10)
                mapped={p['InterfaceIndex']:p['profile'] for p in profiles.get('items',[])}
                for interface in result['interfaces']:interface['profile']=mapped.get(interface['index'],interface['profile'])
            except Exception:pass
        except Exception:
            # Fallback is explicitly unverified; it must never replace known adapter data silently.
            result={'status':'error','error':'La lecture des interfaces Windows n’a pas abouti. Actualisez les réseaux ; une adresse saisie n’est pas générée par Atlas.','updated':time.time()}
        with self.lock:self.data.update(result)
    def close(self):self.closed=True
