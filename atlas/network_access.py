"""Explicit local firewall/RDP administration through the existing UAC helper."""
import hashlib
import ipaddress
import os
import re
import sys
import threading
import time

from atlas.diagnostics import powershell_json
from atlas.equipment import ps_data
from atlas.network import local_interfaces,authorized_range

GROUP='Atlas Mercy Technology - network access'
ACCESS_TASKS={
 'access_allow':{'title':'Autoriser un service sur le réseau choisi','description':'Ajoute une règle entrante limitée au service, à l’interface, à la plage IPv4 et au profil Windows choisis. Sur un profil public, seul le programme Atlas peut être autorisé. Le pare-feu reste actif ; une politique ou règle de blocage peut toujours interdire le trafic.','word':'AUTORISER','changes':True},
 'access_remove':{'title':'Retirer une autorisation pare-feu Atlas','description':'Retire uniquement cette règle créée par Atlas. Les règles Windows ou de l’entreprise restent en place ; cette action seule ne garantit pas la fermeture du service.','word':'RETIRER','changes':True},
 'access_rdp_on':{'title':'Activer la réception RDP avec NLA','description':'Autorise l’hébergement RDP sur ce PC compatible avec authentification réseau obligatoire. Les droits des comptes et la règle pare-feu sont gérés séparément. Les paramètres antérieurs sont inscrits au journal.','word':'ACTIVER','changes':True},
 'access_rdp_off':{'title':'Désactiver la réception RDP','description':'Refuse les nouvelles connexions RDP à ce PC. Peut empêcher une assistance ultérieure ; ne termine pas de force les sessions en cours.','word':'DESACTIVER','changes':True},
 'access_user_add':{'title':'Autoriser un compte Windows existant pour RDP','description':'Ajoute le compte nommé aux Utilisateurs du Bureau à distance. Aucun compte ni mot de passe créé. Les stratégies Windows peuvent encore refuser sa connexion.','word':'AUTORISER','changes':True},
 'access_user_remove':{'title':'Retirer un compte du groupe RDP','description':'Retire l’appartenance au groupe Utilisateurs du Bureau à distance ; des droits administrateur ou stratégies peuvent encore lui donner accès. Ne déconnecte pas une session en cours.','word':'RETIRER','changes':True},
}

STATUS_SCRIPT=r'''
$ErrorActionPreference='Stop'
$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore|Select-Object Name,Enabled,DefaultInboundAction,AllowLocalFirewallRules,AllowInboundRules)
$connections=@(Get-NetConnectionProfile|Select-Object InterfaceIndex,InterfaceAlias,@{n='Category';e={[string]$_.NetworkCategory}})
$rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop|Where-Object {$_.Group -eq 'Atlas Mercy Technology - network access'}|ForEach-Object {
 $r=$_;$p=$r|Get-NetFirewallPortFilter;$a=$r|Get-NetFirewallAddressFilter
 [pscustomobject]@{name=$r.Name;display=$r.DisplayName;enabled=[string]$r.Enabled;profile=[string]$r.Profile;port=[string]$p.LocalPort;remote=@($a.RemoteAddress);local=@($a.LocalAddress);source=[string]$r.PolicyStoreSourceType}
})
$members=@();$memberError=''
try {$members=@(Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction Stop|Select-Object Name,@{n='SID';e={$_.SID.Value}},ObjectClass)} catch {$memberError=$_.Exception.Message}
$rdp=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tcp=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$edition=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
$policy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
@{profiles=$profiles;connections=$connections;rules=$rules;members=$members;member_error=$memberError;rdp=@{enabled=$rdp.fDenyTSConnections -eq 0;nla=$tcp.UserAuthentication -eq 1;port=$tcp.PortNumber;edition=$edition;managed=($null -ne $policy.fDenyTSConnections -or $null -ne $policy.UserAuthentication)}}|ConvertTo-Json -Depth 6 -Compress
'''


class NetworkAccess:
    def __init__(self):
        self.lock=threading.RLock();self.worker=None;self.data={'status':'idle','profiles':[],'connections':[],'rules':[],'members':[],'interfaces':[],'error':''}
    def snapshot(self):
        with self.lock:return dict(self.data)
    def start(self):
        with self.lock:
            if self.worker and self.worker.is_alive():return {'ok':True}
            self.data.update(status='loading',error='')
            self.worker=threading.Thread(target=self._read,daemon=True);self.worker.start()
        return {'ok':True}
    def _read(self):
        try:
            data=powershell_json(STATUS_SCRIPT,45);data.update(interfaces=local_interfaces(),status='complete',updated=time.time(),error='')
            with self.lock:self.data=data
        except Exception as exc:
            with self.lock:self.data.update(status='error',error=str(exc))


def validate_allow(data):
    kind=data.get('kind');profile=data.get('profile','Private')
    if kind not in {'rdp','smb','quickshare','quickdiscover'} or profile not in {'Private','Domain','Public'} or profile=='Public' and kind not in {'quickshare','quickdiscover'}:raise ValueError('RDP et SMB exigent un profil privé/domaine. Seul Atlas peut être autorisé de façon ciblée sur un réseau public.')
    try:network=ipaddress.ip_network(data.get('remote',''),strict=False);local=ipaddress.ip_address(data.get('local',''))
    except ValueError:raise ValueError('Adresses IPv4 invalides.') from None
    from atlas.network import PRIVATE
    if network.version!=4 or local.version!=4 or not any(network.subnet_of(v) for v in PRIVATE) or not any(local in v for v in PRIVATE) or network.num_addresses>1024:raise ValueError('Une plage IPv4 privée de 1024 adresses maximum est requise.')
    port={'rdp':3389,'smb':445,'quickdiscover':37947}.get(kind,data.get('port'))
    if type(port) is not int or not 1024<=port<=65535 and port!=445:raise ValueError('Port de service invalide.')
    if kind=='quickshare' and port in {3389,445,37947}:raise ValueError('Port de partage Atlas invalide.')
    program=os.path.abspath(sys.executable) if kind in {'quickshare','quickdiscover'} else ''
    canonical=f'{kind}|{local}|{network}|{profile}|{port}|{program}'
    return {'kind':kind,'profile':profile,'remote':str(network),'local':str(local),'port':port,'program':program,'rule':'Atlas-Mercy-'+hashlib.sha256(canonical.encode()).hexdigest()[:24]}


def prepare_access(action,data):
    if action not in ACCESS_TASKS:raise ValueError('Action réseau non autorisée.')
    if action=='access_allow':
        if data.get('authorized') is not True:raise ValueError('Confirmez votre autorisation d’administrer ce réseau.')
        spec=validate_allow(data);interfaces=local_interfaces();authorized_range(spec['remote'],interfaces)
        if not any(i['address']==spec['local'] and ipaddress.ip_network(spec['remote']).subnet_of(ipaddress.ip_network(i['network'])) for i in interfaces):raise ValueError('Choisissez l’interface connectée à cette plage.')
        protocol='UDP' if spec['kind']=='quickdiscover' else 'TCP'
        return {'action':action,**spec},f"{spec['kind']} · {protocol} {spec['port']} · interface {spec['local']} · clients {spec['remote']} · profil {spec['profile']}"
    if action=='access_remove':
        if not re.fullmatch(r'Atlas-Mercy-[a-f0-9]{24}',str(data.get('rule',''))):raise ValueError('Règle Atlas invalide.')
        return {'action':action,'rule':data['rule']},data['rule']
    if action in {'access_user_add','access_user_remove'}:
        account=data.get('account')
        if not isinstance(account,str) or not 1<=len(account)<=200 or any(ord(c)<32 for c in account):raise ValueError('Compte Windows invalide.')
        result=powershell_json(ps_data({'account':account})+r"$ErrorActionPreference='Stop';$sid=([Security.Principal.NTAccount]$a.account).Translate([Security.Principal.SecurityIdentifier]).Value;$u=Get-CimInstance Win32_UserAccount -Filter ('SID='+[char]39+$sid+[char]39);if(-not $u -or $u.Disabled){throw 'Compte utilisateur actif requis'};@{sid=$sid;account=($u.Domain+'\'+$u.Name)}|ConvertTo-Json -Compress",30)
        return {'action':action,'account':result['account'],'sid':result['sid']},result['account']+' · '+result['sid']
    return {'action':action},'Ce poste uniquement · authentification NLA maintenue · aucune ouverture Internet'


def access_script(action,spec):
    if action not in ACCESS_TASKS or spec.get('action')!=action:raise ValueError('Action réseau invalide.')
    start="$ErrorActionPreference='Stop';"+ps_data(spec)
    if action=='access_allow':
        expected=validate_allow(spec)
        if any(spec.get(k)!=v for k,v in expected.items()):raise ValueError('Paramètres de règle modifiés.')
        guard=r'''
$ip=Get-NetIPAddress -IPAddress $a.local -AddressFamily IPv4 -ErrorAction Stop
if([string]$ip.AddressState -ne 'Preferred'){throw 'Interface non connectee'}
$connection=Get-NetConnectionProfile -InterfaceIndex $ip.InterfaceIndex -ErrorAction Stop
$category=if($a.profile -eq 'Domain'){'DomainAuthenticated'}elseif($a.profile -eq 'Public'){'Public'}else{'Private'}
if([string]$connection.NetworkCategory -ne $category){throw 'Profil reseau different : aucun changement automatique du reseau public'}
$profile=Get-NetFirewallProfile -Name $a.profile -PolicyStore ActiveStore
if([string]$profile.Enabled -ne 'True' -or [string]$profile.AllowLocalFirewallRules -eq 'False' -or [string]$profile.AllowInboundRules -eq 'False'){throw 'Pare-feu inactif ou politique interdisant les regles locales : administrateur requis'}
function Number-IP([string]$s){$b=[Net.IPAddress]::Parse($s).GetAddressBytes();[array]::Reverse($b);[BitConverter]::ToUInt32($b,0)}
$parts=$a.remote.Split('/');$mask=[uint32]([uint64]4294967295 -shl (32-[int]$ip.PrefixLength) -band 4294967295)
if([int]$parts[1] -lt [int]$ip.PrefixLength -or ((Number-IP $parts[0]) -band $mask) -ne ((Number-IP $a.local) -band $mask)){throw 'La plage nest plus sur cette interface'}
if($a.kind -eq 'rdp'){$tcp=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp';if($tcp.PortNumber -ne 3389){throw 'Port RDP personnalise : utiliser la politique administrateur'}}
$existing=Get-NetFirewallRule -Name $a.rule -PolicyStore PersistentStore -ErrorAction SilentlyContinue
if($existing){throw 'Cette regle existe deja ; relisez son etat puis retirez-la avant de la recreer'}
$protocol=if($a.kind -eq 'quickdiscover'){'UDP'}else{'TCP'}
$params=@{Name=$a.rule;DisplayName=('Atlas - '+$a.kind+' - '+$a.remote);Group='Atlas Mercy Technology - network access';Direction='Inbound';Action='Allow';Enabled='True';Protocol=$protocol;LocalPort=[int]$a.port;LocalAddress=$a.local;RemoteAddress=$a.remote;Profile=$a.profile;EdgeTraversalPolicy='Block';PolicyStore='PersistentStore'}
if($a.kind -in @('quickshare','quickdiscover')){$params.Program=$a.program}
if($a.kind -eq 'rdp'){$params.Service='TermService'}
if($a.kind -eq 'smb'){$params.Program='System'}
New-NetFirewallRule @params -ErrorAction Stop|Select-Object Name,Enabled,Profile,Action|Format-List
Write-Output 'Autorisation locale ajoutee ; les regles de blocage et strategies restent prioritaires. Testez la connexion depuis le poste autorise.'
'''
        return start+guard
    if action=='access_remove':
        if not re.fullmatch(r'Atlas-Mercy-[a-f0-9]{24}',str(spec.get('rule',''))):raise ValueError('Règle Atlas invalide.')
        return start+"$r=Get-NetFirewallRule -Name $a.rule -PolicyStore PersistentStore -ErrorAction Stop;if($r.Group -cne 'Atlas Mercy Technology - network access'){throw 'Regle non geree par Atlas'};$r|Remove-NetFirewallRule -ErrorAction Stop"
    if action in {'access_user_add','access_user_remove'}:
        if not re.fullmatch(r'S-1-5-21-(?:\d+-){3}\d+',str(spec.get('sid',''))):raise ValueError('SID de compte utilisateur invalide.')
        common=r"$sid=([Security.Principal.NTAccount]$a.account).Translate([Security.Principal.SecurityIdentifier]).Value;if($sid -cne $a.sid){throw 'Compte modifie'};$u=Get-CimInstance Win32_UserAccount -Filter ('SID='+[char]39+$sid+[char]39);if(-not $u -or $u.Disabled){throw 'Compte actif requis'};"
        operation='Add-LocalGroupMember' if action=='access_user_add' else 'Remove-LocalGroupMember'
        return start+common+operation+" -SID 'S-1-5-32-555' -Member $a.account -ErrorAction Stop"
    guard=r"$policy=Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue;if($null -ne $policy.fDenyTSConnections -or $null -ne $policy.UserAuthentication){throw 'Parametres geres par une politique : modification locale refusee'};$edition=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID;if($edition -in @('Core','CoreN','CoreSingleLanguage','CoreCountrySpecific')){throw 'Hebergement RDP non fourni par Windows Home'};$path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server';$tcp=$path+'\WinStations\RDP-Tcp';Get-ItemProperty $path|Select-Object fDenyTSConnections|Format-List;Get-ItemProperty $tcp|Select-Object UserAuthentication|Format-List;"
    if action=='access_rdp_on':return start+guard+"Start-Service -Name TermService -ErrorAction Stop;Set-ItemProperty -LiteralPath $tcp -Name UserAuthentication -Value 1;Set-ItemProperty -LiteralPath $path -Name fDenyTSConnections -Value 0;Write-Output 'RDP active, NLA requise. Configurez separement la regle reseau et les comptes autorises.'"
    return start+guard+"Set-ItemProperty -LiteralPath $path -Name fDenyTSConnections -Value 1;Write-Output 'Nouvelles connexions RDP refusees ; aucune session terminee de force.'"
