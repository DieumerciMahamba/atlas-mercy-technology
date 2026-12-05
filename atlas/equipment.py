"""Read-only inventories of physical storage, PnP, SMB and print queues."""
import ctypes
import json
import os
import re
import socket
import threading
import time

from atlas.diagnostics import powershell_json

STORAGE_SCRIPT=r'''
$ErrorActionPreference='Stop'
$disks=@(Get-Disk | ForEach-Object {
 $d=$_
 $parts=@(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | ForEach-Object {
  $p=$_; $v=$null; $limits=$null
  try {$v=$p|Get-Volume -ErrorAction Stop} catch {}
  try {$limits=Get-PartitionSupportedSize -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber -ErrorAction Stop} catch {}
  [pscustomobject]@{Number=$p.PartitionNumber;Offset=$p.Offset;Size=$p.Size;DriveLetter=[string]$p.DriveLetter;Type=[string]$p.Type;IsBoot=$p.IsBoot;IsSystem=$p.IsSystem;IsHidden=$p.IsHidden;FileSystem=$v.FileSystem;Label=$v.FileSystemLabel;VolumeId=$v.UniqueId;Free=$v.SizeRemaining;SizeMin=$limits.SizeMin;SizeMax=$limits.SizeMax}
 })
 [pscustomobject]@{Number=$d.Number;Name=$d.FriendlyName;UniqueId=$d.UniqueId;SerialNumber=$d.SerialNumber;Size=$d.Size;BusType=[string]$d.BusType;PartitionStyle=[string]$d.PartitionStyle;IsBoot=$d.IsBoot;IsSystem=$d.IsSystem;IsReadOnly=$d.IsReadOnly;IsOffline=$d.IsOffline;Health=[string]$d.HealthStatus;OperationalStatus=[string]$d.OperationalStatus;Partitions=$parts}
})
@{disks=$disks}|ConvertTo-Json -Depth 7 -Compress
'''

HARDWARE_SCRIPT=r'''
$ErrorActionPreference='Stop'
$drivers=@{};Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue|ForEach-Object {if($_.DeviceID){$drivers[$_.DeviceID]=$_}}
$devices=@(Get-CimInstance Win32_PnPEntity -Filter 'Present=True' | ForEach-Object {
 $d=$drivers[$_.PNPDeviceID]
 [pscustomobject]@{Name=$_.Name;Class=$_.PNPClass;InstanceId=$_.PNPDeviceID;Manufacturer=$_.Manufacturer;Problem=[int]$_.ConfigManagerErrorCode;Status=$_.Status;HardwareIds=@($_.HardwareID);DriverVersion=$d.DriverVersion;DriverProvider=$d.DriverProviderName;Signed=$d.IsSigned}
})
@{devices=$devices}|ConvertTo-Json -Depth 5 -Compress
'''


def server_name(value):
    if not isinstance(value,str) or (value and not re.fullmatch(r'[\w.-]{1,253}',value,re.ASCII)) or '..' in value:
        raise ValueError('Indiquez uniquement le nom DNS ou l’adresse IPv4 du serveur.')
    return value


def ps_data(data):
    import base64
    encoded=base64.b64encode(json.dumps(data,ensure_ascii=True).encode()).decode()
    return "$a=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'))|ConvertFrom-Json);"


def print_script(server):
    server_name(server)
    return ps_data({'server':server})+r'''
$ErrorActionPreference='Stop';$argsPrinter=@{};if($a.server){$argsPrinter.ComputerName=$a.server}
$warnings=@();$printers=@(Get-Printer @argsPrinter | ForEach-Object {
 $p=$_;$jobs=@()
 try {$jobs=@(Get-PrintJob @argsPrinter -PrinterName $p.Name -ErrorAction Stop|ForEach-Object {[pscustomobject]@{Id=$_.ID;Document=$_.DocumentName;Owner=$_.UserName;Status=[string]$_.JobStatus;Pages=$_.TotalPages;Size=$_.Size;Submitted=$_.SubmittedTime.ToUniversalTime().Ticks.ToString()}})} catch {$warnings+=('File inaccessible : '+$p.Name)}
 [pscustomobject]@{Name=$p.Name;Driver=$p.DriverName;Port=$p.PortName;Status=[string]$p.PrinterStatus;Shared=$p.Shared;ShareName=$p.ShareName;Jobs=$jobs}
})
$drivers=@();if(-not $a.server){$drivers=@(Get-PrinterDriver -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name)}
@{printers=$printers;drivers=$drivers;server=[string]$a.server;warnings=$warnings;spooler=(Get-Service Spooler -ErrorAction SilentlyContinue).Status.ToString()}|ConvertTo-Json -Depth 6 -Compress
'''


def smb_shares(server):
    """NetShareEnum supports Windows/NAS SMB without requiring remote WinRM."""
    server=server_name(server) or socket.gethostname()
    if os.name!='nt':return []
    from ctypes import wintypes
    class Share(ctypes.Structure):_fields_=[('name',wintypes.LPWSTR),('kind',wintypes.DWORD),('remark',wintypes.LPWSTR)]
    api=ctypes.WinDLL('Netapi32');api.NetShareEnum.argtypes=[wintypes.LPWSTR,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.POINTER(wintypes.DWORD),ctypes.POINTER(wintypes.DWORD)]
    api.NetShareEnum.restype=wintypes.DWORD;api.NetApiBufferFree.argtypes=[ctypes.c_void_p]
    resume=wintypes.DWORD();result=[]
    while True:
        buffer=ctypes.c_void_p();read=wintypes.DWORD();total=wintypes.DWORD()
        code=api.NetShareEnum('\\\\'+server,1,ctypes.byref(buffer),65536,ctypes.byref(read),ctypes.byref(total),ctypes.byref(resume))
        try:
            if code not in {0,234}:raise OSError(code,'Partages non énumérables avec les droits Windows actuels. Saisissez directement le chemin du partage.')
            records=ctypes.cast(buffer,ctypes.POINTER(Share))
            for i in range(read.value):
                item=records[i]
                if item.name and not item.name.endswith('$') and item.kind&0xff in {0,1}:
                    result.append({'name':item.name,'kind':'printer' if item.kind&0xff==1 else 'storage','path':'\\\\'+server+'\\'+item.name,'description':item.remark or ''})
        finally:
            if buffer:api.NetApiBufferFree(buffer)
        if code==0:break
    return result


class Equipment:
    def __init__(self):self.lock=threading.RLock();self.data={};self.workers={}

    def snapshot(self,kind):
        if kind not in {'storage','hardware','printers','network'}:raise ValueError('Inventaire inconnu.')
        with self.lock:return dict(self.data.get(kind,{'status':'idle','updated':None}))

    def refresh(self,kind,server=''):
        self.snapshot(kind);server_name(server)
        with self.lock:
            if kind in self.workers and self.workers[kind].is_alive():return {'ok':True}
            previous=self.data.get(kind,{})
            self.data[kind]={**(previous if previous.get('server','')==server else {}),'status':'loading','server':server,'updated':previous.get('updated')}
            worker=threading.Thread(target=self._collect,args=(kind,server),daemon=True);self.workers[kind]=worker;worker.start()
        return {'ok':True}

    def _collect(self,kind,server):
        try:
            if os.name!='nt':raise ValueError('Inventaire matériel Windows uniquement.')
            if kind=='storage':result=powershell_json(STORAGE_SCRIPT,60)
            elif kind=='hardware':result=powershell_json(HARDWARE_SCRIPT,60)
            elif kind=='printers':result=powershell_json(print_script(server),60)
            else:
                warnings=[]
                try:shares=smb_shares(server)
                except OSError as exc:shares=[];warnings.append(str(exc))
                local=powershell_json("$ErrorActionPreference='SilentlyContinue';@{mapped=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=4'|Select-Object DeviceID,ProviderName);profiles=@(Get-NetConnectionProfile|Select-Object Name,@{n='Category';e={[string]$_.NetworkCategory}});server_service=[string](Get-Service LanmanServer).Status}|ConvertTo-Json -Depth 4 -Compress",45)
                result={'shares':shares,'server':server or socket.gethostname(),'warnings':warnings,**local}
            with self.lock:self.data[kind]={'status':'complete','updated':time.time(),**result}
        except Exception as exc:
            with self.lock:self.data[kind]={'status':'error','updated':time.time(),'error':str(exc),'server':server}
