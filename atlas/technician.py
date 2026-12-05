"""Fixed Windows technician actions. USB media identity is checked again by UAC helper."""
import os
import re
from pathlib import Path

from atlas.diagnostics import powershell_json
from atlas.equipment import STORAGE_SCRIPT,print_script,ps_data,server_name
from atlas.filesystem import checked_path
from atlas.engine import APP_ROOT

TASKS={
 'antivirus_full':{'title':'Analyse complète Microsoft Defender','description':'Analyse approfondie selon les règles Defender. Peut durer plusieurs heures et mettre des menaces en quarantaine. Aucun redémarrage automatique.','word':'ANALYSER','changes':True},
 'antivirus_update':{'title':'Actualiser les signatures Defender','description':'Télécharge les définitions de sécurité via le canal Microsoft configuré sur cette machine. Ne désactive aucune protection.','word':'ACTUALISER','changes':True},
 'antivirus_custom':{'title':'Analyser un dossier avec Defender','description':'Analyse le dossier personnel choisi. Defender peut appliquer ses règles de quarantaine ou suppression.','word':'ANALYSER','changes':True},
 'service_stop':{'title':'Arrêter temporairement un service facultatif','description':'Arrêt explicite, sans changer son mode de démarrage ni forcer ses dépendances. Les fonctions liées peuvent être indisponibles.','word':'ARRETER','changes':True},
 'service_start':{'title':'Redémarrer un service facultatif','description':'Demande le démarrage du service Windows sélectionné. Une politique d’entreprise peut refuser cette action.','word':'DEMARRER','changes':True},
 'connect_printer':{'title':'Configurer une imprimante réseau','description':'Ajoute une imprimante TCP/IP Windows avec un pilote déjà installé et choisi par le technicien. Vérifiez le modèle et l’adresse du périphérique.','word':'CONFIGURER','changes':True},
 'usb_format':{'title':'Formater un volume USB','description':'Efface le contenu du volume sélectionné. Sauvegarde et vérification de la destination requises.','word':'FORMATER','changes':True},
 'usb_resize':{'title':'Redimensionner une partition USB','description':'Agrandit ou réduit une partition NTFS dans les limites calculées par Windows. Sauvegardez les données avant cette opération.','word':'REDIMENSIONNER','changes':True},
 'usb_partition':{'title':'Créer une partition USB','description':'Crée et formate une nouvelle partition NTFS dans l’espace non alloué uniquement.','word':'CREER','changes':True},
 'usb_gpt':{'title':'Initialiser / convertir un disque USB en GPT','description':'Réservé aux disques USB vides. Aucune partition existante ne sera supprimée par cet assistant.','word':'CONVERTIR','changes':True},
 'usb_mbr':{'title':'Initialiser / convertir un disque USB en MBR','description':'Réservé aux disques USB vides de moins de 2 Tio. Aucune suppression de partition.','word':'CONVERTIR','changes':True},
 'rescan_devices':{'title':'Détecter de nouveau les périphériques','description':'Demande à Windows une nouvelle détection du matériel. Aucun pilote tiers téléchargé.','word':'DETECTER','changes':True},
 'share_folder':{'title':'Créer un partage SMB chiffré','description':'Expose le dossier choisi au compte Windows désigné. Le pare-feu et les autorisations NTFS restent administrés par Windows.','word':'PARTAGER','changes':True},
 'share_remove':{'title':'Arrêter un partage Atlas','description':'Supprime le partage réseau créé par Atlas, sans effacer son dossier ni ses fichiers. Les connexions peuvent être coupées.','word':'ARRETER','changes':True},
 'share_printer':{'title':'Partager une imprimante Windows','description':'Publie une imprimante installée dans le service d’impression Windows, selon ses permissions et les règles réseau existantes.','word':'PARTAGER','changes':True},
 'print_suspend':{'title':'Suspendre une impression','description':'Met en pause le travail sélectionné si le serveur et vos droits le permettent.','word':'PAUSE','changes':True},
 'print_resume':{'title':'Reprendre une impression','description':'Reprend le travail sélectionné si le serveur et vos droits le permettent.','word':'REPRENDRE','changes':True},
 'print_cancel':{'title':'Annuler une impression','description':'Retire le travail sélectionné de sa file ; les pages déjà imprimées restent imprimées.','word':'ANNULER','changes':True},
}
SHARE_MARKER='Atlas Mercy Technology - managed share'
from atlas.network_access import ACCESS_TASKS
TASKS.update(ACCESS_TASKS)


def text(value,label,limit=200):
    if not isinstance(value,str) or not value.strip() or len(value)>limit or any(ord(c)<32 for c in value):raise ValueError(label+' invalide.')
    return value.strip()


def safe_usb(disk):
    if disk.get('BusType')!='USB' or any(disk.get(k) for k in ('IsBoot','IsSystem','IsReadOnly','IsOffline')) or not disk.get('UniqueId'):
        raise ValueError('Choisissez un disque USB identifié, en ligne, accessible en écriture et non système.')
    if any(p.get('IsBoot') or p.get('IsSystem') for p in disk.get('Partitions',[])):raise ValueError('Ce disque contient une partition de démarrage ou système.')
    return disk


def validate_storage(action,data,disk):
    safe_usb(disk)
    spec={'disk':int(disk['Number']),'disk_uid':str(disk['UniqueId']),'disk_size':int(disk['Size']),'disk_serial':str(disk.get('SerialNumber') or ''),'action':action}
    if action in {'usb_gpt','usb_mbr'}:
        if disk.get('Partitions'):raise ValueError('Conversion refusée : le disque contient des partitions. Sauvegardez vos données et utilisez Gestion des disques pour planifier la migration.')
        if action=='usb_mbr' and disk['Size']>2*1024**4:raise ValueError('Le format MBR est limité à 2 Tio par cet assistant.')
    elif action=='usb_partition':
        if disk.get('PartitionStyle') not in {'GPT','MBR'}:raise ValueError('Initialisez d’abord le disque vide en GPT ou MBR.')
        spec['size']=data.get('size')
        if type(spec['size']) is not int or not 100*1024**2<=spec['size']<=disk['Size']:raise ValueError('Taille de nouvelle partition invalide (minimum 100 Mio).')
        spec['label']=text(data.get('label','DATA'),'Nom du volume',32)
    else:
        partition=next((p for p in disk.get('Partitions',[]) if p['Number']==data.get('partition')),None)
        if not partition or not re.fullmatch('[A-Z]',partition.get('DriveLetter','')) or partition.get('IsHidden') or partition.get('IsBoot') or partition.get('IsSystem') or partition.get('Type') in {'System','Reserved','Recovery','Unknown'}:
            raise ValueError('Choisissez un volume de données USB avec une lettre de lecteur, sans partition réservée.')
        spec.update(partition=int(partition['Number']),partition_offset=int(partition['Offset']),partition_size=int(partition['Size']),volume_id=partition.get('VolumeId'),letter=partition['DriveLetter'])
        if action=='usb_format':
            spec['filesystem']=data.get('filesystem');spec['label']=text(data.get('label','DATA'),'Nom du volume',32)
            if spec['filesystem'] not in {'NTFS','exFAT','FAT32','FAT'}:raise ValueError('Système de fichiers non pris en charge.')
            if spec['filesystem']=='FAT' and partition['Size']>2*1024**3:raise ValueError('FAT classique est réservé ici aux volumes de 2 Gio maximum.')
            if spec['filesystem']=='FAT32' and partition['Size']>32*1024**3:raise ValueError('Cet assistant limite le formatage FAT32 à 32 Gio. FAT32 ne peut pas stocker un fichier de 4 Gio ou plus.')
            limit=11 if spec['filesystem'] in {'FAT','FAT32'} else 15 if spec['filesystem']=='exFAT' else 32
            if len(spec['label'])>limit or any(c in spec['label'] for c in '\\/:*?"<>|'):raise ValueError(f'Nom du volume invalide (maximum {limit} caractères pour ce format).')
        else:
            spec['size']=data.get('size')
            if partition.get('FileSystem')!='NTFS' or type(spec['size']) is not int or not 100*1024**2<=spec['size']<=disk['Size']:raise ValueError('Redimensionnement réservé aux volumes NTFS et à une taille valide.')
    return spec


def prepare(action,data):
    if action not in TASKS or not isinstance(data,dict):raise ValueError('Action technicien invalide.')
    if action.startswith('access_'):
        from atlas.network_access import prepare_access
        return prepare_access(action,data)
    if action in {'antivirus_full','antivirus_update'}:return {'action':action},TASKS[action]['title']
    if action=='antivirus_custom':
        path=checked_path(data.get('path'),write=False)
        if not path.is_dir() or str(path).startswith('\\\\'):raise ValueError('Choisissez un dossier personnel local pour cette analyse.')
        return {'action':action,'path':str(path)},str(path)
    if action in {'service_stop','service_start'}:
        from atlas.memory import OPTIONAL_SERVICES
        name=data.get('service')
        if name not in OPTIONAL_SERVICES:raise ValueError('Ce service ne fait pas partie des services facultatifs proposés.')
        raw=powershell_json(ps_data({'service':name})+"$ErrorActionPreference='Stop';$s=Get-Service -Name $a.service -ErrorAction Stop;@{Name=$s.Name;Status=[string]$s.Status;Dependents=@($s.DependentServices|Where-Object {$_.Status -eq 'Running'}).Count}|ConvertTo-Json",20)
        if action=='service_stop' and raw['Dependents']:raise ValueError('Des services dépendent de celui-ci ; arrêt refusé sans forcer.')
        return {'action':action,'service':name,'status':raw['Status']},OPTIONAL_SERVICES[name]['name']+' · '+OPTIONAL_SERVICES[name]['effect']
    if action.startswith('usb_'):
        disks=powershell_json(STORAGE_SCRIPT,60)['disks']
        disk=next((d for d in disks if d['Number']==data.get('disk')),None)
        if not disk:raise ValueError('Disque déconnecté ou introuvable.')
        spec=validate_storage(action,data,disk)
        return spec,f"Disque {disk['Number']} · {disk['Name']} · {disk['Size']} octets · {disk['UniqueId']}"+(f" · volume {spec['letter']}:" if spec.get('letter') else '')
    if action=='rescan_devices':return {'action':action},'Détection Plug-and-Play Windows'
    if action=='share_folder':
        path=checked_path(data.get('path'),write=True)
        if not path.is_dir() or str(path).startswith('\\\\') or path.parent==path:raise ValueError('Sélectionnez un dossier local personnel, pas un disque entier.')
        name=text(data.get('name'),'Nom du partage',64)
        if not re.fullmatch(r'[\w -]{1,64}',name):raise ValueError('Nom du partage : lettres, chiffres, espaces, tirets.')
        account=text(data.get('account'),'Compte Windows',128)
        if data.get('access') not in {'read','change'}:raise ValueError('Droits du partage invalides.')
        sid=powershell_json(ps_data({'account':account})+"$ErrorActionPreference='Stop';$s=([Security.Principal.NTAccount]::new($a.account)).Translate([Security.Principal.SecurityIdentifier]);@{sid=$s.Value;domain=[string]$s.AccountDomainSid}|ConvertTo-Json",20)
        if not sid.get('domain') or sid['sid'].startswith('S-1-5-32-'):raise ValueError('Indiquez un compte ou groupe nominatif local/domaine. Les groupes publics et anonymes sont exclus.')
        return {'action':action,'path':str(path),'name':name,'account':account,'sid':sid['sid'],'access':data['access']},f"{name} → {path} · {account} · {data['access']} · chiffrement SMB requis"
    if action=='share_remove':
        name=text(data.get('name'),'Nom du partage',64)
        return {'action':action,'name':name},'Arrêt du partage Atlas '+name
    if action=='connect_printer':
        address=server_name(data.get('address',''))
        if not address:raise ValueError('Indiquez le nom DNS ou l’adresse IPv4 de l’imprimante.')
        name=text(data.get('name'),'Nom de l’imprimante',128);driver=text(data.get('driver'),'Pilote Windows')
        available=powershell_json(print_script(''),60)
        if driver not in available.get('drivers',[]):raise ValueError('Choisissez un pilote déjà installé dans Windows. Installez le pilote constructeur si nécessaire.')
        return {'action':action,'address':address,'name':name,'driver':driver},f'{name} · {address} · pilote {driver} · port TCP/IP Windows'
    server=server_name(data.get('server',''));printer=text(data.get('printer'),'Imprimante')
    inventory=powershell_json(print_script(server),60)
    target=next((p for p in inventory['printers'] if p['Name']==printer),None)
    if not target:raise ValueError('Imprimante introuvable sur ce serveur.')
    if action=='share_printer':
        if server:raise ValueError('Partage d’imprimante locale uniquement.')
        name=text(data.get('name'),'Nom du partage',64)
        if not re.fullmatch(r'[\w -]{1,64}',name):raise ValueError('Nom du partage invalide.')
        return {'action':action,'printer':printer,'name':name},f'Imprimante {printer} → partage {name}'
    job=next((j for j in target['Jobs'] if j['Id']==data.get('job')),None)
    if not job:raise ValueError('Travail déjà terminé ou introuvable. Actualisez la file.')
    return {'action':action,'server':server,'printer':printer,'job':int(job['Id']),'submitted':job['Submitted'],'document':job['Document']},f"{server or 'Ce PC'} · {printer} · #{job['Id']} · {job['Document']}"


USB_GUARD=r'''
$d=Get-Disk -Number ([int]$a.disk) -ErrorAction Stop
if([string]$d.UniqueId -cne $a.disk_uid -or [uint64]$d.Size -ne [uint64]$a.disk_size -or [string]$d.SerialNumber -cne $a.disk_serial){throw 'Identité du disque modifiée ; opération refusée.'}
if([string]$d.BusType -ne 'USB' -or $d.IsBoot -or $d.IsSystem -or $d.IsReadOnly -or $d.IsOffline){throw 'Disque système, verrouillé, hors ligne ou non USB refusé.'}
$parts=@(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)
if(@($parts|Where-Object {$_.IsBoot -or $_.IsSystem}).Count){throw 'Partition système détectée ; arrêt.'}
if($a.atlas_drive -and @($parts|Where-Object {[string]$_.DriveLetter -eq $a.atlas_drive}).Count){throw 'Le disque contient Atlas actif ; operation refusee.'}
'''
PARTITION_GUARD=r'''
$p=Get-Partition -DiskNumber $d.Number -PartitionNumber ([int]$a.partition) -ErrorAction Stop
$v=$p|Get-Volume -ErrorAction Stop
if($p.IsBoot -or $p.IsSystem -or $p.IsHidden -or $p.Type -in @('System','Reserved','Recovery','Unknown') -or [string]$p.DriveLetter -cne $a.letter -or [uint64]$p.Offset -ne [uint64]$a.partition_offset -or [uint64]$p.Size -ne [uint64]$a.partition_size -or [string]$v.UniqueId -cne $a.volume_id){throw 'Le volume a changé ou est réservé ; opération refusée.'}
if([string]$p.DriveLetter -eq $env:SystemDrive.TrimEnd(':')){throw 'Volume Windows refusé.'}
if(@(Get-CimInstance Win32_PageFileUsage|Where-Object {$_.Name.StartsWith(($a.letter+':'),[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'Volume contenant un fichier de pagination refusé.'}
if(Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue){$b=Get-BitLockerVolume -MountPoint ($a.letter+':') -ErrorAction Stop;if($b -and [string]$b.VolumeStatus -ne 'FullyDecrypted'){throw 'Volume chiffré ou en cours de conversion BitLocker refusé.'}}
'''


def script(action,spec):
    if action not in TASKS or not isinstance(spec,dict) or spec.get('action')!=action:raise ValueError('Demande technicien invalide.')
    if action.startswith('access_'):
        from atlas.network_access import access_script
        return access_script(action,spec)
    start="$ErrorActionPreference='Stop';"+ps_data({**spec,'atlas_drive':Path(APP_ROOT).drive.rstrip(':').upper()})
    if action=='antivirus_update':return start+"Update-MpSignature -ErrorAction Stop;Get-MpComputerStatus|Select-Object AntivirusSignatureVersion,AntivirusSignatureAge|Format-List"
    if action=='antivirus_full':return start+"$s=Get-MpComputerStatus;if(-not $s.AntivirusEnabled){throw 'Defender non actif'};Start-MpScan -ScanType FullScan -ErrorAction Stop"
    if action=='antivirus_custom':
        path=checked_path(spec.get('path'),write=False)
        if not path.is_dir() or str(path).startswith('\\\\'):raise ValueError('Dossier local requis.')
        return start+"$s=Get-MpComputerStatus;if(-not $s.AntivirusEnabled){throw 'Defender non actif'};$p=Get-Item -LiteralPath $a.path -Force;if(-not $p.PSIsContainer -or $p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Dossier modifie ou lien refuse'};Start-MpScan -ScanType CustomScan -ScanPath $a.path -ErrorAction Stop"
    if action in {'service_stop','service_start'}:
        from atlas.memory import OPTIONAL_SERVICES
        if spec.get('service') not in OPTIONAL_SERVICES:raise ValueError('Service non autorisé.')
        common="if($a.service -notin @('WSearch','MapsBroker','DiagTrack')){throw 'Service non autorise'};$s=Get-Service -Name $a.service -ErrorAction Stop;"
        if action=='service_stop':return start+common+"if([string]$s.Status -cne $a.status -or @($s.DependentServices|Where-Object {$_.Status -eq 'Running'}).Count){throw 'Etat ou dependances modifies ; arret refuse'};Stop-Service -InputObject $s -ErrorAction Stop"
        return start+common+"Start-Service -InputObject $s -ErrorAction Stop"
    if action.startswith('usb_'):
        if type(spec.get('disk')) is not int or not spec.get('disk_uid') or type(spec.get('disk_size')) is not int:raise ValueError('Identité USB manquante.')
        start+=USB_GUARD
        if action in {'usb_format','usb_resize'}:start+=PARTITION_GUARD
        operations={
          'usb_format':"if($a.filesystem -notin @('NTFS','exFAT','FAT32','FAT')){throw 'Format invalide'};if($a.filesystem -eq 'FAT' -and $p.Size -gt 2GB){throw 'FAT limité à 2 Gio'};if($a.filesystem -eq 'FAT32' -and $p.Size -gt 32GB){throw 'FAT32 limité à 32 Gio'};Format-Volume -Partition $p -FileSystem $a.filesystem -NewFileSystemLabel $a.label -Confirm:$false -ErrorAction Stop|Format-List",
          'usb_resize':"if($v.FileSystem -ne 'NTFS'){throw 'NTFS requis'};$limits=Get-PartitionSupportedSize -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber;if([uint64]$a.size -lt $limits.SizeMin -or [uint64]$a.size -gt $limits.SizeMax){throw 'Taille hors limites Windows'};Resize-Partition -InputObject $p -Size ([uint64]$a.size) -ErrorAction Stop",
          'usb_partition':"if([string]$d.PartitionStyle -notin @('GPT','MBR')){throw 'Initialisation requise'};if([uint64]$a.size -lt 100MB){throw 'Taille invalide'};$new=New-Partition -InputObject $d -Size ([uint64]$a.size) -AssignDriveLetter -ErrorAction Stop;$new|Format-Volume -FileSystem NTFS -NewFileSystemLabel $a.label -Confirm:$false -ErrorAction Stop|Format-List",
        }
        if action in {'usb_gpt','usb_mbr'}:
            style='GPT' if action=='usb_gpt' else 'MBR'
            start+="if($parts.Count){throw 'Conversion refusée : disque non vide'};"
            if style=='MBR':start+="if($d.Size -gt 2TB){throw 'Disque trop grand pour MBR'};"
            return start+f"if([string]$d.PartitionStyle -eq 'RAW'){{Initialize-Disk -InputObject $d -PartitionStyle {style} -ErrorAction Stop}}else{{Set-Disk -InputObject $d -PartitionStyle {style} -ErrorAction Stop}}"
        return start+operations[action]
    if action=='rescan_devices':return start+"& ($env:WINDIR+'\\System32\\pnputil.exe') /scan-devices;if($LASTEXITCODE -ne 0){throw 'Détection Windows incomplète'}"
    if action=='connect_printer':
        server_name(spec.get('address',''))
        return start+"Get-PrinterDriver -Name $a.driver -ErrorAction Stop|Out-Null;$port='Atlas-IP-'+$a.address;$existing=Get-PrinterPort -Name $port -ErrorAction SilentlyContinue;if($existing -and $existing.PrinterHostAddress -ne $a.address){throw 'Adresse du port existant incompatible'};if(-not $existing){Add-PrinterPort -Name $port -PrinterHostAddress $a.address -ErrorAction Stop};Add-Printer -Name $a.name -DriverName $a.driver -PortName $port -ErrorAction Stop"
    if action=='share_folder':
        path=checked_path(spec.get('path'),write=True)
        if not path.is_dir() or str(path).startswith('\\\\') or path.parent==path:raise ValueError('Dossier de partage invalide.')
        return start+"$sid=([Security.Principal.NTAccount]::new($a.account)).Translate([Security.Principal.SecurityIdentifier]);if($sid.Value -cne $a.sid -or -not $sid.AccountDomainSid -or $sid.Value.StartsWith('S-1-5-32-')){throw 'Identité du compte modifiée ou publique'};$item=Get-Item -LiteralPath $a.path -Force;if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Lien refusé'};$owner=[Security.Principal.WindowsIdentity]::GetCurrent().Name;$argsShare=@{Name=$a.name;Path=$a.path;FullAccess=$owner;EncryptData=$true;FolderEnumerationMode='AccessBased';Description='Atlas Mercy Technology - managed share'};if($a.access -eq 'read'){$argsShare.ReadAccess=$a.account}elseif($a.access -eq 'change'){$argsShare.ChangeAccess=$a.account}else{throw 'Droits invalides'};New-SmbShare @argsShare -ErrorAction Stop|Format-List"
    if action=='share_remove':return start+"$s=Get-SmbShare -Name $a.name -ErrorAction Stop;if($s.Special -or $s.Description -ne 'Atlas Mercy Technology - managed share'){throw 'Seuls les partages Atlas peuvent être arrêtés ici'};Remove-SmbShare -Name $a.name -Confirm:$false -Force -ErrorAction Stop"
    if action=='share_printer':return start+"Get-Printer -Name $a.printer -ErrorAction Stop|Out-Null;Set-Printer -Name $a.printer -Shared $true -ShareName $a.name -ErrorAction Stop"
    if type(spec.get('job')) is not int or not 0<spec['job']<2**31:raise ValueError('Travail d’impression invalide.')
    server_name(spec.get('server',''))
    command={'print_suspend':'Suspend-PrintJob','print_resume':'Resume-PrintJob','print_cancel':'Remove-PrintJob'}[action]
    return start+"$argsPrint=@{PrinterName=$a.printer;ID=[int]$a.job};if($a.server){$argsPrint.ComputerName=$a.server};$j=Get-PrintJob @argsPrint -ErrorAction Stop;if($j.SubmittedTime.ToUniversalTime().Ticks.ToString() -cne $a.submitted -or $j.DocumentName -cne $a.document){throw 'Le travail a changé ; actualisez la file'};"+command+' @argsPrint -ErrorAction Stop'
