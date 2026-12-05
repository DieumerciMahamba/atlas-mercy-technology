"""Memory pressure explanations and guarded actions on user applications only."""
import ctypes
import json
import os
import secrets
import threading
import time
from collections import deque

from atlas.diagnostics import powershell_json
from atlas.equipment import ps_data

DENIED={'system','idle','registry','smss','csrss','wininit','winlogon','services','lsass','svchost','fontdrvhost','dwm','sihost','taskhostw','explorer','msmpeng','nissrv','securityhealthservice','securityhealthsystray','atlas','atlasupdater','memory compression','searchhost','searchindexer','startmenuexperiencehost','shellexperiencehost'}
OPTIONAL_SERVICES={
 'WSearch':{'name':'Indexation Windows Search','effect':'La recherche et l’indexation peuvent être moins rapides ; aucun fichier personnel n’est supprimé.'},
 'MapsBroker':{'name':'Cartes téléchargées','effect':'Les applications de cartes hors connexion peuvent perdre cette fonction pendant l’arrêt.'},
 'DiagTrack':{'name':'Expériences des utilisateurs connectés','effect':'Certaines fonctions de diagnostic Windows peuvent être indisponibles ; une politique d’entreprise peut interdire cet arrêt.'},
}

PROCESS_SCRIPT=r'''
$ErrorActionPreference='SilentlyContinue'
$items=@(Get-Process|ForEach-Object {
 $p=$_;$path=$null;$start=$null;$window=$false
 try {$path=$p.Path;$start=$p.StartTime.ToUniversalTime().Ticks.ToString();$window=$p.MainWindowHandle -ne 0} catch {}
 [pscustomobject]@{id=$p.Id;name=$p.ProcessName;memory=$p.WorkingSet64;private=$p.PrivateMemorySize64;handles=$p.HandleCount;threads=$p.Threads.Count;path=$path;start=$start;window=$window}
}|Sort-Object memory -Descending)
$services=@(Get-Service -Name WSearch,MapsBroker,DiagTrack|Select-Object Name,DisplayName,@{n='Status';e={[string]$_.Status}},@{n='DependentRunning';e={@($_.DependentServices|Where-Object {$_.Status -eq 'Running'}).Count}})
@{processes=$items;services=$services}|ConvertTo-Json -Depth 5 -Compress
'''


def process_script(data,action='check'):
    return "$ErrorActionPreference='Stop';"+ps_data(data)+r'''
$p=Get-Process -Id ([int]$a.id) -ErrorAction Stop
if($p.StartTime.ToUniversalTime().Ticks.ToString() -cne $a.start){throw 'Le processus a change ; operation refusee'}
$names=@('system','idle','registry','smss','csrss','wininit','winlogon','services','lsass','svchost','fontdrvhost','dwm','sihost','taskhostw','explorer','msmpeng','nissrv','securityhealthservice','securityhealthsystray','atlas','atlasupdater','searchhost','searchindexer','startmenuexperiencehost','shellexperiencehost')
if($p.Id -le 4 -or $p.ProcessName.ToLowerInvariant() -in $names -or -not $p.Path -or $p.Path.StartsWith(($env:WINDIR+'\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Processus Windows, de securite ou protege refuse'}
$c=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p.Id);$owner=Invoke-CimMethod -InputObject $c -MethodName GetOwner -ErrorAction Stop
$mine=[Security.Principal.WindowsIdentity]::GetCurrent().Name
if($owner.ReturnValue -ne 0 -or ($owner.Domain+'\'+$owner.User) -ine $mine -or $c.CommandLine -like '*--app=http://127.0.0.1:*'){throw 'Autre compte, service ou interface locale protegee'}
'''+("if($p.MainWindowHandle -eq 0){throw 'Ce processus ne dispose pas de fenetre a fermer proprement'};if(-not $p.CloseMainWindow()){throw 'Fermeture non acceptee'};@{ok=$true;message='Fermeture demandee. Une confirmation de sauvegarde peut apparaitre.'}|ConvertTo-Json" if action=='close' else "@{ok=$true;memory=$p.WorkingSet64}|ConvertTo-Json")


class Memory:
    def __init__(self,performance):
        self.performance=performance;self.lock=threading.RLock();self.data={'status':'idle','processes':[],'services':[],'updated':None,'error':''};self.history=deque(maxlen=120);self.plans={};self.worker=None
        self.alerts=deque(maxlen=12);self.monitor_stop=threading.Event();self.monitor=None
    def refresh(self):
        with self.lock:
            if self.worker and self.worker.is_alive():return {'ok':True}
            self.data['status']='loading';self.worker=threading.Thread(target=self._collect,daemon=True);self.worker.start()
        return {'ok':True}
    def _collect(self):
        try:
            raw=powershell_json(PROCESS_SCRIPT,45)
            for process in raw['processes']:
                process['protected']=process['id']<=4 or process['id']==os.getpid() or str(process['name']).lower() in DENIED or not process.get('path') or not process.get('start') or str(process['path']).lower().startswith(os.environ.get('WINDIR',r'C:\Windows').lower()+'\\')
            with self.lock:self.data={'status':'complete',**raw,'updated':time.time(),'error':''}
        except Exception as exc:
            with self.lock:self.data.update(status='error',error=str(exc))
    def snapshot(self):
        metrics=self.performance.metrics()
        with self.lock:
            if metrics.get('available') and (not self.history or time.time()-self.history[-1]['time']>=2):self.history.append({'time':time.time(),'percent':metrics['memory_percent'],'available':metrics['memory_available']})
            return {**self.data,'metrics':metrics,'history':list(self.history),'optional_services':OPTIONAL_SERVICES,'alerts':list(self.alerts),'monitor_running':bool(self.monitor and self.monitor.is_alive())}
    def start_monitor(self):
        if self.monitor:return
        def observe():
            high=0;last=0
            while not self.monitor_stop.wait(15):
                metrics=self.performance.metrics()
                if not metrics.get('available'):continue
                with self.lock:self.history.append({'time':time.time(),'percent':metrics['memory_percent'],'available':metrics['memory_available']})
                high=high+1 if metrics['memory_percent']>=90 else 0
                if high>=3 and time.time()-last>600:
                    last=time.time()
                    with self.lock:self.alerts.appendleft({'time':last,'percent':metrics['memory_percent'],'available':metrics['memory_available'],'message':'Pression mémoire élevée sur plusieurs mesures. Enregistrez votre travail puis examinez les applications inutilisées.'})
        self.monitor=threading.Thread(target=observe,daemon=True);self.monitor.start()
    def close(self):self.monitor_stop.set()
    def preview(self,identifier,action):
        if type(identifier) is not int or identifier<=4 or action not in {'close','trim'}:raise ValueError('Choisissez une application et une action valide.')
        with self.lock:process=next((dict(p) for p in self.data['processes'] if p['id']==identifier),None)
        if not process or process['protected'] or not process.get('start'):raise ValueError('Processus protégé ou relevé indisponible. Actualisez les mesures.')
        if action=='close' and not process.get('window'):raise ValueError('Cette application ne propose pas de fenêtre à fermer proprement.')
        powershell_json(process_script(process),20)
        token=secrets.token_urlsafe(24)
        with self.lock:
            self.plans={k:v for k,v in self.plans.items() if v['expires']>time.time()}
            self.plans[token]={'process':process,'action':action,'expires':time.time()+120}
        return {'token':token,'process':process,'action':action,'word':'FERMER' if action=='close' else 'ALLEGER','explanation':'Demande à l’application de fermer sa fenêtre. Enregistrez vos documents ; une confirmation peut apparaître.' if action=='close' else 'Réduit ponctuellement le jeu de pages résidentes de cette application. Sa mémoire peut remonter immédiatement et son prochain accès peut être plus lent ; ce n’est pas une suppression de fuite mémoire.'}
    def commit(self,token,word):
        with self.lock:plan=self.plans.pop(token,None)
        if not plan or plan['expires']<time.time() or word!=('FERMER' if plan['action']=='close' else 'ALLEGER'):raise ValueError('Confirmation incorrecte ou aperçu expiré.')
        process=plan['process']
        result=powershell_json(process_script(process,plan['action'] if plan['action']=='close' else 'check'),20)
        if plan['action']=='close':self.refresh();return result
        if os.name!='nt':raise ValueError('Action Windows uniquement.')
        from ctypes import wintypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True);psapi=ctypes.WinDLL('psapi',use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE;kernel.CloseHandle.argtypes=[wintypes.HANDLE]
        kernel.GetProcessTimes.argtypes=[wintypes.HANDLE,*([ctypes.POINTER(wintypes.FILETIME)]*4)];kernel.GetProcessTimes.restype=wintypes.BOOL
        psapi.EmptyWorkingSet.argtypes=[wintypes.HANDLE];psapi.EmptyWorkingSet.restype=wintypes.BOOL
        handle=kernel.OpenProcess(0x1000|0x100|0x400,False,process['id'])
        if not handle:raise ValueError('Windows refuse l’accès à ce processus ; aucune élévation ne sera forcée.')
        try:
            created,exited,kernel_time,user_time=[wintypes.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(handle,ctypes.byref(created),ctypes.byref(exited),ctypes.byref(kernel_time),ctypes.byref(user_time)):raise ctypes.WinError(ctypes.get_last_error())
            ticks=(created.dwHighDateTime<<32|created.dwLowDateTime)+504911232000000000
            if str(ticks)!=process['start']:raise ValueError('Le processus a été remplacé ; opération refusée.')
            if not psapi.EmptyWorkingSet(handle):raise ctypes.WinError(ctypes.get_last_error())
        finally:kernel.CloseHandle(handle)
        self.refresh();return {'ok':True,'message':'Allègement ponctuel demandé à Windows. Mesurez son effet sans supposer un gain durable.'}
