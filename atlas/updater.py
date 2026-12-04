"""Signed GitHub OTA updates, downloaded automatically and applied only at rest."""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from atlas import __version__
from atlas.engine import APP_ROOT
from atlas.update_trust import API_URL,REPOSITORY,asset_url,verify_manifest,verify_installer,version_tuple

ALLOWED_DOWNLOAD_HOSTS={'github.com','api.github.com','objects.githubusercontent.com','release-assets.githubusercontent.com'}


class ReleaseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        parsed=urlsplit(newurl)
        if parsed.scheme!='https' or parsed.hostname not in ALLOWED_DOWNLOAD_HOSTS or parsed.port not in {None,443} or parsed.username or parsed.password:
            raise ValueError('Redirection de mise à jour refusée.')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def open_release_url(url):
    parsed=urlsplit(url)
    if parsed.scheme!='https' or parsed.hostname not in ALLOWED_DOWNLOAD_HOSTS or parsed.username or parsed.password:
        raise ValueError('Adresse de mise à jour refusée.')
    response=urllib.request.build_opener(ReleaseRedirects()).open(urllib.request.Request(url,headers={'User-Agent':'Atlas-MercyTechnology-OTA','Accept':'application/vnd.github+json' if parsed.hostname=='api.github.com' else '*/*'}),timeout=30)
    final=urlsplit(response.geturl())
    if final.scheme!='https' or final.hostname not in ALLOWED_DOWNLOAD_HOSTS:
        response.close();raise ValueError('Redirection de mise à jour refusée.')
    return response


def read_release_json(url):
    with open_release_url(url) as response:
        content=response.read(1024*1024+1)
    if len(content)>1024*1024:raise ValueError('Métadonnées de mise à jour trop volumineuses.')
    return json.loads(content)


class Updater:
    def __init__(self,data_dir,settings,can_install,shutdown,app_root=None,current_version=None,operation_lock=None):
        self.root=Path(app_root) if app_root else APP_ROOT
        self.directory=Path(data_dir)/'updates'
        self.settings=settings;self.can_install=can_install;self.shutdown=shutdown
        self.current_version=current_version or __version__
        self.lock=threading.RLock();self.operation_lock=operation_lock or threading.RLock()
        self.stop_event=threading.Event();self.worker=None;self.scheduler=None
        self.last_activity=time.monotonic();self.client_busy=False;self.blocked_until=0
        self.next_check=0;self.document=None;self.installer=None
        self.data={'status':'idle','current_version':self.current_version,'version':None,'received':0,'total':0,'last_check':None,'error':'','automatic':True,'signature_verified':False}
        result=self.directory/'last-result.json'
        if result.is_file():
            try:
                value=json.loads(result.read_text(encoding='utf-8'))
                self.data['last_result']={k:value[k] for k in ('status','version','exit_code','finished','error') if k in value}
            except (OSError,ValueError):pass

    def snapshot(self):
        with self.lock:
            return dict(self.data)|{'automatic':bool(self.settings().get('autoUpdate',True)),'installed_mode':(self.root/'unins000.exe').is_file()}

    def activity(self,busy,idle_seconds):
        with self.lock:
            self.client_busy=bool(busy)
            self.last_activity=time.monotonic()-max(0,min(3600,float(idle_seconds)))

    def start_scheduler(self):
        if self.scheduler:return
        self.scheduler=threading.Thread(target=self._schedule,daemon=True);self.scheduler.start()

    def _schedule(self):
        if self.stop_event.wait(15):return
        while not self.stop_event.is_set():
            if self.settings().get('autoUpdate',True):
                if time.monotonic()>=self.next_check and not(self.worker and self.worker.is_alive()):
                    self.next_check=time.monotonic()+6*3600;self.check()
                if self.data['status'] in {'ready','waiting'} and time.monotonic()>=self.blocked_until:
                    try:self.try_install()
                    except Exception as exc:
                        with self.lock:self.data.update(status='error',error=str(exc))
            self.stop_event.wait(5)

    def check(self):
        with self.lock:
            if self.worker and self.worker.is_alive():return {'ok':True}
            if self.data['status']=='installing':raise ValueError('Installation de mise à jour en cours.')
            self.worker=threading.Thread(target=self._check,daemon=True);self.worker.start()
        return {'ok':True}

    def _check(self):
        try:
            with self.lock:self.data.update(status='checking',error='',last_check=time.time())
            release=read_release_json(API_URL)
            if release.get('draft') or release.get('prerelease'):raise ValueError('La version publique stable est indisponible.')
            tag=release.get('tag_name','');version=tag.removeprefix('v')
            if version_tuple(version)<=version_tuple(self.current_version):
                with self.lock:self.data.update(status='up_to_date',version=version)
                return
            url=next((a.get('browser_download_url') for a in release.get('assets',[]) if a.get('name')=='atlas-update.json'),None)
            asset_url(url,version,'atlas-update.json')
            document=read_release_json(url);payload=verify_manifest(document)
            if payload['version']!=version:raise ValueError('Version du manifeste incompatible avec la Release.')
            self.directory.mkdir(parents=True,exist_ok=True)
            target=self.directory/payload['filename'];partial=target.with_suffix('.partial')
            with self.lock:self.data.update(status='downloading',version=version,total=payload['size'],received=0,signature_verified=True)
            if target.is_file():
                try:verify_installer(target,payload)
                except ValueError:target.unlink()
            if not target.is_file():
                received=0
                with open_release_url(payload['url']) as response,partial.open('wb') as file:
                    while chunk:=response.read(256*1024):
                        if self.stop_event.is_set():return
                        received+=len(chunk)
                        if received>payload['size']:raise ValueError('Téléchargement plus grand que le manifeste signé.')
                        file.write(chunk)
                        with self.lock:self.data['received']=received
                verify_installer(partial,payload);os.replace(partial,target)
            manifest=self.directory/'atlas-update.json'
            manifest.write_text(json.dumps(document),encoding='utf-8')
            with self.lock:
                self.document=document;self.installer=target;self.blocked_until=time.monotonic()+20
                self.data.update(status='ready',received=payload['size'],error='')
        except Exception as exc:
            with self.lock:self.data.update(status='error',error=str(exc))

    def defer(self):
        with self.lock:
            self.blocked_until=time.monotonic()+30*60
            if self.data['status']=='ready':self.data['status']='waiting'
        return {'ok':True}

    def try_install(self,manual=False):
        with self.operation_lock,self.lock:
            if self.data['status'] not in {'ready','waiting'}:return {'ok':False}
            if not (self.root/'unins000.exe').is_file():
                self.data.update(status='waiting',error='Installation automatique réservée à la version installée. Utilisez le programme d’installation pour la version portable.')
                return {'ok':False}
            if not self.can_install() or self.client_busy or (not manual and time.monotonic()-self.last_activity<45):
                self.data.update(status='waiting',error='En attente : terminez les analyses, sélections et confirmations. Atlas installe au repos.')
                return {'ok':False}
            payload=verify_manifest(self.document);verify_installer(self.installer,payload)
            helper_source=Path(getattr(sys,'_MEIPASS',self.root))/'AtlasUpdater.exe'
            if not helper_source.is_file():raise ValueError('Module de mise à jour non disponible dans cette compilation.')
            # The helper runs outside the application files being replaced.
            import tempfile
            folder=Path(tempfile.mkdtemp(prefix='atlas-ota-'))
            helper=folder/'AtlasUpdater.exe';shutil.copy2(helper_source,helper)
            job=folder/'job.json'
            job.write_text(json.dumps({'app':str(self.root),'installer':str(self.installer),'manifest':self.document,'wait_pid':os.getpid(),'result':str(self.directory/'last-result.json')}),encoding='utf-8')
            process=subprocess.Popen([str(helper),str(job)],creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
            deadline=time.monotonic()+30
            ready=folder/'ready.json'
            while not ready.is_file():
                if process.poll() is not None or time.monotonic()>=deadline:
                    raise ValueError('Le module de mise à jour n’a pas démarré. La version actuelle reste ouverte.')
                time.sleep(.1)
            handshake=json.loads(ready.read_text(encoding='utf-8'))
            if handshake.get('version')!=payload['version'] or not handshake.get('verified'):
                raise ValueError('Le module de mise à jour n’a pas confirmé le fichier signé.')
            self.data.update(status='installing',error='')
            self.stop_event.set()
            # Leave a short notification window for the local UI before the
            # helper waits for this process to exit and replaces its files.
            timer=threading.Timer(8,self.shutdown);timer.daemon=True;timer.start()
        return {'ok':True}


def apply_update(job_path):
    """Executed only by the small standalone helper, after the main app exits."""
    import winreg
    job=json.loads(Path(job_path).read_text(encoding='utf-8'))
    root=Path(job['app']).resolve()
    key=r'Software\Microsoft\Windows\CurrentVersion\Uninstall\{F2799CBC-263C-4A3E-841F-95AF9B3875E6}_is1'
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as reg:
        registered=Path(winreg.QueryValueEx(reg,'InstallLocation')[0]).resolve()
        publisher=winreg.QueryValueEx(reg,'Publisher')[0]
        installed_version=winreg.QueryValueEx(reg,'DisplayVersion')[0]
    if root!=registered or publisher!='Mercy Technology':raise ValueError('Installation cible non reconnue.')
    result_path=Path(job['result']).resolve()
    if result_path!=root/'.atlas/updates/last-result.json':raise ValueError('Journal de mise à jour invalide.')
    payload=verify_manifest(job['manifest']);installer=Path(job['installer']).resolve()
    if version_tuple(payload['version'])<=version_tuple(installed_version):raise ValueError('Mise à jour ancienne ou déjà installée refusée.')
    if installer!=root/'.atlas/updates'/payload['filename']:raise ValueError('Installateur hors du cache autorisé.')
    verify_installer(installer,payload)
    Path(job_path).with_name('ready.json').write_text(json.dumps({'verified':True,'version':payload['version']}),encoding='utf-8')
    status={'status':'installing','version':payload['version'],'started':time.time()}
    result_path.parent.mkdir(parents=True,exist_ok=True)
    result_path.write_text(json.dumps(status),encoding='utf-8')
    try:
        from ctypes import wintypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];kernel.CloseHandle.argtypes=[wintypes.HANDLE]
        handle=kernel.OpenProcess(0x100000,False,int(job['wait_pid']))
        if handle:
            try:
                if kernel.WaitForSingleObject(handle,60000)!=0:raise RuntimeError('Le moteur Atlas ne s’est pas arrêté ; installation reportée.')
            finally:kernel.CloseHandle(handle)
        log=result_path.with_name('installation.log')
        run=subprocess.run([str(installer),'/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',f'/DIR={root}',f'/LOG={log}'],timeout=600,creationflags=subprocess.CREATE_NO_WINDOW)
        status.update(status='installed' if run.returncode==0 else 'error',exit_code=run.returncode,finished=time.time())
    except Exception as exc:status.update(status='error',error=str(exc),finished=time.time())
    result_path.write_text(json.dumps(status),encoding='utf-8')
    if (root/'Atlas.exe').is_file():subprocess.Popen([str(root/'Atlas.exe')],creationflags=subprocess.CREATE_NO_WINDOW)
