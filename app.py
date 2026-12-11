"""Atlas desktop launcher and loopback-only HTTP application (Python 3.12+)."""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import mimetypes
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

# Source development can reuse the isolated dependencies installed by the build.
if not getattr(sys,'frozen',False):
    build_tools=Path(__file__).resolve().parent/'.atlas/build-tools'
    if build_tools.is_dir():sys.path.insert(0,str(build_tools))

from atlas.engine import APP_ROOT, Inventory, contained, drives
from atlas import __version__
from atlas.diagnostics import Performance, startup_items
from atlas.maintenance import Maintenance, run_job
from atlas.security import Security, RecycleBin
from atlas.updater import Updater
from atlas.filesystem import FileManager
from atlas.transfers import Transfers
from atlas.equipment import Equipment
from atlas.quickshare import QuickShare
from atlas.printing import Printing
from atlas.backup import Backups
from atlas.memory import Memory
from atlas.runtime import Tray,startup_state,set_startup
from atlas.network import Network
from atlas.network_access import NetworkAccess

WEB_ROOT = Path(getattr(sys, "_MEIPASS", APP_ROOT)) / "web"


DEFAULT_PREFS = {"interval": 0, "reducedMotion": False, "autoStart": False, "lastRoot": "", "lastRoots": [], "theme": "light", "textSize": "normal", "autoUpdate": True}


class AtlasServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, engine=None, config_path=None):
        self.engine = engine or Inventory()
        self.token = secrets.token_urlsafe(32)
        self.picker_lock = threading.Lock()
        self.settings_lock = threading.Lock()
        self.operation_lock = threading.RLock()
        self.config_path = Path(config_path) if config_path else APP_ROOT / ".atlas" / "preferences.json"
        self.filesystem=FileManager(self.engine.policy)
        self.transfers=Transfers(self.config_path.parent/'transfers',self.engine.policy)
        self.equipment=Equipment()
        self.quickshare=QuickShare(self.config_path.parent/'quick-share')
        self.printing=Printing()
        self.settings = dict(DEFAULT_PREFS)
        self.performance = Performance()
        self.memory=Memory(self.performance)
        self.backups=Backups(self.config_path.parent/'backup',self.idle_for_backup,self.operation_lock,self.engine.policy)
        self.tray=None
        self.network=Network(self.config_path.parent/'network')
        self.network_access=NetworkAccess()
        self.maintenance = Maintenance(self.config_path.parent/"jobs")
        self.security = Security()
        self.recycle_bin = RecycleBin()
        try:
            self.update_settings(json.loads(self.config_path.read_text(encoding="utf-8")), persist=False)
        except (OSError, ValueError, TypeError):
            pass
        super().__init__(address, Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.updater = Updater(self.config_path.parent,lambda:dict(self.settings),self.idle_for_update,self.shutdown,operation_lock=self.operation_lock)

    def idle_for_update(self):
        return self.idle_for_backup() and not self.backups.snapshot()['active'] and self.network.state['status']!='scanning'

    def idle_for_backup(self):
        return (not hasattr(self,'updater') or self.updater.data['status'] not in {'preparing','installing'}) and not self.engine.cleaning and self.engine.state['status']!='scanning' and self.engine.duplicate['status']!='scanning' and not self.maintenance.snapshot()['active'] and not self.transfers.snapshot()['active'] and not self.quickshare.snapshot()['active'] and self.quickshare.sender['status']!='sending' and not self.printing.snapshot()['active']

    def server_close(self):
        self.quickshare.network.close()
        self.network.cancel.set()
        self.memory.close()
        self.backups.close()
        if self.tray:self.tray.close()
        super().server_close()

    def update_settings(self, data, persist=True):
        if not isinstance(data, dict):
            raise ValueError("Préférences invalides.")
        clean = {}
        for key in DEFAULT_PREFS:
            if key not in data:
                continue
            value = data[key]
            if key == "interval" and (type(value) is not int or value not in {0, 5, 15, 30, 60}):
                raise ValueError("Fréquence d’analyse invalide.")
            if key in {"reducedMotion", "autoStart", "autoUpdate"} and type(value) is not bool:
                raise ValueError("Préférence invalide.")
            if key == "lastRoot" and (not isinstance(value, str) or len(value) > 32760 or "\x00" in value):
                raise ValueError("Chemin de préférence invalide.")
            if key == "lastRoots" and (not isinstance(value, list) or len(value) > 32 or any(not isinstance(p, str) or len(p) > 32760 or "\x00" in p for p in value)):
                raise ValueError("Liste de chemins invalide.")
            if key == "theme" and value not in {"light", "dark"}:
                raise ValueError("Thème invalide.")
            if key == "textSize" and value not in {"normal", "large"}:
                raise ValueError("Taille de texte invalide.")
            clean[key] = value
        with self.settings_lock:
            updated = self.settings | clean
            if persist:
                self.config_path.parent.mkdir(parents=True, exist_ok=True)
                temp = self.config_path.with_suffix(".tmp")
                temp.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(temp, self.config_path)
            self.settings = updated
            return dict(updated)


class Handler(BaseHTTPRequestHandler):
    server: AtlasServer
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # Paths and tokens never enter HTTP logs.

    def respond(self, data, status=200, mime="application/json; charset=utf-8"):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8") if isinstance(data, (dict, list)) else data
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        if self.headers.get("Host") != self.server.origin.removeprefix("http://"):
            return False
        origin = self.headers.get("Origin")
        if origin and origin != self.server.origin:
            return False
        return secrets.compare_digest(self.headers.get("X-Atlas-Token", ""), self.server.token)

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if self.headers.get("Host") != self.server.origin.removeprefix("http://"):
            return self.respond({"error": "Hôte non autorisé."}, 403)
        if not path.startswith("/api/"):
            files = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/toolkit.js": "toolkit.js", "/style.css": "style.css", "/modern.css": "modern.css", "/operations.js": "operations.js", "/motion.css": "motion.css", "/icon.svg": "icon.svg"}
            files.update({'/workbench.js':'workbench.js','/workbench.css':'workbench.css'})
            files.update({'/interaction.js':'interaction.js','/interaction.css':'interaction.css'})
            files.update({'/resilience.js':'resilience.js','/resilience.css':'resilience.css','/launch.css':'launch.css'})
            files['/access.js']='access.js'
            files.update({'/share.js':'share.js','/share.css':'share.css'})
            if path not in files:
                return self.respond({"error": "Page introuvable."}, 404)
            target = WEB_ROOT / files[path]
            mime = {".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml"}[target.suffix]
            return self.respond(target.read_bytes(), mime=mime + "; charset=utf-8")
        if not self.authorized():
            return self.respond({"error": "Session non autorisée. Relancez Atlas depuis son lanceur."}, 403)
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        engine = self.server.engine
        try:
            if path == "/api/system":
                data = {"drives": drives(), "home": str(Path.home()), "username": Path.home().name, "platform": sys.platform,
                        "quick": self.quick_paths(), "version": __version__, "preferences": dict(self.server.settings), "windows_account": os.environ.get("USERDOMAIN", "")+"\\"+os.environ.get("USERNAME", "")}
            elif path == "/api/state":
                data = engine.snapshot()
                data['transfers_active']=self.server.transfers.snapshot()['active'] or self.server.quickshare.sender['status']=='sending' or self.server.printing.snapshot()['active']
                data['backup_active']=self.server.backups.snapshot()['active']
            elif path == "/api/files":
                data = engine.files(params)
            elif path == "/api/folders":
                data = engine.folders(params.get("parent", ""), params.get("offset", "0"))
            elif path == "/api/exclusions":
                data = engine.exclusions(params.get("offset", "0"))
            elif path == "/api/developer":
                data = engine.developer()
            elif path == "/api/duplicates":
                with engine.lock:
                    offset = max(0, int(params.get("offset", "0")))
                    data = {k: v for k, v in engine.duplicate.items() if k != "groups"} | {"groups": engine.duplicate["groups"][offset:offset + 40], "group_count": len(engine.duplicate["groups"]), "offset": offset}
            elif path == "/api/history":
                with engine.lock:
                    data = {"items": list(engine.history)}
            elif path == "/api/performance":
                data = self.server.performance.snapshot()
            elif path == "/api/startup":
                data = startup_items()
            elif path == "/api/maintenance":
                data = self.server.maintenance.snapshot()
            elif path == "/api/maintenance/log":
                data = self.server.maintenance.log(params.get("id", ""))
            elif path == "/api/security":
                data = self.server.security.snapshot()
            elif path == "/api/recycle-bin":
                data = self.server.recycle_bin.snapshot()
            elif path == "/api/updates":
                data = self.server.updater.snapshot()
            elif path == '/api/browser':
                data=self.server.filesystem.listing(params.get('path',str(Path.home())),params.get('offset',0),params.get('q',''))
            elif path == '/api/file-detail':
                data=self.server.filesystem.detail(params.get('path',''))
            elif path == '/api/transfers':
                data=self.server.transfers.snapshot()
            elif path == '/api/printing':
                data=self.server.printing.snapshot()
            elif path == '/api/backup':
                data=self.server.backups.snapshot()
            elif path == '/api/backup/versions':
                data=self.server.backups.versions(params.get('id'),params.get('offset',0))
            elif path == '/api/backup/files':
                data=self.server.backups.version_files(params.get('id'),params.get('snapshot'),params.get('offset',0))
            elif path == '/api/memory':
                data=self.server.memory.snapshot()
            elif path == '/api/runtime':
                data={**startup_state(),'tray_available':bool(self.server.tray and self.server.tray.hwnd),'tray_error':self.server.tray.error if self.server.tray else '', 'scheduler':self.server.backups.snapshot()['scheduler_running']}
            elif path == '/api/network-discovery':
                data=self.server.network.snapshot()
            elif path == '/api/remote-status':
                data=self.server.network.host_status()
            elif path == '/api/network-access':
                data=self.server.network_access.snapshot()
            elif path.startswith('/api/equipment/'):
                data=self.server.equipment.snapshot(path.rsplit('/',1)[-1])
            elif path == '/api/quick-share':
                data=self.server.quickshare.snapshot()
            elif path == '/api/quick-share/qr':
                data=self.server.quickshare.qr()
            elif path == '/api/quick-share/components':
                data=self.server.quickshare.components()
            elif path == "/api/report":
                with engine.lock:
                    data = {"application": "Atlas", "publisher": "Mercy Technology", "version": __version__, "exported_at": time.time(), "storage": drives(), "scan": engine.snapshot(), "largest_files": engine.files({"limit": "200"})["items"], "history": list(engine.history), "performance": self.server.performance.snapshot(), "maintenance": self.server.maintenance.snapshot()}
            else:
                return self.respond({"error": "Ressource introuvable."}, 404)
            self.respond(data)
        except (ValueError, OSError) as exc:
            self.respond({"error": str(exc)}, 400)

    @staticmethod
    def quick_paths():
        home = Path.home()
        quick = [{"label": "Mon profil", "path": str(home), "icon": "user"}]
        for name, label, icon in [("Downloads", "Téléchargements", "download"), ("Documents", "Documents", "folder"), ("Videos", "Vidéos", "video")]:
            if (home / name).is_dir():
                quick.append({"label": label, "path": str(home / name), "icon": icon})
        temp = os.environ.get("TEMP")
        if temp and Path(temp).is_dir():
            quick.append({"label": "Fichiers temporaires", "path": temp, "icon": "sparkles"})
        for drive in drives():
            for name in ("wamp64", "wamp", "wampserver"):
                p = Path(drive["path"]) / name
                if p.is_dir():
                    quick.append({"label": "WampServer", "path": str(p), "icon": "code"})
        return quick

    def do_POST(self):
        with self.server.operation_lock:
            self._post()

    def _post(self):
        if not self.authorized():
            return self.respond({"error": "Requête non autorisée."}, 403)
        try:
            if urlsplit(self.path).path=='/api/local-upload':
                if self.server.updater.data['status'] in {'preparing','installing'} or self.server.maintenance.snapshot()['active']:raise ValueError('Une opération Windows empêche le dépôt.')
                if self.headers.get('Transfer-Encoding'):raise ValueError('Taille explicite requise.')
                length=int(self.headers.get('Content-Length','-1'))
                destination=base64.b64decode(self.headers.get('X-Atlas-Destination',''),validate=True).decode('utf-8')
                name=base64.b64decode(self.headers.get('X-File-Name',''),validate=True).decode('utf-8')
                return self.respond(self.server.filesystem.receive(self.rfile,length,destination,name))
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 1024*1024 or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("Requête JSON invalide ou trop volumineuse.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("Objet JSON attendu.")
            engine = self.server.engine
            path = urlsplit(self.path).path
            if self.server.updater.data['status']=='installing':
                raise ValueError('Mise à jour en cours. Atlas va redémarrer.')
            if self.server.updater.data['status']=='preparing' and path not in {'/api/updates/activity','/api/updates/defer'}:
                raise ValueError('Préparation de la mise à jour en cours. Patientez ou reportez-la dans Mises à jour.')
            if self.server.backups.snapshot()['active'] and path in {'/api/scan','/api/cleanup/commit','/api/duplicates/start','/api/maintenance/preview','/api/maintenance/launch','/api/transfers/prepare','/api/transfers/start','/api/quick-share/start','/api/quick-share/send','/api/memory/commit','/api/printing/launch'}:
                raise ValueError('Terminez ou arrêtez la sauvegarde/synchronisation avant cette opération.')
            transfer_busy=self.server.transfers.snapshot()['active'] or self.server.quickshare.sender['status']=='sending' or self.server.printing.snapshot()['active']
            if path in {'/api/scan','/api/cleanup/commit','/api/duplicates/start','/api/maintenance/preview','/api/maintenance/launch'} and transfer_busy:
                raise ValueError('Terminez ou arrêtez le transfert avant cette opération.')
            if path in {'/api/maintenance/preview','/api/maintenance/launch'} and self.server.quickshare.snapshot()['active']:
                raise ValueError('Fermez la session de partage rapide avant une opération de maintenance.')
            if path in {"/api/scan", "/api/cleanup/commit", "/api/duplicates/start"} and self.server.maintenance.snapshot()["active"]:
                raise ValueError("Attendez la fin de la maintenance Windows.")
            if path == "/api/scan":
                result = engine.start(data.get("paths", data.get("path", "")),allow_network=data.get('network') is True)
                try:
                    self.server.update_settings({"lastRoot": engine.state["root"], "lastRoots": engine.state["roots"]})
                except OSError:
                    result["warning"] = "Analyse lancée, mais le dernier dossier n’a pas pu être mémorisé."
            elif path == "/api/cancel":
                engine.cancel.set()
                result = {"ok": True}
            elif path == "/api/scan/pause":
                engine.set_paused(True)
                result = {"ok": True}
            elif path == "/api/scan/resume":
                engine.set_paused(False)
                result = {"ok": True}
            elif path == "/api/duplicates/start":
                result = engine.start_duplicates()
            elif path == "/api/duplicates/cancel":
                engine.dup_cancel.set()
                result = {"ok": True}
            elif path == "/api/cleanup/preview":
                result = engine.preview(data.get("ids"), data.get("mode", "recycle"))
            elif path == "/api/cleanup/commit":
                result = engine.commit(str(data.get("token", "")), data.get("confirmation", ""))
            elif path == "/api/reveal":
                with engine.lock:
                    row = engine.conn.execute("SELECT * FROM files WHERE id=?", (int(data.get("id", 0)),)).fetchone()
                    if not row:
                        raise ValueError("Fichier introuvable dans l’analyse.")
                    engine._validated(row)
                    target = row["path"]
                if os.name == "nt":
                    subprocess.Popen(["explorer.exe", "/select,", target], shell=False)
                else:
                    raise ValueError("L’ouverture de l’Explorateur nécessite Windows.")
                result = {"ok": True}
            elif path == "/api/pick-folder":
                result = self.pick_folder()
            elif path == "/api/preferences":
                result = self.server.update_settings(data)
            elif path == '/api/file/open':
                result=self.server.filesystem.open(data.get('path',''))
            elif path == '/api/equipment/refresh':
                result=self.server.equipment.refresh(data.get('kind'),data.get('server',''))
            elif path == '/api/transfers/prepare':
                if not self.server.idle_for_update() or transfer_busy:raise ValueError('Terminez les analyses, réparations ou partages avant de préparer un transfert.')
                result=self.server.transfers.prepare(data.get('paths'),data.get('destination'),data.get('mode','copy'),data.get('verify',True))
            elif path == '/api/transfers/start':
                if not self.server.idle_for_update():raise ValueError('Une autre opération est active.')
                result=self.server.transfers.launch(data.get('id'),data.get('confirmation'))
            elif path == '/api/transfers/control':
                result=self.server.transfers.control(data.get('id'),data.get('action'))
            elif path == '/api/quick-share/start':
                if not self.server.idle_for_update():raise ValueError('Terminez les opérations actives avant d’ouvrir un partage.')
                result=self.server.quickshare.start(data.get('destination'),data.get('address'),data.get('quota',10*1024**3),data.get('paths'),data.get('persistent',False))
            elif path == '/api/quick-share/networks':
                result=self.server.quickshare.network.start()
            elif path == '/api/quick-share/diagnose':
                result=self.server.quickshare.diagnose()
            elif path == '/api/quick-share/stop':
                result=self.server.quickshare.stop()
            elif path == '/api/quick-share/approve':
                if type(data.get('approve')) is not bool:raise ValueError('Décision invalide.')
                result=self.server.quickshare.approve(data.get('id'),data['approve'])
            elif path == '/api/quick-share/text':
                result=self.server.quickshare.publish_text(data.get('text',''))
            elif path == '/api/quick-share/offers':
                result=self.server.quickshare.add_offers(data.get('paths'))
            elif path == '/api/quick-share/discover':
                result=self.server.quickshare.discover()
            elif path == '/api/quick-share/send':
                if self.server.maintenance.snapshot()['active'] or transfer_busy:raise ValueError('Une opération ou un transfert est actif.')
                result=self.server.quickshare.send(data.get('url',''),data.get('pin',''),data.get('paths',[]),data.get('text',''),data.get('fingerprint_confirmed',False))
            elif path == '/api/quick-share/cancel-send':
                result=self.server.quickshare.cancel_send()
            elif path == '/api/quick-share/revoke':
                result=self.server.quickshare.revoke(data.get('id'))
            elif path == '/api/quick-share/print-reviewed':
                result=self.server.quickshare.dismiss_print(data.get('id'))
            elif path == '/api/printing/preview':
                result=self.server.printing.preview(data.get('path'),data.get('printer'),data.get('copies',1))
            elif path == '/api/printing/launch':
                result=self.server.printing.launch(data.get('token'),data.get('confirmation'))
            elif path == '/api/memory/refresh':
                result=self.server.memory.refresh()
            elif path == '/api/memory/preview':
                result=self.server.memory.preview(data.get('id'),data.get('action'))
            elif path == '/api/memory/commit':
                result=self.server.memory.commit(data.get('token'),data.get('confirmation'))
            elif path == '/api/backup/configure':
                result=self.server.backups.configure(data)
            elif path == '/api/backup/unlock':
                result=self.server.backups.unlock(data.get('id'),data.get('password'),data.get('remember',False))
            elif path == '/api/backup/import':
                result=self.server.backups.import_vault(data.get('path'),data.get('password'),data.get('remember',False))
            elif path == '/api/backup/enable':
                result=self.server.backups.set_enabled(data.get('id'),data.get('enabled'))
            elif path == '/api/backup/run':
                result=self.server.backups.run(data.get('id'))
            elif path == '/api/backup/cancel':
                self.server.backups.cancel.set()
                with self.server.backups.lock:
                    if self.server.backups.state['status'] in {'inventory','backup','sync','restore','verify'}:self.server.backups.state.update(status='cancelling',message='Arrêt demandé ; en attente de la fin de l’accès disque ou réseau courant. Les sources sont conservées.')
                result={'ok':True}
            elif path == '/api/backup/pause':
                if type(data.get('paused')) is not bool:raise ValueError('État de planification invalide.')
                self.server.backups.paused=data['paused'];result={'ok':True}
            elif path == '/api/backup/restore':
                result=self.server.backups.restore(data.get('id'),data.get('snapshot'),data.get('destination'),data.get('confirmation'))
            elif path == '/api/runtime/startup':
                result=set_startup(data.get('enabled'))
            elif path == '/api/network/interfaces':
                result=self.server.network.inventory()
            elif path == '/api/network-access/refresh':
                result=self.server.network_access.start()
            elif path == '/api/network/discover':
                result=self.server.network.start(data.get('range'),data.get('authorized'))
            elif path == '/api/network/cancel':
                self.server.network.cancel.set();result={'ok':True}
            elif path == '/api/network/profile':
                result=self.server.network.save_profile(data.get('name'),data.get('host'))
            elif path == '/api/remote/preview':
                result=self.server.network.preview_rdp(data.get('host'),data.get('clipboard',False))
            elif path == '/api/remote/connect':
                result=self.server.network.launch_rdp(data.get('token'),data.get('confirmation'))
            elif path == '/api/remote/tool':
                result=self.server.network.assistance(data.get('kind'))
            elif path == "/api/performance/refresh":
                result = self.server.performance.start()
            elif path == "/api/security/refresh":
                result = self.server.security.start()
            elif path == "/api/maintenance/preview":
                if engine.state["status"] == "scanning" or engine.duplicate["status"] == "scanning" or engine.cleaning:
                    raise ValueError("Arrêtez les analyses et nettoyages avant la maintenance.")
                if data.get("action") in {"antivirus_quick","antivirus_full","antivirus_custom"} and not (self.server.security.snapshot().get("defender") or {}).get("AntivirusEnabled"):
                    raise ValueError("Defender n’est pas déclaré actif. Consultez l’antivirus de votre machine dans Sécurité Windows.")
                if data.get('action')=='access_allow' and isinstance(data.get('params'),dict) and data['params'].get('kind')=='quickshare':
                    sharing=self.server.quickshare.snapshot()
                    if not sharing['active']:raise ValueError('Ouvrez d’abord une réception dans Partage rapide pour autoriser son port exact.')
                    endpoint=urlsplit(sharing['url'])
                    data['params'].update(port=endpoint.port,local=endpoint.hostname)
                result = self.server.maintenance.preview(data.get("action"), data.get("drive", ""),data.get('params'))
            elif path == "/api/maintenance/launch":
                if engine.state["status"] == "scanning" or engine.duplicate["status"] == "scanning" or engine.cleaning:
                    raise ValueError("Une analyse ou un nettoyage est en cours.")
                result = self.server.maintenance.launch(data.get("token", ""), data.get("confirmation", ""))
            elif path == "/api/windows/open":
                targets = {"startup": "ms-settings:startupapps", "storage": "ms-settings:storagesense", "security": "windowsdefender:", "updates": "ms-settings:windowsupdate", "recovery": "ms-settings:recovery"}
                targets.update({'drivers':'ms-settings:windowsupdate-optionalupdates','printers':'ms-settings:printers','network':'ms-settings:network-advancedsettings','firewall':'windowsdefender://Network/'})
                target = targets.get(data.get("target"))
                if not target or os.name != "nt":
                    raise ValueError("Outil Windows non disponible.")
                os.startfile(target)
                result = {"ok": True}
            elif path == '/api/windows/console':
                consoles={'disks':'diskmgmt.msc','devices':'devmgmt.msc','shares':'fsmgmt.msc','services':'services.msc'}
                console=consoles.get(data.get('target'))
                if not console or os.name!='nt':raise ValueError('Console indisponible.')
                system=Path(os.environ.get('WINDIR',r'C:\Windows'))/'System32'
                subprocess.Popen([str(system/'mmc.exe'),str(system/console)],creationflags=subprocess.CREATE_NO_WINDOW)
                result={'ok':True}
            elif path == "/api/recycle-bin/open":
                if os.name!='nt':raise ValueError('Fonction Windows uniquement.')
                subprocess.Popen(['explorer.exe','shell:RecycleBinFolder'],shell=False)
                result={'ok':True}
            elif path == "/api/updates/check":
                result=self.server.updater.check()
            elif path == "/api/updates/defer":
                result=self.server.updater.defer()
            elif path == "/api/updates/install":
                result=self.server.updater.try_install(manual=True)
            elif path == "/api/updates/activity":
                self.server.updater.activity(data.get('busy',False),data.get('idle_seconds',0))
                result={'ok':True}
            elif path == "/api/recycle-bin/preview":
                result = self.server.recycle_bin.preview()
            elif path == "/api/recycle-bin/empty":
                result = self.server.recycle_bin.commit(data.get("token", ""), data.get("confirmation", ""))
                with engine.lock:
                    engine._event("Vidange de la Corbeille", "Demandée explicitement et confirmée dans Windows")
            elif path == "/api/quit":
                engine.cancel.set()
                engine.dup_cancel.set()
                if engine.cleaning or self.server.maintenance.snapshot()["active"] or transfer_busy or self.server.backups.snapshot()['active'] or self.server.quickshare.snapshot()['active'] or (self.server.quickshare.session or {}).get('streams'):
                    raise ValueError("Terminez les transferts, nettoyages ou réparations et fermez le partage rapide avant de quitter.")
                result = {"ok": True}
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                return self.respond({"error": "Action introuvable."}, 404)
            self.respond(result)
        except (ValueError, TypeError, KeyError, OSError, json.JSONDecodeError) as exc:
            self.respond({"error": str(exc)}, 400)
        except Exception:
            self.respond({"error": "L’opération a échoué. Aucun nettoyage supplémentaire n’a été lancé."}, 500)

    def pick_folder(self):
        if not self.server.picker_lock.acquire(blocking=False):
            raise ValueError("Une fenêtre de sélection est déjà ouverte.")
        try:
            if getattr(sys, "frozen", False):
                with tempfile.TemporaryDirectory(prefix="atlas-picker-") as temp:
                    target = Path(temp) / "choice.json"
                    proc = subprocess.run([sys.executable, "--pick-output", str(target)], timeout=180, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                    if proc.returncode or not target.is_file():
                        raise ValueError("Sélecteur indisponible. Saisissez le chemin du dossier.")
                    return {"path": json.loads(target.read_text(encoding="utf-8"))}
            script = "import tkinter as t,json;from tkinter import filedialog;r=t.Tk();r.withdraw();r.attributes('-topmost',True);p=filedialog.askdirectory(title='Atlas — Choisir un dossier',mustexist=True);r.destroy();print(json.dumps(p))"
            exe = Path(sys.executable)
            if exe.name.lower() == "pythonw.exe":
                exe = exe.with_name("python.exe")
            proc = subprocess.run([str(exe), "-c", script], capture_output=True, text=True, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            if proc.returncode:
                raise ValueError("Le sélecteur n’a pas pu s’ouvrir. Saisissez directement le chemin du dossier.")
            return {"path": json.loads(proc.stdout)}
        except subprocess.TimeoutExpired:
            raise ValueError("La sélection du dossier a expiré.") from None
        finally:
            self.server.picker_lock.release()


def open_app(url):
    if os.name == "nt":
        edge = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe"
        if edge.is_file():
            subprocess.Popen([str(edge), f"--app={url}", "--window-size=1440,980"], creationflags=subprocess.CREATE_NO_WINDOW)
            return
    webbrowser.open(url)


def instance_mutex():
    """A Windows session owns at most one Atlas engine for this installation."""
    if os.name != "nt":
        return None, False
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    key = hashlib.sha256(os.path.normcase(str(APP_ROOT)).encode()).hexdigest()[:24]
    handle = kernel.CreateMutexW(None, True, "Local\\AtlasStorage-" + key)
    if not handle:
        raise OSError(ctypes.get_last_error(), "Impossible d’initialiser Atlas.")
    return handle, ctypes.get_last_error() == 183


def close_mutex(handle):
    if handle:
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle(handle)


def existing_session(runtime_path):
    """Never follow an arbitrary URL from a local state file."""
    data = json.loads(runtime_path.read_text(encoding="utf-8"))
    port = data.get("port")
    token = data.get("token")
    if type(port) is not int or not 1 <= port <= 65535 or not isinstance(token, str) or not 20 <= len(token) <= 128:
        raise ValueError("Session locale invalide.")
    origin = f"http://127.0.0.1:{port}"
    with urlopen(Request(origin + "/api/state", headers={"X-Atlas-Token": token}), timeout=2) as response:
        if response.status != 200:
            raise ValueError("Le moteur Atlas ne répond pas.")
    return origin + "/#session=" + token


def stop_for_install():
    """Close this installation's engine gracefully; never interrupt maintenance."""
    runtime = APP_ROOT / ".atlas" / "runtime.json"
    if Maintenance().snapshot()["active"]:
        return 3
    if not runtime.is_file():
        return 0
    if os.name == "nt":
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        kernel.OpenMutexW.restype = wintypes.HANDLE
        key = hashlib.sha256(os.path.normcase(str(APP_ROOT)).encode()).hexdigest()[:24]
        handle = kernel.OpenMutexW(0x00100000, False, "Local\\AtlasStorage-"+key)
        if not handle:
            return 0 if ctypes.get_last_error() == 2 else 2
        close_mutex(handle)
    try:
        data = json.loads(runtime.read_text(encoding="utf-8"))
        existing_session(runtime)  # validates host, token and a live engine
        origin = f"http://127.0.0.1:{data['port']}"
        headers = {"X-Atlas-Token": data["token"]}
        with urlopen(Request(origin+"/api/state", headers=headers), timeout=5) as response:
            state = json.load(response)
        with urlopen(Request(origin+"/api/maintenance", headers=headers), timeout=5) as response:
            maintenance = json.load(response)
        if state.get("cleaning") or state.get('transfers_active') or state.get('backup_active') or maintenance.get("active"):
            return 3
        # Older installed versions have no quick-share endpoint.
        try:
            with urlopen(Request(origin+'/api/quick-share',headers=headers),timeout=5) as response:sharing=json.load(response)
            if sharing.get('active') or sharing.get('streams'):return 3
        except OSError:pass
        headers["Content-Type"] = "application/json"
        with urlopen(Request(origin+"/api/quit", data=b"{}", headers=headers), timeout=5) as response:
            json.load(response)
        deadline = time.monotonic()+15
        while runtime.exists() and time.monotonic() < deadline:
            time.sleep(.1)
        return 0 if not runtime.exists() else 2
    except (OSError, ValueError, KeyError):
        # An unreadable or ambiguous active session must be closed by its user.
        # Stale files can be checked safely, without terminating any process.
        return 2


def main():
    parser = argparse.ArgumentParser(description="Atlas — analyseur local de stockage")
    parser.add_argument("--port", type=int, default=0, help="Port local (0 : automatique)")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument('--background',action='store_true',help='Démarrer dans la zone de notification, sans ouvrir la fenêtre')
    parser.add_argument('--launch-scene',help=argparse.SUPPRESS)
    parser.add_argument("--scan", help="Dossier à analyser au démarrage (lecture seule)")
    parser.add_argument("--pick-output", help=argparse.SUPPRESS)
    parser.add_argument("--maintenance-job", help=argparse.SUPPRESS)
    parser.add_argument("--stop-for-install", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.launch_scene:
        from atlas.launch import scene
        scene(args.launch_scene)
        return
    if args.stop_for_install:
        raise SystemExit(stop_for_install())
    if args.maintenance_job:
        run_job(args.maintenance_job)
        return
    if args.pick_output:
        # The frozen app's interpreter is not available via `-c`; run this small
        # native picker in a separate app process without creating a server.
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        chosen = filedialog.askdirectory(title="Atlas — Choisir un dossier", mustexist=True)
        root.destroy()
        Path(args.pick_output).write_text(json.dumps(chosen), encoding="utf-8")
        return
    handle, exists = instance_mutex()
    runtime_path = APP_ROOT / ".atlas" / "runtime.json"
    if exists:
        try:
            for attempt in range(5):
                try:
                    url = existing_session(runtime_path)
                    break
                except (OSError, ValueError):
                    if attempt == 4:
                        raise RuntimeError("Un moteur Atlas est déjà actif mais ne répond pas. Fermez-le avant de relancer Atlas.") from None
                    time.sleep(.25)
            if sys.stdout:
                print(url, flush=True)
            if not args.no_browser and not args.background:
                open_app(url)
            return
        finally:
            close_mutex(handle)
    server = None;splash=None
    try:
        if not args.no_browser and not args.background:
            try:
                from atlas.launch import LaunchSplash
                try:reduced=json.loads((APP_ROOT/'.atlas/preferences.json').read_text(encoding='utf-8')).get('reducedMotion',False)
                except (OSError,ValueError):reduced=False
                splash=LaunchSplash(reduced=reduced)
                splash.update('Préparation des outils et de vos préférences',1)
            except (OSError,ValueError):pass
        server = AtlasServer(("127.0.0.1", args.port))
        if splash:splash.update('Connexion à votre espace de travail',2)
        runtime_path.parent.mkdir(parents=True, exist_ok=True)
        runtime_path.write_text(json.dumps({"port": server.server_port, "token": server.token, "pid": os.getpid()}), encoding="utf-8")
        if args.scan:
            server.engine.start(args.scan)
            server.update_settings({"lastRoot": server.engine.state["root"]})
        url = server.origin + "/#session=" + server.token
        if sys.stdout:
            print(url, flush=True)
        if not args.no_browser and not args.background:
            open_app(url)
        if not args.no_browser:
            server.backups.start_scheduler()
            server.memory.start_monitor()
            def pause_backup():server.backups.paused=not server.backups.paused
            def quit_from_tray():
                if server.idle_for_update():server.shutdown()
                else:open_app(url)
            server.tray=Tray(lambda:open_app(url),pause_backup,quit_from_tray);server.tray.start()
            if getattr(sys,'frozen',False):server.updater.start_scheduler()
        if splash:splash.finish()
        server.serve_forever(poll_interval=.4)
    except KeyboardInterrupt:
        pass
    finally:
        if server:
            server.quickshare.stop()
            server.updater.stop_event.set()
            server.engine.cancel.set()
            server.engine.dup_cancel.set()
            server.server_close()
            server.engine.close()
            try:
                runtime_path.unlink(missing_ok=True)
            except OSError:
                pass
        close_mutex(handle)


if __name__ == "__main__":
    main()
