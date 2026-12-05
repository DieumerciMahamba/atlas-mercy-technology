"""Allowlisted Windows maintenance. No generic command execution endpoint."""
from __future__ import annotations

import ctypes
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

from atlas.engine import APP_ROOT, contained, drives
from atlas import technician

TASKS = {
    "system_verify": {"title": "Vérifier les fichiers Windows", "description": "SFC /verifyonly contrôle les fichiers système sans réparation.", "word": "DIAGNOSTIQUER", "changes": False},
    "image_check": {"title": "Diagnostiquer l’image Windows", "description": "DISM /ScanHealth recherche une corruption de l’image système sans restauration.", "word": "DIAGNOSTIQUER", "changes": False},
    "disk_check": {"title": "Vérifier un volume", "description": "CHKDSK en lecture seule. Aucun /f, /r ou démontage du volume. Le contrôle d’un disque utilisé peut être incomplet.", "word": "DIAGNOSTIQUER", "changes": False, "drive": True},
    "disk_optimize": {"title": "Optimiser un disque avec Windows", "description": "Windows choisit l’optimisation adaptée au support via defrag /O (dont TRIM pour les SSD). L’opération modifie le volume. Branchez la machine sur secteur et sauvegardez vos données.", "word": "OPTIMISER", "changes": True, "drive": True},
    "repair_windows": {"title": "Réparer Windows automatiquement", "description": "Exécute DISM /RestoreHealth, puis SFC /scannow si DISM réussit. Peut utiliser Windows Update et modifier des composants système. Sauvegardez vos données et installez les mises à jour avant de commencer. Aucun redémarrage n’est déclenché.", "word": "REPARER", "changes": True},
    "antivirus_quick": {"title": "Analyse rapide Microsoft Defender", "description": "Lance une analyse rapide avec l’antivirus Windows. Defender peut mettre en quarantaine ou supprimer des menaces selon ses règles. La protection doit être disponible ; la quarantaine n’est jamais restaurée par Atlas.", "word": "ANALYSER", "changes": True},
}


TASKS.update(technician.TASKS)


def commands_for(action, drive="", params=None):
    if action not in TASKS:
        raise ValueError("Action de maintenance inconnue.")
    if TASKS[action].get("drive") and not re.fullmatch(r"[A-Z]:", drive):
        raise ValueError("Volume Windows invalide.")
    system = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
    if action in technician.TASKS:
        script=technician.script(action,params)
        return [[str(system/'WindowsPowerShell/v1.0/powershell.exe'),'-NoProfile','-NonInteractive','-EncodedCommand',base64.b64encode(script.encode('utf-16le')).decode('ascii')]]
    commands = {
        "system_verify": [[str(system/"sfc.exe"), "/verifyonly"]],
        "image_check": [[str(system/"Dism.exe"), "/Online", "/Cleanup-Image", "/ScanHealth"]],
        "disk_check": [[str(system/"chkdsk.exe"), drive]],
        "disk_optimize": [[str(system/"defrag.exe"), drive, "/O", "/U", "/V"]],
        "repair_windows": [[str(system/"Dism.exe"), "/Online", "/Cleanup-Image", "/RestoreHealth"], [str(system/"sfc.exe"), "/scannow"]],
        "antivirus_quick": [[str(system/"WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode("$ErrorActionPreference='Stop'; Start-MpScan -ScanType QuickScan; Write-Output 'Analyse terminee. Consultez Windows Security pour les detections et actions.'".encode("utf-16le")).decode("ascii")]],
    }
    return commands[action]


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def run_job(request_path):
    request_path = Path(request_path).resolve()
    allowed = APP_ROOT / ".atlas" / "jobs"
    if not contained(str(request_path), str(allowed)) or request_path.name != "request.json" or not re.fullmatch(r"[a-f0-9]{32}", request_path.parent.name):
        raise ValueError("Demande de maintenance hors du répertoire autorisé.")
    data = json.loads(request_path.read_text(encoding="utf-8"))
    try:command_list = commands_for(data.get("action"), data.get("drive", ""),data.get('params'))
    except (ValueError,OSError) as exc:
        write_json(request_path.with_name('status.json'),{'status':'error','error':str(exc),'finished':time.time()})
        return
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        write_json(request_path.with_name("status.json"), {"status": "error", "error": "Droits administrateur requis.", "finished": time.time()})
        return
    state = {"status": "running", "pid": os.getpid(), "started": time.time(), "step": 0, "steps": len(command_list), "results": []}
    status_path = request_path.with_name("status.json")
    write_json(status_path, state)
    try:
        for i, cmd in enumerate(command_list):
            state["step"] = i+1
            write_json(status_path, state)
            output = request_path.with_name(f"step-{i+1}.log")
            with output.open("wb") as file:
                result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=file, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW, timeout=7200)
            state["results"].append({"command": TASKS[data['action']]['title'] if data['action'] in technician.TASKS else " ".join([Path(cmd[0]).name]+cmd[1:]), "exit_code": result.returncode})
            # Exit code alone does not prove SFC found no corruption. Preserve the full output.
            if result.returncode != 0:
                state["status"] = "reboot_required" if result.returncode == 3010 else "review"
                break
        else:
            state["status"] = "finished"
        state["finished"] = time.time()
    except Exception as exc:
        state.update(status="error", error=str(exc), finished=time.time())
    write_json(status_path, state)


class Maintenance:
    def __init__(self, data_dir=None):
        self.directory = Path(data_dir) if data_dir else APP_ROOT / ".atlas" / "jobs"
        self.lock = threading.RLock()
        self.plans = {}
        self.jobs = []
        if self.directory.is_dir():
            for folder in sorted(self.directory.iterdir(), key=lambda p: p.name, reverse=True):
                if len(self.jobs) >= 50:
                    break
                if not re.fullmatch(r"[a-f0-9]{32}", folder.name) or not folder.is_dir():
                    continue
                try:
                    request = json.loads((folder/"request.json").read_text(encoding="utf-8"))
                    action = request["action"]
                    if action in TASKS:
                        self.jobs.append({"id": folder.name, "title": TASKS[action]["title"], "created": request.get("created", (folder/"request.json").stat().st_mtime), "status": "starting", "folder": folder})
                except (OSError, ValueError, KeyError):
                    pass
            self.jobs.sort(key=lambda j: j["created"], reverse=True)

    def snapshot(self):
        with self.lock:
            items = []
            for job in self.jobs:
                item = {k: v for k, v in job.items() if k != "folder"}
                status = job["folder"] / "status.json"
                if status.is_file():
                    try:
                        item.update(json.loads(status.read_text(encoding="utf-8")))
                    except (OSError, ValueError):
                        pass
                # A helper that never started must not block the app indefinitely.
                if item["status"] == "starting" and time.time()-item["created"] > 90:
                    item.update(status="error", error="Le module administrateur n’a pas démarré. Relancez l’opération.")
                if item["status"] == "running" and item.get("pid") and os.name == "nt":
                    from ctypes import wintypes
                    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                    kernel.OpenProcess.restype = wintypes.HANDLE
                    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
                    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
                    process = kernel.OpenProcess(0x1000, False, item["pid"])
                    if process:
                        exit_code = wintypes.DWORD()
                        kernel.GetExitCodeProcess(process, ctypes.byref(exit_code))
                        kernel.CloseHandle(process)
                        if exit_code.value != 259:
                            item.update(status="review", error="Le module administrateur s’est arrêté. Consultez le journal avant de réessayer.")
                    elif ctypes.get_last_error() == 87:
                        item.update(status="review", error="Le module administrateur n’est plus actif. Consultez le journal.")
                items.append(item)
            return {"tasks": [{"id": k, **v} for k, v in TASKS.items()], "jobs": items, "active": any(j["status"] in {"starting", "running", "elevation"} for j in items)}

    def preview(self, action, drive="", params=None):
        if os.name != "nt":
            raise ValueError("Maintenance disponible sous Windows.")
        spec,target=technician.prepare(action,params or {}) if action in technician.TASKS else (None,'')
        commands = commands_for(action, drive,spec)
        if TASKS[action].get("drive"):
            known = {d["path"].rstrip("\\").upper() for d in drives()}
            kind = ctypes.windll.kernel32.GetDriveTypeW(drive+"\\")
            if drive not in known or kind not in {2, 3} or (action == "disk_optimize" and kind != 3):
                raise ValueError("Sélectionnez un volume local accessible. L’optimisation est réservée aux volumes fixes.")
        if self.snapshot()["active"]:
            raise ValueError("Une opération de maintenance est déjà en cours.")
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.plans = {k: v for k, v in self.plans.items() if v["expires"] > time.time()}
            if len(self.plans) >= 20:
                self.plans.pop(next(iter(self.plans)))
            self.plans[token] = {"action": action, "drive": drive, "params":spec,"expires": time.time()+120}
        display = ["Start-MpScan -ScanType QuickScan (Microsoft Defender)"] if action == "antivirus_quick" else [" ".join([Path(c[0]).name]+c[1:]) for c in commands]
        if spec:display=[TASKS[action]['title'],target]
        return {"token": token, **TASKS[action], "commands": display, "drive": drive}

    def launch(self, token, word):
        with self.lock:
            plan = self.plans.pop(token, None)
            if not plan or plan["expires"] < time.time() or word != TASKS[plan["action"]]["word"]:
                raise ValueError("Aperçu expiré ou confirmation incorrecte.")
            if self.snapshot()["active"]:
                raise ValueError("Une maintenance est déjà en cours.")
            identifier = secrets.token_hex(16)
            folder = self.directory / identifier
            folder.mkdir(parents=True)
            write_json(folder/"request.json", {"action": plan["action"], "drive": plan["drive"], 'params':plan.get('params'),"created": time.time()})
            job = {"id": identifier, "title": TASKS[plan["action"]]["title"], "created": time.time(), "status": "elevation", "folder": folder}
            self.jobs.insert(0, job)
            threading.Thread(target=self._launch, args=(job,), daemon=True).start()
        return {"ok": True, "id": identifier}

    def _launch(self, job):
        args = ["--maintenance-job", str(job["folder"]/"request.json")]
        exe = sys.executable
        if not getattr(sys, "frozen", False):
            args.insert(0, str(APP_ROOT/"app.py"))
        try:
            from ctypes import wintypes
            ctypes.windll.shell32.ShellExecuteW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int]
            ctypes.windll.shell32.ShellExecuteW.restype = wintypes.HINSTANCE
            code = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), str(APP_ROOT), 0)
            if not code or code <= 32:
                raise OSError("Élévation refusée ou annulée. Aucune réparation lancée.")
            with self.lock:
                job["status"] = "starting"
        except Exception as exc:
            write_json(job["folder"]/"status.json", {"status": "error", "error": str(exc), "finished": time.time()})

    def log(self, identifier):
        if not re.fullmatch(r"[a-f0-9]{32}", identifier):
            raise ValueError("Opération invalide.")
        with self.lock:
            job = next((j for j in self.jobs if j["id"] == identifier), None)
        if not job:
            raise ValueError("Opération introuvable.")
        chunks = []
        for path in sorted(job["folder"].glob("step-*.log")):
            with path.open("rb") as file:
                file.seek(max(0, path.stat().st_size-100_000))
                data = file.read(100_000)
            encoding = "utf-16" if data.startswith((b'\xff\xfe', b'\xfe\xff')) else "utf-16le" if data.count(b'\0') > len(data)//5 else "oem"
            chunks.append(path.name+"\n"+data.decode(encoding, errors="replace"))
        return {"text": "\n\n".join(chunks) or "En attente de la sortie de l’outil Windows."}
