"""Read-only Windows health, performance and startup inventory."""
from __future__ import annotations

import base64
import ctypes
import json
import os
import subprocess
import threading
import time
from pathlib import Path


def powershell_json(script, timeout=45):
    exe = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    encoded = base64.b64encode(("[Console]::OutputEncoding=[Text.UTF8Encoding]::new();" + script).encode("utf-16le")).decode("ascii")
    result = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    if result.returncode:
        raise OSError("Le diagnostic Windows est indisponible ou l’accès est refusé.")
    return json.loads(result.stdout.decode("utf-8-sig", errors="replace"))


class Performance:
    def __init__(self):
        self.lock = threading.RLock()
        self.previous_cpu = None
        self.process_previous = {}
        self.process_time = None
        self.data = {"status": "idle", "physical": [], "processes": [], "volumes": [], "boot": None, "warnings": [], "updated": None}
        self.worker = None

    def metrics(self):
        if os.name != "nt":
            return {"available": False}
        from ctypes import wintypes

        class Memory(ctypes.Structure):
            _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [(x, ctypes.c_ulonglong) for x in ("total", "available", "page_total", "page_available", "virtual_total", "virtual_available", "extended")]

        memory = Memory()
        memory.length = ctypes.sizeof(memory)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory))
        idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
        value = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        current = (value(idle), value(kernel)+value(user))
        cpu = None
        with self.lock:
            if self.previous_cpu:
                delta = current[1]-self.previous_cpu[1]
                if delta > 0:
                    cpu = max(0, min(100, round(100*(1-(current[0]-self.previous_cpu[0])/delta), 1)))
            self.previous_cpu = current
        ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_ulonglong
        return {"available": True, "cpu_percent": cpu, "memory_percent": memory.load, "memory_total": memory.total,
                "memory_available": memory.available, "uptime": ctypes.windll.kernel32.GetTickCount64()/1000, "logical_processors": os.cpu_count(), "sampled_at": time.time()}

    def start(self):
        with self.lock:
            if self.worker and self.worker.is_alive():
                return {"ok": True}
            self.data["status"] = "scanning"
            self.worker = threading.Thread(target=self._collect, daemon=True)
            self.worker.start()
        return {"ok": True}

    def _collect(self):
        script = r"""
$warnings = @()
$physical = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,Size)
if (!$physical.Count) { $warnings += 'Etat physique indisponible : aucune conclusion sur la sante materielle.' }
$volumes = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter | Select-Object DriveLetter,FileSystemType,HealthStatus,Size,SizeRemaining)
$processes = @(Get-Process -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,WorkingSet64,CPU)
$boot = $null
try {
  $event = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100} -MaxEvents 1 -ErrorAction Stop
  $xml = [xml]$event.ToXml(); $fields = @{}
  foreach ($item in $xml.Event.EventData.Data) { $fields[$item.Name] = $item.'#text' }
  $boot = @{duration_ms=$fields['BootTime'];main_ms=$fields['MainPathBootTime'];post_ms=$fields['BootPostBootTime'];time=$event.TimeCreated.ToString('o')}
} catch { $warnings += 'Duree du demarrage indisponible (journal absent ou acces refuse).' }
@{physical=$physical;volumes=$volumes;processes=$processes;boot=$boot;warnings=$warnings} | ConvertTo-Json -Depth 6 -Compress
"""
        try:
            raw = powershell_json(script)
            now = time.time()
            processes = []
            for p in raw.get("processes", []):
                pid = p.get("Id")
                total = p.get("CPU")
                before = self.process_previous.get(pid)
                cpu = None
                if total is not None and before is not None and self.process_time and now > self.process_time:
                    cpu = max(0, round(100*(total-before)/(now-self.process_time)/max(1, os.cpu_count() or 1), 1))
                processes.append({"id": pid, "name": p.get("ProcessName"), "memory": p.get("WorkingSet64") or 0, "cpu": cpu})
            self.process_previous = {p["Id"]: p["CPU"] for p in raw.get("processes", []) if p.get("CPU") is not None}
            self.process_time = now
            processes.sort(key=lambda p: p["memory"], reverse=True)
            with self.lock:
                self.data = {"status": "complete", "physical": raw.get("physical", []), "volumes": raw.get("volumes", []), "boot": raw.get("boot"), "processes": processes[:30], "warnings": raw.get("warnings", []), "updated": now}
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            with self.lock:
                self.data.update(status="error", warnings=[str(exc)], updated=time.time())

    def snapshot(self):
        with self.lock:
            data = dict(self.data)
        data["metrics"] = self.metrics()
        return data


def startup_items():
    if os.name != "nt":
        return {"items": [], "warnings": ["Diagnostic de démarrage disponible sous Windows."]}
    import winreg
    items, warnings = [], []
    for hive, scope in [(winreg.HKEY_CURRENT_USER, "Utilisateur"), (winreg.HKEY_LOCAL_MACHINE, "Machine")]:
        for view, suffix in [(winreg.KEY_WOW64_64KEY, "64 bits"), (winreg.KEY_WOW64_32KEY, "32 bits")]:
            for location in ("Run", "RunOnce"):
                keypath = "Software\\Microsoft\\Windows\\CurrentVersion\\" + location
                try:
                    with winreg.OpenKey(hive, keypath, 0, winreg.KEY_READ | view) as key:
                        i = 0
                        while True:
                            try:
                                name, value, typ = winreg.EnumValue(key, i)
                            except OSError:
                                break
                            i += 1
                            if typ not in {winreg.REG_SZ, winreg.REG_EXPAND_SZ}:
                                continue
                            status = "Non déterminé"
                            approved = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\" + ("Run32" if view == winreg.KEY_WOW64_32KEY else "Run")
                            try:
                                with winreg.OpenKey(hive, approved, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as statekey:
                                    state, _ = winreg.QueryValueEx(statekey, name)
                                    if isinstance(state, bytes) and len(state) >= 4:
                                        code = int.from_bytes(state[:4], "little")
                                        status = "Désactivé" if code in {3, 7} else "Activé" if code in {2, 6} else "Non déterminé"
                            except OSError:
                                pass
                            items.append({"name": name, "command": str(value), "scope": scope, "source": location + " · " + suffix, "status": status})
                except FileNotFoundError:
                    pass
                except PermissionError:
                    warnings.append(f"Accès refusé : {scope} / {location} / {suffix}")
    for base, scope in [(os.environ.get("APPDATA"), "Utilisateur"), (os.environ.get("ProgramData"), "Machine")]:
        if not base:
            continue
        path = Path(base)/"Microsoft/Windows/Start Menu/Programs/Startup"
        try:
            for p in path.iterdir():
                if p.is_file() and p.name.lower() != "desktop.ini":
                    items.append({"name": p.stem, "command": str(p), "scope": scope, "source": "Dossier Démarrage", "status": "Non déterminé"})
        except OSError:
            pass
    unique = {(i["scope"], i["name"], i["command"], i["source"].split(" · ")[0]): i for i in items}
    return {"items": sorted(unique.values(), key=lambda i: i["name"].lower()), "warnings": warnings,
            "coverage": "Clés Run/RunOnce et dossiers Démarrage. Les tâches planifiées, services et démarrages d’applications packagées ne sont pas tous couverts. L’impact et le consentement ne sont pas déduits des noms."}
