"""Read-only antivirus inventory and explicitly confirmed Recycle Bin emptying."""
import ctypes
import os
import secrets
import threading
import time

from atlas.diagnostics import powershell_json


class Security:
    def __init__(self):
        self.data = {"status": "idle", "products": [], "defender": None, "detections": [], "warnings": []}
        self.lock = threading.RLock()
        self.worker = None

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
$warnings=@(); $defender=$null; $detections=@()
$products=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName)
try { $defender=Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureAge,QuickScanAge,FullScanAge,RebootRequired,IsTamperProtected,AMEngineVersion,AntivirusSignatureLastUpdated,QuickScanStartTime,QuickScanEndTime,FullScanStartTime,FullScanEndTime } catch { $warnings+='Etat Defender indisponible ou gere par un autre antivirus.' }
try {$names=@{};Get-MpThreat -ErrorAction SilentlyContinue|ForEach-Object {$names[[string]$_.ThreatID]=$_.ThreatName};$detections=@(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 30 ThreatID,@{n='ThreatName';e={$names[[string]$_.ThreatID]}},ActionSuccess,Resources,CurrentThreatExecutionStatusID,InitialDetectionTime,LastThreatStatusChangeTime) } catch { $warnings+='Historique Defender indisponible ou acces refuse.' }
@{products=$products;defender=$defender;detections=$detections;warnings=$warnings} | ConvertTo-Json -Depth 6 -Compress
"""
        try:
            data = powershell_json(script)
            defender = data.get("defender")
            if defender:
                for key in ("AntivirusSignatureAge", "QuickScanAge", "FullScanAge"):
                    if defender.get(key) is not None and defender[key] >= 65535:
                        defender[key] = None
            with self.lock:
                self.data = {"status": "complete", "updated": time.time(), **data}
        except Exception as exc:
            with self.lock:
                self.data.update(status="error", warnings=[str(exc)])

    def snapshot(self):
        with self.lock:
            return dict(self.data)


class RecycleBin:
    def __init__(self):
        self.lock = threading.RLock()
        self.plans = {}

    def snapshot(self):
        if os.name != "nt":
            return {"available": False, "count": 0, "bytes": 0}
        class Info(ctypes.Structure):
            _fields_ = [("size", ctypes.c_uint32), ("bytes", ctypes.c_int64), ("count", ctypes.c_int64)]
        info = Info()
        info.size = ctypes.sizeof(info)
        code = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        return {"available": code == 0, "count": info.count if code == 0 else 0, "bytes": info.bytes if code == 0 else 0}

    def preview(self):
        state = self.snapshot()
        if not state["available"] or not state["count"]:
            raise ValueError("La Corbeille est vide ou inaccessible.")
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.plans = {token: {**state, "expires": time.time()+120}}
        return {"token": token, **state}

    def commit(self, token, word):
        with self.lock:
            plan = self.plans.pop(token, None)
            if not plan or plan["expires"] < time.time() or word != "VIDER":
                raise ValueError("Aperçu expiré ou confirmation incorrecte.")
            current = self.snapshot()
            if current["count"] != plan["count"] or current["bytes"] != plan["bytes"]:
                raise ValueError("Le contenu de la Corbeille a changé. Préparez un nouvel aperçu.")
            # Native confirmation is retained as a final check in addition to Atlas.
            code = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0)
            if code:
                raise OSError("Vidange annulée ou refusée par Windows.")
            return {"ok": True, "before": plan, "after": self.snapshot()}
