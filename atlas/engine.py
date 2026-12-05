"""Local inventory engine. No deletions occur while scanning or hashing."""
from __future__ import annotations

import ctypes
import hashlib
import os
import re
import secrets
import shutil
import sqlite3
import stat
import string
import sys
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

MAX_SELECTION = 500
DAY = 86400
REPARSE = 0x400
OFFLINE = 0x1000
RECALL = 0x40000 | 0x400000
APP_ROOT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
CATEGORIES = {
    "video": ("Vidéos", "#6a91dc", ".mp4 .mkv .avi .mov .webm .wmv .m4v"),
    "image": ("Images", "#58a6a1", ".jpg .jpeg .png .gif .webp .heic .raw .psd .svg .tiff .bmp"),
    "archive": ("Archives", "#c6a16a", ".zip .7z .rar .tar .gz .bz2 .iso .bak"),
    "document": ("Documents", "#9b8ad0", ".pdf .doc .docx .xls .xlsx .ppt .pptx .txt .md .csv .odt"),
    "code": ("Développement", "#6eabc8", ".py .js .ts .tsx .jsx .php .html .css .json .sql .db .sqlite .java .c .cpp .cs .rb .go .lock .yml .yaml"),
    "audio": ("Audio", "#be7f98", ".mp3 .wav .flac .aac .ogg .m4a"),
    "other": ("Autres", "#98a4b8", ""),
}
EXTENSIONS = {ext: key for key, (_, _, exts) in CATEGORIES.items() for ext in exts.split()}
EXCLUDED = {"$recycle.bin", "system volume information", ".atlas", "__pycache__"}
PROTECTED_PARTS = {".git", ".svn", ".ssh", ".aws", ".gnupg", "node_modules", "vendor"}
DATABASE_EXTS = {".db", ".sqlite", ".sqlite3", ".sql", ".ibd", ".myd", ".myi", ".pem", ".key", ".pfx", ".vhd", ".vhdx"}


def contained(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(root))]) == os.path.normcase(os.path.abspath(root))
    except ValueError:
        return False


def is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE)


def local_path(value: str, allow_network=False) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("Indiquez un dossier local valide.")
    p = os.path.abspath(os.path.expanduser(value.strip()))
    if os.name == "nt" and p.startswith("\\\\"):
        parts=p[2:].split('\\')
        if not allow_network or p.startswith(('\\\\?','\\\\.')) or len(parts)<2 or not re.fullmatch(r'[\w.-]+',parts[0]) or not parts[1] or parts[1].endswith('$'):
            raise ValueError("Choisissez un partage SMB explicite dans l’espace Réseau. Les chemins de périphériques et partages administratifs sont exclus.")
    if not os.path.isdir(p):
        raise ValueError("Ce dossier n’existe pas ou n’est pas accessible.")
    # Reject a root reached through a junction or symbolic link as well.
    current = Path(p)
    for item in (current, *current.parents):
        if is_link(os.lstat(item)):
            raise ValueError("Choisissez le dossier d’origine, sans lien ni jonction.")
    # Windows TEMP often uses the 8.3 alias (PMUSOS~1). Store canonical names,
    # otherwise containment against realpath() would incorrectly skip the root.
    return os.path.realpath(p)


class Policy:
    def __init__(self, temp_roots=None, cache_roots=None):
        local = os.environ.get("LOCALAPPDATA", "")
        win = os.environ.get("WINDIR", r"C:\Windows")
        self.temp_roots = [os.path.realpath(p) for p in (temp_roots if temp_roots is not None else [os.environ.get("TEMP", ""), os.environ.get("TMP", ""), os.path.join(win, "Temp")]) if p]
        self.cache_roots = [os.path.realpath(p) for p in (cache_roots if cache_roots is not None else ([os.path.join(local, "pip", "Cache"), os.path.join(local, "npm-cache", "_cacache"), os.path.join(local, "uv", "cache")] if local else [])) if p]
        self.system_roots = [os.path.realpath(p) for p in [win, os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramData")] if p] if os.name == "nt" else []

    def cleanup_kind(self, path: str, mtime: float, now=None) -> str:
        age = (now or time.time()) - mtime
        if any(contained(path, p) for p in self.temp_roots) and age >= 2 * DAY:
            return "temp"
        if any(contained(path, p) for p in self.cache_roots) and age >= 7 * DAY:
            return "cache"
        parts = [x.lower() for x in Path(path).parts]
        # Wamp logs only; never infer that a project or database is disposable.
        for i, part in enumerate(parts):
            if part in {"wamp", "wamp64", "wampserver"} and i + 1 < len(parts) and parts[i + 1] == "logs":
                if Path(path).suffix.lower() == ".log" and age >= 7 * DAY:
                    return "wamp"
        return ""

    def protected_reason(self, path: str, cleanup="") -> str:
        parts = {x.lower() for x in Path(path).parts}
        name = Path(path).name.lower()
        if contained(path, str(APP_ROOT)):
            return "Fichier de l’application Atlas"
        if parts & PROTECTED_PARTS or Path(path).suffix.lower() in DATABASE_EXTS or name == ".env" or name.startswith(".env."):
            return "Dépendance, base de données ou fichier sensible"
        ordered = [x.lower() for x in Path(path).parts]
        for i, part in enumerate(ordered):
            if part in {"wamp", "wamp64", "wampserver"} and i + 1 < len(ordered) and ordered[i + 1] in {"www", "bin", "alias", "apps"}:
                return "Projet ou composant WampServer — analyse uniquement"
        if not cleanup and any(contained(path, p) for p in self.system_roots):
            return "Dossier système ou programme installé"
        if name.lower() in {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "ntuser.dat", "bootmgr"} or Path(path).suffix.lower() in {".dll", ".sys", ".exe", ".msi"}:
            return "Fichier système ou programme exécutable"
        return ""

    def excluded_directory(self, path):
        """Do not enumerate protected trees, even when their parent is selected."""
        parts = {p.lower() for p in Path(path).parts}
        if contained(path, str(APP_ROOT)):
            return "Application Atlas et données locales"
        if parts & (PROTECTED_PARTS | {"quarantine", "quarantined", "quarantaine"}):
            return "Dossier sensible, dépendance ou quarantaine"
        ordered = [p.lower() for p in Path(path).parts]
        if any(p in {"wamp", "wamp64", "wampserver"} and i+1 < len(ordered) and ordered[i+1] in {"www", "bin", "alias", "apps"} for i,p in enumerate(ordered)):
            return "Sources ou composants WampServer préservés"
        if any(contained(path, root) for root in self.system_roots) and not any(contained(path, root) for root in self.temp_roots):
            return "Dossier Windows ou programme installé — parcours exclu"
        if Path(path).name.lower() in {"recovery", "boot", "efi", "$windows.~bt", "$windows.~ws", "$winreagent", "msocache"} and str(Path(path).parent) == Path(path).anchor:
            return "Dossier réservé au système"
        return ""


def drives():
    result = []
    candidates = [f"{c}:\\" for c in string.ascii_uppercase] if os.name == "nt" else ["/"]
    for root in candidates:
        if os.name == "nt" and ctypes.windll.kernel32.GetDriveTypeW(root) not in (2, 3):
            continue
        try:
            usage = shutil.disk_usage(root)
            label = "Disque local"
            if os.name == "nt":
                buf = ctypes.create_unicode_buffer(261)
                fs = ctypes.create_unicode_buffer(64)
                ctypes.windll.kernel32.GetVolumeInformationW(root, buf, len(buf), None, None, None, fs, len(fs))
                label = buf.value or label
            result.append({"path": root, "label": label, "total": usage.total, "used": usage.used, "free": usage.free,
                           "filesystem": fs.value if os.name == "nt" else "", "kind": "removable" if os.name == "nt" and ctypes.windll.kernel32.GetDriveTypeW(root) == 2 else "fixed"})
        except OSError:
            pass
    return result


class Inventory:
    def __init__(self, policy=None, index_dir=None):
        self.policy = policy or Policy()
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.paused = threading.Event()
        self.dup_cancel = threading.Event()
        # Inventory, traversal queue and folder totals live on disk. SQLite's
        # bounded page cache replaces the former arbitrary file/folder ceiling.
        self.index_temp = tempfile.TemporaryDirectory(prefix="atlas-index-", dir=index_dir)
        self.index_path = Path(self.index_temp.name) / "inventory.sqlite3"
        self.conn = sqlite3.connect(str(self.index_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("PRAGMA cache_size=-8192; PRAGMA temp_store=FILE; PRAGMA journal_mode=TRUNCATE; PRAGMA mmap_size=0;")
        self.history = []
        self.plans = {}
        self.worker = None
        self.dup_worker = None
        self.generation = ""
        self.cleaning = False
        self.network_roots=[]
        self._reset()

    def close(self):
        self.cancel.set()
        self.dup_cancel.set()
        for worker in (self.worker, self.dup_worker):
            if worker and worker.is_alive():
                worker.join()
        self.conn.close()
        self.index_temp.cleanup()

    def _reset(self):
        self.conn.executescript("""
            DROP TABLE IF EXISTS files;
            DROP TABLE IF EXISTS folders;
            DROP TABLE IF EXISTS exclusions;
            DROP TABLE IF EXISTS seen_links;
            CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT UNIQUE, parent TEXT, name TEXT,
                size INTEGER, mtime REAL, mtime_ns INTEGER, dev TEXT, ino TEXT, category TEXT,
                cleanup TEXT, protected TEXT, hidden INTEGER, links INTEGER);
            CREATE INDEX files_size ON files(size DESC);
            CREATE INDEX files_parent ON files(parent);
            CREATE INDEX files_cleanup ON files(cleanup);
            CREATE TABLE folders (path TEXT PRIMARY KEY, parent TEXT, name TEXT, size INTEGER, files INTEGER, depth INTEGER, pending INTEGER);
            CREATE INDEX folders_parent ON folders(parent);
            CREATE INDEX folders_pending ON folders(pending,depth);
            CREATE INDEX folders_depth ON folders(depth,path);
            CREATE TABLE exclusions (path TEXT PRIMARY KEY, reason TEXT, kind TEXT);
            CREATE TABLE seen_links (dev TEXT, ino TEXT, PRIMARY KEY(dev,ino));
        """)
        self.conn.execute("VACUUM")
        self.state = {"status": "idle", "root": "", "roots": [], "files": 0, "folders": 0, "bytes": 0,
                      "skipped": 0, "errors": 0, "current": "", "started": None, "finished": None,
                      "warnings": [], "error_samples": [], "elapsed": 0, "excluded": 0, "phase": "idle", "paused": False}
        self.duplicate = {"status": "idle", "checked": 0, "total": 0, "bytes_read": 0, "groups": [], "reclaimable": 0, "errors": 0}
        self.stats_cache = {"categories": [], "cleanup": []}

    def start(self, root, allow_network=False):
        values = root if isinstance(root, list) else [root]
        if not values or len(values) > 32:
            raise ValueError("Choisissez entre 1 et 32 dossiers ou disques.")
        roots = list(dict.fromkeys(local_path(p,allow_network=allow_network) for p in values))
        roots = [p for p in roots if not any(p != other and contained(p, other) for other in roots)]
        with self.lock:
            if self.cleaning or (self.worker and self.worker.is_alive()) or (self.dup_worker and self.dup_worker.is_alive()):
                raise ValueError("Une opération est en cours. Attendez sa fin ou arrêtez-la.")
            self._reset()
            self.plans.clear()
            self.generation = secrets.token_hex(12)
            self.network_roots=[p for p in roots if p.startswith('\\\\') or os.name=='nt' and ctypes.windll.kernel32.GetDriveTypeW(Path(p).anchor)==4]
            self.cancel.clear()
            self.paused.clear()
            self.state.update(status="scanning", root=roots[0], roots=roots, current=roots[0], started=time.time())
            self.worker = threading.Thread(target=self._scan, args=(roots,), daemon=True)
            self.worker.start()
        return {"ok": True}

    def in_scope(self, path):
        return any(contained(path, root) for root in self.state["roots"])

    def set_paused(self, paused):
        with self.lock:
            if self.state["status"] != "scanning" or self.state["phase"] != "files":
                raise ValueError("Le parcours des fichiers n’est pas en cours.")
            self.paused.set() if paused else self.paused.clear()
            self.state["paused"] = bool(paused)

    def _pause_gate(self):
        while self.paused.is_set() and not self.cancel.is_set():
            self.cancel.wait(.2)

    def _scan(self, roots):
        rows, directories, excluded_rows = [], [], []
        count = skipped = errors = total = folder_count = excluded = 0
        direct_size = direct_count = 0
        samples = []
        current = ""
        last = time.monotonic()
        category_totals = defaultdict(lambda: [0, 0])
        cleanup_totals = defaultdict(lambda: [0, 0])

        def exclude(path, reason, kind="folder"):
            nonlocal excluded, skipped
            excluded += 1
            skipped += 1
            excluded_rows.append((path, reason, kind))

        def enqueue(path, parent, depth):
            if Path(path).name.lower() in EXCLUDED or Path(path).name.lower().startswith("atlas-index-"):
                exclude(path, "Dossier technique, Corbeille ou index Atlas")
                return
            reason = self.policy.excluded_directory(path)
            if reason:
                exclude(path, reason)
                # Windows itself is not enumerated. Only explicitly recognised
                # temp roots beneath it are reached directly, never arbitrary
                # exceptions or antivirus quarantine folders.
                allowed = [t for t in self.policy.temp_roots if t != path and contained(t, path) and os.path.isdir(t) and not self.policy.excluded_directory(t)]
                if allowed:
                    directories.append((path, parent, Path(path).name or path, 0, 0, depth, 0))
                    for temp in dict.fromkeys(allowed):
                        directories.append((temp, path, Path(temp).name, 0, 0, depth+1, 1))
                return
            directories.append((path, parent, Path(path).name or path, 0, 0, depth, 1))

        def flush():
            nonlocal last, direct_size, direct_count
            with self.lock:
                self.conn.executemany("INSERT INTO files VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
                self.conn.executemany("INSERT OR IGNORE INTO folders VALUES (?,?,?,?,?,?,?)", directories)
                self.conn.executemany("INSERT OR IGNORE INTO exclusions VALUES (?,?,?)", excluded_rows)
                if current and (direct_size or direct_count):
                    self.conn.execute("UPDATE folders SET size=size+?,files=files+? WHERE path=?", (direct_size, direct_count, current))
                self.conn.commit()
                rows.clear(); directories.clear(); excluded_rows.clear()
                direct_size = direct_count = 0
                self.state.update(files=count, folders=folder_count, bytes=total, skipped=skipped,
                                  errors=errors, excluded=excluded, current=current, error_samples=list(samples))
                self.stats_cache = {
                    "categories": [{"category": k, "size": v[0], "count": v[1], "label": CATEGORIES[k][0], "color": CATEGORIES[k][1]} for k,v in sorted(category_totals.items(), key=lambda item: item[1][0], reverse=True)],
                    "cleanup": [{"kind": k, "size": v[0], "count": v[1]} for k,v in sorted(cleanup_totals.items(), key=lambda item: item[1][0], reverse=True)]}
            last = time.monotonic()

        try:
            for root in roots:
                enqueue(root, "", 0)
            flush()
            self.state["phase"] = "files"
            while not self.cancel.is_set():
                self._pause_gate()
                if self.cancel.is_set():
                    break
                with self.lock:
                    next_dir = self.conn.execute("SELECT path,depth FROM folders WHERE pending=1 ORDER BY depth DESC LIMIT 1").fetchone()
                    if next_dir is None:
                        break
                    current, depth = next_dir["path"], next_dir["depth"]
                    self.conn.execute("UPDATE folders SET pending=0 WHERE path=?", (current,))
                try:
                    if is_link(os.lstat(current)) or not self.in_scope(os.path.realpath(current)) or self.policy.excluded_directory(current):
                        exclude(current, "Chemin remplacé, lien ou dossier protégé")
                        flush()
                        continue
                    with os.scandir(current) as entries:
                        folder_count += 1
                        for entry in entries:
                            self._pause_gate()
                            if self.cancel.is_set():
                                break
                            try:
                                # Metadata only; normal scans never read file contents.
                                st = os.stat(entry.path, follow_symlinks=False)
                                attrs = getattr(st, "st_file_attributes", 0)
                                if is_link(st) or attrs & (OFFLINE | RECALL):
                                    skipped += 1
                                    continue
                                if stat.S_ISDIR(st.st_mode):
                                    if attrs & 4 and not any(contained(entry.path, t) for t in self.policy.temp_roots):
                                        exclude(entry.path, "Dossier marqué système par Windows")
                                    else:
                                        enqueue(entry.path, current, depth+1)
                                elif stat.S_ISREG(st.st_mode):
                                    cleanup = self.policy.cleanup_kind(entry.path, st.st_mtime)
                                    protected = self.policy.protected_reason(entry.path, cleanup)
                                    if any(contained(entry.path,root) for root in self.network_roots):protected='Réseau : analyse en lecture seule, nettoyage sur le serveur'
                                    if protected or attrs & 4:
                                        exclude(entry.path, protected or "Fichier marqué système par Windows", "file")
                                        if len(excluded_rows) >= 400:
                                            flush()
                                        continue
                                    if st.st_nlink > 1 and st.st_ino:
                                        with self.lock:
                                            added = self.conn.execute("INSERT OR IGNORE INTO seen_links VALUES (?,?)", (str(st.st_dev),str(st.st_ino))).rowcount
                                        if not added:
                                            skipped += 1
                                            continue
                                        cleanup = ""
                                    category = EXTENSIONS.get(Path(entry.name).suffix.lower(), "other")
                                    rows.append((entry.path, current, entry.name, st.st_size, st.st_mtime, st.st_mtime_ns,
                                                 str(st.st_dev), str(st.st_ino), category, cleanup,
                                                 "Fichier à liens physiques multiples" if st.st_nlink > 1 else "",
                                                 int(bool(attrs & 2) or entry.name.startswith(".")), st.st_nlink))
                                    direct_size += st.st_size; direct_count += 1
                                    category_totals[category][0] += st.st_size
                                    category_totals[category][1] += 1
                                    if cleanup:
                                        cleanup_totals[cleanup][0] += st.st_size
                                        cleanup_totals[cleanup][1] += 1
                                    total += st.st_size; count += 1
                            except OSError as exc:
                                errors += 1
                                if len(samples) < 20:
                                    samples.append({"path": entry.path, "reason": str(exc)})
                            if len(rows)+len(directories)+len(excluded_rows) >= 400 or time.monotonic()-last > .35:
                                flush()
                except OSError as exc:
                    errors += 1
                    if len(samples) < 20:
                        samples.append({"path": current, "reason": str(exc)})
                flush()
            # Bounded batches, descending depth, so every child contributes once
            # to its parent. A huge folder tree never becomes a Python dict/list.
            self.state["phase"] = "folders"
            with self.lock:
                max_depth = self.conn.execute("SELECT COALESCE(MAX(depth),0) FROM folders").fetchone()[0]
            for level in range(max_depth, 0, -1):
                after = ""
                while True:
                    with self.lock:
                        batch = self.conn.execute("SELECT path,parent,size,files FROM folders WHERE depth=? AND path>? ORDER BY path LIMIT 400", (level,after)).fetchall()
                        if not batch:
                            break
                        self.conn.executemany("UPDATE folders SET size=size+?,files=files+? WHERE path=?", [(r["size"],r["files"],r["parent"]) for r in batch])
                        self.conn.commit()
                    after = batch[-1]["path"]
            with self.lock:
                warnings = []
                if errors:
                    warnings.append(f"{errors} élément(s) inaccessible(s). Les résultats couvrent les fichiers lisibles autorisés.")
                if excluded:
                    warnings.append(f"{excluded} zone(s) ou fichier(s) protégé(s) laissé(s) hors du parcours. Les temporaires reconnus restent analysables.")
                if skipped:
                    warnings.append("Les liens, fichiers cloud non disponibles et Corbeilles sont ignorés. Consultez les exclusions pour le périmètre exact.")
                status = "cancelled" if self.cancel.is_set() else "partial" if errors else "complete"
                self.state.update(status=status,phase="done",paused=False,finished=time.time(),warnings=warnings,current="")
                self._event("Analyse terminée" if status=="complete" else "Analyse partielle", f"{count:,} fichiers · {' ; '.join(roots)}", total)
        except Exception as exc:
            with self.lock:
                try:
                    self.conn.rollback()
                except sqlite3.Error:
                    pass
                self.state.update(status="error",phase="error",finished=time.time(),warnings=[f"Analyse interrompue : {exc}. Vérifiez l’espace disponible pour l’index local."],current="")

    def _event(self, title, detail, size=0):
        self.history.insert(0, {"time": time.time(), "title": title, "detail": detail, "bytes": size})
        del self.history[100:]

    def snapshot(self):
        with self.lock:
            state = dict(self.state)
            state["elapsed"] = round((state["finished"] or time.time()) - state["started"], 1) if state["started"] else 0
            if self.stats_cache is None:
                self.stats_cache = {"categories": [dict(row) | {"label": CATEGORIES[row["category"]][0], "color": CATEGORIES[row["category"]][1]} for row in self.conn.execute("SELECT category, SUM(size) size, COUNT(*) count FROM files GROUP BY category ORDER BY size DESC")],
                                    "cleanup": [dict(row) for row in self.conn.execute("SELECT cleanup kind, SUM(size) size, COUNT(*) count FROM files WHERE cleanup != '' GROUP BY cleanup ORDER BY size DESC")]}
            state.update(self.stats_cache)
            state["index_bytes"] = self.index_path.stat().st_size
            state["cleanup_bytes"] = sum(x["size"] for x in state["cleanup"])
            state["cleanup_count"] = sum(x["count"] for x in state["cleanup"])
            state["largest"] = self.files({"limit": "6"})["items"]
            state["folders_top"] = [dict(row) for row in self.conn.execute("SELECT * FROM folders WHERE parent=? ORDER BY size DESC LIMIT 12", (state["root"] if len(state["roots"]) == 1 else "",))]
            state["duplicates"] = {k: v for k, v in self.duplicate.items() if k != "groups"} | {"group_count": len(self.duplicate["groups"])}
            state["generation"] = self.generation
            state["cleaning"] = self.cleaning
            return state

    def files(self, params):
        where, args = ["1=1"], []
        query = str(params.get("q", ""))[:300]
        if query:
            where.append("(name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\')")
            term = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            args += [term, term]
        if params.get("category") in CATEGORIES:
            where.append("category=?")
            args.append(params["category"])
        if params.get("cleanup"):
            where.append("cleanup != ''" if params["cleanup"] == "all" else "cleanup=?")
            if params["cleanup"] != "all":
                args.append(params["cleanup"])
        if params.get("parent"):
            where.append("parent=?")
            args.append(params["parent"])
        if params.get("hidden") == "1":
            where.append("hidden=1")
        minimum = max(0, int(params.get("min", 0)))
        if minimum:
            where.append("size>=?")
            args.append(minimum)
        clause = " AND ".join(where)
        sort = {"size": "size DESC, id", "name": "name COLLATE NOCASE, id", "oldest": "mtime, id", "newest": "mtime DESC, id"}.get(params.get("sort"), "size DESC, id")
        limit = max(1, min(200, int(params.get("limit", 60))))
        offset = max(0, int(params.get("offset", 0)))
        with self.lock:
            count = self.conn.execute(f"SELECT COUNT(*) FROM files WHERE {clause}", args).fetchone()[0]
            rows = self.conn.execute(f"SELECT id,path,parent,name,size,mtime,category,cleanup,protected,hidden FROM files WHERE {clause} ORDER BY {sort} LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
        return {"items": [dict(r) for r in rows], "total": count, "offset": offset, "limit": limit}

    def folders(self, parent, offset=0):
        with self.lock:
            root = self.state["root"]
            if not parent and len(self.state["roots"]) > 1:
                rows = self.conn.execute("SELECT * FROM folders WHERE parent='' ORDER BY size DESC").fetchall()
                return {"items": [dict(r) for r in rows], "parent": "", "root": "", "roots": self.state["roots"]}
            if not parent or not self.in_scope(parent):
                parent = root
            offset = max(0, int(offset))
            total = self.conn.execute("SELECT COUNT(*) FROM folders WHERE parent=?", (parent,)).fetchone()[0]
            rows = self.conn.execute("SELECT * FROM folders WHERE parent=? ORDER BY size DESC,path LIMIT 200 OFFSET ?", (parent,offset)).fetchall()
            root = next((r for r in self.state["roots"] if contained(parent, r)), root)
            return {"items": [dict(r) for r in rows], "parent": parent, "root": root, "roots": self.state["roots"], "total": total, "offset": offset, "limit": 200}

    def exclusions(self, offset=0):
        with self.lock:
            total = self.conn.execute("SELECT COUNT(*) FROM exclusions").fetchone()[0]
            rows = self.conn.execute("SELECT * FROM exclusions ORDER BY kind,path LIMIT 100 OFFSET ?", (max(0,int(offset)),)).fetchall()
            return {"items": [dict(r) for r in rows], "total": total, "offset": max(0,int(offset)), "limit": 100}

    def developer(self):
        with self.lock:
            rows = self.conn.execute("SELECT * FROM folders ORDER BY size DESC")
            items = []
            for row in rows:
                parts = [p.lower() for p in Path(row["path"]).parts]
                if row["name"].lower() in {"www", "node_modules", "vendor", ".git"} or ("www" in parts and any(p in {"wamp", "wamp64", "wampserver"} for p in parts) and Path(row["parent"]).name.lower() == "www"):
                    items.append(dict(row))
                    if len(items) >= 100:
                        break
            excluded = [dict(r) for r in self.conn.execute("SELECT * FROM exclusions WHERE kind='folder' AND (reason LIKE '%WampServer%' OR reason LIKE '%sensible%') ORDER BY path LIMIT 100")]
            return {"items": items, "excluded": excluded}

    def start_duplicates(self):
        with self.lock:
            if self.state["status"] in {"idle", "scanning"} or self.cleaning:
                raise ValueError("Terminez d’abord une analyse du stockage.")
            if self.dup_worker and self.dup_worker.is_alive():
                raise ValueError("La recherche de doublons est déjà en cours.")
            self.dup_cancel.clear()
            self.duplicate = {"status": "scanning", "checked": 0, "total": 0, "bytes_read": 0, "groups": [], "reclaimable": 0, "errors": 0}
            self.dup_worker = threading.Thread(target=self._duplicates, daemon=True)
            self.dup_worker.start()
        return {"ok": True}

    def _validated(self, row, mutating=False):
        path = row["path"]
        if mutating and os.name=='nt' and (path.startswith('\\\\') or ctypes.windll.kernel32.GetDriveTypeW(Path(path).anchor)==4):
            raise ValueError('Nettoyage réseau désactivé : utilisez les transferts vérifiés et les règles du serveur.')
        if not self.in_scope(path):
            raise ValueError("Fichier hors du périmètre analysé.")
        current = Path(path)
        for p in (current, *current.parents):
            if is_link(os.lstat(p)):
                raise ValueError("Un lien ou une jonction a remplacé le chemin.")
        st = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or getattr(st,"st_file_attributes",0) & 4 or st.st_size != row["size"] or st.st_mtime_ns != row["mtime_ns"] or str(st.st_ino) != row["ino"] or str(st.st_dev) != row["dev"] or st.st_nlink > 1:
            raise ValueError("Fichier modifié ou remplacé depuis l’analyse. Relancez l’analyse.")
        return st

    def _duplicates(self):
        try:
            with self.lock:
                rows = [dict(r) for r in self.conn.execute("SELECT * FROM files WHERE size>=1048576 AND protected='' AND size IN (SELECT size FROM files WHERE size>=1048576 AND protected='' GROUP BY size HAVING COUNT(*)>1) ORDER BY size DESC")]
                self.duplicate["total"] = len(rows)
            hashes = defaultdict(list)
            # A complete SHA-256 is mandatory. There is no filename-only matching.
            for row in rows:
                if self.dup_cancel.is_set():
                    break
                try:
                    self._validated(row)
                    digest = hashlib.sha256()
                    with open(row["path"], "rb") as file:
                        while chunk := file.read(1024 * 1024):
                            if self.dup_cancel.is_set():
                                break
                            digest.update(chunk)
                            with self.lock:
                                self.duplicate["bytes_read"] += len(chunk)
                    if self.dup_cancel.is_set():
                        break
                    self._validated(row)
                    hashes[(row["size"], digest.hexdigest())].append(row)
                except (OSError, ValueError):
                    with self.lock:
                        self.duplicate["errors"] += 1
                with self.lock:
                    self.duplicate["checked"] += 1
            groups = [{"hash": key[1], "size": key[0], "files": [{k: row[k] for k in ("id", "name", "path", "size", "mtime", "protected", "category")} for row in group], "reclaimable": (len(group) - 1) * key[0]} for key, group in hashes.items() if len(group) > 1]
            groups.sort(key=lambda g: g["reclaimable"], reverse=True)
            with self.lock:
                self.duplicate.update(status="cancelled" if self.dup_cancel.is_set() else "complete", groups=groups, reclaimable=sum(g["reclaimable"] for g in groups))
                self._event("Recherche de doublons", f"{len(groups)} groupe(s) identique(s) vérifié(s)")
        except Exception:
            with self.lock:
                self.duplicate["status"] = "error"

    def preview(self, ids, mode):
        if mode not in {"recycle", "permanent"}:
            raise ValueError("Mode de nettoyage invalide.")
        if not isinstance(ids, list) or not ids or len(ids) > MAX_SELECTION or any(type(i) is not int for i in ids):
            raise ValueError("Sélectionnez entre 1 et 500 fichiers.")
        ids = list(dict.fromkeys(ids))
        with self.lock:
            if self.state["status"] in {"idle", "scanning"} or self.cleaning or self.duplicate["status"] == "scanning":
                raise ValueError("Terminez les opérations en cours avant le nettoyage.")
            rows = [dict(r) for r in self.conn.execute(f"SELECT * FROM files WHERE id IN ({','.join('?' for _ in ids)})", ids)]
            if len(rows) != len(ids):
                raise ValueError("La sélection a changé. Actualisez la liste.")
            accepted, rejected = [], []
            for row in rows:
                try:
                    self._validated(row,mutating=True)
                    kind = self.policy.cleanup_kind(row["path"], row["mtime"])
                    reason = self.policy.protected_reason(row["path"], kind)
                    if reason:
                        raise ValueError(reason)
                    accepted.append(row)
                except (OSError, ValueError) as exc:
                    rejected.append({"name": row["name"], "reason": str(exc)})
            accepted_ids = {r["id"] for r in accepted}
            for group in self.duplicate["groups"]:
                group_ids = {f["id"] for f in group["files"]}
                if group_ids and group_ids.issubset(accepted_ids):
                    keep = min(group_ids)
                    accepted = [r for r in accepted if r["id"] != keep]
                    accepted_ids.discard(keep)
                    rejected.append({"name": next(f["name"] for f in group["files"] if f["id"] == keep), "reason": "Une copie du groupe de doublons est conservée."})
            token = secrets.token_urlsafe(24)
            now = time.time()
            self.plans = {k: v for k, v in self.plans.items() if v["expires"] > now}
            if len(self.plans) >= 20:
                self.plans.pop(next(iter(self.plans)))
            self.plans[token] = {"rows": accepted, "mode": mode, "generation": self.generation, "expires": now + 120}
            return {"token": token, "mode": mode, "files": [{"name": r["name"], "path": r["path"], "size": r["size"]} for r in accepted], "count": len(accepted), "bytes": sum(r["size"] for r in accepted), "rejected": rejected, "expires_in": 120}

    def commit(self, token, confirmation):
        with self.lock:
            plan = self.plans.pop(token, None)
            if not plan or plan["expires"] < time.time() or plan["generation"] != self.generation:
                raise ValueError("L’aperçu a expiré. Préparez un nouvel aperçu.")
            expected = "SUPPRIMER" if plan["mode"] == "permanent" else "CORBEILLE"
            if confirmation != expected:
                raise ValueError("La confirmation ne correspond pas à l’opération.")
            if self.cleaning or self.state["status"] == "scanning" or self.duplicate["status"] == "scanning":
                raise ValueError("Une autre opération est en cours.")
            self.cleaning = True
        done, failed, removed_size = [], [], 0
        try:
            for row in plan["rows"]:
                try:
                    self._validated(row,mutating=True)
                    kind = self.policy.cleanup_kind(row["path"], row["mtime"])
                    reason = self.policy.protected_reason(row["path"], kind)
                    if reason:
                        raise ValueError(reason or "Ce fichier n’est plus admissible au nettoyage.")
                    if plan["mode"] == "permanent":
                        delete_exact(row)
                    else:
                        recycle(row["path"])
                    done.append(row["id"])
                    removed_size += row["size"]
                    with self.lock:
                        self.conn.execute("DELETE FROM files WHERE id=?", (row["id"],))
                        self.conn.commit()
                        current = row["parent"]
                        while self.in_scope(current):
                            self.conn.execute("UPDATE folders SET size=MAX(0,size-?), files=MAX(0,files-1) WHERE path=?", (row["size"], current))
                            if current in self.state["roots"]:
                                break
                            current = os.path.dirname(current)
                        self.conn.commit()
                        self.state["files"] -= 1
                        self.state["bytes"] -= row["size"]
                        self.stats_cache = None
                except (OSError, ValueError) as exc:
                    failed.append({"name": row["name"], "reason": str(exc)})
            with self.lock:
                self.duplicate = {"status": "idle", "checked": 0, "total": 0, "bytes_read": 0, "groups": [], "reclaimable": 0, "errors": 0}
                self.plans.clear()
                self._event("Nettoyage définitif" if plan["mode"] == "permanent" else "Envoi à la Corbeille", f"{len(done)} fichier(s) traité(s), {len(failed)} ignoré(s)", removed_size)
            return {"count": len(done), "bytes": removed_size, "failed": failed, "mode": plan["mode"]}
        finally:
            with self.lock:
                self.cleaning = False


def recycle(path):
    if os.name != "nt":
        raise ValueError("La Corbeille est disponible dans la version Windows.")
    if len(path) >= 250:
        raise ValueError("Chemin trop long pour la Corbeille Windows. Utilisez l’Explorateur.")
    from ctypes import wintypes

    class SHFILEOPSTRUCT(ctypes.Structure):
        _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT), ("pFrom", wintypes.LPCWSTR),
                    ("pTo", wintypes.LPCWSTR), ("fFlags", wintypes.WORD), ("fAnyOperationsAborted", wintypes.BOOL),
                    ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]

    source = ctypes.create_unicode_buffer(os.path.abspath(path) + "\0\0")
    # WANTNUKEWARNING explicitly preserves a Windows prompt if recycling is impossible.
    operation = SHFILEOPSTRUCT(None, 3, ctypes.cast(source, wintypes.LPCWSTR), None, 0x40 | 0x10 | 0x4000 | 0x2000, False, None, "Atlas")
    result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(operation))
    if result or operation.fAnyOperationsAborted or os.path.exists(path):
        raise OSError(f"Windows n’a pas déplacé ce fichier (code {result}). Il peut être utilisé ou l’opération a été annulée.")


def delete_exact(row):
    """Windows: lock and delete the exact inventoried file by handle, not by path."""
    if os.name != "nt":
        st = os.stat(row["path"], follow_symlinks=False)
        if str(st.st_ino) != row["ino"] or st.st_mtime_ns != row["mtime_ns"] or is_link(st):
            raise ValueError("Le fichier a changé.")
        os.unlink(row["path"])
        return
    from ctypes import wintypes
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel.SetFileInformationByHandle.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    # Deny concurrent writes/deletes; OPEN_REPARSE_POINT prevents following a last-minute link.
    handle = kernel.CreateFileW(row["path"], 0x10000 | 0x80000000, 0, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), "Fichier utilisé ou accès refusé ; ignoré.")
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except Exception:
        kernel.CloseHandle(handle)
        raise
    try:
        st = os.fstat(fd)
        if is_link(st) or str(st.st_ino) != row["ino"] or str(st.st_dev) != row["dev"] or st.st_size != row["size"] or st.st_mtime_ns != row["mtime_ns"] or st.st_nlink != 1:
            raise ValueError("Le fichier a changé ; suppression refusée.")
        flag = wintypes.BOOL(True)
        if not kernel.SetFileInformationByHandle(handle, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
            raise OSError(ctypes.get_last_error(), "Suppression refusée par Windows.")
    finally:
        os.close(fd)
