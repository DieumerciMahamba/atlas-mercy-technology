from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from app import AtlasServer
from atlas.engine import DAY, Inventory, Policy, contained, local_path


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="atlas-tests-")
        self.root = Path(os.path.realpath(self.tmp.name))
        self.engine = Inventory(Policy(temp_roots=[str(self.root / "Temp")], cache_roots=[str(self.root / "cache")]))

    def tearDown(self):
        self.engine.cancel.set()
        self.engine.dup_cancel.set()
        for worker in (self.engine.worker, self.engine.dup_worker):
            if worker:
                worker.join(8)
        self.engine.close()
        self.tmp.cleanup()

    def make(self, name, content=b"data", age=0):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        if age:
            os.utime(p, (time.time()-age*DAY, time.time()-age*DAY))
        return p

    def scan(self):
        self.engine.start(str(self.root))
        self.engine.worker.join(10)
        self.assertFalse(self.engine.worker.is_alive())
        self.assertEqual(self.engine.snapshot()["status"], "complete")
        return self.engine.files({"limit": 200})["items"]

    def test_inventory_aggregates_hidden_and_category(self):
        self.make("Documents/file.pdf", b"x"*30)
        self.make("Videos/film.mp4", b"x"*80)
        self.make(".hidden", b"x"*10)
        self.make("$Recycle.Bin/excluded", b"x"*1000)
        rows = self.scan()
        self.assertEqual(len(rows), 3)
        state = self.engine.snapshot()
        self.assertEqual(state["bytes"], 120)
        self.assertEqual(state["largest"][0]["name"], "film.mp4")
        self.assertEqual(self.engine.files({"hidden": "1"})["total"], 1)
        self.assertEqual(self.engine.files({"category": "video"})["total"], 1)
        root = self.engine.conn.execute("SELECT size,files FROM folders WHERE path=?", (str(self.root),)).fetchone()
        self.assertEqual(tuple(root), (120, 3))

    def test_cleaning_rules_and_protection(self):
        self.make("Temp/old.tmp", age=3)
        self.make("Temp/recent.tmp", age=1)
        self.make("cache/cached.bin", age=8)
        self.make("cache/recent.bin", age=3)
        self.make("wamp64/logs/php_error.log", age=8)
        self.make("wamp64/www/project/data.txt", age=30)
        self.make("Temp/data.sql", age=8)
        self.make("Temp/.env", age=8)
        self.make("Temp/node_modules/dependency.js", age=8)
        self.make("Temp/tool.exe", age=8)
        self.scan()
        rows = self.engine.files({"cleanup": "all"})["items"]
        self.assertEqual({r["name"] for r in rows}, {"old.tmp", "cached.bin", "php_error.log"})
        self.assertEqual(self.engine.files({"q": "data.txt"})["total"], 0)
        self.assertTrue(any('WampServer' in r['reason'] for r in self.engine.exclusions()['items']))

    def test_exact_query_escaping_and_filters(self):
        self.make("100%_true.txt")
        self.make("100xytrue.txt")
        self.scan()
        self.assertEqual(self.engine.files({"q": "%_"})["total"], 1)
        self.assertEqual(self.engine.files({"q": "' OR 1=1 --"})["total"], 0)
        self.assertEqual(self.engine.files({"min": 50})["total"], 0)

    def test_modified_after_preview_is_not_deleted(self):
        p = self.make("Temp/old.tmp", age=3)
        row = self.scan()[0]
        plan = self.engine.preview([row["id"]], "permanent")
        p.write_bytes(b"changed")
        result = self.engine.commit(plan["token"], "SUPPRIMER")
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["failed"])
        self.assertTrue(p.exists())

    @unittest.skipUnless(os.name == "nt", "Windows handle locking")
    def test_file_in_use_is_not_deleted(self):
        p = self.make("Temp/in-use.tmp", age=3)
        row = self.scan()[0]
        plan = self.engine.preview([row["id"]], "permanent")
        with p.open("rb"):
            result = self.engine.commit(plan["token"], "SUPPRIMER")
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["failed"])
        self.assertTrue(p.exists())

    def test_symlink_replacement_cannot_reach_target(self):
        p = self.make("Temp/original.tmp", age=3)
        target = self.make("personal.txt", b"preserve")
        rows = self.scan()
        row = next(r for r in rows if r["name"] == p.name)
        plan = self.engine.preview([row["id"]], "permanent")
        p.unlink()
        try:
            p.symlink_to(target)
        except OSError:
            self.skipTest("Symbolic links require Developer Mode or permissions")
        result = self.engine.commit(plan["token"], "SUPPRIMER")
        self.assertEqual(result["count"], 0)
        self.assertEqual(target.read_bytes(), b"preserve")

    def test_windows_short_name_root_is_canonicalized(self):
        self.make("readable.txt")
        self.engine.start(self.tmp.name)
        self.engine.worker.join(8)
        self.assertEqual(self.engine.snapshot()["files"], 1)
        self.assertEqual(self.engine.state["root"], os.path.realpath(self.tmp.name))

    def test_permanent_personal_files_and_single_use_confirmation(self):
        p = self.make("personal.txt")
        cache = self.make("Temp/old.tmp", b"cache", age=3)
        rows = self.scan()
        plan = self.engine.preview([r["id"] for r in rows], "permanent")
        self.assertEqual(plan["count"], 2)
        self.assertEqual(len(plan["rejected"]), 0)
        with self.assertRaises(ValueError):
            self.engine.commit(plan["token"], "yes")
        self.assertTrue(cache.exists())
        plan = self.engine.preview([r["id"] for r in rows], "permanent")
        result = self.engine.commit(plan["token"], "SUPPRIMER")
        self.assertEqual(result["count"], 2, result)
        self.assertEqual(result["bytes"], 9)
        self.assertFalse(cache.exists())
        self.assertFalse(p.exists())
        self.assertEqual(self.engine.snapshot()["bytes"], 0)
        with self.assertRaises(ValueError):
            self.engine.commit(plan["token"], "SUPPRIMER")

    def test_expired_plan_and_generation_invalidation(self):
        self.make("personal.txt")
        row = self.scan()[0]
        plan = self.engine.preview([row["id"]], "recycle")
        self.engine.plans[plan["token"]]["expires"] = time.time()-1
        with self.assertRaises(ValueError):
            self.engine.commit(plan["token"], "CORBEILLE")
        plan = self.engine.preview([row["id"]], "recycle")
        self.scan()
        with self.assertRaises(ValueError):
            self.engine.commit(plan["token"], "CORBEILLE")

    def test_recycle_failure_keeps_inventory_and_file(self):
        p = self.make("personal.txt")
        row = self.scan()[0]
        plan = self.engine.preview([row["id"]], "recycle")
        with patch("atlas.engine.recycle", side_effect=OSError("busy")):
            result = self.engine.commit(plan["token"], "CORBEILLE")
        self.assertTrue(p.exists())
        self.assertEqual(result["count"], 0)
        self.assertEqual(self.engine.files({})["total"], 1)

    def test_duplicates_full_hash_and_preserve_one(self):
        self.make("one.bin", b"a"*1048576)
        self.make("two.bin", b"a"*1048576)
        self.make("same_size_different.bin", b"b"*1048576)
        self.make("small1.txt", b"same")
        self.make("small2.txt", b"same")
        self.scan()
        self.engine.start_duplicates()
        self.engine.dup_worker.join(10)
        groups = self.engine.duplicate["groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["files"]), 2)
        self.assertEqual(groups[0]["reclaimable"], 1048576)
        plan = self.engine.preview([f["id"] for f in groups[0]["files"]], "recycle")
        self.assertEqual(plan["count"], 1)
        self.assertIn("conservée", plan["rejected"][0]["reason"])

    def test_hardlink_counted_once_and_protected(self):
        p = self.make("original.bin", b"abc")
        try:
            os.link(p, self.root / "hardlink.bin")
        except OSError:
            self.skipTest("hard links unavailable")
        rows = self.scan()
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.engine.snapshot()["bytes"], 3)
        self.assertTrue(rows[0]["protected"])

    def test_selection_bounds_and_symlink_root(self):
        self.scan()
        with self.assertRaises(ValueError):
            self.engine.preview([], "permanent")
        with self.assertRaises(ValueError):
            self.engine.preview(list(range(501)), "recycle")
        self.assertFalse(contained(str(self.root)+"-outside/file", str(self.root)))
        with self.assertRaises(ValueError):
            local_path(str(self.root / "missing"))

    def test_disk_index_and_protected_tree_not_enumerated(self):
        self.make('Windows/System32/protected.txt')
        temp=self.make('Windows/Temp/stale.tmp',age=3)
        self.make('Documents/keep.txt')
        self.engine.policy.system_roots=[str(self.root/'Windows')]
        self.engine.policy.temp_roots=[str(self.root/'Windows'/'Temp')]
        visited=[]
        original=os.scandir
        def inspect(path):
            visited.append(str(path))
            return original(path)
        with patch('atlas.engine.os.scandir',side_effect=inspect):
            rows=self.scan()
        self.assertEqual({r['name'] for r in rows},{'stale.tmp','keep.txt'})
        self.assertNotIn(str(self.root/'Windows'),visited)
        self.assertNotIn(str(self.root/'Windows'/'System32'),visited)
        self.assertIn(str(temp.parent),visited)
        self.assertTrue(self.engine.index_path.is_file())
        self.assertEqual(self.engine.conn.execute('PRAGMA cache_size').fetchone()[0],-8192)
        self.assertTrue(self.engine.snapshot()['excluded'])


class APITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="atlas-api-")
        self.config_path = Path(self.tmp.name) / "preferences.json"
        self.server = AtlasServer(("127.0.0.1", 0), config_path=self.config_path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(5)
        self.server.server_close()
        self.server.engine.close()
        self.tmp.cleanup()

    def request(self, path, body=None, token=True, origin=None, host=None):
        headers = {"X-Atlas-Token": self.server.token} if token else {}
        if origin:
            headers["Origin"] = origin
        if host:
            headers["Host"] = host
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(self.server.origin+path, data=json.dumps(body).encode() if body is not None else None, headers=headers)
        return urlopen(req, timeout=5)

    def test_static_security_and_authentication(self):
        with self.request("/") as r:
            self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
            self.assertIn(b"Atlas", r.read())
        for kwargs in ({"token": False}, {"origin": "https://evil.invalid"}, {"host": "evil.invalid"}):
            with self.assertRaises(HTTPError) as ctx:
                self.request("/api/state", **kwargs)
            self.assertEqual(ctx.exception.code, 403)
        with self.request("/api/state") as r:
            self.assertEqual(json.load(r)["status"], "idle")

    def test_arbitrary_static_file_and_scan_path_rejected(self):
        with self.assertRaises(HTTPError) as ctx:
            self.request("/../app.py")
        self.assertEqual(ctx.exception.code, 404)
        with self.assertRaises(HTTPError) as ctx:
            self.request("/api/scan", {"path": "Z:\\atlas-no-such-folder"})
        self.assertEqual(ctx.exception.code, 400)

    def test_preferences_validate_and_survive_new_server(self):
        with self.request("/api/preferences", {"interval": 15, "reducedMotion": True}) as r:
            self.assertEqual(json.load(r)["interval"], 15)
        with self.assertRaises(HTTPError):
            self.request("/api/preferences", {"interval": -1})
        second = AtlasServer(("127.0.0.1", 0), config_path=self.config_path)
        try:
            self.assertEqual(second.settings["interval"], 15)
            self.assertTrue(second.settings["reducedMotion"])
        finally:
            second.server_close()
            second.engine.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
