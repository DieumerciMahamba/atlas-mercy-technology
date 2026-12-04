"""Stress the real scanner/index using generated metadata, without 500k real files.

python tests/check_large_inventory.py --files 500010
The database and folder totals are real; only directory entries/stat are virtual.
"""
import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from atlas.engine import Inventory,Policy


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--files',type=int,default=500010)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='atlas-large-check-') as tmp:
        root=os.path.realpath(tmp)
        actual_stat=os.stat
        class Entries:
            def __enter__(self):return (SimpleNamespace(name=f'file-{i:08d}.txt',path=os.path.join(root,f'file-{i:08d}.txt')) for i in range(args.files))
            def __exit__(self,*args):pass
        def file_stat(path,**kwargs):
            if str(path).startswith(root+os.sep+'file-'):
                return SimpleNamespace(st_mode=0o100666,st_file_attributes=0,st_dev=1,st_ino=1,st_size=16,st_mtime=1,st_mtime_ns=1000000000,st_nlink=1)
            return actual_stat(path,**kwargs)
        engine=Inventory(Policy(temp_roots=[],cache_roots=[]))
        started=time.monotonic()
        try:
            with patch('atlas.engine.os.scandir',new=lambda _:Entries()),patch('atlas.engine.os.stat',new=file_stat):
                engine.start(root)
                while engine.worker.is_alive():engine.worker.join(10)
            state=engine.snapshot()
            assert state['status']=='complete',state
            assert state['files']==args.files,state
            assert state['bytes']==args.files*16,state
            assert engine.files({'offset':args.files-1,'limit':1})['items']
            folder=engine.conn.execute('SELECT files,size FROM folders WHERE path=?',(root,)).fetchone()
            assert folder['files']==args.files
            print(json.dumps({'ok':True,'files':state['files'],'status':state['status'],'index_bytes':state['index_bytes'],'elapsed_seconds':round(time.monotonic()-started,2),'cache_kib':8192,'synthetic_metadata':True}))
        finally:engine.close()


if __name__=='__main__':main()
