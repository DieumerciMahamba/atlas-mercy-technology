"""Inspect live scan motion/pause using isolated fixture files only."""
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from app import AtlasServer
from atlas.engine import Inventory,Policy
from playwright.sync_api import sync_playwright,expect


def main():
    with tempfile.TemporaryDirectory(prefix='atlas-motion-') as tmp:
        root=Path(os.path.realpath(tmp));output=Path(__file__).resolve().parent.parent/'test-results';output.mkdir(exist_ok=True)
        for i in range(160):(root/f'document-{i:03}.txt').write_text('test de mouvement')
        real_stat=os.stat
        def delayed_stat(path,**kwargs):
            if str(path).startswith(str(root)+os.sep+'document-'):time.sleep(.025)
            return real_stat(path,**kwargs)
        engine=Inventory(Policy(temp_roots=[],cache_roots=[]))
        server=AtlasServer(('127.0.0.1',0),engine,config_path=root/'.atlas/preferences.json')
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            with patch('atlas.engine.os.stat',new=delayed_stat):
                engine.start(str(root))
                for _ in range(100):
                    if engine.state['phase']=='files':break
                    time.sleep(.01)
                engine.set_paused(True)
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(channel='msedge',headless=True)
                    page=browser.new_page(viewport={'width':1440,'height':1080})
                    page.goto(server.origin+'/#session='+server.token)
                    expect(page.locator('#operation-title')).to_have_text('Analyse en pause')
                    assert page.locator('.operation-orbit').evaluate("e=>getComputedStyle(e).animationPlayState")=='paused'
                    page.get_by_role('button',name='Reprendre',exact=True).click()
                    expect(page.locator('#operation-title')).to_have_text('Votre stockage se dévoile.')
                    expect(page.locator('#live-file-count')).not_to_have_text('0',timeout=10000)
                    expect(page.locator('.hero>p')).to_contain_text('inventoriés pour le moment')
                    expect(page.locator('.scan-summary')).not_to_contain_text('· 0 fichiers ·')
                    page.screenshot(path=str(output/'scan-motion.png'),full_page=True)
                    page.get_by_role('button',name='Pause',exact=True).click()
                    expect(page.locator('#operation-title')).to_have_text('Analyse en pause')
                    page.get_by_role('button',name='Reprendre',exact=True).click()
                    expect(page.locator('.scan-summary')).to_contain_text('Analyse terminée',timeout=15000)
                    browser.close()
            print('Motion: live scan, real counters, pause and resume verified.')
        finally:
            engine.cancel.set();server.shutdown();worker.join(5);server.server_close();engine.close()


if __name__=='__main__':main()
