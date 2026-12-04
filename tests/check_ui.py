"""Optional development check: python tests/check_ui.py (requires playwright).

Creates and scans its own isolated fixture. No user files are changed.
The UI cleanup check stops at the confirmation preview.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import AtlasServer
from atlas.engine import DAY, Inventory, Policy
from playwright.sync_api import expect, sync_playwright


def main():
    with tempfile.TemporaryDirectory(prefix="atlas-ui-") as tmp:
        root = Path(os.path.realpath(tmp))
        fixtures = [("Videos/Film de vacances.mp4", b"a"*2_100_000),
                    ("Documents/Rapport annuel.pdf", b"b"*1_100_000),
                    ("Archives/Ancienne sauvegarde.zip", b"c"*1_500_000),
                    ("Temp/session-inactive.tmp", b"d"*1_200_000),
                    ("Copies/Rapport annuel copie.pdf", b"b"*1_100_000),
                    ("wamp64/www/mon-projet/config.php", b"<?php // source"),
                    ("wamp64/logs/php_error.log", b"old log\n"*100),
                    ("Photos/.image-cache.png", b"e"*50_000)]
        for name, content in fixtures:
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.utime(p, (time.time()-8*DAY, time.time()-8*DAY))
        engine = Inventory(Policy(temp_roots=[str(root/"Temp")], cache_roots=[]))
        server = AtlasServer(("127.0.0.1",0), engine, config_path=root/".atlas"/"ui-preferences.json")
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        errors=[]
        output = Path(__file__).resolve().parent.parent / "test-results"
        output.mkdir(exist_ok=True)
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(channel="msedge",headless=True)
                page = browser.new_page(viewport={"width":1440,"height":1080},device_scale_factor=1)
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.goto(server.origin+"/#session="+server.token)
                page.get_by_role('heading', name='Votre machine, sous contrôle.').wait_for()
                page.get_by_role('button',name='Lancer ma première analyse').click()
                page.get_by_role('button',name='Un dossier',exact=True).click()
                page.locator('#scan-path').fill(str(root))
                page.get_by_role('button',name='Lancer l’analyse',exact=True).click()
                expect(page.locator('.scan-summary')).to_contain_text('Analyse terminée')
                page.screenshot(path=str(output/"overview-desktop.png"),full_page=True)
                assert engine.snapshot()['files']==len(fixtures)-1  # Wamp sources excluded at traversal
                page.locator('[data-page="explorer"]').click()
                page.locator('[data-select]').first.wait_for()
                page.get_by_role('textbox',name='Rechercher dans l’analyse').fill('Rapport annuel')
                expect(page.locator('[data-select]')).to_have_count(2)
                page.get_by_role('textbox',name='Rechercher dans l’analyse').fill("' OR 1=1 --")
                page.get_by_role('heading',name='Aucun fichier ici').wait_for()
                page.get_by_role('textbox',name='Rechercher dans l’analyse').fill('')
                expect(page.locator('[data-select]')).to_have_count(7)
                page.locator('[data-select]').first.check()
                page.locator('#review-selection').click()
                page.locator('[name="clean-mode"][value="permanent"]').check()
                page.get_by_role('button',name='Voir l’aperçu').click()
                page.get_by_role('heading',name='Confirmer la suppression définitive').wait_for()
                page.locator('#confirm-word').fill('SUPPRIMER')
                assert page.locator('#commit-button').is_enabled()
                page.get_by_role('button',name='Annuler',exact=True).click()
                page.locator('#clear-selection').click()
                page.locator('[data-page="recycle"]').click()
                page.get_by_role('heading',name='La Corbeille, à portée de main.').wait_for()
                page.get_by_role('button',name='Voir les éléments dans Windows').wait_for()
                page.locator('[data-page="updates"]').click()
                page.locator('#auto-update').wait_for()
                page.screenshot(path=str(output/'updates-ota.png'),full_page=True)
                page.locator('[data-page="cleanup"]').click()
                expect(page.locator('[data-select]')).to_have_count(2)
                page.locator('[data-select]').first.check()
                page.locator('#review-selection').click()
                page.get_by_role('button',name='Voir l’aperçu').click()
                page.get_by_role('heading',name='Confirmer l’envoi à la Corbeille').wait_for()
                assert page.locator('#commit-button').is_disabled()
                page.locator('#confirm-word').fill('CORBEILLE')
                assert page.locator('#commit-button').is_enabled()
                page.screenshot(path=str(output/'cleanup-preview.png'))
                page.get_by_role('button',name='Annuler',exact=True).click()
                page.locator('#clear-selection').click()
                page.locator('[data-page="duplicates"]').click()
                page.get_by_role('button',name='Rechercher les doublons').click()
                page.locator('.duplicate-group').wait_for()
                assert page.locator('.duplicate-group').count()==1
                page.locator('[data-page="developer"]').click()
                page.locator('#developer-content .check-list').wait_for()
                expect(page.locator('#developer-content')).to_contain_text('www')
                page.locator('[data-page="history"]').click()
                page.locator('.timeline-item').first.wait_for()
                page.locator('[data-page="settings"]').click()
                page.locator('#auto-interval').select_option('15')
                page.locator('#reduce-motion').check()
                assert page.locator('html').evaluate("e=>e.classList.contains('reduced-motion')")
                page.locator('#theme-preference').select_option('dark')
                assert page.locator('html').evaluate("e=>e.classList.contains('theme-dark')")
                page.locator('#theme-preference').select_option('light')
                page.locator('[data-page="devices"]').first.click()
                page.locator('.volume-card').first.wait_for()
                assert page.locator('.device-select').count()>=1
                page.locator('[data-page="startup"]').click()
                page.get_by_role('heading',name='Un démarrage mieux compris.').wait_for()
                page.locator('[data-page="maintenance"]').click()
                page.locator('[data-task="system_verify"]').click()
                page.locator('#tool-confirm').fill('DIAGNOSTIQUER')
                assert page.locator('#tool-commit').is_enabled()
                page.get_by_role('button',name='Annuler',exact=True).click()
                page.locator('[data-page="about"]').first.click()
                assert page.get_by_role('link',name='mercytechcorp@gmail.com',exact=True).get_attribute('href')=='mailto:mercytechcorp@gmail.com'
                page.screenshot(path=str(output/'mercy-technology.png'),full_page=True)
                page.locator('[data-page="overview"]').click()
                page.get_by_role('button',name='Exporter',exact=True).click()
                with page.expect_download() as event:
                    page.get_by_role('button',name='Rapport JSON',exact=False).click()
                report=json.loads(Path(event.value.path()).read_text(encoding='utf-8'))
                assert report['scan']['files']==7
                for width,height in [(1024,900),(390,844)]:
                    page.set_viewport_size({'width':width,'height':height})
                    page.wait_for_timeout(250)
                    assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth'), f'Horizontal overflow at {width}'
                    page.screenshot(path=str(output/f'overview-{width}.png'),full_page=True)
                page.locator('#menu-button').click()
                page.locator('[data-page="explorer"]').click()
                page.locator('[data-select]').first.wait_for()
                assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth')
                page.screenshot(path=str(output/'explorer-mobile.png'),full_page=True)
                browser.close()
            assert not errors, errors
            print(json.dumps({'ok':True,'checks':['scan via UI','search and filters','cleanup preview + confirmation gate','verified duplicates','developer protection view','session history','preferences + themes','devices','startup view','maintenance confirmation preview (no repair executed)','Mercy Technology contact page','JSON export','1440/1024/390px responsive layouts'],'browser_errors':errors,'screenshots':str(output)},ensure_ascii=False))
        finally:
            engine.cancel.set()
            engine.dup_cancel.set()
            server.shutdown()
            thread.join(5)
            server.server_close()
            engine.close()


if __name__=='__main__':
    main()
