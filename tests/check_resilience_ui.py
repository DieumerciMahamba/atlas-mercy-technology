"""Atlas 4 interface and own-data backup test. No real process/service/remote actions."""
import json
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
    with tempfile.TemporaryDirectory(prefix='atlas-resilience-ui-') as tmp:
        root=Path(os.path.realpath(tmp));source=root/'source';source.mkdir();target=root/'target';target.mkdir();restore=root/'restore';restore.mkdir()
        (source/'Document équipe.txt').write_text('Version de test pour restauration',encoding='utf-8')
        engine=Inventory(Policy(temp_roots=[],cache_roots=[]));server=AtlasServer(('127.0.0.1',0),engine,config_path=root/'.atlas/preferences.json');thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        server.memory.data={'status':'complete','updated':time.time(),'processes':[{'id':98765,'name':'Application fixture','memory':600*1024**2,'private':500*1024**2,'threads':5,'handles':70,'path':'C:/fixture/app.exe','start':'123','protected':False,'window':True}],'services':[{'Name':'WSearch','Status':'Running','DependentRunning':0}],'error':''}
        server.network.interfaces=[{'name':'Réseau de test','address':'192.168.99.10','network':'192.168.99.0/24','suggested':'192.168.99.0/30'}]
        interfaces=server.network.interfaces
        access_fixture={'status':'complete','profiles':[{'Name':'Private','Enabled':True,'DefaultInboundAction':'Block','AllowLocalFirewallRules':'True'}],'connections':[{'InterfaceAlias':'Réseau de test','Category':'Private'}],'rules':[],'members':[],'interfaces':interfaces,'rdp':{'enabled':False,'nla':True,'edition':'Professional','port':3389},'error':''}
        def read_access():server.network_access.data=dict(access_fixture);return {'ok':True}
        output=Path(__file__).resolve().parent.parent/'test-results';output.mkdir(exist_ok=True);errors=[]
        try:
            with patch('atlas.memory.powershell_json',return_value={'ok':True}),patch.object(server.network_access,'start',side_effect=read_access),patch('atlas.network_access.local_interfaces',return_value=interfaces),patch.object(server.network,'_probe',side_effect=lambda address:{'address':address,'name':'Serveur fixture','ports':[445,3389],'services':['SMB / NAS','Bureau à distance']}),patch.object(server.network,'_private_host',return_value={'192.168.99.2'}),sync_playwright() as pw:
                browser=pw.chromium.launch(channel='msedge',headless=True);context=browser.new_context(viewport={'width':1440,'height':1080});page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
                pending=[];page.route('**/api/system',lambda route:pending.append(route))
                page.goto(server.origin+'/#session='+server.token);expect(page.locator('#atlas-boot')).to_be_visible();page.screenshot(path=str(output/'atlas-4-launch.png'))
                for route in pending:route.continue_()
                page.unroute('**/api/system')
                page.get_by_role('heading',name='Votre machine, sous contrôle.').wait_for();page.locator('#atlas-boot').wait_for(state='detached')
                page.locator('[data-page="backup"]').first.click();page.get_by_role('button',name='Créer une sauvegarde',exact=True).click();page.locator('#protect-name').fill('Entreprise fixture');page.locator('#protect-source').fill(str(source));page.locator('#protect-target').fill(str(target));page.locator('#protect-password').fill('Phrase secrète fixture uniquement');page.get_by_role('button',name='Créer le plan',exact=True).click();page.get_by_role('button',name='Exécuter maintenant',exact=True).click()
                expect(page.locator('#backup-content')).to_contain_text('OPÉRATION TERMINÉE',timeout=20000);page.screenshot(path=str(output/'atlas-4-backup.png'),full_page=True)
                page.get_by_role('button',name='Versions et restauration',exact=True).click();page.get_by_role('button',name='Explorer',exact=True).click();expect(page.locator('#modal')).to_contain_text('Document équipe.txt');page.locator('#modal').get_by_role('button',name='Fermer',exact=True).last.click()
                page.get_by_role('button',name='Restaurer',exact=True).click();page.locator('#restore-destination').fill(str(restore));page.locator('#restore-word').fill('RESTAURER');page.get_by_role('button',name='Restaurer cette version',exact=True).click();expect(page.locator('#backup-content')).to_contain_text('Restauration terminée',timeout=20000);assert any(p.name=='Document équipe.txt' for p in restore.rglob('*.txt'))
                server.memory.data['status']='loading';page.locator('[data-page="memory"]').first.click();expect(page.locator('#memory-content')).to_contain_text('Actualisation de l’inventaire');page.screenshot(path=str(output/'atlas-4-loading.png'));page.emulate_media(reduced_motion='reduce');assert page.locator('.activity-ring.r1').evaluate("e=>getComputedStyle(e,'::before').animationName")=='none';page.emulate_media(reduced_motion='no-preference');server.memory.data['status']='complete'
                expect(page.locator('#memory-content')).to_contain_text('Application fixture');page.get_by_role('button',name='Fermer proprement',exact=True).click();expect(page.locator('#modal')).to_contain_text('FERMER');page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click();page.screenshot(path=str(output/'atlas-4-memory.png'),full_page=True)
                page.locator('[data-page="discovery"]').first.click();page.locator('#discovery-authorized').check();page.locator('#discovery-range').fill('192.168.99.0/30');page.get_by_role('button',name='Découvrir les machines',exact=True).click();expect(page.locator('#discovery-content')).to_contain_text('Serveur fixture',timeout=10000)
                page.get_by_role('button',name='Connexion RDP',exact=True).first.click();expect(page.locator('#modal')).to_contain_text('CONNECTER');page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click();assert not server.network.plans or all(p['host'].startswith('192.168.') for p in server.network.plans.values());page.screenshot(path=str(output/'atlas-4-network.png'),full_page=True)
                page.locator('[data-page="access"]').first.click();expect(page.locator('#access-content')).to_contain_text('Pare-feu actif');page.locator('#access-authorized').check();page.get_by_role('button',name='Préparer l’autorisation',exact=True).click();expect(page.locator('#modal')).to_contain_text('TCP 3389');expect(page.locator('#modal')).to_contain_text('192.168.99.0/30');page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click();page.screenshot(path=str(output/'atlas-4-access.png'),full_page=True)
                page.locator('[data-page="assistant"]').first.click();expect(page.locator('#assistant-content')).to_contain_text('Une licence libre, sans compteur d’usage');assert not page.locator('#atlas-windows-startup').is_checked()
                page.set_viewport_size({'width':390,'height':844})
                for current in ('backup','memory','discovery','remote','access','assistant'):
                    page.locator('#menu-button').click();page.locator('[data-page="'+current+'"]').first.click();page.wait_for_timeout(200);assert not page.evaluate('document.documentElement.scrollWidth>innerWidth'),current
                browser.close()
            assert not errors,errors
            print(json.dumps({'ok':True,'checks':['animated startup screen','encrypted backup creation','version file list','real isolated restore','RAM actions preview (cancelled)','LAN discovery fixture + RDP preview (cancelled)','firewall scoped preview (cancelled)','startup settings view unchanged','390px responsive'],'processes_or_services_stopped':0,'remote_sessions_opened':0,'firewall_changes':0,'browser_errors':errors}))
        finally:
            server.backups.close();server.network.cancel.set();server.shutdown();thread.join(5);server.server_close();engine.close()


if __name__=='__main__':main()
