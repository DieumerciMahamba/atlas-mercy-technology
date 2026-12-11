"""Isolated mobile/desktop HTTPS sharing journey, without firewall changes."""
import json,os,sys,tempfile,threading,time
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from app import AtlasServer
from atlas.engine import Inventory,Policy
from atlas.quickshare import QuickShare
from playwright.sync_api import sync_playwright,expect


def main():
    with tempfile.TemporaryDirectory(prefix='atlas-sharing-ui-') as tmp:
        root=Path(os.path.realpath(tmp));inbox=root/'inbox';inbox.mkdir();note=root/'photo-notes.txt';note.write_text('Partage fixture téléphone et PC',encoding='utf-8')
        engine=Inventory(Policy(temp_roots=[],cache_roots=[]));server=AtlasServer(('127.0.0.1',0),engine,config_path=root/'.atlas/preferences.json')
        interface={'address':'127.0.0.1','name':'Point d’accès fixture','profile':'Public','verified':True,'recommended':True,'gateway':'127.0.0.2','network':'127.0.0.0/8','index':99}
        server.quickshare.network.data={'status':'complete','updated':time.time()+3600,'interfaces':[interface],'neighbors':[],'recommended':'127.0.0.1','error':'','warnings':[]}
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start();errors=[];output=Path('test-results');output.mkdir(exist_ok=True)
        try:
            with patch('atlas.quickshare.private_ip',side_effect=lambda v:v),patch('atlas.quickshare.local_addresses',return_value=['127.0.0.1']),patch.object(server.quickshare.network,'start',return_value={'ok':True}),patch.object(QuickShare,'_advertise',return_value=None),sync_playwright() as pw:
                browser=pw.chromium.launch(channel='msedge',headless=True);context=browser.new_context(viewport={'width':1440,'height':1080},ignore_https_errors=True);page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)));page.set_default_timeout(15000)
                try:
                    page.goto(server.origin+'/#session='+server.token);page.get_by_role('heading',name='Votre machine, sous contrôle.').wait_for();page.locator('[data-page="quickshare"]').first.click()
                    page.get_by_role('button',name='Point d’accès du téléphone',exact=True).click();expect(page.locator('#quick-address')).to_contain_text('Point d’accès fixture');page.locator('#quick-folder').fill(str(inbox));page.screenshot(path=str(output/'share-41-setup.png'))
                    page.get_by_role('button',name='Autoriser la réception et créer le QR code').click();page.get_by_role('img',name='QR code de la session').wait_for();expect(page.locator('.share-steps')).to_contain_text('En attente du navigateur');page.get_by_role('button',name='Tester la réception',exact=True).click();expect(page.locator('#quick-content')).to_contain_text('Service HTTPS vérifié',timeout=15000)
                    page.get_by_role('button',name='Préparer une autorisation réseau',exact=True).click();expect(page.locator('#share-access-profile')).to_have_value('Public');page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click()
                    phone=context.new_page();phone.set_viewport_size({'width':390,'height':844});phone.on('pageerror',lambda e:errors.append(str(e)));phone.goto(server.quickshare.session['url']);expect(page.locator('.share-steps')).to_contain_text('Page ouverte sur un appareil');phone.locator('#pin').fill(server.quickshare.session['pin']);phone.get_by_role('button',name='Se connecter',exact=True).click();phone.locator('#exchange').wait_for(state='visible');expect(page.locator('.share-steps')).to_contain_text('appareil(s) autorisé(s)')
                    phone.locator('#files').set_input_files(str(note));phone.get_by_role('button',name='Envoyer les fichiers',exact=True).click();expect(phone.locator('#message')).to_contain_text('reçu(s) par le PC',timeout=15000);assert (inbox/note.name).read_bytes()==note.read_bytes()
                    phone.locator('#text').fill('Texte pour Word et Excel');phone.get_by_role('button',name='Envoyer au PC',exact=True).click();expect(page.locator('.wb-message')).to_contain_text('Texte pour Word et Excel',timeout=10000)
                    page.locator('#quick-draft').fill('Texte du PC');page.get_by_role('button',name='Publier ce texte',exact=True).click();expect(phone.locator('#offered-text')).to_have_value('Texte du PC',timeout=10000)
                    page.evaluate('window.scrollTo(0,0)');page.screenshot(path=str(output/'share-41-connected.png'));phone.screenshot(path=str(output/'share-41-phone.png'),full_page=True);assert not phone.evaluate('document.documentElement.scrollWidth>innerWidth');phone.close()
                    server.quickshare.network.data.update(interfaces=[],updated=time.time()+3600);expect(page.locator('#quick-content')).to_contain_text('Ce QR code est retiré',timeout=10000);expect(page.get_by_role('img',name='QR code de la session')).to_have_count(0)
                    page.get_by_role('button',name='Fermer la session',exact=True).click();server.quickshare.network.data['interfaces']=[interface];server.quickshare.peers=[{'name':'PC du secrétariat fixture','address':'192.168.43.42','port':38443,'interface':'Wi-Fi fixture','fingerprint':'c'*64,'url':'https://192.168.43.42:38443/#fp='+'c'*64}];page.get_by_role('button',name='Deux ordinateurs Atlas',exact=True).click();page.get_by_role('button',name='PC du secrétariat fixture',exact=False).click();expect(page.locator('#quick-content')).to_contain_text('Choisir un destinataire Atlas.');page.set_viewport_size({'width':390,'height':844});page.wait_for_timeout(300);assert not page.evaluate('document.documentElement.scrollWidth>innerWidth');page.screenshot(path=str(output/'share-41-mobile-layout.png'),full_page=True)
                    assert not server.maintenance.snapshot()['jobs'];assert not errors,errors
                    print(json.dumps({'ok':True,'checks':['hotspot setup','named adapter','QR','local HTTPS diagnostic','public-profile firewall preview cancelled','browser arrival distinguished from authorization','mobile upload','bidirectional text','stale link withdrawn','390px responsive'],'firewall_changes':0,'browser_errors':errors}),flush=True)
                except Exception:
                    print(json.dumps({'browser_errors':errors,'visible_quick_view':page.locator('#quick-content').inner_text()[:3000] if page.locator('#quick-content').count() else page.locator('#main').inner_text()[:1000]},ensure_ascii=True),flush=True)
                    page.screenshot(path=str(output/'share-41-failure.png'),full_page=True);raise
                finally:browser.close()
        finally:
            server.quickshare.stop();server.shutdown();worker.join(5);server.server_close();engine.close();time.sleep(.6)


if __name__=='__main__':main()
