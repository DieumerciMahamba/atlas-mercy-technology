"""Real loopback file/HTTPS exchange; equipment fixtures; no repair/format/share publication."""
import copy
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
from atlas.quickshare import QuickShare
from playwright.sync_api import sync_playwright,expect


def main():
    with tempfile.TemporaryDirectory(prefix='atlas-workbench-ui-') as tmp:
        root=Path(os.path.realpath(tmp));source=root/'source';source.mkdir();destination=root/'destination';destination.mkdir();inbox=root/'inbox';inbox.mkdir()
        note=source/'Notes école.txt';note.write_text('Une note pour Word\nA\tB\n1\t2',encoding='utf-8')
        source.joinpath('preview.html').write_text('<script>window.unwantedExecution=true</script>',encoding='utf-8')
        disk={'Number':7,'Name':'USB DE TEST UNIQUEMENT','UniqueId':'TEST-NOT-REAL-DISK','Size':16*1024**3,'SerialNumber':'TEST','BusType':'USB','PartitionStyle':'GPT','IsBoot':False,'IsSystem':False,'IsReadOnly':False,'IsOffline':False,'Health':'Healthy','Partitions':[{'Number':1,'Offset':1048576,'Size':8*1024**3,'DriveLetter':'R','Type':'Basic','IsBoot':False,'IsSystem':False,'IsHidden':False,'FileSystem':'NTFS','Label':'TEST','VolumeId':'TEST-VOLUME','SizeMin':1024**3,'SizeMax':15*1024**3}]}
        printer={'Name':'Imprimante de test','Driver':'Pilote fixture','Port':'TEST','Status':'Normal','Shared':False,'ShareName':'','Jobs':[{'Id':17,'Document':'Rapport fixture','Owner':'Test','Status':'Paused','Pages':3,'Size':1234,'Submitted':'123456'}]}
        engine=Inventory(Policy(temp_roots=[],cache_roots=[]));server=AtlasServer(('127.0.0.1',0),engine,config_path=root/'.atlas/preferences.json')
        server.quickshare.network.data={'status':'complete','updated':time.time()+3600,'interfaces':[{'address':'127.0.0.1','name':'Wi-Fi de test uniquement','profile':'Private','verified':True,'recommended':True,'gateway':'','network':'127.0.0.0/8','index':99}],'neighbors':[],'recommended':'127.0.0.1','error':'','warnings':[]}
        server.equipment.data={
            'storage':{'status':'complete','updated':time.time(),'disks':[disk]},
            'hardware':{'status':'complete','updated':time.time(),'devices':[{'Name':'Périphérique test','Class':'USB','InstanceId':'USB\\TEST','HardwareIds':['USB\\VID_TEST'],'Problem':28,'Manufacturer':'Fixture','DriverVersion':None,'DriverProvider':None,'Signed':False}]},
            'printers':{'status':'complete','updated':time.time(),'server':'','printers':[printer],'warnings':[],'spooler':'Running'},
            'network':{'status':'complete','updated':time.time(),'server':'','shares':[{'name':'Documents équipe','kind':'storage','path':'\\\\NAS-TEST\\documents','description':'Fixture uniquement'}],'mapped':[],'profiles':[],'server_service':'Running','warnings':[]},
        }
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        output=Path(__file__).resolve().parent.parent/'test-results';output.mkdir(exist_ok=True)
        errors=[]
        def fake_diagnostic(script,*args,**kwargs):return {'disks':[copy.deepcopy(disk)]} if 'Get-Disk' in script else {'printers':[copy.deepcopy(printer)]}
        try:
            with patch('atlas.quickshare.private_ip',side_effect=lambda value:value),patch('atlas.quickshare.local_addresses',return_value=['127.0.0.1']),patch.object(server.quickshare.network,'start',return_value={'ok':True}),patch.object(QuickShare,'_advertise',return_value=None),patch('atlas.technician.powershell_json',side_effect=fake_diagnostic),patch('atlas.printing.powershell_json',return_value={'printers':[printer]}),patch.object(server.equipment,'refresh',return_value={'ok':True}),sync_playwright() as pw:
                browser=pw.chromium.launch(channel='msedge',headless=True)
                context=browser.new_context(viewport={'width':1440,'height':1080},ignore_https_errors=True)
                page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
                page.set_default_timeout(15000)
                page.goto(server.origin+'/#session='+server.token)
                page.get_by_role('heading',name='Votre machine, sous contrôle.').wait_for()
                page.locator('[data-page="browser"]').first.click();page.locator('#wb-path').fill(str(source));page.locator('[data-action="wb-browse"]').click()
                expect(page.locator('#browser-content')).to_contain_text('Notes école.txt',timeout=15000)
                page.get_by_role('button',name='Notes école.txt').click();expect(page.locator('.wb-text-preview')).to_contain_text('Une note pour Word')
                page.get_by_role('button',name='Copier',exact=True).last.click();page.locator('#transfer-destination').fill(str(destination));page.get_by_role('button',name='Préparer l’aperçu').click()
                page.get_by_role('heading',name='Prêt à confirmer').wait_for();page.locator('.wb-confirm').fill('COPIER');page.get_by_role('button',name='Confirmer le transfert').click()
                page.get_by_role('heading',name='Transfert terminé',exact=True).wait_for();assert (destination/note.name).read_bytes()==note.read_bytes()
                page.screenshot(path=str(output/'transfers-desktop.png'),full_page=True)
                page.locator('[data-page="browser"]').first.click();page.locator('#desktop-file-picker').set_input_files(str(note));expect(page.locator('#toasts')).to_contain_text('déposés et disponibles',timeout=10000);assert (source/'Notes école (copie 2).txt').is_file()
                page.locator('[data-page="network"]').first.click();expect(page.locator('#equipment-content')).to_contain_text('Documents équipe')
                page.locator('[data-page="hardware"]').first.click();expect(page.locator('#equipment-content')).to_contain_text('Pilote non installé.')
                page.locator('[data-page="printers"]').first.click();expect(page.locator('#equipment-content')).to_contain_text('Rapport fixture')
                page.get_by_role('button',name='Pause',exact=True).click();page.locator('#tool-confirm').fill('PAUSE');assert page.locator('#tool-commit').is_enabled();page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click()
                page.locator('[data-page="partitions"]').first.click();expect(page.locator('#equipment-content')).to_contain_text('TEST-NOT-REAL-DISK')
                page.get_by_role('button',name='Formater',exact=True).click();page.get_by_role('button',name='Vérifier et afficher l’aperçu').click();page.locator('#tool-confirm').fill('FORMATER');assert page.locator('#tool-commit').is_enabled();page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click();assert not server.maintenance.snapshot()['jobs']
                page.screenshot(path=str(output/'partitions-desktop.png'),full_page=True)
                page.locator('[data-page="quickshare"]').first.click();page.locator('#quick-folder').fill(str(inbox));page.get_by_role('button',name='Autoriser la réception et créer le QR code').click()
                page.get_by_role('img',name='QR code de la session').wait_for();page.screenshot(path=str(output/'quick-share-desktop-viewport.png'));page.screenshot(path=str(output/'quick-share-desktop.png'),full_page=True)
                phone=context.new_page();phone.on('pageerror',lambda e:errors.append(str(e)));phone.set_viewport_size({'width':390,'height':844})
                phone.goto(server.quickshare.session['url']);phone.locator('#pin').fill(server.quickshare.session['pin']);phone.get_by_role('button',name='Se connecter',exact=True).click();phone.get_by_role('heading',name='Un fichier, plusieurs possibilités.').wait_for()
                phone.locator('#files').set_input_files(str(note));phone.get_by_role('button',name='Envoyer les fichiers').click();expect(phone.locator('#message')).to_contain_text('reçu(s) par le PC',timeout=15000);assert (inbox/note.name).read_bytes()==note.read_bytes()
                phone.locator('#file-search').fill('absent');expect(phone.locator('#selection li')).to_have_count(0);phone.locator('#file-search').fill('école');expect(phone.locator('#selection li')).to_have_count(1);phone.locator('#file-search').fill('')
                phone.locator('#print-received').get_by_role('button',name='Demander l’impression').click();expect(page.locator('#quick-content')).to_contain_text('Demandes d’impression reçues',timeout=10000)
                page.get_by_role('button',name='Préparer l’impression',exact=True).click();page.get_by_role('button',name='Vérifier le document').click();page.locator('#print-word').fill('IMPRIMER');assert page.locator('#print-submit').is_enabled();page.locator('#modal').get_by_role('button',name='Annuler',exact=True).click();assert not server.printing.snapshot()['jobs']
                phone.locator('#clear-files').click();phone.locator('#drop-zone').evaluate("el=>{const data=new DataTransfer();data.items.add(new File(['drag and drop fixture'],'depot-glisse.txt',{type:'text/plain'}));el.dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:data}));}")
                expect(phone.locator('#selection li')).to_contain_text('depot-glisse.txt');phone.get_by_role('button',name='Envoyer les fichiers').click();expect(phone.locator('#message')).to_contain_text('reçu(s) par le PC');assert (inbox/'depot-glisse.txt').is_file()
                phone.locator('#text').fill('Texte mobile pour Excel\nA\tB');phone.get_by_role('button',name='Envoyer au PC').click();expect(page.locator('.wb-message')).to_contain_text('Texte mobile pour Excel',timeout=10000)
                page.locator('#quick-draft').fill('Réponse du PC');page.get_by_role('button',name='Publier ce texte').click();expect(phone.locator('#offered-text')).to_have_value('Réponse du PC',timeout=10000)
                assert not phone.evaluate('document.documentElement.scrollWidth>innerWidth');phone.screenshot(path=str(output/'quick-share-phone.png'),full_page=True)
                page.get_by_role('button',name='Fermer la session').click();assert not server.quickshare.snapshot()['active']
                page.get_by_text('Durée et quota',exact=True).click();page.locator('#quick-permanent').select_option('true');page.locator('#quick-folder').fill(str(inbox));page.get_by_role('button',name='Autoriser la réception et créer le QR code').click();page.get_by_role('heading',name='Accès récurrent ouvert.').wait_for()
                phone.goto(server.quickshare.session['url']);phone.locator('#pin').fill(server.quickshare.session['pin']);phone.locator('#remember-device').check();phone.locator('#device-name').fill('Téléphone test mémorisé');phone.get_by_role('button',name='Se connecter',exact=True).click();page.get_by_role('button',name='Mémoriser et autoriser').click();phone.locator('#exchange').wait_for(state='visible');expect(page.locator('#quick-content')).to_contain_text('Téléphone test mémorisé',timeout=10000)
                assert phone.evaluate("Boolean(JSON.parse(localStorage.getItem('atlas-device-'+location.host)||'null')?.secret)"),'Remembered browser key was not stored'
                old_port=server.quickshare.session['port'];page.get_by_role('button',name='Fermer la session').click();time.sleep(1);page.get_by_role('button',name='Autoriser la réception et créer le QR code').click();page.get_by_role('heading',name='Accès récurrent ouvert.').wait_for();assert server.quickshare.session['port']==old_port and server.quickshare.session['persistent']
                auth_status=[];phone.on('response',lambda response:auth_status.append(response.status) if '/device/auth' in response.url else None)
                phone.reload()
                try:phone.locator('#exchange').wait_for(state='visible',timeout=10000)
                except Exception as exc:raise AssertionError({'device_auth_http_status':auth_status,'phone_body':phone.locator('body').inner_text()[:300],'browser_errors':errors}) from exc
                page.get_by_role('button',name='Révoquer l’accès').click();phone.reload();phone.locator('#pair').wait_for(state='visible')
                phone.close();page.get_by_role('button',name='Fermer la session').click()
                for route in ('browser','transfers','network','printers','hardware','partitions','quickshare'):
                    page.set_viewport_size({'width':390,'height':844});page.locator('#menu-button').click();page.locator('[data-page="'+route+'"]').first.click();page.wait_for_timeout(100)
                    assert not page.evaluate('document.documentElement.scrollWidth>innerWidth'),route
                browser.close()
            assert not errors,errors
            print(json.dumps({'ok':True,'checks':['passive document preview','verified copy via UI','desktop file deposit','SMB inventory view','missing-driver explanation','print-job preview (cancelled)','USB format preview (cancelled)','QR code','phone HTTPS pairing','phone upload','drag and drop + search','mobile printing request + cancelled confirmation','bidirectional text','persistent pairing + reconnect + revoke','390px layouts'],'repairs_or_formats_executed':0,'prints_executed':0,'browser_errors':errors}))
        except Exception:
            try:
                page.screenshot(path=str(output/'workbench-failure.png'),full_page=True)
                print(json.dumps({'browser_errors':errors,'visible_text':page.locator('#main').inner_text()[:3500]},ensure_ascii=True),flush=True)
            except Exception:pass
            raise
        finally:
            server.quickshare.stop()
            for _,(cancel,pause) in server.transfers.events.items():cancel.set();pause.clear()
            for item in server.transfers.workers.values():item.join(10)
            server.shutdown();worker.join(5);server.server_close();engine.close()
            deadline=time.monotonic()+5
            while server.quickshare.session and server.quickshare.session['folder'].exists() and time.monotonic()<deadline:time.sleep(.1)


if __name__=='__main__':main()
