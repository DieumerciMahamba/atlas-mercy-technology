import time,unittest
import json
from unittest.mock import MagicMock
from unittest.mock import patch
from atlas.share_network import normalize,ShareNetwork


class ShareNetworkTests(unittest.TestCase):
    def row(self,**values):return {'address':'192.168.43.25','prefix':24,'name':'Wi-Fi','status':'Up','index':5,'gateway':'192.168.43.1','virtual':False,'metric':50,'profile':'Public',**values}

    def test_phone_hotspot_beats_virtual_adapters_and_omits_disconnected_addresses(self):
        data=normalize({'items':[self.row(address='172.20.0.1',name='vEthernet',index=9,virtual=True,metric=1,gateway=''),self.row(),self.row(address='10.0.0.4',status='Disconnected'),self.row(address='169.254.1.8'),self.row(address='8.8.8.8')],'neighbors':[{'IPAddress':'192.168.43.1','InterfaceIndex':5,'State':'Reachable'},{'IPAddress':'192.168.43.42','InterfaceIndex':5,'State':'Stale'},{'IPAddress':'192.168.43.255','InterfaceIndex':5},{'IPAddress':'8.8.8.8','InterfaceIndex':5}]})
        self.assertEqual(data['recommended'],'192.168.43.25');self.assertEqual(len(data['interfaces']),2)
        self.assertEqual(data['interfaces'][0]['broadcast'],'192.168.43.255');self.assertTrue(data['neighbors'][0]['gateway']);self.assertEqual(len(data['neighbors']),2)

    def test_offline_local_network_is_usable_without_internet_gateway(self):
        result=normalize({'items':[self.row(gateway='')]});self.assertEqual(result['recommended'],'192.168.43.25')
        self.assertFalse(result['interfaces'][0]['gateway']);self.assertTrue(normalize({'items':[]})['warnings'])

    def test_snapshot_never_starts_network_enumeration_until_requested_and_is_cached(self):
        network=ShareNetwork()
        with patch('atlas.share_network.read_adapters',return_value={'items':[self.row()]}) as read,patch('atlas.share_network.powershell_json',return_value={'items':[]}):
            self.assertEqual(network.snapshot()['status'],'idle');read.assert_not_called()
            network.start();network.worker.join(3);self.assertEqual(network.snapshot()['recommended'],'192.168.43.25')
            for _ in range(10):network.snapshot()
            self.assertEqual(read.call_count,1)
        network.close()

    def test_failed_refresh_does_not_invent_new_addresses(self):
        network=ShareNetwork();network.data.update(normalize({'items':[self.row()]}))
        with patch('atlas.share_network.read_adapters',side_effect=OSError('fixture')),patch('atlas.share_network.powershell_json',side_effect=OSError('fixture')):
            network.start();network.worker.join(3)
        self.assertEqual(network.snapshot()['status'],'error');self.assertEqual(network.snapshot()['interfaces'][0]['address'],'192.168.43.25');network.close()

    def test_discovery_binds_selected_interface_and_rejects_off_subnet_offer(self):
        from atlas.quickshare import QuickShare,DISCOVERY_PORT
        manager=QuickShare.__new__(QuickShare);manager.session=None
        interface={'address':'192.168.43.25','broadcast':'192.168.43.255','gateway':'192.168.43.1','network':'192.168.43.0/24','name':'Hotspot fixture'}
        answer={'atlas':'offer-v1','nonce':'a'*32,'port':38443,'expires':time.time()+100,'fingerprint':'b'*64,'name':'PC fixture'}
        sock=MagicMock();sock.recvfrom.side_effect=[(json.dumps(answer).encode(),('10.1.1.2',37947)),(json.dumps(answer).encode(),('192.168.43.42',37947))]
        with patch('atlas.quickshare.socket.socket') as constructor,patch('atlas.quickshare.secrets.token_hex',return_value='a'*32),patch('atlas.quickshare.time.monotonic',side_effect=[0,0,0,4]):
            constructor.return_value.__enter__.return_value=sock
            found,error=manager._discover_interface(interface)
        sock.bind.assert_called_once_with(('192.168.43.25',0));self.assertFalse(error);self.assertEqual(len(found),1);self.assertEqual(found[0]['address'],'192.168.43.42')
        self.assertEqual({call.args[1] for call in sock.sendto.call_args_list},{('192.168.43.255',DISCOVERY_PORT),('192.168.43.1',DISCOVERY_PORT)})
