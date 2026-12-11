import os
import unittest
from unittest.mock import patch

from atlas.network_access import prepare_access,validate_allow,access_script,STATUS_SCRIPT


class NetworkAccessTests(unittest.TestCase):
    def data(self):return {'kind':'rdp','profile':'Private','remote':'192.168.10.0/24','local':'192.168.10.2','authorized':True}

    def test_only_private_connected_explicit_scopes(self):
        interfaces=[{'address':'192.168.10.2','network':'192.168.10.0/24'}]
        with patch('atlas.network_access.local_interfaces',return_value=interfaces):
            spec,_=prepare_access('access_allow',self.data());self.assertEqual(spec['port'],3389)
            for change in ({'authorized':False},{'profile':'Public'},{'remote':'0.0.0.0/0'},{'remote':'192.168.11.0/24'},{'local':'192.168.10.3'},{'kind':'arbitrary'}):
                with self.subTest(change=change),self.assertRaises(ValueError):prepare_access('access_allow',{**self.data(),**change})

    def test_fixed_services_no_firewall_disable_or_policy_override(self):
        for kind,port in [('rdp',3389),('smb',445),('quickshare',18443)]:
            spec={'action':'access_allow',**validate_allow({**self.data(),'kind':kind,'port':port})};command=access_script('access_allow',spec)
            self.assertIn('New-NetFirewallRule',command);self.assertIn("EdgeTraversalPolicy='Block'",command);self.assertIn('RemoteAddress=$a.remote',command);self.assertNotIn('Set-NetFirewallProfile',command);self.assertNotIn('OverrideBlockRules',command)
            with self.assertRaises(ValueError):access_script('access_allow',{**spec,'rule':'foreign-rule'})
        with self.assertRaises(ValueError):prepare_access('access_remove',{'rule':'RemoteDesktop-UserMode-In-TCP'})
        remove=access_script('access_remove',{'action':'access_remove','rule':'Atlas-Mercy-'+'a'*24});self.assertIn('$r.Group -cne',remove)

    def test_public_hotspot_permits_only_scoped_atlas_ports(self):
        for kind,port in [('quickshare',38443),('quickdiscover',37947)]:
            spec=validate_allow({**self.data(),'kind':kind,'profile':'Public','port':port})
            command=access_script('access_allow',{'action':'access_allow',**spec})
            self.assertTrue(spec['program']);self.assertIn('$params.Program=$a.program',command);self.assertIn('RemoteAddress=$a.remote',command)
        self.assertIn("{'UDP'}",command)
        for kind in ('rdp','smb'):
            with self.assertRaises(ValueError):validate_allow({**self.data(),'kind':kind,'profile':'Public'})

    def test_rdp_requires_nla_and_respects_managed_policy(self):
        command=access_script('access_rdp_on',{'action':'access_rdp_on'})
        self.assertIn('Name UserAuthentication -Value 1',command);self.assertIn('politi',command);self.assertNotIn('net user',command.lower())
        with self.assertRaises(ValueError):access_script('access_user_add',{'action':'access_user_add','account':'Everyone','sid':'S-1-1-0'})

    @unittest.skipUnless(os.name=='nt','PowerShell AST parser only')
    def test_scripts_parse_without_changing_windows(self):
        import json,tempfile
        from pathlib import Path
        from atlas.diagnostics import powershell_json
        from atlas.equipment import ps_data
        scripts={'inventory':STATUS_SCRIPT}
        from atlas.share_network import NETWORK_SCRIPT
        scripts['share_network_inventory']=NETWORK_SCRIPT
        for kind in ('rdp','smb','quickshare','quickdiscover'):
            spec={'action':'access_allow',**validate_allow({**self.data(),'kind':kind,'port':18443})};scripts[kind]=access_script('access_allow',spec)
        for action in ('access_rdp_on','access_rdp_off','access_remove','access_user_add','access_user_remove'):
            scripts[action]=access_script(action,{'action':action,'account':'PC\\fixture','sid':'S-1-5-21-1-2-3-1001','rule':'Atlas-Mercy-'+'a'*24})
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'scripts.json';file.write_text(json.dumps(scripts),encoding='utf-8')
            result=powershell_json(ps_data({'path':str(file)})+"$out=@();(Get-Content -LiteralPath $a.path -Raw|ConvertFrom-Json).PSObject.Properties|ForEach-Object {$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseInput([string]$_.Value,[ref]$tokens,[ref]$errors);$out+=@{action=$_.Name;errors=@($errors|ForEach-Object {$_.Message})}};@{results=$out}|ConvertTo-Json -Depth 5 -Compress",30)
        self.assertTrue(all(not r['errors'] for r in result['results']),result)
