"""Source-level guards for opt-in Owner Shell deployment and config consistency.

The release controller is PowerShell 5.1: parse and SelfTest run on Windows CI.
"""
import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[2]
PS=(ROOT/'fortis_approvals/deploy/Manage-Integrations.ps1').read_text()
HELPER=(ROOT/'fortis_approvals/deploy/github_pilot_helpers.py').read_text()
DOCKERFILE=(ROOT/'fortis_approvals/deploy/Dockerfile-Gateway-Modularized-Candidate').read_text()
OWNER_SHELL_ENV=json.dumps(dict(port=10443,
    serverCA='/run/fortis-secrets/owner-shell/server-ca.pem',
    clientCert='/run/fortis-secrets/owner-shell/client.pem',
    clientKey='/run/fortis-secrets/owner-shell/client.key',
    secretFile='/run/fortis-secrets/owner-shell/secret.txt'),separators=(',',':'))

class ReleaseContractSourceTests(unittest.TestCase):
    def test_two_trusted_config_expressions_match_exact_contract(self):
        expr=re.search(r'\$script:OwnerShellJson=\x27([^\x27]+)\x27', PS)
        self.assertIsNotNone(expr)
        self.assertEqual(expr.group(1),OWNER_SHELL_ENV)
        self.assertIn("required['FORTIS_OWNER_SHELL_CONFIG']='"+OWNER_SHELL_ENV+"'",HELPER)
        self.assertEqual(set(json.loads(OWNER_SHELL_ENV)),
                         {'port','serverCA','clientCert','clientKey','secretFile'})

    def test_owner_shell_optin_requires_exact_approved_image(self):
        self.assertIn('[switch]$EnableOwnerShell',PS)
        self.assertIn('RELEASE_OWNER_SHELL_REQUIRES_APPROVED_IMAGE_BUILD',PS)
        self.assertIn("$SourceSha -cnotmatch '^[0-9a-f]{40}$'",PS)
        self.assertIn("$Action -cnotin @('Apply','Check')",PS)
        self.assertIn('ownerShell=$OwnerShellEnabled;runId=$RunId',PS)
        self.assertIn('ownerShell=(Read-OwnerShellFlag $P)',PS)
        self.assertIn("-not $_.StartsWith('FORTIS_OWNER_SHELL_CONFIG=')",PS)
        self.assertIn('$EnvLines+=@(OwnerShell-EnvLines $Runtime.ownerShell)',PS)
        self.assertIn('Check-OwnerShellEnv $EnvLines $Runtime.ownerShell',PS)
        self.assertIn('RELEASE_OWNER_SHELL_RECORD_INVALID',PS)
        self.assertIn('RELEASE_OWNER_SHELL_ENV_MISMATCH',PS)
        self.assertIn('RELEASE_OWNER_SHELL_FLAG_FORWARDING_SELFTEST_FAILED',PS)

    def test_preflight_and_live_probe_are_read_only_capabilities(self):
        self.assertIn('Image-OwnerShell-Preflight',PS)
        self.assertIn("'--network','none','--read-only'",PS)
        self.assertIn("'--user','10001:10001','--cap-drop','ALL'",PS)
        self.assertIn('owner_shell_release import verify_material',PS)
        self.assertIn('Running-OwnerShell-Check $C.Id',PS)
        self.assertIn("data=client.capabilities()",PS)
        self.assertNotIn('client.execute(',PS)
        self.assertIn("Step 'VERIFY_STAGED_OWNER_SHELL_MTLS'",PS)
        self.assertIn('fortis_approvals/owner_shell_release.py',DOCKERFILE)

    def test_exact_staged_capabilities_allow_only_expected_session_mode(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from types import SimpleNamespace
        body=PS.split('function Running-OwnerShell-Check {',1)[1].split('function Running-CLI {',1)[0]
        code=body.split("$Code=@'\n",1)[1].split("\n'@",1)[0]
        for one_shot in (True,False):
            expected={'oneShot':one_shot}
            for actual in (one_shot,not one_shot,1 if one_shot else 0):
                with self.subTest(expected=one_shot,actual=actual):
                    client=SimpleNamespace(capabilities=lambda:dict(schemaVersion=1,oneShot=actual,
                        windows=True,analyzer=False,externalAI=False))
                    with patch('fortis_approvals.owner_shell.OwnerShellClient.from_environment',return_value=client), \
                         patch('sys.stdin',io.StringIO(json.dumps(expected))),redirect_stdout(io.StringIO()) as out, \
                         patch('sys.path',list(__import__('sys').path)):
                        if type(actual) is bool and actual==one_shot:
                            exec(compile(code,'<stock-capability-probe>','exec'),{})
                            self.assertEqual(out.getvalue().strip(),'OWNER_SHELL_STAGED_MTLS_CAPABILITIES_PASS')
                        else:
                            with self.assertRaisesRegex(AssertionError,'OWNER_SHELL_CAPABILITIES_INVALID'):
                                exec(compile(code,'<stock-capability-probe>','exec'),{})

    def test_shared_shell_peer_checks_exact_material_profile_and_effective_holds(self):
        import io
        from contextlib import ExitStack,redirect_stdout
        from unittest.mock import patch
        from types import SimpleNamespace
        from fortis_approvals import r7_registry_reader_mount as mount
        from fortis_approvals import powershell_owner_mount as machine
        from fortis_approvals import powershell_machine as adapter
        from fortis_approvals import r7_unified_server as server
        from fortis_approvals.core import Denied
        from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
        body=PS.split('function Invoke-SuccessorControllerPeer {',1)[1].split('function Assert-ShellAdmissionMount {',1)[0]
        code=body.split("$Code=@'\n",1)[1].split("\n'@",1)[0]
        composition={'ownerPrincipal':'owner-actor','successorDigest':'a'*64}
        profile={'schemaVersion':2,'owner':'portal-owner','actor':'owner-actor',
                 'authorityDigest':'a'*64,'credentialGeneration':'c'*64,
                 'port':10443,'peerKeyDigest':'d'*64}
        payload={'nonce':'fixture','profile':'e'*64,'intentDigest':'','readback':False,
                 'drain':False,'shellAdmission':True,'machineDigest':'b'*64,
                 'shellOwner':'portal-owner','shellActor':'owner-actor'}
        normal={'phase':'NORMAL','stateFreeze':False,'blockedOperations':[]}
        record={'phase':'NORMAL','generation':'a'*64}
        payload['normalDigest']=sc.digest(record)
        def invoke(*, status=normal, p=profile, pin=adapter.ACCEPTED_EXECUTOR_GIT_SHA, digest='b'*64, live=True, phase_record=record):
            reader=SimpleNamespace(_successor_config=SimpleNamespace(_raw=json.dumps(composition),
                _maintenance_gate=lambda *_:SimpleNamespace(effective_status=lambda:status,_last_interlock=phase_record)))
            with ExitStack() as st:
                st.enter_context(patch.object(server,'_installed_policy_source_digest',return_value='source'))
                st.enter_context(patch.object(mount,'_load_sealed_registry_reader',return_value=(reader,None,'e'*64)))
                st.enter_context(patch.object(mount,'_check_live_peer',side_effect=None if live else RuntimeError('peer unknown')))
                st.enter_context(patch.object(mount,'_check_owner_readonly_mount'))
                st.enter_context(patch.object(machine,'_private_file',return_value=json.dumps(p).encode()))
                st.enter_context(patch.object(machine,'reviewed_machine_mount_digest',return_value=digest))
                st.enter_context(patch.object(adapter,'ACCEPTED_EXECUTOR_GIT_SHA',pin))
                st.enter_context(patch('sys.stdin',io.StringIO(json.dumps(payload))))
                st.enter_context(patch('sys.path',list(__import__('sys').path)))
                out=st.enter_context(redirect_stdout(io.StringIO()))
                exec(compile(code,'<stock-shell-peer>','exec'),{})
                return json.loads(out.getvalue())
        self.assertEqual(invoke(),{'shellAllowed':True})
        for status in ({**normal,'phase':'DRAINING'},{**normal,'stateFreeze':True},
                       {**normal,'blockedOperations':[{'service':'powershell','operation':'execute'}]}):
            self.assertEqual(invoke(status=status),{'shellAllowed':False})
        for kwargs in ({'p':{**profile,'owner':'wrong'}},{'p':{**profile,'actor':'wrong'}},
                       {'p':{**profile,'authorityDigest':'f'*64}},{'p':{**profile,'extra':True}},
                       {'pin':'0'*40},{'digest':'f'*64},{'live':False},{'phase_record':{**record,'generation':'f'*64}}):
            with self.subTest(kwargs=kwargs), self.assertRaises((RuntimeError,Denied)):
                invoke(**kwargs)

if __name__=='__main__':unittest.main()
