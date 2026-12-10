"""Offline regression for V2 handoff identity and the actual image preflight."""
import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fortis_approvals import r7_unified_server as server
from fortis_approvals.core import Denied, canonical
from fortis_approvals.extensions import release_handoff_owner_mount as mount
from fortis_approvals.extensions.cli import check_config
from fortis_approvals.extensions.runtime import ExtensionConfig, ExtensionRuntime
from fortis_approvals.integrations.github.gateway import transport
from fortis_approvals import powershell_owner_mount as machine_mount
from fortis_approvals.integrations.github import publisher_owner_mount as publisher_mount
from fortis_approvals.integrations.github import publisher_mount_digest


class HandoffCredentialsTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.stack=stack
        self.root=Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.db_path=self.root/'owner.sqlite'
        with closing(sqlite3.connect(self.db_path)) as db:
            db.executescript("""
                CREATE TABLE credentials (id TEXT, data BLOB, active INTEGER);
                INSERT INTO credentials VALUES ('test-key',X'616263',1);
                CREATE TABLE config (setting TEXT,value TEXT);
                INSERT INTO config VALUES ('owner','test-owner');
            """)
        self.db_path.chmod(0o600)
        self.config={'schemaVersion':1,'providers':{}}
        self.runtime=self.runtime_for(self.config)
        self.runtime.credentials={'service':{'role':'alias'}}
        self.secret=SimpleNamespace(generation=7,reveal=lambda:'test-value')
        self.runtime.vault=SimpleNamespace(get=lambda _:self.secret)
        self.grant='g'*32;self.sonar='s'*16;self.github='t'*32
        self.publisher='p'*32
        self.machine=SimpleNamespace(actor='test-actor',target='windows-owner',
            executor_git_sha='a'*40,executor_identity='test-executor',
            transport=SimpleNamespace(key=b'k'*32,bearer='b'*32))
        self.gh=SimpleNamespace(_token=self.github)
        stack.enter_context(patch.object(server,'_private_ascii',
            side_effect=lambda path,**kw:self.grant if path.endswith('/grant') else self.sonar))
        stack.enter_context(patch.object(transport,'_read_token',side_effect=lambda:self.github))

    @staticmethod
    def runtime_for(config):
        return ExtensionRuntime(ExtensionConfig(config),providers=(),actors={'test-actor'},
                                default_actor='test-actor')

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.row_factory=sqlite3.Row
            yield db

    def generation(self, handoff=True):
        return server._runtime_policy_generation(owner=SimpleNamespace(_db=self.db),
            runtime=self.runtime,grant=self.grant,sonar_token=self.sonar,
            publisher_grant=self.publisher,github_transport=self.gh,
            machine_shell=self.machine,grant_path='/run/r7-grant/grant',
            sonar_token_path='/run/r7-sonar-token/token',release_handoff=handoff)

    def test_legacy_policy_generation_is_unchanged(self):
        material={'grant':self.grant,'sonar':self.sonar,'publisherGrant':self.publisher,
            'github':self.github,'machineShell':['test-actor','windows-owner','a'*40,
            'test-executor',(b'k'*32).hex(),'b'*32],
            'ownerKeys':[['test-key','616263',1]],
            'extensionCredentials':[['service','role','alias',7,
                hashlib.sha256(b'test-value').hexdigest()]],
            'configurationDigest':self.runtime.digest}
        self.assertEqual(self.generation(False),hashlib.sha256(canonical(material).encode()).hexdigest())

    def test_ordinary_source_change_retains_handoff_but_not_policy_epoch(self):
        before=self.generation(); policy=self.generation(False)
        self.runtime.digest='f'*64 # stand-in for a new packaged framework digest
        self.assertEqual(self.generation(),before)
        self.assertNotEqual(self.generation(False),policy)

    def test_changed_config_is_denied_even_with_same_credentials(self):
        before=self.generation()
        changed=self.runtime_for({**self.config,'ownerPolicyEditor':'UNIFIED_V2'})
        self.runtime.configuration_identity=changed.configuration_identity
        self.assertNotEqual(self.generation(),before)

    def test_each_credential_change_changes_generation(self):
        before=self.generation()
        for obj,key,value in ((self,'grant','h'*32),(self,'sonar','v'*16),
                              (self,'publisher','q'*32),(self.machine,'executor_git_sha','e'*40),
                              (self.machine.transport,'key',b'z'*32),
                              (self.machine.transport,'bearer','x'*32),
                              (self.secret,'generation',8)):
            with self.subTest(key=key):
                with patch.object(obj,key,value):
                    self.assertNotEqual(self.generation(),before)
        self.github='u'*32
        with self.assertRaises(Denied):
            self.generation() # loaded token no longer current
        self.gh._token=self.github
        self.assertNotEqual(self.generation(),before)

    def test_owner_keys_and_secret_bytes_change_epoch(self):
        before=self.generation()
        self.secret.reveal=lambda:'different-secret'
        self.assertNotEqual(self.generation(),before)
        self.secret.reveal=lambda:'test-value'
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE credentials SET data=X'646566'")
        self.assertNotEqual(self.generation(),before)

    def setup_profile(self):
        root=self.root/'handoff';root.mkdir(mode=0o700)
        profile={'schemaVersion':2,'owner':'test-owner','actor':'test-actor',
                 'authorityDigest':'a'*64,'credentialGeneration':self.generation(),
                 'port':10443,'peerKeyDigest':hashlib.sha256(b'p'*32).hexdigest()}
        files={'profile.json':canonical(profile),'materials.json':canonical(
                   {'schemaVersion':1,'actions':[],'current':{}}),
               'server-ca.pem':'fixture','client-cert.pem':'fixture','client-key.pem':'fixture',
               'bearer':'b'*32,'proof-key':'s'*32}
        for name,value in files.items():
            (root/name).write_text(value);(root/name).chmod(0o600)
        self.profile=profile;self.profile_path=root/'profile.json'
        st=self.stack
        st.enter_context(patch.object(mount,'MOUNT',root))
        st.enter_context(patch.object(mount,'_require_preflight_process'))
        st.enter_context(patch.object(mount,'_check_owner_readonly_mount'))
        self.peer=st.enter_context(patch.object(mount,'_key',return_value=b'p'*32))
        self.socket=st.enter_context(patch.object(mount,'_directory',return_value=(2,3)))
        self.client=st.enter_context(patch.object(mount,'OwnerReleaseClient',
                         return_value=SimpleNamespace(secret='b'*32)))
        st.enter_context(patch.object(machine_mount,'load_machine_shell_mount',return_value=self.machine))
        st.enter_context(patch.object(publisher_mount,'load_owner_publisher_mount',
                         return_value=(SimpleNamespace(enabled=True),self.publisher)))
        self.md=st.enter_context(patch.object(machine_mount,'reviewed_machine_mount_digest',return_value='b'*64))
        self.pd=st.enter_context(patch.object(publisher_mount_digest,'reviewed_mount_digest',return_value='c'*64))
        st.enter_context(patch.object(transport.GitHubHTTPTransport,'from_file',return_value=self.gh))

    def preflight(self, authority='a'*64):
        return mount.preflight_credentials(self.runtime,authority,owner_principal='test-actor',machine_digest='b'*64,
                                           publisher_digest='c'*64,owner_path=self.db_path)

    def test_readonly_preflight_exact_profile_and_restart_across_source(self):
        self.setup_profile()
        original=self.db_path.read_bytes()
        expected=mount.sc.digest({'schemaVersion':1,'files':{p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in self.profile_path.parent.iterdir() if p.name!='materials.json'},'socketRoot':[2,3]})
        self.assertEqual(self.preflight(),expected)
        self.runtime.digest='f'*64
        self.assertEqual(self.preflight(),expected)
        self.assertEqual(self.db_path.read_bytes(),original)

    def test_preflight_rejects_v1_authority_peer_and_material_drift(self):
        self.setup_profile()
        with self.assertRaises(Denied): self.preflight('d'*64)
        with patch.object(self.md,'return_value','d'*64):
            with self.assertRaises(Denied):self.preflight()
        with patch.object(self.pd,'return_value','d'*64):
            with self.assertRaises(Denied):self.preflight()
        with patch.object(self.peer,'return_value',b'wrong'):
            with self.assertRaises(Denied):self.preflight()
        self.profile_path.write_text(canonical({**self.profile,'schemaVersion':1}))
        with self.assertRaises(Denied):self.preflight()

    def test_preflight_rejects_actual_generation_mismatch(self):
        self.setup_profile()
        self.secret.generation+=1
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_CREDENTIAL_EPOCH_CHANGED'):
            self.preflight()

    def test_preflight_checks_generation_again_after_static_read(self):
        self.setup_profile()
        self.md.side_effect=['b'*64,'d'*64]
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_MACHINE_MATERIAL_CHANGED'):
            self.preflight()

    def test_exact_reviewed_actor_not_profile_actor(self):
        self.setup_profile()
        self.profile_path.write_text(canonical({**self.profile,'actor':'other-actor'}))
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_OWNER_PRINCIPAL_CHANGED'):
            self.preflight()

    def test_shared_startup_proof_key_bounds_and_separation(self):
        self.setup_profile()
        key=self.profile_path.parent/'proof-key'
        for raw in (b'x',b'x'*4097,b'p'*32,b'b'*32):
            with self.subTest(length=len(raw)):
                key.write_bytes(raw)
                with self.assertRaises(Denied): self.preflight()
                with self.assertRaises(Denied): mount.ProtectedReleaseMount(self.profile_path.parent)
        key.write_bytes(b's'*32)
        self.preflight()
        mount.ProtectedReleaseMount(self.profile_path.parent)
        self.socket.assert_called_with(mount.SOCKET_MOUNT,writer=True)

    def test_safe_tls_and_socket_failures(self):
        self.setup_profile()
        self.client.side_effect=RuntimeError('secret/path')
        with self.assertRaisesRegex(Denied,'^RELEASE_HANDOFF_TLS_MATERIAL_INVALID$'):
            self.preflight()
        self.client.side_effect=None
        self.socket.side_effect=OSError('secret/path')
        with self.assertRaisesRegex(Denied,'^RELEASE_HANDOFF_SOCKET_ROOT_INVALID$'):
            self.preflight()
        self.socket.side_effect=[(2,3),(2,4)]
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_SOCKET_IDENTITY_CHANGED'):
            self.preflight()

    def test_static_pin_covers_every_immutable_file_inventory_separate(self):
        self.setup_profile()
        before=self.preflight()
        for name in ('server-ca.pem','client-cert.pem','client-key.pem','bearer','proof-key'):
            p=self.profile_path.parent/name;raw=p.read_bytes()
            p.write_bytes(b'y'*32)
            with self.subTest(file=name):
                self.assertNotEqual(before,self.preflight())
            p.write_bytes(raw)
        inventory=self.profile_path.parent/'materials.json'
        # Valid mutable representation change is not an immutable pin change.
        inventory.write_text(' { "schemaVersion": 1, "actions": [], "current": {} } ')
        self.assertEqual(before,self.preflight())
        inventory.write_text(canonical({'schemaVersion':1,'actions':[],'current':{'bad':'bad'}}))
        with self.assertRaises(Denied):self.preflight()

    def test_ordinary_principal_uses_exact_sealed_reader_binding(self):
        from fortis_approvals import r7_registry_reader_mount as reader
        composition={'repository':'AlexPastukhh/fortis-approvals','target':'fortis-approvals',
                     'successorDigest':'a'*64,'ownerPrincipal':'test-actor'}
        loaded=(SimpleNamespace(_successor_config=SimpleNamespace(_raw=canonical(composition))),{},'d'*64)
        nonce='11111111-1111-4111-8111-111111111111'
        with patch.object(reader,'_load_sealed_registry_reader',return_value=loaded) as load:
            with patch.object(server,'_installed_policy_source_digest',return_value='e'*64):
                self.assertEqual(mount.reviewed_ordinary_principal('d'*64,nonce,'a'*64),'test-actor')
                load.assert_called_with(reader.MOUNT,nonce,'e'*64)
                with self.assertRaises(Denied):mount.reviewed_ordinary_principal('c'*64,nonce,'a'*64)
                with self.assertRaises(Denied):mount.reviewed_ordinary_principal('d'*64,nonce,'b'*64)

    def test_real_cli_closed_input_and_bounded_failure(self):
        import io
        import json
        import sys
        from contextlib import redirect_stdout, redirect_stderr
        from fortis_approvals.extensions import cli
        self.runtime.credentials={}
        self.setup_profile()
        real=mount.preflight_credentials
        payload={'config':canonical(self.config),'authorityDigest':'a'*64,
                 'machineDigest':'b'*64,'publisherDigest':'c'*64,
                 'ownerBinding':{'reviewedPrincipal':'test-actor'}}
        def run(value):
            stdout=io.StringIO();stderr=io.StringIO()
            stream=io.TextIOWrapper(io.BytesIO(canonical(value).encode()),encoding='utf-8')
            with patch.object(sys,'argv',['integrations','check-handoff']),patch.object(sys,'stdin',stream),redirect_stdout(stdout),redirect_stderr(stderr):
                try:
                    cli.main()
                    result=0
                except SystemExit as exc:
                    result=exc.code
            return result,stdout.getvalue(),stderr.getvalue()
        with patch.object(mount,'preflight_credentials',side_effect=lambda *a,**kw:real(*a,**kw,owner_path=self.db_path)):
            code,out,err=run(payload)
            self.assertEqual((code,err),(0,''))
            report=json.loads(out)
            self.assertEqual(report['status'],'READY')
            self.assertEqual(report['releaseHandoffStaticDigest'],real(self.runtime,'a'*64,owner_principal='test-actor',machine_digest='b'*64,publisher_digest='c'*64,owner_path=self.db_path))
            self.assertEqual(len(report['releaseHandoffStaticDigest']),64)
            self.assertNotIn('credentialGeneration',out)
            self.client.side_effect=OSError('private-value')
            code,out,err=run(payload)
            self.assertEqual((code,out),(1,''))
            self.assertEqual(json.loads(err),{'error':'RELEASE_HANDOFF_TLS_MATERIAL_INVALID'})
            code,out,err=run({**payload,'unreviewed':True})
            self.assertEqual((code,out),(1,''))
            self.assertEqual(json.loads(err),{'error':'RELEASE_HANDOFF_PREFLIGHT_INPUT_INVALID'})

    def test_stock_config_check_uses_same_runtime_and_explicit_handoff_only(self):
        with patch.object(mount,'preflight_credentials',return_value='e'*64) as pre:
            ordinary=check_config(self.config)
            pre.assert_not_called()
            report=check_config(self.config,handoff_authority='a'*64,handoff_owner_principal='test-actor',
                handoff_machine_digest='b'*64,handoff_publisher_digest='c'*64)
            runtime,authority=pre.call_args.args
            self.assertEqual(authority,'a'*64)
            self.assertEqual(pre.call_args.kwargs,{'owner_principal':'test-actor','machine_digest':'b'*64,'publisher_digest':'c'*64})
            self.assertEqual(runtime.configuration_identity,self.runtime.configuration_identity)
            self.assertEqual(report['configurationDigest'],ordinary['configurationDigest'])
            self.assertEqual(report['releaseHandoffStaticDigest'],'e'*64)


if __name__=='__main__':
    unittest.main()
