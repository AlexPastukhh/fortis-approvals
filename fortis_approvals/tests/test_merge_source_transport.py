"""Existing Core composite across private source wire and Registry SQLite.

Only the GitHub/owner/independent authorization fixtures are synthetic;
socketpair framing is real, no host peer or live authority claim.
"""
import copy
import unittest
from unittest.mock import patch

from fortis_approvals.core import Denied
from fortis_approvals.extensions.merge_register import MergeRegisterAdapter,TransportMergeRegisterBinding
from fortis_approvals.extensions.composite_executor import Admission
from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
from fortis_approvals.extensions.semantic_gateway import GatewayRegistrySemanticTransport
from fortis_approvals.integrations.registry.candidate_gateway import GatewayRegistryUnixCandidateRead
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc, semantic_wire as wire
from fortis_approvals.registry.semantic_unix_service import SemanticFrameService
from fortis_approvals.tests import test_merge_register as fixture
from fortis_approvals.tests import test_maintenance_gate as maintenance
from fortis_approvals.tests import test_semantic_wire as wire_fixture
from fortis_approvals.tests.test_registry_source_lineage import LineageFixture


class SourceTransportTests(LineageFixture,unittest.TestCase):
    request=fixture.MergeRegisterTests.request
    submit=fixture.MergeRegisterTests.submit
    approve=fixture.MergeRegisterTests.approve
    steps=fixture.MergeRegisterTests.steps
    exchange=wire_fixture.WireTests.exchange

    # Explicit fixture setup rather than inheriting the old test suite.
    def setUp(self):
        # The original fixture uses super(); initialize via a separate
        # fixture instance and reuse its isolated resources.
        f=fixture.MergeRegisterTests('test_one_owner_ask_exact_merge_receipt_and_source_cursor')
        corrective=self._testMethodName=='test_three_target_corrective_manual_admission_not_ordinary_resources'
        f.setUp(paired=corrective or self._testMethodName in (
            'test_protected_gateway_mount_binds_registered_parent_without_grants','test_registered_resource_candidate'),
            corrective=corrective)
        self.addCleanup(f.doCleanups)
        self._fixture_owner=f
        self.__dict__.update({k:v for k,v in vars(f).items() if not k.startswith('_')})
        self.source_allowed=True
        self.frames=SemanticFrameService(self.service,frame_key=b'f'*32,generation='a'*64,
                authorize=lambda a,act,b:a in ('agent-1','internal'),
                provenance=lambda a:'OWNER_TRANSCRIBED',internal_actor='internal',
                source_authorize=lambda a,act,b:self.source_allowed and
                    (a=='internal' if act=='SOURCE_PREFLIGHT' else a=='agent-1'))
        self.peer=object.__new__(GatewayRegistryUnixCandidateRead)
        self.peer._instance=self.instance;self.peer._scope=self.witness['scopeDigest']
        self.peer._peer_key=b'p'*32
        self.make_core()

    def make_core(self):
        self.transport=GatewayRegistrySemanticTransport(self.peer,frame_key=b'f'*32,
                   generation='a'*64,internal_actor='internal')
        self.transport._exchange=self.exchange
        self.ctrl=maintenance.Controller(self.instance,self.witness['scopeDigest'])
        self.gate=MaintenanceGate(instance_id=self.instance,scope_digest=self.witness['scopeDigest'],
                generation=maintenance.OLD,read_interlock=self.ctrl.read,
                read_holds=self.transport.maintenance_snapshot)
        self.binding=TransportMergeRegisterBinding(provider=self.provider,registry=self.transport,
                admission=lambda a,t,s:Admission('ASK',self.allowed and a=='agent-1' and t=='scope',
                    'ASK' if s['ordinal']==0 else 'ALLOW','a'*64),
                effect_guard=lambda ctx:self.allowed,gate=self.gate,policy_authority_digest='b'*64)
        self.adapter=MergeRegisterAdapter(binding=self.binding)
        self.core=fixture.TestCore(self.core_path,adapters={'release':self.adapter},
              policies=self.policy,authenticator=self.auth,owner_verifier=self.owner,clock=lambda:100)
        self.adapter.core=self.core;self.binding.adapter=self.adapter

    def test_owner_ask_both_steps_and_original_receipt_over_wire(self):
        parent=self.submit()
        self.assertEqual(parent['state'],'PENDING')
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.approve(parent)['state'],'EXECUTED')
        self.assertEqual([s['state'] for s in self.steps(parent)],['CONFIRMED','CONFIRMED'])
        self.assertEqual(self.domain.snapshot()['sourceCursor'],self.proposed['observation']['mergeSha'])
        self.make_core()
        self.assertEqual(self.core.execute(parent['requestId'])['state'],'EXECUTED')
        self.assertEqual(self.provider.calls,1)

    def test_completed_registration_reads_original_over_wire(self):
        self.owner.owner='test-owner'
        parent=self.submit()
        args=('test-owner','agent-1',parent['requestId'],self.proposed['proposal']['repository'],'scope')
        with self.assertRaises(Denied):self.binding.completed_registration(*args)
        self.assertEqual(self.approve(parent)['state'],'EXECUTED')
        calls=[]
        def passive(frame,**kw):
            calls.append(frame['request']['action'])
            return self.exchange(frame,**kw)
        self.transport._exchange=passive
        receipt=self.binding.completed_registration(*args)
        self.assertEqual(receipt['sourceCursor'],self.domain.snapshot()['sourceCursor'])
        self.assertEqual(calls,['SOURCE_LOOKUP'])
        self.assertEqual(self.provider.calls,1)
        self.source_allowed=False
        with self.assertRaises(Denied):self.binding.completed_registration(*args)
        self.assertEqual(self.provider.calls,1)

    def test_registered_resource_candidate(self):
        self._protected_gateway_mount(resources=True)

    def test_protected_gateway_mount_binds_registered_parent_without_grants(self):
        self._protected_gateway_mount()

    def test_three_target_corrective_manual_admission_not_ordinary_resources(self):
        self._protected_gateway_mount(resources=True,corrective=True)

    def _protected_gateway_mount(self,resources=False,corrective=False):
        import hashlib
        from types import SimpleNamespace
        from fortis_approvals.extensions import composite_journal as journal
        from fortis_approvals.extensions.composite_executor import CompositeCoreMixin
        from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
        from fortis_approvals.extensions.semantic_enrollment import OwnerPrincipalAuth
        from fortis_approvals.extensions.semantic_access import SemanticAccess
        from fortis_approvals.extensions.owner_release_handoff import compose_release_owner
        from fortis_approvals.extensions.maintenance_ingress import RouteAdmission
        from fortis_approvals.extensions import release_handoff_owner_mount as mount
        from fortis_approvals.extensions import release_authority_peer as peer
        from fortis_approvals.owner_portal import OwnerPortal

        class LocalCore(CompositeCoreMixin,UnifiedPolicyCore):
            pass

        actor='owner-actor';target='fortis-approvals';repository=self.proposed['proposal']['repository']
        self.owner.owner='test-owner';self.owner.origin='http://localhost:18990'
        auth=OwnerPrincipalAuth(self.auth,owners={self.owner.owner:actor},active_owner=lambda _:True)
        coordinates={(actor,'release','merge_and_register',target):'ASK',
                     (actor,'release','check_ordinary',target):'DENY',
                     (actor,'release','read_handoff',target):'DENY'}
        if resources:
            coordinates.update({(actor,'release','prepare_ordinary',target):'ALLOW',
                (actor,'release','prepare_ordinary_resources',target):'ALLOW',
                (actor,'registry','get_component',target):'ALLOW',
                (actor,'registry','plan_batch',target):'ALLOW'})
        core=LocalCore(self.root/'protected-startup-core.sqlite',adapters={'release':self.adapter,**({'registry':object()} if resources else {})},
              policies=coordinates,authenticator=auth,owner_verifier=self.owner,clock=lambda:100)
        core.install_policy_authority({key:({'DENY','ALLOW'} if key[2] in ('read_handoff','prepare_ordinary','prepare_ordinary_resources','get_component','plan_batch') else {'DENY','ASK'})
                                       for key in coordinates})
        with core._db() as db:
            db.execute('BEGIN IMMEDIATE');journal.install_schema(db)
        self.core=core;self.adapter.core=core
        self.binding.policy_authority_digest=core.authority.sha
        self.binding.admission=lambda a,t,s:Admission('ASK',a==actor and t==target,
                    'ASK' if s['ordinal']==0 else 'ALLOW','a'*64)
        self.frames.authorize=lambda a,act,b:a in (actor,'internal')
        from fortis_approvals.registry.protected_source_write import ProtectedSourceWrite
        writer=object.__new__(ProtectedSourceWrite)
        writer._config={'ownerActor':actor,'ownerName':self.owner.owner,'target':target,
                        'policyAuthorityDigest':core.authority.sha}
        writer._repository=repository;writer._profile_digest=sc.digest(self.successor)
        writer._internal='internal';writer._phase=lambda:self.ctrl.record
        self.frames.source_authorize=lambda a,act,b:self.source_allowed and writer.authorize(a,act,b)
        parent=core.submit(actor,{**self.request(),'target':target})
        self.assertEqual(self.approve(parent)['state'],'EXECUTED')
        base=OwnerPortal(core,self.owner)
        successor=SimpleNamespace(target=target,repository=repository,owner_principal=actor,
            successor_digest=core.authority.sha,gate=self.gate,transport=self.transport,
            semantic=SimpleNamespace(allows=lambda a,s,o,t,subject:
                a==actor and s=='release' and o in ('prepare_ordinary','prepare_ordinary_resources') and t==target and subject=={'repository':repository}))
        root=self.root/'owner-release-mount'
        self.assertIsNone(mount.load_release_handoff_mount(root))
        root.mkdir(mode=0o700)
        profile={'schemaVersion':2,'owner':self.owner.owner,'actor':actor,'authorityDigest':core.authority.sha,
                 'credentialGeneration':'c'*64,'port':10443,'peerKeyDigest':hashlib.sha256(b'p'*32).hexdigest()}
        material={'schemaVersion':1,'actions':[],'current':{}}
        files={'profile.json':sc.canonical(profile),'materials.json':sc.canonical(material),
               'server-ca.pem':'fixture','client-cert.pem':'fixture','client-key.pem':'fixture',
               'bearer':'b'*32,'proof-key':'s'*32}
        for name,value in files.items():
            (root/name).write_text(value);(root/name).chmod(0o600)
        # Actual loader, file checks, Core and source wire. The mounted
        # platform identity and TLS certificate loading are explicit seams.
        with (patch.object(mount,'_check_owner_readonly_mount'),
              patch.object(mount,'_directory'),patch.object(mount,'_key',return_value=b'p'*32),
              patch.object(peer,'_key',return_value=b'p'*32),
              patch('fortis_approvals.owner_shell.ssl.create_default_context')):
            loaded=mount.load_release_handoff_mount(root)
            binding,authority=loaded.bind(core,base,successor,lambda:'c'*64)
            access=SemanticAccess(core,None,self.gate,grant=lambda *_:False,
                                  owner_actor=auth.owner_actor,ready=lambda *_:False)
            compose_release_owner(base,base,access,self.gate,lambda env:RouteAdmission(False),binding)
            self.assertTrue(authority.credentials())
            import uuid
            query={'schemaVersion':2,'nonce':str(uuid.uuid4()),'operation':'ordinary_candidate',
                   'controllerSha256':getattr(self,'fixture_controller_sha','7'*64)}
            if resources and not corrective:
                old={k:v for k,v in query.items() if k!='controllerSha256'}
                with self.assertRaises(Denied):authority.check({**old,'schemaVersion':1})
                with self.assertRaises(Denied):authority.check({**query,'controllerSha256':'0'*64})
                resolver=self.service.ordinary_resolver
                self.service.ordinary_resolver=lambda _:None
                try:
                    with self.assertRaises(Denied):authority.check(query)
                finally:self.service.ordinary_resolver=resolver
                candidate=authority.check(query)
                original_build=candidate['buildBinding']
                self.assertEqual(original_build['inputs']['controllerSha256'],query['controllerSha256'])
                self.assertEqual(original_build['releaseId'],parent['requestId'])
                self.assertEqual(candidate['releaseId'],parent['requestId'])
                self.assertEqual(candidate['sourceSha'],self.domain.snapshot()['sourceCursor'])
                self.assertEqual(candidate['sourceCursor'],candidate['sourceSha'])
                # Advance only the Registry cursor through an accounted
                # no-deployment event; keep original paired Desired.
                later=self.merge(number=289,targets=[])
                self.domain.register_source(later)
                candidate=authority.check(query)
                self.assertEqual(candidate['releaseId'],parent['requestId'])
                self.assertNotEqual(candidate['sourceSha'],candidate['sourceCursor'])
                self.assertEqual(candidate['sourceCursor'],later['observation']['mergeSha'])
                self.assertEqual(candidate['sourceRevision'],self.domain.snapshot()['sourceRevision'])
                self.assertEqual(candidate['buildBinding'],original_build)
                request={**query,'operation':'ordinary_resource','candidate':candidate,
                         'targetNonce':str(uuid.uuid4()),'effect':'gateway-image'}
                self.assertEqual(len(authority.check(request)),64)
                with self.assertRaises(Denied):authority.check({**request,'effect':'arbitrary'})
                with self.assertRaises(Denied):authority.check({**request,'candidate':{**candidate,'sourceSha':'f'*40}})
                with self.assertRaises(Denied):authority.check({**request,'controllerSha256':'0'*64})
                tampered=copy.deepcopy(candidate)
                tampered['buildBinding']['inputs']['archiveDigest']='0'*64
                with self.assertRaises(Denied):authority.check({**request,'candidate':tampered})
                real_read=self.transport.read
                def altered(actor,operation,params):
                    result=real_read(actor,operation,params)
                    if operation=='plan_batch':
                        data=result['data']
                        data['buildGroups'][0]['identity']['recipeDigest']='0'*64
                        data['planFingerprint']=sc.digest({k:v for k,v in data.items() if k!='planFingerprint'})
                    return result
                with patch.object(self.transport,'read',side_effect=altered):
                    with self.assertRaises(Denied):authority.check(query)
                # A public PLAN_READY can legitimately carry static build
                # groups without the additional registered pair witness.
                # It is never enough for a fresh private automatic effect.
                def public_only(actor,operation,params):
                    result=real_read(actor,operation,params)
                    if operation=='plan_batch':
                        data=result['data']
                        self.assertEqual(data['status'],'PLAN_READY')
                        data.pop('ordinaryBuildBinding')
                        data['planFingerprint']=sc.digest({k:v for k,v in data.items() if k!='planFingerprint'})
                    return result
                with patch.object(self.transport,'read',side_effect=public_only):
                    with self.assertRaises(Denied):authority.check(query)
            else:
                with self.assertRaises(Denied):authority.check(query)
            self.assertTrue(binding.status_allowed(self.owner.owner,actor,'releaseId',parent['requestId']))
            for state,reason in (('NOT_STARTED','CHECK_MATERIAL_NOT_PRODUCED'),
                                 ('PREPARING','PREPARATION_WAIT_MAINTENANCE'),
                                 ('PREPARING','PREPARATION_ORIGINAL_READBACK_REQUIRED')):
                with patch.object(loaded.client,'preparation_status',return_value={
                    'releaseId':parent['requestId'],'state':state,'reason':reason}):
                    self.assertEqual(binding.readiness(self.owner.owner,actor,parent['requestId']),
                        {'releaseId':parent['requestId'],'state':'STOP','reason':reason,'job':None})
            source_wait={'requiredSha':self.domain.snapshot()['sourceCursor'],'observedSha':'e'*40,'condition':'STALE'}
            with patch.object(loaded.client,'preparation_status',return_value={
                'releaseId':parent['requestId'],'state':'NOT_STARTED','reason':'PREPARATION_WAIT_EXACT_SOURCE','sourceWait':source_wait}):
                self.assertEqual(binding.readiness(self.owner.owner,actor,parent['requestId'])['sourceWait'],source_wait)
            with patch.object(loaded.client,'preparation_status',return_value={
                'releaseId':parent['requestId'],'state':'NOT_STARTED','reason':'PREPARATION_WAIT_EXACT_SOURCE',
                'sourceWait':{**source_wait,'requiredSha':'f'*40}}):
                self.assertEqual(binding.readiness(self.owner.owner,actor,parent['requestId'])['reason'],'PREPARATION_STATUS_UNKNOWN')
            with patch.object(loaded.client,'preparation_status',side_effect=OSError):
                self.assertEqual(binding.readiness(self.owner.owner,actor,parent['requestId'])['reason'],
                                 'PREPARATION_STATUS_UNKNOWN')
            for operation in ('check_ordinary','read_handoff'):
                self.assertEqual(core._policy(actor,{'service':'release','operation':operation,
                    'target':target,'params':{}}),'DENY')
            with self.assertRaises(Denied):
                binding.status_allowed(self.owner.owner,actor,'releaseId',self.request()['requestId'])
            with self.assertRaises(Denied):
                loaded.bind(core,base,SimpleNamespace(**{**vars(successor),'successor_digest':'f'*64}),lambda:'c'*64)
            (_,wrong_epoch)=loaded.bind(core,base,successor,lambda:'d'*64)
            self.assertFalse(wrong_epoch.credentials())
            (root/'profile.json').write_text(sc.canonical({**profile,'port':10444}))
            with self.assertRaises(Denied):authority.credentials()
            (root/'profile.json').write_text(sc.canonical(profile))
            self.assertTrue(authority.credentials())

            from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
            from fortis_approvals.extensions.transition_authority import stored_authority_witness
            from fortis_approvals.extensions.composite_preservation import inspect_companion
            import uuid
            view=self.domain.snapshot();normal=self.ctrl.record
            receipt=self.binding.completed_registration(self.owner.owner,actor,parent['requestId'],repository,target)
            preparation=dict(releaseId=parent['requestId'],sourceSha=receipt['sourceCursor'],
                             normalDigest=sc.digest(normal))
            # The actual composition calls original registration and current
            # Registry wire. Policy checks live in the separate private peer.
            self.assertEqual(authority.prepare_admission(self.owner.owner,actor,preparation),sc.digest(receipt))
            if corrective:
                # The exact third windows-update is not silently stripped.
                # This is the existing manual/prebuilt admission of the pair,
                # not an automatic resource candidate or a deployment GO.
                from fortis_approvals.registry.owner_functional_v1_bootstrap import verify_ordinary_registration
                ctx,pin=self.binding.completed_parent(self.owner.owner,actor,parent['requestId'],repository,target)
                registration={'releaseId':parent['requestId'],'operationId':ctx.step_id,
                    'proposal':ctx.params['proposal'],'receiptDigest':pin}
                self.assertEqual(len(registration['proposal']['targets']),3)
                third=next(t for t in registration['proposal']['targets']
                           if t['subject']['targetId']=='gateway-owner-controller')
                self.assertEqual(third['actions'],['windows-update'])
                self.assertEqual(third['subject']['environment'],'windows-owner')
                verify_ordinary_registration(view,registration,receipt['sourceCursor'])
                from fortis_approvals.registry.release_domain import key as subject_key
                self.assertEqual(view['states'][subject_key(third['subject'])]['desired']['source']['sourceSha'],
                                 receipt['sourceCursor'])
                self.assertIsNone(view['states'][subject_key(third['subject'])]['installed'])
                with self.assertRaises(Denied):authority.check(query)
                truncated=copy.deepcopy(registration)
                truncated['proposal']['targets'].remove(third)
                with self.assertRaises(Denied):verify_ordinary_registration(view,truncated,receipt['sourceCursor'])
                self.assertEqual(self.provider.calls,1)
                # Same original readback used by the incumbent PS helper.
                from fortis_approvals.extensions.merge_register import completed_parent_readback
                with core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    original,pin=completed_parent_readback(db,self.owner.owner,actor,parent['requestId'],repository,target)
                self.assertEqual(registration,{'releaseId':parent['requestId'],'operationId':original.step_id,
                    'proposal':original.params['proposal'],'receiptDigest':pin})
                import os,subprocess
                from pathlib import Path
                pwsh=os.getenv('FORTIS_ORDINARY_PREPARATION_PWSH')
                if pwsh:
                    repo=Path(__file__).resolve().parents[2]
                    blob=subprocess.check_output(['git','-C',str(repo),'show',
                        '7ca492154c262993bf61bdd4f814bd5b40e2c7a1:fortis_approvals/deploy/Manage-Integrations.ps1'])
                    self.assertEqual(hashlib.sha256(blob).hexdigest(),
                        '71113a43acebf66c5c142467e028d998af93bb3b6ee42cfd93c05e76f94ed54f')
                    stock=self.root/'incumbent-controller.ps1';stock.write_bytes(blob)
                    reg=self.root/'original-registration.json';reg.write_text(sc.canonical(registration))
                    result=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-File',
                        str(repo/'fortis_approvals/tests/ordinary_preparation_fixture.ps1')],
                        cwd=repo,env={**os.environ,'FORTIS_TEST_CORRECTIVE_STOCK':str(stock),
                            'FORTIS_TEST_CORRECTIVE_REGISTRATION':str(reg),
                            'FORTIS_TEST_CORRECTIVE_SOURCE':receipt['sourceCursor']},
                        capture_output=True,text=True,timeout=45)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    self.assertIn('INCUMBENT_PUBLIC_PREBUILT_TRIPLE_PROJECTION_PASS',result.stdout)
                    print(result.stdout.strip(),flush=True)
            for bad in ({**preparation,'sourceSha':'f'*40},{**preparation,'normalDigest':'f'*64},
                        {**preparation,'releaseId':str(uuid.uuid4())}):
                with self.assertRaises(Denied):authority.prepare_admission(self.owner.owner,actor,bad)
            with self.assertRaises(Denied):authority.prepare_admission(self.owner.owner,'different-actor',preparation)
            self.gate._local_uncertain=True
            with self.assertRaises(Denied):authority.prepare_admission(self.owner.owner,actor,preparation)
            self.gate._local_uncertain=False
            with core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                witness=stored_authority_witness(db);companion=inspect_companion(db)
            nonce=str(uuid.uuid4())
            pins=dict(instanceId=self.instance,scopeDigest=self.witness['scopeDigest'],
                profileDigest=view['profileDigest'],generation=maintenance.OLD,internalActor='internal',
                peerKeyDigest='1'*64,frameKeyDigest='2'*64,socketPath='/run/registry/socket',
                readerUid=10001,readerGid=10001,authorityDigest=core.authority.sha,interlockDigest=sc.digest(normal))
            checked=dict(gateway=dict(result='ORDINARY_GATEWAY_MATERIAL_ONLY',profileDigest='4'*64,
                sourceDigest='5'*64,releaseNonce=nonce,incumbentProfileDigest='6'*64,
                companion=dict(schemaDigest=companion['schemaDigest'],companionDigest=sc.digest(companion),
                               authorityWitnessDigest=sc.digest(witness)),binding=pins),
                registry=dict(result='ORDINARY_REGISTRY_MATERIAL_ONLY',profileDigest='a'*64,
                    incumbentProfileDigest='b'*64,binding=pins,
                    checkpoint={k:view[k] for k in ('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest')},
                    items={'gateway':self.params(0),'registry':self.params(1)},holdSnapshot=self.domain.maintenance_snapshot()),
                artifacts={'gateway':'c'*64,'registry':'d'*64},
                roots={k:{'device':1,'inode':i+1} for i,k in enumerate(('state','gateway','registry','backup'))})
            intent=dict(schemaVersion=1,normal=normal,compatibility=checked,authorization=dict(
                attemptId=str(uuid.uuid4()),sourceRecordDigest='e'*64,targetGeneration=maintenance.NEW,
                targetNonce=nonce,recordedAt=100,normalDigest=sc.digest(normal),compatibilityDigest=sc.digest(checked)))
            # The stock PrepareOrdinary producer uses this exact shared
            # projection, not an independently hand-assembled manifest.
            produced=mc.ordinary_check_material(parent['requestId'],'0'*32,'c'*64,intent)
            self.assertEqual(produced,mc.ordinary_check_material(parent['requestId'],'0'*32,'c'*64,intent))
            entry=produced['gateway'];job=entry['job'];manifest=entry['manifest']
            self.assertEqual(produced['executor']['contextBinding'],mc.resolve_launch_context(job,manifest,intent))
            self.assertNotEqual(job['actionId'],intent['authorization']['attemptId'])
            inventory=dict(schemaVersion=1,actions=[entry],current={job['releaseId']:job['actionId']})
            (root/'materials.json').write_text(sc.canonical(inventory))
            observations=dict(job=job,artifacts=manifest['artifacts'],rootsReady=True,upstreamsReady=True,
                quiescence=True,ownerGateAvailable=True,prepared=dict(
                    gatewayProfileDigest=manifest['gatewayProfileDigest'],registryProfileDigest=manifest['registryProfileDigest'],
                    deploymentAuthorized=False))
            with patch.object(loaded.client,'readiness',return_value=observations) as probe:
                self.assertEqual(binding.readiness(self.owner.owner,actor,job['releaseId'])['reason'],'AUTHORITY_NOT_CONFIRMED')
                probe.assert_not_called()
                policy=core._policy
                # Model a separately granted CHECK for this pure readiness
                # query. Real protected decision/authority tests are separate.
                with patch.object(core,'_policy',side_effect=lambda a,q:'ASK' if (a,q['operation'])==(actor,'check_ordinary') else policy(a,q)):
                    self.assertEqual(binding.readiness(self.owner.owner,actor,job['releaseId'])['state'],'READY_FOR_CHECK')
                    self.assertTrue(binding.admission_ready(self.owner.owner,actor,job))
                    probe.assert_called_once_with(job['actionId'])
                    probe.return_value={'job':job,'releasedWait':True}
                    self.assertEqual(binding.readiness(self.owner.owner,actor,job['releaseId']),
                        {'releaseId':job['releaseId'],'state':'STOP','reason':'RELEASE_ACTION_WAIT','job':None})
                    probe.reset_mock()
                    probe.side_effect=Denied('fixture readback unavailable')
                    with self.assertRaises(Denied):
                        binding.readiness(self.owner.owner,actor,job['releaseId'])
                    # Same source receipt but a different Registry checkpoint
                    # must not yield READY or start another host probe.
                    actual=self.transport.profile
                    def changed(**kw):
                        r=actual(**kw)
                        r['sourceCheckpoint']['eventDigest']='9'*64
                        return r
                    with patch.object(self.transport,'profile',side_effect=changed):
                        self.assertEqual(binding.readiness(self.owner.owner,actor,job['releaseId'])['reason'],'REGISTRY_CHECKPOINT_CHANGED')
                        self.assertFalse(binding.admission_ready(self.owner.owner,actor,job))
                    probe.assert_called_once()
            if resources and not corrective:
                # The actual scoped candidate detects a lawful Registry
                # suffix, but the peer may not grant retirement without
                # its independent existing read_handoff ALLOW.
                self.assertIsNone(authority.retirement_candidate(self.owner.owner,actor,job))
                self.domain.register_source(self.merge(number=290,targets=[]))
                self.assertEqual(authority.retirement_candidate(self.owner.owner,actor,job)['reason'],
                                 'SOURCE_CHECKPOINT_CHANGED')
                with self.assertRaises(Denied):authority.check({**query,'operation':'ordinary_retirement','job':job})
            (root/'materials.json').write_text(sc.canonical({**material,'current':{parent['requestId']:self.request()['requestId']}}))
            with self.assertRaises(Denied):loaded.inventory()
        self.assertEqual(self.provider.calls,1)
        print('PROTECTED_GATEWAY_STARTUP_REGISTERED_PARENT_STOP_PASS',parent['requestId'],flush=True)

    def test_no_deployment_advances_only_source_cursor(self):
        p=self.proposed['proposal']
        p['classification']='no-deployment';p['targets']=[]
        self.provider.material['validatedProjectionDigest']=sc.digest({k:p[k] for k in
            ('classification','targets','dependencies','profileDigest')})
        previous=self.component()['desired']
        parent=self.submit()
        self.assertEqual(self.approve(parent)['state'],'EXECUTED')
        self.assertEqual(self.component()['desired'],previous)
        self.assertEqual(self.domain.snapshot()['sourceRevision'],2)

    def test_lost_register_response_reconcile_never_resends(self):
        parent=self.submit()
        writes=[]
        def lost(frame,**kw):
            result=self.exchange(frame,**kw)
            if frame['request']['action']=='SOURCE_REGISTER':
                writes.append(frame)
                raise Denied('FIXTURE_LOST_RESPONSE')
            return result
        self.transport._exchange=lost
        self.assertEqual(self.approve(parent)['state'],'UNCERTAIN')
        self.assertEqual([s['state'] for s in self.steps(parent)],['CONFIRMED','UNKNOWN'])
        self.assertEqual(self.domain.snapshot()['sourceRevision'],2)
        self.make_core()
        self.assertEqual(self.core.reconcile(parent['requestId'])['state'],'EXECUTED')
        self.assertEqual(len(writes),1)
        self.assertEqual(self.provider.calls,1)
        self.assertEqual(self.domain.snapshot()['sourceRevision'],2)

    def test_source_registration_requires_separate_admission_and_verification(self):
        parent=self.submit()
        self.verify=False
        # Even a valid MAC and exact approved Core step cannot substitute
        # for independent evidence verification in Registry.
        self.domain._source_verify=lambda _:False
        self.assertEqual(self.approve(parent)['state'],'UNCERTAIN')
        self.assertEqual(self.domain.snapshot()['sourceRevision'],1)
        self.assertEqual(self.provider.calls,1)

    def test_tampered_source_context_or_first_receipt_refused_before_write(self):
        parent=self.submit()
        def tamper(frame,**kw):
            if frame['request']['action']=='SOURCE_REGISTER':
                req=copy.deepcopy(frame['request'])
                req['body']['mergeReceipt']['captureDigest']='9'*64
                # A trusted frame MAC alone does not bind a changed receipt.
                frame=wire.seal(b'f'*32,req)
            return self.exchange(frame,**kw)
        self.transport._exchange=tamper
        self.assertEqual(self.approve(parent)['state'],'UNCERTAIN')
        self.assertEqual(self.domain.snapshot()['sourceRevision'],1)

    def test_source_grant_revocation_after_merge_blocks_register(self):
        parent=self.submit()
        real=self.provider.merge
        def changed(ctx,digest):
            result=real(ctx,digest);self.source_allowed=False;return result
        with patch.object(self.provider,'merge',side_effect=changed):
            self.assertEqual(self.approve(parent)['state'],'UNCERTAIN')
        self.assertEqual(self.domain.snapshot()['sourceRevision'],1)
        self.assertEqual(self.provider.calls,1)

    def test_source_methods_default_deny_and_no_transition_wire(self):
        self.frames.source_authorize=None
        with self.assertRaises(Denied):
            self.transport.source_preflight(self.proposed['proposal'])
        with self.assertRaises(Denied):
            self.transport._call('internal','SOURCE_REGISTER',{'request':self.transition()})
        self.assertEqual(self.domain.snapshot()['sourceRevision'],1)

    def test_finite_resource_roots_initialize_and_original_readback(self):
        # Real temporary dirs, local git and private key bytes; only mount
        # and UID/GID projection are fixture seams (no host chown/Docker).
        import os,stat,subprocess,tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from fortis_approvals.extensions import ordinary_resource_producer as producer
        with tempfile.TemporaryDirectory() as area:
            root=Path(area);source=root/'source';source.mkdir()
            subprocess.run(['git','init','-q',str(source)],check=True)
            (source/'validator.txt').write_text('fixture')
            subprocess.run(['git','-C',str(source),'add','.'],check=True)
            subprocess.run(['git','-C',str(source),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                            'commit','-qm','fixture'],check=True)
            pin=subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
            old=root/'old-validator';old.mkdir()
            repo=old/'validator.git'
            subprocess.run(['git','clone','-q','--bare',str(source),str(repo)],check=True)
            old_config=root/'old-config';old_config.mkdir(mode=0o700)
            profile=old_config/'profile.json'
            cfg={'schemaVersion':3,'readerUid':10001,'readerGid':10001,'sourceWrite':{'validatorRevision':pin}}
            profile.write_bytes(sc.canonical(cfg).encode());profile.chmod(0o600)
            roots=root/'ordinary';roots.mkdir()
            owners={old_config:(20002,20002),profile:(20002,20002)}
            for role in producer.ROOTS:
                path=roots/role;path.mkdir();owners[path]=(0,0)
            def project(path,row):
                uid,gid=owners.get(path,(0,0))
                return SimpleNamespace(st_mode=row.st_mode,st_uid=uid,st_gid=gid,
                    st_size=row.st_size,st_nlink=row.st_nlink,st_dev=row.st_dev,st_ino=row.st_ino)
            actual_dir=producer._dir
            class FS:
                def __getattr__(self,name):return getattr(os,name)
                def chown(self,path,uid,gid):owners[Path(path)]=(uid,gid)
                def fchown(self,fd,uid,gid):owners[Path(os.readlink('/proc/self/fd/'+str(fd)))]=(uid,gid)
                def fstat(self,fd):return project(Path(os.readlink('/proc/self/fd/'+str(fd))),os.fstat(fd))
            mounts=[]
            def run(mode):
                return producer.resources(mode,profile_digest=sc.digest(cfg),root=roots,
                    old_profile=profile,old_validator=repo,mount_check=lambda p,m:mounts.append((p,m)))
            with patch.object(producer,'os',FS()),patch.object(producer,'_dir',side_effect=lambda p:project(p,actual_dir(p))):
                self.assertEqual(run('probe'),{'state':'EMPTY'})
                first=run('initialize')
                self.assertEqual(set(first['roots']),set(producer.ROOTS))
                self.assertFalse(first['deploymentAuthorized'])
                self.assertNotEqual(first['peerKeyDigest'],first['frameKeyDigest'])
                self.assertEqual(run('inspect'),first)
                with self.assertRaises(Denied):run('initialize')
                self.assertEqual(run('probe'),first)
                (roots/'gateway-keys'/'planner.key').write_bytes(b'x'*32)
                with self.assertRaises(Denied):run('inspect')
            self.assertIn((old_config,b'ro'),mounts)
            self.assertIn((roots/'gateway-reader',b'rw'),mounts)
            self.assertIn((roots/'gateway-reader',b'ro'),mounts)
