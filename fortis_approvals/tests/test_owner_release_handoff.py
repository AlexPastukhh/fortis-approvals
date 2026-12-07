"""Real owner WebAuthn fixture and ingress response reservation, inert transport."""
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
import uuid

from fortis_approvals.core import Denied
from fortis_approvals.owner_portal import OwnerPortal
from fortis_approvals.extensions.owner_release_handoff import (
    PREFIX, ReleaseHandoffBinding, compose_release_owner)
from fortis_approvals.extensions.maintenance_ingress import MaintenanceIngress, RouteAdmission
from fortis_approvals.extensions.semantic_access import SemanticAccess
from fortis_approvals.extensions.semantic_enrollment import OwnerPrincipalAuth
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
from fortis_approvals.tests import test_owner_portal as web
from fortis_approvals.tests import test_maintenance_gate as maintenance


class InertClient:
    def __init__(self,gate):
        self.gate=gate
        self.row=None
        self.releases=0
        self.accepts=0
    def accept(self,job,proof):
        assert self.gate.drain_status()['reservations']==1
        self.accepts+=1
        self.row={'releaseId':job['releaseId'],'actionId':job['actionId'],
                  'jobDigest':sc.digest(job),'state':'HELD',
                  'approvalId':proof['claims']['approvalId']}
        return dict(self.row)
    def release(self,job,proof):
        assert self.gate.drain_status()['reservations']==0
        assert proof['claims']['approvalId']==self.row['approvalId']
        self.releases+=1
        self.row['state']='RELEASED'
        return dict(self.row)
    def status(self,ident):
        return dict(self.row) if self.row and self.row['actionId']==ident else {'actionId':ident,'state':'NOT_FOUND'}
    def status_release(self,ident):
        return dict(self.row) if self.row and self.row['releaseId']==ident else {'releaseId':ident,'state':'NOT_FOUND'}


class OwnerReleaseTests(unittest.TestCase):
    enroll=web.G2WebAuthnTest.enroll
    login=web.G2WebAuthnTest.login
    call=web.G2WebAuthnTest.call

    def setUp(self):
        web.G2WebAuthnTest.setUp(self)
        self.fixture=maintenance.GateTests('test_existing_reservation_drains_no_new_effect_and_own_begin_settles')
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.gate=self.fixture.gate
        self.enroll()
        self.token,self.csrf=self.login()
        self.actor='fixture-owner-actor'
        machine=self.core.auth
        def active(name):
            with self.owner._db() as db:
                db.execute('PRAGMA query_only=ON')
                return name==self.owner.owner and db.execute('SELECT 1 FROM credentials WHERE active=1').fetchone() is not None
        self.core.auth=OwnerPrincipalAuth(machine,owners={self.owner.owner:self.actor},active_owner=active)
        self.base=self.portal
        self.client=InertClient(self.gate)
        self.ready=True;self.admission_digest='d'*64
        self.job={'schemaVersion':1,'releaseId':str(uuid.uuid4()),'actionId':str(uuid.uuid4()),
                  'action':'CHECK','repository':'AlexPastukhh/fortis-approvals',
                  'sourceSha':'a'*40,'manifestDigest':'b'*64,'controllerSha256':'c'*64,'expectedPhase':'NORMAL'}
        self.coordinate=(self.actor,'release','check_ordinary','fortis-approvals')
        self.core.policies[self.coordinate]='ASK'
        self.read_coordinate=(self.actor,'release','read_handoff','fortis-approvals')
        self.core.policies[self.read_coordinate]='ALLOW'
        self.access=SemanticAccess(self.core,None,self.gate,grant=lambda *_:False,
              owner_actor=self.core.auth.owner_actor,ready=lambda *_:False)
        self.binding=ReleaseHandoffBinding(self.client,b'fixture-key-only-for-tests-32-bytes',
                lambda owner,actor,job:self.admission_digest if self.ready and job==self.job else None,
                lambda owner,actor,selector,ident:ident==self.job[selector],
                readiness=lambda owner,actor,rid:{'releaseId':rid,'state':'READY_FOR_CHECK','job':self.job,'reason':None})
        self.portal=self.compose()

    def compose(self,binding=True):
        return compose_release_owner(self.base,self.base,self.access,self.gate,
                 lambda env:RouteAdmission(False),self.binding if binding else None)

    def request(self,method,path,body=None,token=None):
        raw=json.dumps(body).encode() if body is not None else b''
        env={'HTTP_HOST':'localhost:18990','REQUEST_METHOD':method,'PATH_INFO':path,
             'QUERY_STRING':'','CONTENT_LENGTH':str(len(raw)),'CONTENT_TYPE':'application/json',
             'wsgi.input':BytesIO(raw),'HTTP_COOKIE':'fortis_owner='+(token or self.token),
             'HTTP_ORIGIN':self.base.origin,'HTTP_X_FORTIS_CSRF':self.csrf}
        status=[]
        response=self.portal(env,lambda s,h:status.append(int(s[:3])))
        return status[0],response

    def json_call(self,method,path,body=None):
        code,response=self.request(method,path,body)
        return code,json.loads(b''.join(response))

    def finish_body(self,*,uv=True):
        code,data=self.json_call('POST',PREFIX+'/begin',{'job':self.job})
        self.assertEqual(200,code,data)
        return {'job':self.job,'approvalId':data['approvalId'],'fingerprint':data['fingerprint'],
                'ceremonyId':data['ceremonyId'],'response':self.key.assert_(data,uv=uv)}

    def test_separate_preparation_authority_is_exact_and_read_only(self):
        from unittest.mock import patch,Mock
        from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
        from fortis_approvals.extensions.release_authority_peer import AuthorityPeer
        from fortis_approvals.extensions.maintenance_interlock_reader import _request
        from hashlib import sha256
        coord=(self.actor,'release','prepare_ordinary','fortis-approvals')
        pins=dict(releaseId=self.job['releaseId'],sourceRecordDigest='a'*64,normalDigest='b'*64,
                  sourceSha='a'*40,gatewayImage='sha256:'+'c'*64,registryImage='sha256:'+'d'*64,
                  targetNonce=str(uuid.uuid4()),peerKeyDigest='e'*64,frameKeyDigest='f'*64,
                  controllerSha256='1'*64)
        req=dict(schemaVersion=1,nonce=str(uuid.uuid4()),operation='prepare_ordinary',pins=pins)
        self.assertEqual(_request(req),req)
        for extra in ('approvalId','job','argv','provisioning'):
            with self.assertRaises(Denied):_request({**req,extra:True})
        for i,decision in enumerate(('DENY','ALLOW')):
            # ALLOW here is an already configured fixture, not default
            # enrollment or an approval inherited from Merge/CHECK.
            core=UnifiedPolicyCore(Path(self.temp.name)/('prepare-'+str(i)+'.sqlite'),
                adapters={'release':object()},policies={coord:decision},
                authenticator=self.core.auth,owner_verifier=self.owner)
            core.install_policy_authority({coord:{'DENY','ALLOW'}})
            witness=Mock(return_value='7'*64)
            with patch('fortis_approvals.extensions.release_authority_peer._key',return_value=b'p'*32):
                peer=AuthorityPeer(core=core,material=lambda _:self.fail('CHECK not used'),gate=self.gate,
                    credentials=lambda:True,owner=self.owner.owner,actor=self.actor,
                    key_digest=sha256(b'p'*32).hexdigest(),proof_key=b'q'*32,prepare_admission=witness)
            before=core.path.read_bytes()
            if decision=='DENY':
                with self.assertRaises(Denied):peer.check(req)
                witness.assert_not_called()
            else:
                self.assertEqual(peer.check(req),sc.digest({'policyVersion':core.policy_version,
                                    'pins':pins,'registration':'7'*64}))
                witness.assert_called_once_with(self.owner.owner,self.actor,pins)
                peer.actor='different-actor'
                with self.assertRaises(Denied):peer.check(req)
                peer.actor=self.actor
                peer.credentials=lambda:False
                with self.assertRaises(Denied):peer.check(req)
            self.assertEqual(core.path.read_bytes(),before)

    def test_real_virtual_webauthn_held_and_release_after_exhaustion(self):
        code,response=self.request('POST',PREFIX+'/finish',self.finish_body())
        self.assertEqual(200,code)
        held=json.loads(next(response))
        self.assertEqual('HELD',held['state'])
        self.assertEqual(1,self.gate.drain_status()['reservations'])
        self.assertEqual(0,self.client.releases)
        list(response);response.close()
        self.assertEqual(0,self.gate.drain_status()['reservations'])
        self.assertEqual(1,self.client.releases)
        self.assertEqual('RELEASED',self.json_call('GET',PREFIX+'/status/'+self.job['actionId'])[1]['state'])
        self.assertEqual(self.json_call('GET',PREFIX+'/status/'+self.job['actionId']),
                         self.json_call('GET',PREFIX+'/by-release/'+self.job['releaseId']))
        self.core.policies[self.read_coordinate]='ASK'
        self.assertEqual(403,self.json_call('GET',PREFIX+'/status/'+self.job['actionId'])[0])

    def test_reviewed_current_audit_is_read_only_without_provider_or_reservation(self):
        from unittest.mock import patch
        from hashlib import sha256
        from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
        root=Path(self.temp.name)
        self.core=UnifiedPolicyCore(root/'reviewed-requests.sqlite',
            adapters={'release':object()},policies={self.coordinate:'ASK',self.read_coordinate:'ALLOW'},
            authenticator=self.core.auth,owner_verifier=self.owner)
        self.core.install_policy_authority({self.coordinate:{'DENY','ASK'},self.read_coordinate:{'DENY','ALLOW'}})
        self.base=OwnerPortal(self.core,self.owner)
        self.access=SemanticAccess(self.core,None,self.gate,grant=lambda *_:False,
              owner_actor=self.core.auth.owner_actor,ready=lambda *_:False)
        self.portal=self.compose()
        body=self.finish_body()
        self.assertEqual(200,self.json_call('POST',PREFIX+'/finish',body)[0])
        approval=self.core._release_check_approval
        ident=body['approvalId']
        row=self.core._read(ident)
        admission=row['request']['params']['admissionDigest']
        args=(ident,self.owner.owner,self.actor,self.job,admission)
        expected=approval.historical(*args)
        before=sha256(self.core.path.read_bytes()).hexdigest()
        from fortis_approvals.extensions.maintenance_interlock_reader import InterlockReservations
        from contextlib import ExitStack
        mount=root/'authority-effect-lock'
        mount.mkdir(mode=0o555)
        shared=InterlockReservations(mount)
        with ExitStack() as stack:
            stack.enter_context(patch(
                'fortis_approvals.extensions.maintenance_interlock_reader._check_owner_readonly_mount'))
            stack.enter_context(patch(
                'fortis_approvals.extensions.maintenance_interlock_reader.os.fstat',
                side_effect=lambda fd:SimpleNamespace(st_uid=0,st_mode=mount.stat().st_mode,
                    st_dev=mount.stat().st_dev,st_ino=mount.stat().st_ino)))
            self.assertTrue(stack.enter_context(shared.exclusive()))
            stack.enter_context(patch.object(approval,'resolve',side_effect=AssertionError('recursive readiness')))
            stack.enter_context(patch.object(self.core,'_policy',side_effect=AssertionError('nested policy read')))
            stack.enter_context(patch.object(self.gate,'reserve',side_effect=AssertionError('nested reservation')))
            stack.enter_context(patch.object(shared,'reserve',side_effect=AssertionError('nested inode reservation')))
            self.assertEqual(expected,approval.current(*args))
            for invalid in (
                (ident,self.owner.owner,self.actor,{**self.job,'manifestDigest':'f'*64},admission),
                (ident,self.owner.owner,self.actor,self.job,'f'*64),
                (ident,'wrong-owner',self.actor,self.job,admission),
                (ident,self.owner.owner,'wrong-actor',self.job,admission),
            ):
                with self.assertRaises(Denied):approval.current(*invalid)
            with patch.object(self.core,'clock',return_value=row['expiresAt']):
                with self.assertRaises(Denied):approval.current(*args)
            from fortis_approvals.extensions.release_check_approval import SERVICE
            with patch.dict(self.core.adapters,{SERVICE:object()}):
                with self.assertRaisesRegex(Denied,'RELEASE_APPROVAL_COMPOSITION_CHANGED'):
                    approval.current(*args)
            # Runtime drift is not an implicit new policy or approval.
            with patch.dict(self.core.policies,{self.coordinate:'DENY'}):
                with self.assertRaisesRegex(Denied,'OWNER_POLICY_AUTHORITY_DRIFT'):
                    approval.current(*args)
        self.assertEqual(before,sha256(self.core.path.read_bytes()).hexdigest())

    def test_stock_full_history_pin_changes_on_its_own_check_ask(self):
        # The real stock companion witness includes the entire Core history.
        # Creating its own technical authorization must not be hidden by
        # a resolver that reuses the pre-ASK snapshot.
        from dataclasses import replace
        from contextlib import closing
        import sqlite3
        from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
        from fortis_approvals.extensions.composite_journal import install_schema
        from fortis_approvals.extensions.composite_preservation import inspect_companion,inspect_staged_successor
        from fortis_approvals.extensions.transition_authority import stored_authority_witness
        root=Path(self.temp.name)
        self.core=UnifiedPolicyCore(root/'stock-witness.sqlite',
            adapters={'release':object()},policies={self.coordinate:'ASK',self.read_coordinate:'ALLOW'},
            authenticator=self.core.auth,owner_verifier=self.owner)
        self.core.install_policy_authority({self.coordinate:{'DENY','ASK'},self.read_coordinate:{'DENY','ALLOW'}})
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE');install_schema(db)
        def snapshot():
            with closing(sqlite3.connect(self.core.path.as_uri()+'?mode=ro',uri=True)) as db:
                db.row_factory=sqlite3.Row
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                return stored_authority_witness(db),sc.digest(inspect_companion(db))
        before,companion=snapshot()
        def witness():
            return inspect_staged_successor(self.core.path,expected_digest=companion,
                verify_history=stored_authority_witness,require_empty=False,require_quiescent=True)['authorityWitnessDigest']
        original=witness()
        self.assertEqual(original,sc.digest(before))
        self.base=OwnerPortal(self.core,self.owner)
        self.access=SemanticAccess(self.core,None,self.gate,grant=lambda *_:False,
              owner_actor=self.core.auth.owner_actor,ready=lambda *_:False)
        self.binding=replace(self.binding,admission=lambda *_:witness())
        self.portal=self.compose()
        body=self.finish_body()
        after,observed_companion=snapshot()
        self.assertEqual(companion,observed_companion)
        self.assertEqual({k:v for k,v in before.items() if k!='coreHistoryDigest'},
                         {k:v for k,v in after.items() if k!='coreHistoryDigest'})
        self.assertNotEqual(original,witness())
        self.assertEqual('PENDING',self.core._read(body['approvalId'])['state'])
        code,result=self.json_call('POST',PREFIX+'/finish',body)
        self.assertEqual((403,{'error':'RELEASE_HANDOFF_CHANGED'}),(code,result))
        self.assertEqual('PENDING',self.core._read(body['approvalId'])['state'])
        self.assertEqual((0,0),(self.client.accepts,self.client.releases))
        print('STOCK_CHECK_SELF_HISTORY_DRIFT',original,witness(),flush=True)

    def _history_core(self,*,portal_phases=False):
        from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
        from fortis_approvals.extensions.composite_journal import install_schema
        from fortis_approvals.extensions.composite_preservation import inspect_companion
        from fortis_approvals.extensions.transition_authority import stored_authority_witness
        root=Path(self.temp.name)
        from fortis_approvals.extensions.release_check_approval import POLICY_OPERATIONS
        coords={(self.actor,'release',op,'fortis-approvals'):'ASK' for op in POLICY_OPERATIONS.values()} if portal_phases else {}
        class Observer:
            def prepare(self,payload):return {'observation':payload['params']}
            def apply(self,payload):return self.prepare(payload)
            def confirm(self,ident,result):return isinstance(result,dict)
        observer=(self.actor,'fixture-observer','read','fixture')
        self.core=UnifiedPolicyCore(root/'exact-history.sqlite',
            adapters={'release':object(),'fixture-observer':Observer()},policies={self.coordinate:'ASK',self.read_coordinate:'ALLOW',observer:'ALLOW',**coords},
            authenticator=self.core.auth,owner_verifier=self.owner)
        self.core.install_policy_authority({self.coordinate:{'DENY','ASK'},self.read_coordinate:{'DENY','ALLOW'},
                                            observer:{'DENY','ALLOW'},**{coord:{'DENY','ASK'} for coord in coords}})
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE');install_schema(db)
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            witness=stored_authority_witness(db);companion=inspect_companion(db)
            from fortis_approvals.extensions.bootstrap_delivery_history import _tip
            rowid,seq=(x or 0 for x in _tip(db))
        return witness,companion,{'requestRowid':rowid,'eventSeq':seq}

    def _exact_history_fixture(self,recorded_at=100,*,portal_phases=False,intent_version=1):
        from fortis_approvals.extensions.ordinary_handoff_readback import launch_pins_digest
        from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
        from fortis_approvals.tests.test_registry_source_lineage import SourceLineageTests,maintenance as maintenance_profile
        if getattr(self,'linked_drift',False):
            from .ordinary_replacement_fixture import composite_history
            lin,witness,companion,prefix=composite_history(self,portal_phases=portal_phases)
        else:
            witness,companion,prefix=self._history_core(portal_phases=portal_phases)
            lin=SourceLineageTests();lin.setUp();self.addCleanup(lin.doCleanups);self.lin=lin
            subjects=mc.paired_subjects(self.job['repository']);lin.subjects=list(subjects.values())
            for profile in (lin.profile,lin.successor):
                for i,row in enumerate(profile['subjects']):
                    row.update(subject=lin.subjects[i],resources=['registry-read'],
                               dependencies=[lin.subjects[1]] if i==0 else [])
                    if profile is lin.successor:row['maintenance']=maintenance_profile(True,True)
            lin.domain=lin.reopen();lin.domain.register_source(lin.transition())
            lin.domain.register_source(lin.merge(targets=[{'subject':s,'actions':['image-rebuild']} for s in lin.subjects]))
        view=lin.domain.snapshot()
        normal=maintenance.Controller(lin.instance,lin.witness['scopeDigest']).record
        nonce=str(uuid.uuid4())
        binding=dict(instanceId=lin.instance,scopeDigest=lin.witness['scopeDigest'],profileDigest=view['profileDigest'],
            generation=maintenance.OLD,internalActor='controller-internal',peerKeyDigest='1'*64,frameKeyDigest='2'*64,
            socketPath='/run/registry/socket',readerUid=10001,readerGid=10001,authorityDigest=self.core.authority.sha,
            interlockDigest=sc.digest(normal))
        checked=dict(gateway=dict(result='ORDINARY_GATEWAY_MATERIAL_ONLY',profileDigest='4'*64,
            sourceDigest='5'*64,releaseNonce=nonce,incumbentProfileDigest='6'*64,
            companion=dict(schemaDigest=companion['schemaDigest'],companionDigest=sc.digest(companion),
                           authorityWitnessDigest=sc.digest(witness)),binding=binding),
            registry=dict(result='ORDINARY_REGISTRY_MATERIAL_ONLY',profileDigest='a'*64,incumbentProfileDigest='b'*64,
                binding=binding,checkpoint={k:view[k] for k in ('sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest')},
                items={'gateway':lin.params(0),'registry':lin.params(1)},holdSnapshot=lin.domain.maintenance_snapshot()),
            artifacts={'gateway':'c'*64,'registry':'d'*64},
            roots={k:{'device':1,'inode':i+1} for i,k in enumerate(('state','gateway','registry','backup'))})
        intent=dict(schemaVersion=intent_version,normal=normal,compatibility=checked,authorization=dict(
            attemptId=str(uuid.uuid4()),sourceRecordDigest='e'*64,targetGeneration=maintenance.NEW,targetNonce=nonce,
            recordedAt=recorded_at,normalDigest=sc.digest(normal),compatibilityDigest=sc.digest(checked)))
        if intent_version==2:intent['authorization']['historyPrefix']=prefix
        pair=mc.ordinary_pair_intent(intent)
        manifest={'schemaVersion':1,'sourceRunId':'0'*32,'sourceRecordDigest':'e'*64,
                  'sourceSha':pair['items']['gateway']['source']['sourceSha'],'controllerSha256':self.job['controllerSha256'],
                  'normalDigest':sc.digest(normal),'targetNonce':nonce,'artifacts':pair['artifacts'],'checkpoint':pair['checkpoint'],
                  'items':pair['items'],'gatewayProfileDigest':checked['gateway']['profileDigest'],
                  'registryProfileDigest':checked['registry']['profileDigest'],
                  'launchPinsDigest':launch_pins_digest('0'*32,intent,self.job['controllerSha256'])}
        self.job.update(sourceSha=manifest['sourceSha'],manifestDigest=sc.digest(manifest))
        history=self._bind_history_intent(intent,manifest,portal_phases=portal_phases)
        return intent,manifest,witness,history

    def _bind_history_intent(self,intent,manifest,*,portal_phases):
        from dataclasses import replace
        from fortis_approvals.extensions.release_check_approval import CheckHistory
        self.base=OwnerPortal(self.core,self.owner)
        self.access=SemanticAccess(self.core,None,self.gate,grant=lambda *_:False,
              owner_actor=self.core.auth.owner_actor,ready=lambda *_:False)
        history=CheckHistory(self.core,lambda job: {'manifest':manifest,'intent':intent},portal_phases=portal_phases)
        self.binding=replace(self.binding,admission=history.admission,history=history)
        self.portal=self.compose()
        return history

    def test_portal_conditional_phase_asks_are_separate_and_frozen_read_only(self):
        from fortis_approvals.extensions.release_check_approval import (
            PHASES,PREDECESSORS,owner_credential_digest,sealed_check_history,frozen_phase_authorization)
        intent,manifest,witness,history=self._exact_history_fixture(portal_phases=True)
        self.assertEqual(403,self.json_call('POST',PREFIX+'/begin',{'job':self.job})[0])
        self.assertEqual(403,self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':'Backup'})[0])
        ids=[]
        for phase in PHASES:
            code,ready=self.json_call('GET',PREFIX+'/readiness/'+self.job['releaseId'])
            self.assertEqual(code,200,ready)
            self.assertEqual(ready['phaseApproval']['nextPhase'],phase)
            code,begin=self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':phase})
            self.assertEqual(code,200,begin)
            # Interrupted browser ceremony may only resume the same UUID.
            code,retry=self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':phase})
            self.assertEqual(code,200,retry);self.assertEqual(retry['approvalId'],begin['approvalId'])
            body={'job':self.job,'phase':phase,'approvalId':retry['approvalId'],
                  'fingerprint':retry['fingerprint'],'ceremonyId':retry['ceremonyId'],
                  'response':self.key.assert_(retry)}
            self.assert_private_ask_not_public(body)
            code,result=self.json_call('POST',PREFIX+'/finish',body)
            self.assertEqual(code,200,result);self.assertEqual(result['state'],'AUTHORIZED')
            self.assertEqual(result['condition']['predecessor'],PREDECESSORS[phase])
            self.assertEqual((self.client.accepts,self.client.releases),(0,0))
            ids.append(retry['approvalId'])
            self.assertEqual(403,self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':phase})[0])
        body=self.finish_body()
        code,result=self.json_call('POST',PREFIX+'/finish',body)
        self.assertEqual(code,200,result);self.assertEqual((self.client.accepts,self.client.releases),(1,1))
        row=self.core._read(body['approvalId'])
        approval=self.core._release_check_approval
        admission=row['request']['params']['admissionDigest']
        audit=approval.current(row['requestId'],self.owner.owner,self.actor,self.job,admission)
        auth={'job':self.job,'manifest':manifest,'owner':self.owner.owner,'actor':self.actor,
              'approvalId':row['requestId'],'admissionDigest':admission,'decisionDigest':audit}
        owner_digest=owner_credential_digest(self.owner.path,self.owner.owner)
        before=self.core.path.read_bytes();owner_before=self.owner.path.read_bytes()
        with self.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            seal=sealed_check_history(db,intent,auth)
            self.assertEqual(seal['approvalIds'],ids+[row['requestId']])
            for phase,ident in zip(PHASES,ids):
                predecessor={'phase':PREDECESSORS[phase],'attemptId':intent['authorization']['attemptId']}
                receipt=frozen_phase_authorization(db,intent,auth,seal,phase,predecessor,
                        now=int(self.core.clock()),credential_digest=owner_digest)
                self.assertEqual(receipt['approvalId'],ident)
                for bad,now,credential in (
                    ({**predecessor,'attemptId':str(uuid.uuid4())},int(self.core.clock()),owner_digest),
                    (predecessor,receipt['expiresAt'],owner_digest),
                    (predecessor,int(self.core.clock()),'f'*64)):
                    with self.assertRaises(Denied):
                        frozen_phase_authorization(db,intent,auth,seal,phase,bad,now=now,credential_digest=credential)
        self.assertEqual(before,self.core.path.read_bytes())
        self.assertEqual(owner_before,self.owner.path.read_bytes())

    def test_retired_preparation_preserves_exact_material_and_publication_prefix(self):
        import hashlib,hmac
        from unittest.mock import patch
        from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
        from fortis_approvals.extensions import ordinary_material_publication as pub
        intent,manifest,_,_=self._exact_history_fixture(portal_phases=True)
        material=mc.ordinary_check_material(self.job['releaseId'],manifest['sourceRunId'],
                                           manifest['controllerSha256'],intent)
        job=material['gateway']['job'];release=job['releaseId']
        base={'schemaVersion':1,'actions':[],'current':{}}
        prior=pub.plan(base,base,material,pub.preflight(base,base,release))
        g,w=prior['gateway'],prior['windows'];key=b'k'*32
        claims={'schemaVersion':1,'releaseId':release,'actionId':job['actionId'],'jobDigest':sc.digest(job),
                'ledgerPinDigest':'1'*64,'issuedAt':100,'expiresAt':160}
        marker={'reason':'CORE_HISTORY_CHANGED','witnessDigest':'2'*64,
                'proof':{'claims':claims,'mac':hmac.new(key,mc.PREPARATION_RETIRE_DOMAIN+
                       sc.canonical(claims).encode(),hashlib.sha256).hexdigest()}}
        retired=pub.retirement_plan(g,w,job,marker,key=key,now=100)
        self.assertEqual(retired['gateway']['actions'],[{**material['gateway'],'retired':marker}])
        self.assertEqual(retired['gateway']['current'],{})
        for wrong in ({**marker,'proof':{**marker['proof'],'mac':'0'*64}},
                      {**marker,'reason':'UNKNOWN'}):
            with self.assertRaises(Denied):pub.retirement_plan(g,w,job,wrong,key=key,now=100)
        with self.assertRaises(Denied):pub.retirement_plan(g,w,job,marker,key=key,now=160)
        with self.assertRaises(Denied):pub.retirement_plan(retired['gateway'],w,job,marker,key=key,now=100)
        mount=Path(self.temp.name)/'retirement-publication';mount.mkdir(mode=0o700)
        (mount/'proof-key').write_bytes(key);(mount/'proof-key').chmod(0o600)
        original=mount/'materials.json';original.write_bytes(sc.canonical(g).encode());original.chmod(0o600)
        request={'mode':'retire-publish','windows':retired['windows'],'job':job,'retirement':marker}
        with patch.object(pub,'_mount',side_effect=lambda path,*_:path.lstat()):
            # Once Windows is committed the original exact prefix can
            # settle even after witness expiry; it cannot start another.
            with patch.object(pub.os,'replace',side_effect=OSError('lost retirement replace')):
                with self.assertRaises(OSError):pub.publish(request,root=mount)
            pending=mount/pub.PENDING;self.assertTrue(pending.is_file())
            self.assertEqual(sc.loads_strict(original.read_bytes()),g)
            self.assertTrue(pub.publish({**request,'mode':'retire-plan'},root=mount)['windowsDone'])
            self.assertTrue(pub.publish(request,root=mount)['published'])
            self.assertTrue(pub.publish({**request,'mode':'retire-verify'},root=mount)['published'])
        self.assertEqual(sc.loads_strict(original.read_bytes()),retired['gateway'])
        self.assertFalse(pending.exists())
        # Fresh immutable attempt, never an edited old material or repeated
        # original action. Old roots/entries remain in the retained history.
        fresh={**intent,'authorization':{**intent['authorization'],'attemptId':str(uuid.uuid4()),
                                         'recordedAt':200,'targetGeneration':'9'*64}}
        replacement=mc.ordinary_check_material(release,manifest['sourceRunId'],manifest['controllerSha256'],fresh)
        next_plan=pub.plan(retired['gateway'],retired['windows'],replacement,
                           pub.preflight(retired['gateway'],retired['windows'],release))
        self.assertEqual(next_plan['gateway']['actions'][0],retired['gateway']['actions'][0])
        self.assertNotEqual(next_plan['gateway']['current'][release],job['actionId'])
        print('PREPARATION_NEVER_DISPATCHED_RETIREMENT_PREFIX_PASS',flush=True)

    def test_v2_renew_only_expired_phase_before_check(self):
        import time
        intent,manifest,_,_=self._exact_history_fixture(portal_phases=True,intent_version=2)
        clock=int(time.time())
        self.core.clock=lambda:clock
        def approve(phase):
            code,begin=self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':phase})
            self.assertEqual(code,200,begin)
            code,result=self.json_call('POST',PREFIX+'/finish',{'job':self.job,'phase':phase,
                'approvalId':begin['approvalId'],'fingerprint':begin['fingerprint'],
                'ceremonyId':begin['ceremonyId'],'response':self.key.assert_(begin)})
            self.assertEqual(code,200,result)
            return self.core._read(begin['approvalId'])
        first=approve('Apply')
        clock+=1
        backup=approve('Backup');promote=approve('Promote')
        clock=first['expiresAt']
        before=self.core.path.read_bytes()
        code,ready=self.json_call('GET',PREFIX+'/readiness/'+self.job['releaseId'])
        self.assertEqual(code,200,ready)
        self.assertEqual(ready['phaseApproval']['nextPhase'],'Apply')
        self.assertEqual(ready['phaseApproval']['state'],'REQUIRED')
        self.assertEqual(before,self.core.path.read_bytes())
        self.assertEqual(self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':'Backup'})[0],403)
        new=approve('Apply')
        self.assertNotEqual(first['requestId'],new['requestId'])
        self.assertEqual(first,self.core._read(first['requestId']))
        self.assertEqual(backup,self.core._read(backup['requestId']))
        self.assertEqual(promote,self.core._read(promote['requestId']))
        self.assertEqual((self.client.accepts,self.client.releases),(0,0))
        body=self.finish_body()
        self.assertEqual(self.json_call('POST',PREFIX+'/finish',body)[0],200)
        self.assertEqual((self.client.accepts,self.client.releases),(1,1))
        print('V2_EXPIRED_PHASE_ONLY_RENEWAL_PASS',flush=True)

    def test_invalidated_phase_readiness_is_stop_not_a_new_ask(self):
        self._exact_history_fixture(portal_phases=True)
        code,begin=self.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':'Apply'})
        self.assertEqual(code,200,begin)
        self.core.clock=lambda: self.core._read(begin['approvalId'])['expiresAt']
        before=self.core.path.read_bytes()
        code,ready=self.json_call('GET',PREFIX+'/readiness/'+self.job['releaseId'])
        self.assertEqual(code,200,ready)
        self.assertEqual(ready,{'releaseId':self.job['releaseId'],'state':'STOP',
                                'reason':'RELEASE_PHASE_APPROVAL_EXPIRED','job':None})
        self.assertEqual(before,self.core.path.read_bytes())
        self.assertEqual((self.client.accepts,self.client.releases),(0,0))

    def test_exact_self_history_held_reapproval_and_frozen_copy(self):
        import sqlite3
        from contextlib import closing
        from fortis_approvals.extensions.release_check_approval import sealed_check_history
        from fortis_approvals.extensions.transition_authority import stored_authority_witness
        intent,manifest,witness,history=self._exact_history_fixture()
        original=sc.digest(self.job)
        first=self.finish_body()
        code,response=self.request('POST',PREFIX+'/finish',first)
        self.assertEqual(200,code)
        held=json.loads(next(response));response.close()
        self.assertEqual('HELD',held['state'])
        self.assertEqual((1,0),(self.client.accepts,self.client.releases))
        self.portal=self.compose() # same durable Core, new Portal
        second=self.finish_body()
        self.assertNotEqual(first['approvalId'],second['approvalId'])
        self.assertEqual(200,self.json_call('POST',PREFIX+'/finish',second)[0])
        self.assertEqual((2,1),(self.client.accepts,self.client.releases))
        self.assertEqual(original,sc.digest(self.job))
        approval=self.core._release_check_approval
        row=self.core._read(second['approvalId'])
        admission=row['request']['params']['admissionDigest']
        audit=approval.current(second['approvalId'],self.owner.owner,self.actor,self.job,admission)
        auth={'job':self.job,'manifest':manifest,'owner':self.owner.owner,'actor':self.actor,
              'approvalId':second['approvalId'],'admissionDigest':admission,'decisionDigest':audit}
        def verify(path):
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
                db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                proof=sealed_check_history(db,intent,auth)
                self.assertEqual(sc.digest(stored_authority_witness(db)),proof['postWitnessDigest'])
                return proof
        proof=verify(self.core.path)
        self.assertEqual(sc.digest(witness),proof['preWitnessDigest'])
        self.assertNotEqual(proof['preWitnessDigest'],proof['postWitnessDigest'])
        self.assertEqual([first['approvalId'],second['approvalId']],proof['approvalIds'])
        copy=self.core.path.with_name('checked-copy.sqlite')
        with closing(sqlite3.connect(self.core.path)) as src,closing(sqlite3.connect(copy)) as dst:src.backup(dst)
        self.assertEqual(proof,verify(copy))
        for sql,args in (
            ("UPDATE events SET at=(SELECT MAX(at)+1 FROM events) WHERE seq=(SELECT MIN(seq) FROM events)",()),
            ("UPDATE requests SET result='{}' WHERE id=?",(first['approvalId'],)),
            ("INSERT INTO events(request_id,at,state,detail) VALUES (?,100,'EXECUTED','{}')",(second['approvalId'],)),
            ("UPDATE sqlite_sequence SET seq=seq+1 WHERE name='events'",()),
        ):
            with closing(sqlite3.connect(copy)) as db:
                db.execute('BEGIN');db.execute(sql,args);db.commit()
            with self.assertRaises(Denied):verify(copy)
            with closing(sqlite3.connect(self.core.path)) as src,closing(sqlite3.connect(copy)) as dst:src.backup(dst)
        print('EXACT_SELF_HISTORY_HELD_REAPPROVAL_PASS',proof['preWitnessDigest'],proof['postWitnessDigest'],flush=True)

    def test_exact_self_history_unrelated_append_denies_finish(self):
        intent,manifest,witness,history=self._exact_history_fixture()
        body=self.finish_body()
        with self.core._db() as db:
            db.execute("INSERT INTO events(request_id,at,state,detail) VALUES (?,100,'PENDING','{}')",(str(uuid.uuid4()),))
        code,result=self.json_call('POST',PREFIX+'/finish',body)
        self.assertEqual(403,code,result)
        self.assertEqual('PENDING',self.core._read(body['approvalId'])['state'])
        self.assertEqual((0,0),(self.client.accepts,self.client.releases))

    def test_early_close_and_new_approval(self):
        code,response=self.request('POST',PREFIX+'/finish',self.finish_body())
        self.assertEqual(200,code)
        response.close()
        self.assertEqual(0,self.client.releases)
        self.assertEqual('HELD',self.client.row['state'])
        self.portal=self.compose()
        self.assertEqual(200,self.json_call('POST',PREFIX+'/finish',self.finish_body())[0])
        self.assertEqual(1,self.client.releases)

    def assert_private_ask_not_public(self,body):
        from fortis_approvals.gateway import ClientGateway
        ident=body['approvalId']
        pending=self.core._read(ident)
        self.assertEqual(pending['state'],'PENDING')
        self.assertFalse(self.base._owner_view(pending)['approvalAllowed'])
        self.assertTrue(self.base._owner_view(pending)['requiresStrongProof'])
        cases={
            'session':{'requestId':ident,'decision':'approve','fingerprint':body['fingerprint']},
            'begin':{'requestId':ident,'decision':'approve'},
            'finish':{'requestId':ident,'decision':'approve','ceremonyId':body['ceremonyId'],'response':body['response']}}
        for endpoint,data in cases.items():
            code,result=self.json_call('POST','/v1/owner/decision/'+endpoint,data)
            self.assertEqual((403,'OWNER_OPERATION_WRITE_NOT_ENABLED'),(code,result['error']))
            self.assertEqual(self.core._read(ident)['state'],'PENDING')
        self.assertFalse([e for e in self.core.events(ident) if e['state']=='APPROVED'])
        # A machine credential cannot assert the owner principal even with
        # exact private payload bytes. Use a fresh UUID so this tests admission,
        # not just the existing request-id conflict.
        req={**pending['request'],'requestId':str(uuid.uuid4())}
        raw=json.dumps(req).encode();statuses=[]
        app=ClientGateway(self.core,host='localhost:18991')
        env={'HTTP_HOST':'localhost:18991','REQUEST_METHOD':'POST','PATH_INFO':'/v1/actions',
             'HTTP_AUTHORIZATION':'Bearer agent-secret','CONTENT_TYPE':'application/json',
             'CONTENT_LENGTH':str(len(raw)),'wsgi.input':BytesIO(raw)}
        app(env,lambda status,_:statuses.append(int(status[:3])))
        self.assertEqual(statuses,[403])
        with self.assertRaises(Denied):self.core._read(req['requestId'])

    def test_technical_check_ask_cannot_be_approved_through_normal_decisions(self):
        body=self.finish_body()
        ident=body['approvalId']
        self.assert_private_ask_not_public(body)
        # The same valid exact special-path ceremony was not consumed.
        code,held=self.json_call('POST',PREFIX+'/finish',body)
        self.assertEqual(code,200,held)
        self.assertEqual(self.core._read(ident)['state'],'EXECUTED')
        self.assertEqual(len([e for e in self.core.events(ident) if e['state']=='APPROVED']),1)
        self.assertEqual((1,1),(self.client.accepts,self.client.releases))

    def test_plain_core_private_composition_conflicts_and_reinstall(self):
        from unittest.mock import patch
        from fortis_approvals.extensions.release_check_approval import (
            SERVICE,OPERATIONS,ReleaseCheckApproval,install_release_check_approval)
        core=self.core;base=self.base
        adapter=core._release_check_approval
        install=lambda:install_release_check_approval(core,base,self.binding.admission,self.binding.history)
        keys={(SERVICE,op) for op in OPERATIONS}
        self.assertIs(install(),adapter)
        self.assertTrue(keys <= base.strong_operations and keys <= base.blocked_approvals)
        self.assertEqual({k:v for k,v in core.policies.items() if SERVICE in k},
                         {k:adapter.policy for k in keys})
        key=(SERVICE,'approve')
        for change in (
                patch.dict(core.adapters,{SERVICE:object()}),
                patch.dict(core.policies,{key:lambda *_:'ASK'}),
                patch.dict(core.policies,{(self.actor,SERVICE,'approve','fortis-approvals'):'ALLOW'}),
                patch.object(core,'_release_check_approval',None)):
            with change:
                with self.assertRaisesRegex(Denied,'RELEASE_APPROVAL_COMPOSITION_CHANGED'):install()
                req=adapter.request(str(uuid.uuid4()),self.owner.owner,self.actor,self.job,'a'*64)
                self.assertEqual(adapter.policy(self.actor,req),'DENY')
        with self.assertRaises(Denied):
            install_release_check_approval(core,base,lambda *_:'a'*64)
        # Even if a trusted in-memory exact rule is accidentally added
        # after composition, the adapter's prepare veto prevents a row.
        with patch.dict(core.policies,{(self.actor,SERVICE,'approve','fortis-approvals'):'ALLOW'}):
            with self.assertRaises(Denied):core.submit(self.actor,req)
            with self.assertRaises(Denied):core._read(req['requestId'])
        with patch.dict(core.policies,clear=True):
            with self.assertRaises(Denied):install()
        # A pre-existing adapter or a private literal rule is a partial
        # composition, not a reason to adopt it or silently overwrite it.
        del core._release_check_approval
        with self.assertRaises(Denied):install()
        self.assertIs(core.adapters[SERVICE],adapter)
        del core.adapters[SERVICE]
        with self.assertRaises(Denied):install()
        for k in keys:del core.policies[k]
        req=ReleaseCheckApproval.request(str(uuid.uuid4()),self.owner.owner,self.actor,self.job,'a'*64)
        self.assertEqual(core._policy(self.actor,req),'DENY')
        self.assertIsNot(install(),adapter)
        from fortis_approvals.incidents import IncidentCore
        legacy=IncidentCore(Path(self.temp.name)/'legacy-composition.sqlite',
            adapters={},policies={},authenticator=core.auth,owner_verifier=self.owner)
        with self.assertRaises(Denied):
            install_release_check_approval(legacy,OwnerPortal(legacy,self.owner),self.binding.admission)
        self.assertEqual(legacy._policy(self.actor,req),'DENY')
        self.assertNotIn(SERVICE,legacy.adapters)
        self.assertFalse(hasattr(legacy,'_release_check_approval'))

    def test_unified_private_authority_never_falls_back_or_shadows(self):
        from unittest.mock import patch
        from fortis_approvals.extensions.release_check_approval import (
            SERVICE,OPERATIONS,ReleaseCheckApproval,install_release_check_approval)
        self._exact_history_fixture(portal_phases=True)
        core=self.core;adapter=core._release_check_approval
        pins=dict(core.policies);authority=core.authority
        req=adapter.request(str(uuid.uuid4()),self.owner.owner,self.actor,self.job,'a'*64)
        self.assertEqual(core._policy(self.actor,req),'ASK')
        self.assertIs(install_release_check_approval(core,self.base,self.binding.admission,self.binding.history),adapter)
        self.assertEqual(core.policies,pins);self.assertIs(core.authority,authority)
        for change in (
                patch.object(core,'_release_check_approval',None),
                patch.dict(core.adapters,{SERVICE:object()}),
                patch.dict(core.policies,{(SERVICE,'approve'):'ALLOW'}),
                patch.object(core,'_composing',True)):
            with change:self.assertEqual(core._policy(self.actor,req),'DENY')
        self.assertEqual(core._policy(self.actor,{**req,'operation':'unknown'}),'DENY')
        # A legacy exact DENY cannot be shadowed by the technical dispatcher.
        # The existing snapshot validator is exercised separately; here the
        # snapshot result is synthetic to isolate the dispatch rule.
        coord=(self.actor,SERVICE,'approve','fortis-approvals')
        with patch.object(core,'_snapshot',return_value=(0,{}, {coord:'DENY'})):
            self.assertEqual(core._policy(self.actor,req),'DENY')
            self.assertEqual(adapter.policy(self.actor,req),'DENY')
        with patch.object(core,'authority',None):
            self.assertEqual(core._policy(self.actor,req),'DENY')
        with patch.dict(core.policies,{(SERVICE,'approve'):'ALLOW'}):
            with self.assertRaises(Denied):
                install_release_check_approval(core,self.base,self.binding.admission,self.binding.history)
        self.assertEqual(core.policies,pins);self.assertIs(core.authority,authority)

    def test_missing_executor_row_after_approval_is_unknown(self):
        code,response=self.request('POST',PREFIX+'/finish',self.finish_body())
        self.assertEqual(200,code)
        held=json.loads(next(response))
        response.close()
        self.assertEqual('HELD',held['state'])
        self.client.row=None
        self.portal=self.compose()
        code,result=self.json_call('GET',PREFIX+'/by-release/'+self.job['releaseId'])
        self.assertEqual((200,'UNKNOWN'),(code,result['state']))
        self.assertEqual(403,self.json_call('POST',PREFIX+'/begin',{'job':self.job})[0])
        self.assertEqual((1,0),(self.client.accepts,self.client.releases))

    def test_policy_change_after_accept_no_release(self):
        code,response=self.request('POST',PREFIX+'/finish',self.finish_body())
        self.assertEqual(200,code)
        self.core.policies[self.coordinate]='DENY'
        list(response)
        self.assertEqual(0,self.client.releases)
        self.assertEqual('HELD',self.client.row['state'])

    def test_no_new_grant_or_default_route_or_weak_proof(self):
        self.core.policies[self.coordinate]='DENY'
        self.assertEqual(403,self.json_call('POST',PREFIX+'/begin',{'job':self.job})[0])
        self.core.policies[self.coordinate]='ASK'
        self.assertEqual(403,self.json_call('POST',PREFIX+'/finish',self.finish_body(uv=False))[0])
        self.assertEqual(0,self.client.accepts)
        self.portal=self.compose(False)
        self.assertEqual(404,self.json_call('POST',PREFIX+'/begin',{'job':self.job})[0])

    def test_manifest_drift_after_owner_decision_before_effect(self):
        body=self.finish_body()
        self.admission_digest='e'*64
        self.assertEqual(403,self.json_call('POST',PREFIX+'/finish',body)[0])
        self.assertEqual(0,self.client.accepts)

    def test_callback_never_after_close_failure_or_iterator_error(self):
        for kind in ('close','iterator','early'):
            called=[]
            class Body:
                def __iter__(self):return self
                def __next__(self):
                    if kind=='iterator':raise RuntimeError('iterator')
                    raise StopIteration
                def close(self):
                    if kind=='close':raise RuntimeError('close')
            app=MaintenanceIngress(lambda *_:Body(),self.gate,classify=lambda _:RouteAdmission(False),
                    after_response=lambda _:lambda:called.append(True))
            response=app({},lambda *_:None)
            if kind=='early':response.close()
            else:
                with self.assertRaises(RuntimeError):list(response)
            self.assertEqual([],called)
            self.assertEqual(0,self.gate.drain_status()['reservations'])

class ReleaseStartupTests(unittest.TestCase):
    def test_next_epoch_enrollment_exact_choices_and_only_reviewed_additions(self):
        from fortis_approvals.integrations.registry_contracts.semantic_wire import (
            SemanticEnrollment,ContextEnrollment,MergeContextGrant,enrollment_choices)
        from fortis_approvals.extensions.composite_authority import (
            project_enrollment_review_authority,enrollment_addition_coordinates)
        owner='fixture-owner'
        source='a'*64
        next_source='b'*64
        def row(op,actor=owner,target='fortis-approvals',repository='AlexPastukhh/fortis-approvals'):
            return {'actor':actor,'service':'release','operation':op,'target':target,
                    'subject':{'repository':repository}}
        def semantic(rows,source):
            rows=sorted(rows,key=sc.canonical)
            return SemanticEnrollment(rows,source_digest=source,expected_digest=sc.digest(
                {'schemaVersion':1,'sourceDigest':source,'grants':rows}))
        from fortis_approvals.extensions.composite_contract import definition
        grant=MergeContextGrant(owner,'fortis-approvals','registry','register_merge','fortis-approvals',
            'AlexPastukhh/fortis-approvals',definition('release','merge_and_register').definition_digest)
        def context(source):
            return ContextEnrollment((grant,),source_digest=source,expected_digest=sc.digest(
                {'schemaVersion':1,'sourceDigest':source,'grants':[grant.record()]}))
        retained=[row('merge_and_register'),row('merge_and_register',actor='other-owner')]
        additions=[row('check_ordinary'),row('read_handoff')]
        old=semantic(retained,source);new=semantic(retained+additions,next_source)
        old_c=context(source);new_c=context(next_source)
        review={'schemaVersion':3,'ownerPrincipal':owner}
        scope={'compositeContext':old_c.sha,'semanticScope':old.sha}
        coords=sorted(old.coordinates()|{tuple(grant.record()[k]) for k in ('parent','child')})
        incumbent={'baseline':[[list(k),'DENY'] for k in coords],
                   'choices':[[list(k),['ASK','DENY']] for k in coords],'scope':scope}
        def project(s,review=review):
            return project_enrollment_review_authority(incumbent,
                expected_predecessor_digest=sc.digest(incumbent),previous_context=old_c,
                previous_semantic=old,enrollment=new_c,semantic=s,review=review)
        successor=project(new)
        self.assertEqual(len(successor['baseline']),len(incumbent['baseline'])+2)
        baseline={tuple(k):v for k,v in successor['baseline']}
        choices={tuple(k):v for k,v in successor['choices']}
        for op,expected in [('check_ordinary',{'DENY','ASK'}),('read_handoff',{'DENY','ALLOW'})]:
            key=(owner,'release',op,'fortis-approvals')
            self.assertEqual('DENY',baseline[key])
            self.assertEqual(expected,enrollment_choices(key))
            self.assertEqual(sorted(expected),choices[key])
        self.assertEqual(incumbent['choices'],[[k,v] for k,v in successor['choices'] if tuple(k) in coords])
        # New installations may enroll the separate PREPARE coordinate;
        # historical two-coordinate epochs still hash to the same authority.
        triple=semantic(retained+additions+[row('prepare_ordinary')],next_source)
        prepared=project(triple)
        key=(owner,'release','prepare_ordinary','fortis-approvals')
        self.assertEqual(dict((tuple(k),v) for k,v in prepared['baseline'])[key],'DENY')
        self.assertEqual(dict((tuple(k),v) for k,v in prepared['choices'])[key],['ALLOW','DENY'])
        extended=project_enrollment_review_authority(successor,
            expected_predecessor_digest=sc.digest(successor),previous_context=new_c,
            previous_semantic=new,enrollment=new_c,semantic=triple,review=review)
        self.assertEqual(extended,prepared)
        for rows in (retained+additions[:1],retained[1:]+additions,
                     retained+[row('check_ordinary',actor='other-owner'),additions[1]],
                     retained+additions+[row('check_ordinary',actor='other-owner')],
                     retained+[row('prepare_ordinary')],
                     retained+additions+[row('prepare_ordinary',actor='other-owner')]):
            with self.assertRaises(Denied):project(semantic(rows,next_source))
        for bad in (None,{'schemaVersion':2,'ownerPrincipal':owner},
                    {'schemaVersion':3,'ownerPrincipal':'other-owner'}):
            with self.assertRaises(Denied):project(new,bad)
        for bad in (row('check_ordinary',target='other-target'),
                    row('read_handoff',repository='Other/repo')):
            with self.assertRaises(Denied):semantic(retained+[bad],next_source)

    def test_full_reviewed_epoch_55_to_62_retains_context5_and_defaults_deny(self):
        from fortis_approvals.integrations.registry_contracts import semantic_wire as wire
        from fortis_approvals.extensions import composite_authority as gateway
        from fortis_approvals.integrations.registry_contracts import maintenance_contract
        from fortis_approvals.extensions import ordinary_handoff_readback
        self.assertIs(gateway.enrollment_addition_coordinates,wire.enrollment_addition_coordinates)
        self.assertIs(ordinary_handoff_readback.resolve_launch_context,maintenance_contract.resolve_launch_context)
        owner='fixture-owner';repo='AlexPastukhh/fortis-approvals';target='fortis-approvals'
        def row(service,op,actor=owner,subject=None):
            return dict(actor=actor,service=service,operation=op,target=target,
                        subject=subject or {'repository':repo})
        def subject(n):
            return dict(repository=repo,targetId='fixture-'+str(n),environment='test')
        retained=[row('registry','get_component',subject=subject(n)) for n in range(49)]
        retained += [row('release','merge_and_register'),row('release','merge_and_register','other-owner')]
        retained += [row('registry',op,subject=subject(0)) for op in
                     ('begin_release_group','begin_release','report_release_results','report_release_result')]
        grants=[wire.ContextGrant(owner,'begin_release_group',target,target,repo,
                    subject(n)['targetId'],'test',wire.definition('registry','begin_release_group').definition_digest)
                for n in range(3)]
        grants += [wire.MergeContextGrant(owner,target,service,op,target,repo,
                    wire.definition('release','merge_and_register').definition_digest)
                   for service,op in (('github','merge_pull_request'),('registry','register_merge'))]
        context_rows=[g.record() for g in grants]
        def pin(rows,source):
            return sc.digest(dict(schemaVersion=1,sourceDigest=source,grants=sorted(rows,key=sc.canonical)))
        def sem(rows,source='b'*64):
            return wire.SemanticEnrollment(rows,source_digest=source,expected_digest=pin(rows,source))
        def ctx(rows,source='b'*64):
            return wire.ContextEnrollment.from_reviewed_rows(rows,source_digest=source,expected_digest=pin(rows,source))
        old=sem(retained,'a'*64);old_c=ctx(context_rows,'a'*64);new_c=ctx(context_rows)
        additions=[row(service,op) for service,op in sorted(wire.HANDOFF_CHOICES)]
        new=sem(retained+additions)
        self.assertEqual((len(old.metadata()['grants']),len(new.metadata()['grants']),len(new_c.metadata()['grants'])),(55,62,5))
        self.assertEqual(old_c.metadata()['grants'],new_c.metadata()['grants'])
        self.assertEqual({sc.canonical(r) for r in retained},{sc.canonical(r) for r in new.metadata()['grants'] if
                         (r['service'],r['operation']) not in wire.HANDOFF_CHOICES})
        coords=sorted(old.coordinates()|{tuple(r[k]) for r in context_rows for k in ('parent','child')})
        incumbent=dict(baseline=[[list(k),'ALLOW' if k[2]=='get_component' else 'DENY'] for k in coords],
                       choices=[[list(k),['ALLOW','ASK','DENY']] for k in coords],
                       scope={'compositeContext':old_c.sha,'semanticScope':old.sha})
        review={'schemaVersion':3,'ownerPrincipal':owner}
        def project(s=new,c=new_c,r=review):
            return gateway.project_enrollment_review_authority(incumbent,
                expected_predecessor_digest=sc.digest(incumbent),previous_context=old_c,previous_semantic=old,
                enrollment=c,semantic=s,review=r)
        result=project()
        self.assertEqual([r for r in result['baseline'] if tuple(r[0]) in coords],incumbent['baseline'])
        self.assertEqual([r for r in result['choices'] if tuple(r[0]) in coords],incumbent['choices'])
        baseline={tuple(k):v for k,v in result['baseline']};choices={tuple(k):v for k,v in result['choices']}
        self.assertEqual(len(baseline),len(coords)+7)
        for service,op in wire.HANDOFF_CHOICES:
            key=(owner,service,op,target)
            self.assertEqual(baseline[key],'DENY')
            self.assertEqual(choices[key],sorted(wire.HANDOFF_CHOICES[service,op]))
        for bad in (None,{'schemaVersion':2,'ownerPrincipal':owner},
                    {'schemaVersion':3,'ownerPrincipal':'other-owner'}):
            with self.assertRaises(Denied):project(r=bad)
        for rows in (retained[1:]+additions,retained+additions[:-1],
                     retained+[{**r,'actor':'other-owner'} for r in additions],
                     retained+[{**r,'actor':'unknown-owner'} for r in additions]):
            with self.assertRaises(Denied):project(s=sem(rows))
        with self.assertRaises(Denied):project(c=ctx(context_rows[:-1]))
        for changes in ({'target':'other-target'},{'subject':{'repository':'Other/repo'}}):
            with self.assertRaises(Denied):sem(retained+[{**r,**changes} for r in additions])

    def test_explicit_binding_requires_reviewed_successor_before_state_creation(self):
        from fortis_approvals.r7_unified_server import create_servers
        from fortis_approvals.r7_unified_candidate import build_r7_unified_candidate
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as root:
            state=Path(root)/'uncreated'
            with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_STARTUP_BINDING_REQUIRED'):
                create_servers(state=state,grant_path=None,sonar_token_path=None,
                    cert_path=None,key_path=None,region='eu',organizations=(),
                    project_key='fixture',release_handoff=object())
            with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_STARTUP_BINDING_REQUIRED'):
                build_r7_unified_candidate(state=state,owner_origin='http://localhost:19203',
                    ingress_host='host.docker.internal:19204',ingress_grant='fixture',
                    sonar_transport=None,organizations=(),release_handoff=object())
            self.assertFalse(state.exists())

    def test_startup_exact_authority_not_inferred_from_legacy_or_actor_rule(self):
        from types import SimpleNamespace
        from fortis_approvals.extensions.owner_release_handoff import require_release_handoff_authority
        actor='fixture-owner'
        target='fortis-approvals'
        choices={(actor,'release','merge_and_register',target):{'DENY','ASK'},
                 (actor,'release','check_ordinary'):{'DENY','ASK'}}
        core=SimpleNamespace(authority=SimpleNamespace(choices=choices,baseline={}))
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_EXACT_AUTHORITY_REQUIRED'):
            require_release_handoff_authority(core,actor,target)
        choices[(actor,'release','check_ordinary',target)]={'DENY','ASK'}
        with self.assertRaisesRegex(Denied,'RELEASE_HANDOFF_EXACT_AUTHORITY_REQUIRED'):
            require_release_handoff_authority(core,actor,target)
        choices[(actor,'release','read_handoff',target)]={'DENY','ALLOW'}
        with self.assertRaises(Denied):require_release_handoff_authority(core,actor,target)
        core.authority.baseline.update({(actor,'release',op,target):'DENY' for op in ('check_ordinary','read_handoff')})
        require_release_handoff_authority(core,actor,target)
        choices[(actor,'release','check_ordinary',target)].add('ALLOW')
        with self.assertRaises(Denied):require_release_handoff_authority(core,actor,target)
