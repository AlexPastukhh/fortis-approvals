"""Actual local Core/Registry and existing WSGI boundaries; no live grants."""
import copy
import unittest
from io import BytesIO
from unittest.mock import patch
from fortis_approvals.core import Authenticator, Denied
from fortis_approvals.extensions.semantic_access import SemanticAccess,SemanticRepoBroker,READ,WRITE
from fortis_approvals.extensions.semantic_owner_portal import SemanticOwnerPortal,PREFIX
from fortis_approvals.extensions.registry_single_binding import RegistrySingleAdapter
from fortis_approvals.extensions.maintenance_transport import MaintenanceRegistryTransport
from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
from fortis_approvals.extensions.maintenance_core import MaintenanceCoreMixin
from fortis_approvals.extensions.composite_executor import CompositeCoreMixin,GroupAdapter,Admission
from fortis_approvals.extensions.registry_group_binding import RegistryGroupBinding
from fortis_approvals.extensions.merge_register import MergeRegisterAdapter,MergeRegisterBinding
from fortis_approvals.extensions import composite_journal as journal
from fortis_approvals.extensions.owner_policy_engine_v2 import UnifiedPolicyCore
from fortis_approvals.read_approval import install_owner_read_approval
from fortis_approvals.repo_action_contract import RepoIntentBroker
from fortis_approvals.repo_ingress import RepoIngress
from fortis_approvals.owner_portal import OwnerPortal
from fortis_approvals.synthetic import SyntheticAdapter
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc
from fortis_approvals.tests import test_registry_source_lineage as fixture
from fortis_approvals.tests import test_maintenance_gate as maintenance
from fortis_approvals.tests.test_core import SyntheticOwnerVerifier
from fortis_approvals.tests.test_merge_register import FakeProvider
from fortis_approvals.tests.test_registry_state_journal import uid


class Owner(SyntheticOwnerVerifier):
    origin='http://localhost:18990'
    def session(self,token,csrf=None):
        if token!='owner-session' or csrf not in (None,'csrf'):
            raise Denied('OWNER_SESSION_REQUIRED')
        return {'owner':'owner','csrf':'csrf'}


class LocalCore(MaintenanceCoreMixin,CompositeCoreMixin,UnifiedPolicyCore):
    pass


class SemanticAccessTests(fixture.LineageFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.domain.register_source(self.transition())
        self.service.authorize=lambda a,op,s:a in ('agent-1','owner-actor') and s.get('targetId')!='hidden'
        self.ctrl=maintenance.Controller(self.instance,self.witness['scopeDigest'])
        self.gate=MaintenanceGate(instance_id=self.instance,scope_digest=self.witness['scopeDigest'],
                generation=maintenance.OLD,read_interlock=self.ctrl.read,read_holds=self.domain.maintenance_snapshot)
        self.ready=True
        self.hidden=set()
        self.auth=Authenticator({'machine-secret':'agent-1','owner-fixture-secret':'owner-actor',
                                 'other-secret':'other'})
        self.owner=Owner()
        self.transport=MaintenanceRegistryTransport(self.service,self.gate,preflight=lambda *_:True)
        self.single=RegistrySingleAdapter(self.transport,authorize=lambda a,p:a in ('agent-1','owner-actor'),
                provenance=lambda a:'OWNER_DIRECT' if a=='owner-actor' else 'OWNER_TRANSCRIBED',
                profile_reader=lambda:self.domain.snapshot()['profileDigest'])
        self.group=RegistryGroupBinding(transport=self.transport,admission=lambda *_:Admission('ASK',True,'ALLOW','a'*64),
                 provenance=lambda a:'OWNER_DIRECT' if a=='owner-actor' else 'OWNER_TRANSCRIBED',
                 profile_digest=sc.digest(self.successor))
        self.adapter=GroupAdapter(binding=self.group,ordinary=self.single)
        self.provider=FakeProvider()
        self.mergebinding=MergeRegisterBinding(provider=self.provider,registry=self.domain,
             admission=lambda a,t,s:Admission('ASK',True,'ASK' if s['ordinal']==0 else 'ALLOW','a'*64),
             effect_guard=lambda _:True)
        self.mergeadapter=MergeRegisterAdapter(binding=self.mergebinding)
        policies={(a,s,o,'scope'):('ASK' if (s,o) in WRITE else 'ALLOW')
                  for a in ('agent-1','owner-actor') for s,o in READ|WRITE}
        for a in ('agent-1','owner-actor'):
            policies[(a,'registry','report_release_result','scope')]='ALLOW'
            policies[(a,'registry','get_component','scope')]='ASK'
            policies[(a,'github','list_pull_requests','fortis-approvals')]='ALLOW'
            policies[(a,'github','list_branches','fortis-approvals')]='ALLOW' if a=='agent-1' else 'ASK'
        self.core=LocalCore(self.root/'core.sqlite',adapters={'registry':self.adapter,'release':self.mergeadapter,
              'github':SyntheticAdapter(self.root/'github-fixture.sqlite')},policies=policies,authenticator=self.auth,owner_verifier=self.owner,clock=lambda:100)
        self.core.bind_maintenance(self.gate)
        self.adapter.core=self.single.core=self.mergeadapter.core=self.core
        self.group.adapter=self.adapter;self.mergebinding.adapter=self.mergeadapter
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE');journal.install_schema(db)
        self.core.install_policy_authority({k:{'ALLOW','ASK','DENY'} for k in policies})
        self.base=RepoIntentBroker(self.core,actor_operations={})
        self.portal=OwnerPortal(self.core,self.owner)
        self.approval=install_owner_read_approval(self.core,self.base,self.portal)
        self.access=SemanticAccess(self.core,self.transport,self.gate,grant=self.grant,
                  owner_actor=lambda name:'owner-actor' if name=='owner' else None,ready=lambda *_:self.ready)
        self.access.bind_existing_read_approval(self.approval)
        self.broker=SemanticRepoBroker(self.base,self.access)
        self.ingress=RepoIngress(self.broker,host='localhost:18992',allow_http_local_test=True,max_bytes=32768)
        self.pr=self.merge()['proposal']
        self.ownerportal=SemanticOwnerPortal(self.portal,self.access,repository=self.scope['repository'],
                        target='scope',discovery=lambda *_:[copy.deepcopy(self.pr)])

    def grant(self,a,s,o,t,subject):
        return a in ('agent-1','owner-actor') and t==('fortis-approvals' if s=='github' else 'scope') and subject['repository']==self.scope['repository'] and subject.get('targetId') not in self.hidden

    def query(self,op='list_components',params=None,service='registry'):
        return {'requestId':uid(),'service':service,'operation':op,'target':'scope','reason':'fixture',
                'params':params if params is not None else {'repository':self.scope['repository'],'page':{'limit':10,'cursor':None}}}

    def http(self,path,data,*,owner=False,extra=None):
        raw=sc.canonical(data).encode()
        env={'HTTP_HOST':'localhost:18990' if owner else 'localhost:18992',
             'REQUEST_METHOD':'POST','PATH_INFO':path,'QUERY_STRING':'','REMOTE_ADDR':'127.0.0.1',
             'wsgi.url_scheme':'http','wsgi.input':BytesIO(raw),'CONTENT_TYPE':'application/json',
             'CONTENT_LENGTH':str(len(raw))}
        if owner:env.update(HTTP_ORIGIN=self.owner.origin,HTTP_COOKIE='fortis_owner=owner-session',HTTP_X_FORTIS_CSRF='csrf')
        else:env['HTTP_AUTHORIZATION']='Bearer machine-secret'
        env.update(extra or {})
        codes=[]
        result=b''.join((self.ownerportal if owner else self.ingress)(env,lambda status,h:codes.append(int(status[:3]))))
        return codes[0],sc.loads_strict(result)

    def test_passive_read_machine_owner_same_registry_no_core_rows(self):
        q=self.query()
        before=self.core.owner_list()
        a=self.http('/v1/reads',q)
        b=self.http(PREFIX+'/read',q,owner=True)
        self.assertEqual(a[0],200);self.assertEqual(b[0],200)
        self.assertEqual(a[1]['data'],b[1]['data'])
        self.assertEqual(before,self.core.owner_list())
        self.assertEqual(self.core.owner_list(pending=False),[])

    def test_frozen_native_branch_read_is_passive_but_ask_is_not(self):
        from unittest.mock import Mock
        from fortis_approvals.workflow.adapters import NativeGitHubAdapter
        from fortis_approvals.integrations.github.pilot import GitHubPilotConfig
        from fortis_approvals.tests.test_maintenance_boundaries import blocked_fixture,gate_for
        ctrl,holds=blocked_fixture()
        self.access.gate=gate_for(ctrl,holds)
        transport=Mock()
        transport.request.return_value=[{'name':'main','commit':{'sha':'a'*40},'protected':True}]
        self.base.read_adapters['github']=NativeGitHubAdapter(transport,
            config=GitHubPilotConfig('Owner','fortis-approvals'),root=self.root,
            actor='agent-1',backend=None,store=None,observation_core=self.core)
        self.base.actor_read_operations.update({a:frozenset({('github','list_branches')})
            for a in ('agent-1','owner-actor')})
        q={**self.query('list_branches',{'page':1,'perPage':1},service='github'),
           'target':'fortis-approvals'}
        before={p.name:p.read_bytes() for p in self.root.glob('*.sqlite')}
        status,out=self.http('/v1/reads',q)
        self.assertEqual(status,200,out)
        self.assertEqual(out['data']['items'][0]['name'],'main')
        self.assertEqual(transport.request.call_args.args[0],'GET')
        self.assertEqual(self.http('/v1/reads',q,extra={
            'HTTP_AUTHORIZATION':'Bearer owner-fixture-secret'})[0],403)
        self.assertEqual(self.http('/v1/reads',q,extra={
            'HTTP_AUTHORIZATION':'Bearer other-secret'})[0],403)
        with self.assertRaises(Denied):
            self.base.read('owner-fixture-secret',q,passive_only=True)
        holds['snapshotRevision']+=1
        holds['holds'][0]['blockedOperations']=[{'service':'github','operation':'list_branches'}]
        self.assertEqual(self.http('/v1/reads',q)[0],403)
        self.assertEqual(transport.request.call_count,1)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.glob('*.sqlite')})
        self.assertEqual(self.core.owner_list(),[])

    def test_wrong_scope_wrong_route_and_csrf(self):
        q=self.query()
        self.assertEqual(self.http('/v1/actions',q)[0],403)
        self.assertEqual(self.http(PREFIX+'/read',q,owner=True,extra={'HTTP_X_FORTIS_CSRF':'bad'})[0],403)
        self.assertEqual(self.http('/v1/reads',{**q,'target':'other'})[0],403)
        self.assertEqual(self.http('/v1/reads',q,extra={'HTTP_AUTHORIZATION':'Bearer other-secret'})[0],403)
        self.assertEqual(self.http('/v1/reads',{**q,'actor':'owner-actor'})[0],403)
        self.assertEqual(self.core.owner_list(),[])

    def test_one_shot_read_ask_both_actor_types_and_original_uuid(self):
        for owner in (False,True):
            q=self.query('get_component',{'subject':self.subjects[0]})
            path=PREFIX+'/read' if owner else '/v1/reads'
            status,out=self.http(path,q,owner=owner)
            self.assertEqual(out['state'],'PENDING')
            self.assertNotIn('data',out)
            row=self.core._read(q['requestId'])
            self.assertEqual(row['actor'],'owner-actor' if owner else 'agent-1')
            self.core.owner_decide(q['requestId'],'approve',self.owner.proof(q['requestId'],row['fingerprint'],'approve'))
            status,out=self.http(path,q,owner=owner)
            self.assertEqual(status,200)
            self.assertEqual(out['data']['data']['subject'],self.subjects[0])
            self.assertEqual(self.http(path,q,owner=owner)[0],403)

    def test_internal_allow_only_never_materializes_ask(self):
        q=self.query('get_component',{'subject':self.subjects[0]})
        before=self.core.owner_list(pending=False)
        with self.assertRaisesRegex(Denied,'POLICY_DENIED'):
            self.access.read('owner-actor',q,allow_only=True)
        self.assertEqual(self.core.owner_list(pending=False),before)
        self.assertEqual(self.core.owner_list(),[])
        allowed=self.query('list_components')
        self.assertIn('data',self.access.read('owner-actor',allowed,allow_only=True))
        self.assertEqual(self.core.owner_list(pending=False),before)

    def test_owner_passive_route_denies_ask_without_core_or_provider_effect(self):
        before={p.name:p.read_bytes() for p in self.root.glob('*.sqlite')}
        q=self.query('get_component',{'subject':self.subjects[0]})
        with patch.object(self.transport,'read',wraps=self.transport.read) as provider:
            code,out=self.http(PREFIX+'/read-passive',q,owner=True)
            self.assertEqual((code,out),(403,{'error':'READ_APPROVAL_REQUIRED'}))
            self.assertEqual(provider.call_count,0)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.glob('*.sqlite')})
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])
        # The same exact query can be explicitly requested through the
        # existing ASK path; passive refresh never consumes the approval.
        code,out=self.http(PREFIX+'/read',q,owner=True)
        self.assertEqual((code,out['state']),(200,'PENDING'))
        row=self.core._read(q['requestId'])
        self.core.owner_decide(q['requestId'],'approve',self.owner.proof(q['requestId'],row['fingerprint'],'approve'))
        approved={p.name:p.read_bytes() for p in self.root.glob('*.sqlite')}
        self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True)[0],403)
        self.assertEqual(self.core._read(q['requestId'])['state'],'EXECUTED')
        self.assertEqual(approved,{p.name:p.read_bytes() for p in self.root.glob('*.sqlite')})
        code,out=self.http(PREFIX+'/read',q,owner=True)
        self.assertEqual(code,200,out)
        self.assertEqual(out['data']['data']['subject'],self.subjects[0])

    def test_owner_original_read_after_session_restart_uses_exact_one_shot(self):
        # The synthetic verifier signs 'test-owner', while the generic
        # fixture session normally names 'owner'. Model a consistent
        # authenticated owner for this exact owner/receipt check.
        session=self.owner.session
        scoped=patch.object(self.owner,'session',side_effect=lambda *a,**kw:{**session(*a,**kw),'owner':'test-owner'})
        scoped.start();self.addCleanup(scoped.stop)
        self.access.owner_actor=lambda name:'owner-actor' if name=='test-owner' else None
        q=self.query('get_component',{'subject':self.subjects[0]})
        ident=q['requestId']
        code,out=self.http(PREFIX+'/read',q,owner=True)
        self.assertEqual((code,out['state']),(200,'PENDING'))
        with patch.object(self.transport,'read',wraps=self.transport.read) as reader:
            self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True)[0],403)
            row=self.core._read(ident)
            self.core.owner_decide(ident,'approve',self.owner.proof(ident,row['fingerprint'],'approve'))
            # No browser-side saved query or continuation object. Recreate
            # the Portal over the same durable Core, like a new session.
            self.ownerportal=SemanticOwnerPortal(self.portal,self.access,
                repository=self.scope['repository'],target='scope',discovery=lambda *_:[self.pr])
            self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True)[0],403)
            with patch.object(self.core,'_policy',return_value='ALLOW'):
                self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True)[0],403)
            with patch.object(self.access,'owner',return_value='agent-1'):
                self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True)[0],403)
            with patch.object(self.owner,'session',return_value={'owner':'other-owner','csrf':'csrf'}),patch.object(
                    self.access,'owner',return_value='owner-actor'):
                self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True)[0],403)
            self.assertEqual(self.http(PREFIX+'/read-original',
                {'requestId':ident,'query':q},owner=True)[0],403)
            self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True,
                extra={'HTTP_X_FORTIS_CSRF':'invalid'})[0],403)
            self.assertEqual(reader.call_count,0)
            code,out=self.http(PREFIX+'/read-original',{'requestId':ident},owner=True)
            self.assertEqual(code,200,out)
            self.assertEqual(out['requestId'],ident)
            self.assertEqual(out['data']['data']['subject'],self.subjects[0])
            self.assertEqual(self.http(PREFIX+'/read-original',{'requestId':ident},owner=True),
                             (403,{'error':'OWNER_READ_APPROVAL_ALREADY_USED'}))
            self.assertEqual(reader.call_count,1)
        self.assertEqual(len(self.core.owner_list(pending=False)),1)
        self.assertEqual(self.core.owner_list(),[])

    def test_owner_passive_route_scope_csrf_and_policy_change(self):
        q=self.query()
        before={p.name:p.read_bytes() for p in self.root.glob('*.sqlite')}
        self.assertEqual(self.http(PREFIX+'/capabilities',{},owner=True,
            extra={'REQUEST_METHOD':'GET','CONTENT_LENGTH':'0'})[0],200)
        # Capability is not authorization for a later request.
        original=self.core._policy
        with patch.object(self.core,'_policy',return_value='ASK'):
            self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True),
                             (403,{'error':'READ_APPROVAL_REQUIRED'}))
        with patch.object(self.core,'_policy',return_value='DENY'):
            self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True)[0],403)
        self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True,
            extra={'HTTP_X_FORTIS_CSRF':'bad'})[0],403)
        self.assertEqual(self.http(PREFIX+'/read-passive',{**q,'target':'other'},owner=True)[0],403)
        self.assertEqual(self.http(PREFIX+'/read-passive',{**q,'allow_only':False},owner=True)[0],403)
        # A policy change during transport must not release stale data.
        transport=self.transport.read;changed=[False]
        def observe(*args):
            result=transport(*args);changed[0]=True;return result
        with patch.object(self.transport,'read',side_effect=observe),patch.object(
                self.core,'_policy',side_effect=lambda a,b:'ASK' if changed[0] else original(a,b)):
            self.assertEqual(self.http(PREFIX+'/read-passive',q,owner=True)[0],403)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.glob('*.sqlite')})
        code,out=self.http(PREFIX+'/read-passive',q,owner=True)
        self.assertEqual(code,200,out)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.glob('*.sqlite')})

    def test_owner_and_machine_write_provenance(self):
        q=self.query('report_release_result',self.report())
        status,result=self.http(PREFIX+'/submit',q,owner=True)
        self.assertEqual((status,result['state']),(200,'EXECUTED'))
        self.assertEqual(self.component()['ownerReported']['assertionSource'],'OWNER_DIRECT')
        q=self.query('report_release_result',self.report())
        status,result=self.http('/v1/actions',q)
        self.assertEqual((status,result['state']),(200,'EXECUTED'))
        self.assertEqual(self.component()['ownerReported']['assertionSource'],'OWNER_TRANSCRIBED')

    def test_begin_ask_same_core_no_effect_before_owner(self):
        q=self.query('begin_release',self.params())
        status,result=self.http('/v1/actions',q)
        self.assertEqual((status,result['state']),(202,'PENDING'))
        self.assertIsNone(self.component()['activeAttempt'])
        row=self.core._read(q['requestId'])
        out=self.core.owner_decide(q['requestId'],'approve',self.owner.proof(q['requestId'],row['fingerprint'],'approve'))
        self.assertEqual(out['state'],'EXECUTED')
        self.assertEqual(self.component()['activeAttempt']['attemptId'],q['requestId'])

    def test_active_hold_read_owner_and_machine_scope_and_no_core_effect(self):
        q=self.query('begin_release',self.params())
        status,out=self.http('/v1/actions',q)
        self.assertEqual((status,out['state']),(202,'PENDING'))
        row=self.core._read(q['requestId'])
        self.core.owner_decide(q['requestId'],'approve',
            self.owner.proof(q['requestId'],row['fingerprint'],'approve'))
        self.assertIsNotNone(self.component()['activeAttempt'])
        read=self.query('get_maintenance_status',{'repository':self.scope['repository']})
        before=self.core.owner_list(pending=False)
        owner=self.http(PREFIX+'/read',read,owner=True)
        machine=self.http('/v1/reads',read)
        self.assertEqual(owner[0],200)
        self.assertEqual(machine[0],200)
        self.assertEqual(owner[1]['data'],machine[1]['data'])
        data=machine[1]['data']['data']
        self.assertEqual(data['status'],'NORMAL')
        self.assertEqual(data['holds'][0]['subject'],self.subjects[0])
        self.assertEqual(data['holds'][0]['attemptId'],q['requestId'])
        self.assertEqual(before,self.core.owner_list(pending=False))
        # A hold hidden at the Gateway boundary must not be leaked.
        self.hidden.add(self.subjects[0]['targetId'])
        denied=self.http('/v1/reads',read)
        self.assertEqual(denied[0],403)
        self.assertNotIn('data',denied[1])
        # A narrower service-side view deliberately withholds all aggregates.
        self.hidden.clear()
        self.service.authorize=lambda a,op,s:s.get('targetId')!=self.subjects[0]['targetId']
        restricted=self.http('/v1/reads',read)
        self.assertEqual(restricted[0],200)
        partial=restricted[1]['data']['data']
        self.assertEqual(partial['status'],'UNKNOWN')
        self.assertIsNone(partial['holds'])
        self.assertIsNone(partial['blockedOperations'])

    def test_narrow_enrollment_cannot_merge_scope_expanding_edge(self):
        from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
        repo=self.scope['repository']
        coord={'actor':'owner-actor','service':'release',
               'operation':'merge_and_register','target':'scope'}
        grants=[{**coord,'subject':{'repository':repo}},
                {**coord,'subject':self.subjects[0]}]
        source='9'*64
        envelope={'schemaVersion':1,'sourceDigest':source,
                  'grants':sorted(grants,key=sc.canonical)}
        enrollment=SemanticEnrollment(grants,source_digest=source,
                                      expected_digest=sc.digest(envelope))
        self.access.grant=enrollment.allows
        allowed=self.query('merge_and_register',self.pr,service='release')
        self.assertEqual(self.access.authorize('owner-actor',allowed,read=False),'ASK')
        proposal=self.merge(targets=[{'subject':s,'actions':['image-rebuild']}
                                     for s in self.subjects])['proposal']
        denied=self.query('merge_and_register',proposal,service='release')
        before=self.domain.snapshot()
        status,out=self.http(PREFIX+'/submit',denied,owner=True)
        self.assertEqual(status,403)
        self.assertEqual(out,{'error':'POLICY_DENIED','requestId':denied['requestId'],'preEffect':True})
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.core.owner_list(pending=False),[])
        self.assertEqual(self.domain.snapshot(),before)

    def test_submit_error_pre_effect_vs_existing_durable_request(self):
        q=self.query('begin_release',self.params())
        self.ready=False
        status,out=self.http(PREFIX+'/submit',q,owner=True)
        self.assertEqual(status,403)
        self.assertEqual(out,{'error':'PROVIDER_UNAVAILABLE','requestId':q['requestId'],'preEffect':True})
        self.assertEqual(self.core.owner_list(pending=False),[])
        self.ready=True
        status,out=self.http(PREFIX+'/submit',q,owner=True)
        self.assertEqual((status,out['state']),(200,'PENDING'))
        self.ready=False
        status,out=self.http(PREFIX+'/submit',q,owner=True)
        self.assertEqual(status,403)
        self.assertNotIn('preEffect',out)
        self.assertEqual(self.core._read(q['requestId'])['state'],'PENDING')

    def scan_status(self, ident=None):
        path=PREFIX+'/discover-status'+('/'+ident if ident else '')
        status,out=self.http(path,{},owner=True,
            extra={'REQUEST_METHOD':'GET','CONTENT_LENGTH':'0'})
        self.assertEqual(status,200,out)
        return out['attempt']

    def scan_prepare(self, ident=None, previous=None):
        ident=ident or uid()
        code,out=self.http(PREFIX+'/discover-prepare',
            {'requestId':ident,'previous':previous},owner=True)
        self.assertEqual(code,200,out)
        self.assertEqual((out['attempt']['requestId'],out['attempt']['state']),(ident,'RESERVED'))
        return ident

    def scan_ack(self, row):
        code,out=self.http(PREFIX+'/discover-ack',
            {'requestId':row['requestId'],'digest':row['digest']},owner=True)
        self.assertEqual(code,200,out)
        self.assertTrue(out['attempt']['acknowledged'])

    def scan(self, *, acknowledge=True):
        current=self.scan_status()
        ident=self.scan_prepare(previous=current['requestId'] if current else None)
        code,out=self.http(PREFIX+'/discover',{'requestId':ident},owner=True)
        row=self.scan_status(ident)
        if acknowledge:
            self.scan_ack(row)
        return code,out

    def test_discovery_read_failure_is_bounded_and_does_not_submit(self):
        from fortis_approvals.extensions.native_merge_discovery import NativeMergeDiscovery
        from fortis_approvals.integrations.github.gateway.transport import GitHubTransportError
        from fortis_approvals.integrations.github.gateway.adapter import GitHubAdapter
        from types import SimpleNamespace
        # Real scan/observe logic; provider reads isolated. No live credentials.
        reader=object.__new__(NativeMergeDiscovery)
        reader.repository=self.scope['repository']
        reader.adapter=SimpleNamespace(_project_branch=GitHubAdapter._project_branch)
        row={'number':42,'draft':False,'state':'open','merged':False,
             'head':{'sha':'a'*40},'base':{'ref':'main','sha':'b'*40}}
        self.ownerportal.discovery=reader
        before=self.domain.snapshot()
        with patch.object(reader,'_list',return_value=[row]),patch.object(
                reader,'_get',side_effect=GitHubTransportError(
                    'GITHUB_HTTP_403',signal='private-provider-detail')):
            status,out=self.scan()
        self.assertEqual((status,out),(500,{'error':'OUTCOME_UNCONFIRMED',
            'diagnostic':{'stage':'main','code':'GITHUB_HTTP_403','number':42}}))
        attempt=self.scan_status()
        self.assertEqual((attempt['state'],attempt['result'],attempt['mutations']),
                         ('NO_EFFECT',out['diagnostic'],[]))
        self.assertTrue(attempt['acknowledged'])
        with patch.object(reader,'_list',side_effect=RuntimeError('secret-text')):
            status,out=self.scan()
        self.assertEqual((status,out),(500,{'error':'OUTCOME_UNCONFIRMED',
            'diagnostic':{'stage':'inventory-initial','code':'RUNTIME_ERROR'}}))
        with patch.object(reader,'_list',side_effect=[[row],RuntimeError('secret-text')]),patch.object(
                reader,'_get',return_value={'name':'main','commit':{'sha':'c'*40}}):
            status,out=self.scan()
        self.assertEqual((status,out),(500,{'error':'OUTCOME_UNCONFIRMED',
            'diagnostic':{'stage':'inventory-final','code':'RUNTIME_ERROR'}}))
        with patch.object(reader,'_list',return_value=[row]),patch.object(
                reader,'_get',return_value={'name':'main','commit':{'sha':'c'*40}}):
            status,out=self.scan()
        self.assertEqual((status,out),(200,[{'number':42,'state':'BLOCKED','reason':'BASE_CHANGED'}]))
        self.assertEqual(self.core.owner_list(pending=True),[])
        self.assertEqual(self.core.owner_list(pending=False),[])
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.domain.snapshot(),before)

    def test_discovery_lost_submit_ack_remains_unknown_not_read_failure(self):
        submit=self.access.submit
        def lost_ack(*args,**kwargs):
            submit(*args,**kwargs)
            raise RuntimeError('private error after durable submit')
        with patch.object(self.access,'submit',side_effect=lost_ack):
            status,out=self.scan(acknowledge=False)
        self.assertEqual((status,out),(500,{'error':'OUTCOME_UNCONFIRMED'}))
        attempt=self.scan_status()
        self.assertEqual(attempt['state'],'UNKNOWN')
        self.assertFalse(attempt['acknowledged'])
        self.assertEqual(self.http(PREFIX+'/discover-ack',
            {'requestId':attempt['requestId'],'digest':attempt['digest']},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover-cancel',
            {'requestId':attempt['requestId']},owner=True)[0],409)
        self.pr={**self.pr,'headSha':'d'*40}
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':attempt['requestId']},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover',
            {'requestId':attempt['requestId']},owner=True)[0],409)
        rows=self.core.owner_list(pending=True)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['state'],'PENDING')
        self.assertEqual(attempt['mutations'],[{'kind':'SUBMIT','requestId':rows[0]['requestId']}])
        self.assertEqual(self.core.owner_list(pending=False),[])
        self.assertEqual(self.provider.calls,0)

    def test_discovery_reservation_ack_loss_fences_late_dispatch(self):
        # An old client cannot bypass durable admission with the former DTO.
        self.assertEqual(self.http(PREFIX+'/discover',{},owner=True)[0],403)
        self.assertIsNone(self.scan_status())
        self.assertEqual(self.core.owner_list(),[])
        # Before reserve insert, only status can say no current attempt;
        # no execute is possible without an admitted ticket.
        missing=uid()
        self.assertEqual(self.http(PREFIX+'/discover',{'requestId':missing},owner=True)[0],409)
        # Lost prepare ACK: discard reply and reconstruct a new Portal.
        ident=uid()
        self.http(PREFIX+'/discover-prepare',{'requestId':ident,'previous':None},owner=True)
        self.ownerportal=SemanticOwnerPortal(self.portal,self.access,
            repository=self.scope['repository'],target='scope',discovery=lambda *_:[self.pr])
        row=self.scan_status(ident)
        self.assertEqual((row['state'],row['mutations']),('RESERVED',[]))
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':None},owner=True)[0],409)
        code,out=self.http(PREFIX+'/discover-cancel',{'requestId':ident},owner=True)
        self.assertEqual((code,out['attempt']['state']),(200,'CANCELLED'))
        self.assertEqual(self.http(PREFIX+'/discover',{'requestId':ident},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':ident},owner=True)[0],409)
        self.scan_ack(out['attempt'])
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':missing,'previous':None},owner=True)[0],409)
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])
        self.scan_prepare(previous=ident)

    def test_discovery_complete_ack_loss_reads_original_and_requires_exact_ack(self):
        ident=self.scan_prepare()
        # The HTTP response is lost after the owning result was committed.
        code,rows=self.http(PREFIX+'/discover',{'requestId':ident},owner=True)
        self.assertEqual(code,200,rows)
        self.ownerportal=SemanticOwnerPortal(self.portal,self.access,
            repository=self.scope['repository'],target='scope',discovery=lambda *_:[self.pr])
        attempt=self.scan_status(ident)
        self.assertEqual((attempt['state'],attempt['result']),('COMPLETE',rows))
        self.assertFalse(attempt['acknowledged'])
        self.assertEqual(attempt['mutations'],[{'kind':'SUBMIT','requestId':rows[0]['requestId']}])
        self.assertEqual(self.http(PREFIX+'/discover',{'requestId':ident},owner=True)[0],409)
        self.pr={**self.pr,'headSha':'d'*40}
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':ident},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover-ack',
            {'requestId':ident,'digest':'0'*64},owner=True)[0],409)
        self.assertEqual(self.core._read(rows[0]['requestId'])['state'],'PENDING')
        self.scan_ack(attempt)
        self.assertTrue(self.scan_status(ident)['acknowledged'])
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':None},owner=True)[0],409)
        newer=self.scan_prepare(previous=ident)
        code,changed=self.http(PREFIX+'/discover',{'requestId':newer},owner=True)
        self.assertEqual(code,200,changed)
        self.assertEqual(self.core._read(rows[0]['requestId'])['state'],'STALE')
        self.assertEqual(self.scan_status(ident)['result'],rows)
        self.assertEqual(self.provider.calls,0)

    def test_discovery_concurrent_tabs_and_original_running_fence(self):
        from threading import Event,Thread
        entered,release=Event(),Event()
        calls=[];results=[]
        def reader(*_):
            calls.append(1)
            entered.set()
            if not release.wait(5):
                raise RuntimeError('fixture timed out')
            return [self.pr]
        self.ownerportal.discovery=reader
        first=self.scan_prepare()
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':None},owner=True)[0],409)
        thread=Thread(target=lambda:results.append(self.http(PREFIX+'/discover',
            {'requestId':first},owner=True)))
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            running=self.scan_status(first)
            self.assertEqual(running['state'],'RUNNING')
            self.assertEqual(self.http(PREFIX+'/discover',{'requestId':first},owner=True)[0],409)
            self.assertEqual(self.http(PREFIX+'/discover-prepare',
                {'requestId':uid(),'previous':first},owner=True)[0],409)
            self.assertEqual(self.http(PREFIX+'/discover-cancel',{'requestId':first},owner=True)[0],409)
            self.assertEqual(self.http(PREFIX+'/discover-ack',
                {'requestId':first,'digest':running['digest']},owner=True)[0],409)
            self.assertEqual(self.core.owner_list(),[])
        finally:
            release.set();thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(calls,[1])
        self.assertEqual(results[0][0],200)
        self.assertEqual(len(self.core.owner_list()),1)
        self.assertEqual(self.scan_status(first)['state'],'COMPLETE')

    def test_discovery_parallel_reservations_have_one_winner(self):
        from threading import Barrier,Thread
        barrier=Barrier(2)
        results=[]
        ids=[uid(),uid()]
        def prepare(ident):
            barrier.wait(timeout=5)
            results.append((ident,self.http(PREFIX+'/discover-prepare',
                {'requestId':ident,'previous':None},owner=True)))
        threads=[Thread(target=prepare,args=(ident,)) for ident in ids]
        for thread in threads:thread.start()
        for thread in threads:thread.join(5)
        self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(sorted(result[0] for _,result in results),[200,409])
        winner=next(ident for ident,result in results if result[0]==200)
        self.assertEqual(self.scan_status()['requestId'],winner)
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])

    def test_discovery_error_before_core_insert_preserves_original_unknown(self):
        ident=self.scan_prepare()
        with patch.object(self.access,'submit',side_effect=RuntimeError('lost before insert')):
            code,out=self.http(PREFIX+'/discover',{'requestId':ident},owner=True)
        self.assertEqual((code,out),(500,{'error':'OUTCOME_UNCONFIRMED'}))
        row=self.scan_status(ident)
        self.assertEqual(row['state'],'UNKNOWN')
        self.assertEqual(len(row['mutations']),1)
        original=row['mutations'][0]
        self.assertEqual(original['kind'],'SUBMIT')
        with self.core._db() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM requests WHERE id=?',
                (original['requestId'],)).fetchone())
        # Absence of a child UUID alone cannot acknowledge a possibly
        # interrupted scan. A separate owning recovery remains necessary.
        self.assertEqual(self.http(PREFIX+'/discover-ack',
            {'requestId':ident,'digest':row['digest']},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':ident},owner=True)[0],409)
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])

    def test_discovery_interrupted_process_keeps_running_after_reopen(self):
        ident=self.scan_prepare()
        def interrupted(*_):
            raise SystemExit('fixture interrupted')
        self.ownerportal.discovery=interrupted
        with self.assertRaises(SystemExit):
            self.http(PREFIX+'/discover',{'requestId':ident},owner=True)
        self.ownerportal=SemanticOwnerPortal(self.portal,self.access,
            repository=self.scope['repository'],target='scope',discovery=lambda *_:[self.pr])
        row=self.scan_status(ident)
        self.assertEqual((row['state'],row['mutations']),('RUNNING',[]))
        self.assertEqual(self.http(PREFIX+'/discover-cancel',{'requestId':ident},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover',{'requestId':ident},owner=True)[0],409)
        self.assertEqual(self.http(PREFIX+'/discover-prepare',
            {'requestId':uid(),'previous':ident},owner=True)[0],409)
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])

    def test_discovery_status_readonly_policy_and_maintenance(self):
        from fortis_approvals.extensions.discovery_attempts import _TABLE
        with self.core._db() as db:
            before=db.execute("SELECT name FROM sqlite_master WHERE name=?",(_TABLE,)).fetchall()
        self.assertIsNone(self.scan_status())
        with self.core._db() as db:
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE name=?",(_TABLE,)).fetchall(),before)
        ident=self.scan_prepare()
        self.assertEqual(self.http(PREFIX+'/discover-status/'+ident,{},owner=True)[0],403)
        self.assertEqual(self.http(PREFIX+'/discover-cancel',{'requestId':ident},owner=True,
            extra={'HTTP_X_FORTIS_CSRF':'invalid'})[0],403)
        self.ctrl.available=False
        # Status is a local scoped read, not a GitHub read or a write.
        self.assertEqual(self.scan_status(ident)['state'],'RESERVED')
        self.assertEqual(self.http(PREFIX+'/discover',{'requestId':ident},owner=True)[0],403)
        self.assertEqual(self.http(PREFIX+'/discover-cancel',{'requestId':ident},owner=True)[0],403)
        self.assertEqual(self.scan_status(ident)['state'],'RESERVED')
        self.ctrl.available=True
        with patch.object(self.access,'discovery_authorizer',return_value=lambda:False):
            self.assertEqual(self.http(PREFIX+'/discover-status',{},owner=True,
                extra={'REQUEST_METHOD':'GET','CONTENT_LENGTH':'0'})[0],403)
            self.assertEqual(self.http(PREFIX+'/discover',{'requestId':ident},owner=True)[0],403)
        self.assertEqual(self.core.owner_list(),[])
        self.assertEqual(self.core.owner_list(pending=False),[])

    def test_discovery_dedup_terminal_rejection_no_auto_reproposal(self):
        status,first=self.scan()
        self.assertEqual(status,200)
        self.assertEqual(first[0]['state'],'PENDING')
        status,second=self.scan()
        self.assertEqual(first,second)
        row=self.core._read(first[0]['requestId'])
        self.core.owner_decide(row['requestId'],'reject',self.owner.proof(row['requestId'],row['fingerprint'],'reject'))
        status,third=self.scan()
        self.assertEqual(third[0]['state'],'REJECTED')
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(len(self.core.owner_list(pending=False)),1)

    def test_refresh_settles_changed_head_pending_without_touching_approval(self):
        status,first=self.scan()
        self.assertEqual((status,first[0]['state']),(200,'PENDING'))
        original=first[0]['requestId']
        self.pr={**self.pr,'headSha':'d'*40}
        status,second=self.scan()
        self.assertEqual((status,second[0]['state']),(200,'PENDING'))
        self.assertNotEqual(second[0]['requestId'],original)
        self.assertEqual(self.core._read(original)['state'],'STALE')
        self.assertEqual(self.provider.calls,0)

    def test_pending_duplicate_and_unknown_incident_overlay(self):
        q=self.query('begin_release',self.params())
        status,first=self.http('/v1/actions',q)
        self.assertEqual(status,202)
        status,second=self.http('/v1/actions',{**q,'requestId':uid(),'reason':'another refresh'})
        self.assertEqual(first,second)
        self.assertEqual(len(self.core.owner_list()),1)
        # Simulated lost acknowledgement after Core's actual dispatch;
        # no synthetic Registry hold/receipt is created.
        with patch.object(self.transport,'owner_write',side_effect=RuntimeError('lost ack')):
            row=self.core._read(q['requestId'])
            self.assertEqual(self.core.owner_decide(q['requestId'],'approve',
                self.owner.proof(q['requestId'],row['fingerprint'],'approve'))['state'],'UNCERTAIN')
        status,result=self.http('/v1/reads',self.query())
        self.assertEqual(status,200)
        row=next(r for r in result['data']['data']['items'] if r['subject']==self.subjects[0])
        self.assertEqual(row['planningState'],'UNKNOWN')
        self.assertEqual(row['incidentStatus'],'UNRESOLVED_RESULT')
        self.assertEqual(self.http('/v1/actions',self.query('report_release_result',self.report()))[0],403)
        self.assertIsNone(self.component()['activeAttempt'])

    def test_unavailable_or_scope_revoked_during_read_no_data(self):
        q=self.query()
        self.ready=False
        self.assertEqual(self.http('/v1/reads',q)[0],403)
        self.ready=True
        real=self.transport.read
        def changed(*args):
            out=real(*args);self.ready=False;return out
        with patch.object(self.transport,'read',side_effect=changed):
            status,out=self.http('/v1/reads',q)
        self.assertEqual(status,403);self.assertNotIn('data',out)

    def test_freeze_blocks_mutation_preserves_passive_read(self):
        self.ctrl.available=False
        self.assertEqual(self.http('/v1/reads',self.query())[0],403)
        self.assertEqual(self.http('/v1/actions',self.query('begin_release',self.params()))[0],403)
        self.assertEqual(self.core.owner_list(),[])


if __name__=='__main__':unittest.main()
