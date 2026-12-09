"""Actual local Core transactions; all adapter/provider responses are fixtures."""
import copy
import hashlib
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from contextlib import contextmanager, ExitStack, closing
from unittest.mock import patch

from fortis_approvals.core import Core, Authenticator, Denied
from fortis_approvals.extensions import bootstrap_delivery_history as h
from fortis_approvals.extensions.transition_authority import stored_authority_witness
from fortis_approvals.integrations.registry_contracts import source_lineage_contract as bc, semantic_contract as sc


def uid():return str(uuid.uuid4())


class HistoryFixture:
    """Bounded synthetic publication and mandatory post-Review sync."""
    def __init__(self,root,stack,proposal,*,body,authority='a'*64,merge='9'*40,repair=False,initial_head=None):
        self.now=bc.ORIGINAL_REVIEWED_AT-100
        self.root=Path(root);self.proposal=proposal;self.merge=merge;self.authority=authority
        class Adapter:
            def prepare(adapter,req):return self.preview
            def apply(adapter,req):
                if req['operation']=='create_pull_request':
                    with self.core._db() as db:
                        for state,detail in h.CREATE_EVENTS[2:4]:
                            self.core._event(db,req['requestId'],state,detail)
                if self.recover:
                    exc=RuntimeError('fixture lost receipt acknowledgement')
                    if self.recover in ('diagnostic','diagnostic-race'):
                        from fortis_approvals.workflow.error_diagnostics import record_adapter_failure
                        record_adapter_failure(self.core,req['requestId'],'WORKSPACE_ADAPTER',exc)
                        if self.recover=='diagnostic-race':
                            # Force the actual Core.reconcile winner before
                            # the original executor handles its exception.
                            self.core.reconcile(req['requestId'])
                    raise exc
                return self.result
            def receipt(adapter,ident):return self.result
            def confirm(adapter,ident,result):return result==self.result
        adapter=Adapter()
        self.core=Core(self.root/'core.sqlite',adapters={'workspace':adapter,'github':adapter},
            policies={coord:'ALLOW' for coord in (*h.PUBLICATION,('workspace','update_main_from_pr'))},
            authenticator=Authenticator({'fixture-only':h.ACTOR}),clock=lambda:self.now,policy_version='fixture|owner-policy-v2:11')
        with self.core._db() as db:
            db.executescript("""
            CREATE TABLE owner_local_policy_v2_meta(id INTEGER PRIMARY KEY,revision INTEGER,authority TEXT,legacy_digest TEXT);
            CREATE TABLE owner_local_policy_v2_rules(coordinate TEXT PRIMARY KEY,rule TEXT);
            CREATE TABLE owner_local_policy_v2_events(revision INTEGER PRIMARY KEY,event TEXT);
            CREATE TABLE owner_local_policy_v2_authority_epochs(id INTEGER PRIMARY KEY,revision INTEGER,old TEXT,new TEXT,choices TEXT);
            INSERT INTO owner_local_policy_v2_rules VALUES('fixture','ALLOW');
            INSERT INTO owner_local_policy_v2_events VALUES(11,'fixture');
            """)
            db.execute("INSERT INTO owner_local_policy_v2_meta VALUES(1,11,?,'legacy')",(authority,))
        from fortis_approvals.extensions.composite_journal import install_schema
        with self.core._db() as db:
            db.execute('BEGIN IMMEDIATE');install_schema(db)
        self.submit('workspace','inspect',{'task':'historical'}, {}, {'data':{}})
        old=self.witness()
        self.now=bc.ORIGINAL_MERGED_AT+10
        self.original=self.sync(292,bc.BASE_292,bc.HEAD_292,bc.MERGE_292,bc.ORIGINAL_SYNC_ID)
        after=self.witness()
        stack.enter_context(patch.multiple(bc,ORIGINAL_WITNESS=old,AFTER_SYNC_WITNESS=after,
                                          ORIGINAL_SYNC_DETAILS=sc.digest(self.original)))
        self.task='bounded-correction'
        branch='task/'+self.task;base=bc.MERGE_292;head=(initial_head or '8'*40) if repair else proposal['headSha']
        paths=['fortis_approvals/fixture.py'];artifact='a'*64;tree='b'*64;index='c'*64
        clean=dict(branch=branch,headSha=base,clean=True,treeSha256=tree,indexSha256=index)
        self.publication=[]
        def record(service,op,p,preview,result):
            self.now+=10
            self.publication.append(h.receipt_pin(self.submit(service,op,p,preview,result)))
        record('workspace','create_task',dict(task=self.task,baseSha=base,adoptHeadSha=None),{}, {'data':clean})
        record('workspace','inspect',dict(task=self.task),{}, {'data':clean})
        if repair:record('workspace','inspect',dict(task=self.task),{}, {'data':clean})
        record('workspace','stage',dict(task=self.task,expectedHeadSha=base,expectedTreeSha256=tree,paths=paths),{}, {'data':clean})
        record('workspace','commit',dict(task=self.task,expectedHeadSha=base,expectedIndexSha256=index,message='fixture'),{}, {'data':{**clean,'headSha':head}})
        record('github','push_commits',dict(task=self.task,artifactSha256=artifact,expectedHeadSha=None,newSha=head),
               dict(baseSha=base,branch=branch,newSha=head,expectedHeadSha=None,bundleSha256=artifact,task=self.task,commits=[head],sensitivePaths=[],sensitivePreview=[],paths=paths),
               dict(branch=branch,sha=head,bundleSha256=artifact,paths=paths))
        record('github','create_pull_request',dict(head=branch,base='main',title='fixture',body=body,draft=False),
               dict(headSha=head,baseSha=base),
               dict(pullRequest=dict(number=proposal['number'],head=dict(ref=branch,sha=head),base=dict(ref='main',sha=base),
                                     state='open',draft=False,merged=False)))
        if repair:
            final=proposal['headSha']
            before={**clean,'headSha':head,'treeSha256':'6'*64,'indexSha256':'7'*64}
            record('workspace','inspect',dict(task=self.task),{}, {'data':before})
            record('workspace','stage',dict(task=self.task,expectedHeadSha=head,expectedTreeSha256=before['treeSha256'],paths=paths),
                   {}, {'data':before})
            record('workspace','commit',dict(task=self.task,expectedHeadSha=head,expectedIndexSha256=before['indexSha256'],message='CI repair'),
                   {}, {'data':{**before,'headSha':final}})
            record('github','push_commits',dict(task=self.task,artifactSha256=artifact,expectedHeadSha=head,newSha=final),
                   dict(baseSha=base,branch=branch,newSha=final,expectedHeadSha=head,bundleSha256=artifact,task=self.task,
                        commits=[final],sensitivePaths=[],sensitivePreview=[],paths=paths),
                   dict(branch=branch,sha=final,bundleSha256=artifact,paths=paths))
            record('workspace','inspect',dict(task=self.task),{}, {'data':{**before,'headSha':final}})
        self.sync_id=uid()
        with self.snapshot() as db:
            self.pre=h.review_history(db,original_sync=self.original,publication=self.publication,proposal=proposal,
                                       authority_digest=authority,task=self.task,sync_request_id=self.sync_id)
        self.reviewed_at=self.now+10
        self.merged_at=self.now+20

    def submit(self,service,op,params,preview,result,ident=None,recover=False):
        ident=ident or uid()
        self.recover=recover;self.preview=preview;self.result={**result,'requestId':ident,'repository':h.REPO,'operation':op}
        row=self.core.submit(h.ACTOR,dict(requestId=ident,service=service,operation=op,target=h.REPO,params=params,
                                         reason='fixture',expectedVersion=0))
        if recover and recover!='diagnostic-race':
            assert row['state']=='UNCERTAIN',row
            row=self.core.reconcile(ident)
        assert row['state']=='EXECUTED',row
        with self.core._db() as db:
            events=[dict(seq=r['seq'],at=r['at'],state=r['state'],detail=sc.loads_strict(r['detail']))
                    for r in db.execute('SELECT * FROM events WHERE request_id=? ORDER BY seq',(ident,))]
        worker=dict(state='DONE',actor=h.ACTOR,error=None,hasClaim=True,result=row['result']) if service=='workspace' else None
        return dict(schemaVersion=1,request=row,events=events,eventOffset=0,eventTotal=len(events),
                    eventsTruncated=False,worker=worker,receipt=dict(source='native-worker-job' if worker else 'github-receipts',
                    result=row['result']),incidentClosure=None)

    def sync(self,number,base,head,merge,ident,recover=False):
        p=dict(number=number,expectedHeadSha=base,expectedPrHeadSha=head,expectedMergeSha=merge)
        return self.submit('workspace','update_main_from_pr',p,dict(operation='update_main_from_pr',repository=h.REPO,
            params=p,mergeSha=merge,externalPullNumber=number),dict(data=dict(branch='main',headSha=merge,clean=True,
            status='',diff='',untracked={},diffTruncated=False,treeSha256='d'*64,indexSha256='e'*64)),ident,recover=recover)

    @contextmanager
    def snapshot(self):
        with closing(sqlite3.connect(self.core.path)) as db:
            db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            yield db

    def witness(self):
        with self.snapshot() as db:return sc.digest(stored_authority_witness(db))

    def delivery(self,review,request_id=None,recover=False):
        self.now=self.merged_at+10
        sync=h.receipt_pin(self.sync(self.proposal['number'],bc.MERGE_292,self.proposal['headSha'],self.merge,request_id or self.sync_id,recover=recover))
        return dict(schemaVersion=1,reviewSha256=sc.digest(review),reviewedAt=self.reviewed_at,mergedAt=self.merged_at,
                    mergeSha=self.merge,originalSync=self.original,publication=self.publication,sync=sync,
                    deliveryWitnessDigest=self.witness())


    def gateway_check(self,binding,review,delivery):
        """Actual Gateway compatibility and companion replay on the same Core.

        Profile loader and host mount are synthetic; the Core and companion
        databases, history proof, read-only transaction and entrypoint are real.
        """
        from types import SimpleNamespace
        from fortis_approvals import r7_registry_reader_mount as mount
        from fortis_approvals.extensions.composite_preservation import inspect_companion
        with self.snapshot() as db:
            companion=inspect_companion(db)
        composition={'schemaVersion':2,'transition':False,'frozenHandoff':None,
                     'companionDigest':sc.digest(companion),'successorDigest':binding['authorityDigest'],
                     'interlockDigest':binding['interlockDigest']}
        history=SimpleNamespace(verify_successor_storage=lambda db,pin:stored_authority_witness(db))
        reader=SimpleNamespace(_successor_config=SimpleNamespace(_raw=sc.canonical(composition)),_policy_history=history)
        old={'schemaVersion':5,'releaseNonce':uid(),'gatewaySourceDigest':'1'*64,
             'plannerKeySha256':'2'*64,'semanticFrameKeySha256':'3'*64,'successorSha256':sc.digest(composition),
             'instanceId':binding['instanceId'],'scopeDigest':binding['scopeDigest'],
             'semanticProfileDigest':binding['profileDigest'],'semanticGeneration':binding['generation'],
             'semanticInternalActor':binding['internalActor'],'socketPath':binding['socketPath'],
             'readerUid':binding['readerUid'],'readerGid':binding['readerGid']}
        new={**old,'releaseNonce':uid(),'gatewaySourceDigest':'4'*64,
             'plannerKeySha256':binding['peerKeyDigest'],'semanticFrameKeySha256':binding['frameKeyDigest']}
        def load(root,nonce,source):
            profile=old if nonce==old['releaseNonce'] else new
            assert source==profile['gatewaySourceDigest']
            return reader,profile,sc.digest(profile)
        with patch.object(mount,'_load_sealed_registry_reader',side_effect=load),patch.object(mount,'_check_owner_readonly_mount'):
            result=mount.reviewed_bootstrap_gateway(expected_release_nonce=new['releaseNonce'],
                expected_source_digest=new['gatewaySourceDigest'],incumbent_nonce=old['releaseNonce'],
                incumbent_source_digest=old['gatewaySourceDigest'],incumbent_profile_digest=sc.digest(old),
                incumbent_core=self.core.path,delivery_proof={'review':review,'delivery':delivery})
        assert result['binding']==binding
        return result


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        stack=ExitStack();self.addCleanup(stack.close)
        body='bounded fixture'
        # Full proposal DTO; no source/CI claim in this fixture.
        p=dict(repository='AlexPastukhh/fortis-approvals',number=293,baseSha=bc.MERGE_292,headSha='1'*40,treeSha='2'*40,
               catalogSha256='3'*64,profileDigest='4'*64,bodyDigest=hashlib.sha256(body.encode()).hexdigest(),
               impactDigest='5'*64,pathsDigest='6'*64,ciDigest='7'*64,expectedSourceRevision=5,classification='deployment',
               targets=[dict(subject=dict(repository='AlexPastukhh/fortis-approvals',targetId='fortis-gateway',environment='non-production'),
                             actions=['image-rebuild'])],dependencies=[],dependencyDigest=sc.digest([]))
        self.fx=HistoryFixture(tmp.name,stack,p,body=body)
        self.review=dict(schemaVersion=3,prefix={},proposal=p,authorityDigest=self.fx.authority,
            authorityWitnessDigest=self.fx.pre['authorityWitnessDigest'],primaryRecordDigest='c'*64,gatewayBackupDigest='d'*64,
            registryBackupDigest='e'*64,ownerReviewProofDigest='f'*64,reviewInputDigest='0'*64,
            priorReviewDigest=bc.REVIEW_292,priorEvidenceDigest=bc.EVIDENCE_292,continuity=self.fx.pre['continuity'])
        self.delivery=self.fx.delivery(self.review)

    def verify(self,review=None,delivery=None):
        with self.fx.snapshot() as db:return h.verify_delivery_history(db,review=review or self.review,delivery=delivery or self.delivery)

    def test_exact_sync_after_review_and_no_arbitrary_events(self):
        self.assertEqual(self.verify(),bc.delivery_projection(self.review,self.delivery))
        self.assertNotEqual(self.review['authorityWitnessDigest'],self.delivery['deliveryWitnessDigest'])
        self.fx.now+=10
        self.fx.submit('workspace','inspect',{'task':'unexpected'}, {}, {'data':{}})
        with self.assertRaises(Denied):self.verify()

    def test_receipt_mismatch(self):
        bad=copy.deepcopy(self.delivery);bad['sync']['receiptDigest']='0'*64
        with self.assertRaises(Denied):self.verify(delivery=bad)

    def test_old_event_mutation(self):
        with self.fx.core._db() as db:db.execute("UPDATE events SET detail='{}' WHERE seq=1")
        with self.assertRaises(Denied):self.verify()

    def test_policy_mutation(self):
        with self.fx.core._db() as db:db.execute("UPDATE owner_local_policy_v2_rules SET rule='DENY'")
        with self.assertRaises(Denied):self.verify()

    def test_extra_event_for_old_request(self):
        with self.fx.core._db() as db:self.fx.core._event(db,bc.ORIGINAL_SYNC_ID,'EXECUTED')
        with self.assertRaises(Denied):self.verify()

    def test_bounded_inspects_repair_and_precore_sync_retry(self):
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            fx=HistoryFixture(tmp,stack,self.fx.proposal,body='bounded fixture',repair=True)
            review={**self.review,'authorityWitnessDigest':fx.pre['authorityWitnessDigest'],'continuity':fx.pre['continuity']}
            self.assertEqual(len(fx.publication),12)
            actual=uid()
            delivery=fx.delivery(review,request_id=actual,recover=True)
            self.assertNotEqual(review['continuity']['syncRequestId'],actual)
            with fx.snapshot() as db:
                self.assertEqual(h.verify_delivery_history(db,review=review,delivery=delivery),bc.delivery_projection(review,delivery))
                self.assertEqual(h.verify_delivery_history(db,review=review,delivery=delivery),bc.delivery_projection(review,delivery))
                reconciled=h._row(db,delivery['sync'],('workspace','update_main_from_pr'),fx.original['request']['policyVersion'])
                self.assertEqual([(e['state'],e['detail']) for e in reconciled[2]],
                                 [*h.NORMAL_EVENTS[:-1],('UNCERTAIN',{}),('EXECUTED',{'recovered':True})])
                # A fabricated pin for a goal-state-only success cannot pass.
                wrong=copy.deepcopy(delivery);wrong['sync']['requestId']=fx.sync_id
                with self.assertRaises(Denied):h.verify_delivery_history(db,review=review,delivery=wrong)
                pub=[h._row(db,pin,None,fx.original['request']['policyVersion']) for pin in fx.publication]
                for mutation in ('foreign-task','repair-path','repair-cas','duplicate-pr','missing-inspect','changed-body'):
                    bad=copy.deepcopy(pub)
                    if mutation=='foreign-task':bad[2][1]['request']['params']['task']='other-task'
                    elif mutation=='repair-path':bad[8][1]['request']['params']['paths']=['extra.py']
                    elif mutation=='repair-cas':bad[10][1]['request']['params']['expectedHeadSha']='f'*40
                    elif mutation=='duplicate-pr':bad.append(copy.deepcopy(bad[6]))
                    elif mutation=='missing-inspect':bad.pop(7)
                    elif mutation=='changed-body':bad[6][1]['request']['params']['body']='different'
                    with self.subTest(mutation=mutation),self.assertRaises(Denied):
                        h._publication(bad,fx.proposal,fx.task)
            # Even a successful extra sync row with the reviewed UUID is not
            # a pre-Core retry. No exclusion or replay of the existing row.
            fx.now+=1
            fx.sync(fx.proposal['number'],bc.MERGE_292,fx.proposal['headSha'],fx.merge,fx.sync_id)
            delivery['deliveryWitnessDigest']=fx.witness()
            with fx.snapshot() as db:
                with self.assertRaises(Denied):h.verify_delivery_history(db,review=review,delivery=delivery)

    def test_diagnostic_reconciliation_exact_suffix_and_negatives(self):
        diagnostic=('ERROR_OBSERVED',{'stage':'WORKSPACE_ADAPTER','code':'RUNTIME_ERROR'})
        recovered=('EXECUTED',{'recovered':True})
        for mode in ('diagnostic','diagnostic-race'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
                fx=HistoryFixture(tmp,stack,self.fx.proposal,body='bounded fixture')
                review={**self.review,'authorityWitnessDigest':fx.pre['authorityWitnessDigest'],'continuity':fx.pre['continuity']}
                delivery=fx.delivery(review,recover=mode)
                ident=delivery['sync']['requestId']
                with fx.snapshot() as db:
                    self.assertEqual(h.verify_delivery_history(db,review=review,delivery=delivery),bc.delivery_projection(review,delivery))
                    _,_,events=h._row(db,delivery['sync'],('workspace','update_main_from_pr'),fx.original['request']['policyVersion'])
                grammar=[*h.NORMAL_EVENTS[:-1],diagnostic]+([('UNCERTAIN',{})] if mode=='diagnostic' else [])+[recovered]
                self.assertEqual([(e['state'],e['detail']) for e in events],grammar)
                # Recompute pins AND current witness over each isolated adversarial
                # copy. Rejection must come from grammar, not a stale checksum.
                variants={
                    'wrong-stage':[*grammar[:2],('ERROR_OBSERVED',{'stage':'GITHUB_ADAPTER','code':'RUNTIME_ERROR'}),*grammar[3:]],
                    'wrong-code':[*grammar[:2],('ERROR_OBSERVED',{'stage':'WORKSPACE_ADAPTER','code':'TIMEOUT'}),*grammar[3:]],
                    'extra-field':[*grammar[:2],('ERROR_OBSERVED',{**diagnostic[1],'phase':'post'}),*grammar[3:]],
                    'wrong-order':[grammar[0],diagnostic,grammar[1],*grammar[3:]],
                    'duplicate':[ *grammar[:3],diagnostic,*grammar[3:]],
                    'no-recovered-flag':[*grammar[:-1],('EXECUTED',{})],
                    'non-boolean-recovered':[*grammar[:-1],('EXECUTED',{'recovered':1})],
                    'trailing-event':[*grammar,diagnostic],
                    'second-dispatch':[*grammar[:3],grammar[1],*grammar[3:]],
                }
                for name,sequence in variants.items():
                    with self.subTest(negative=name),closing(sqlite3.connect(':memory:')) as db:
                        with closing(sqlite3.connect(fx.core.path)) as source:source.backup(db)
                        db.row_factory=sqlite3.Row
                        start=events[0]['seq'];at=events[0]['at']
                        db.execute('DELETE FROM events WHERE request_id=?',(ident,))
                        db.executemany('INSERT INTO events(seq,request_id,at,state,detail) VALUES(?,?,?,?,?)',
                            [(start+i,ident,at,state,sc.canonical(detail)) for i,(state,detail) in enumerate(sequence)])
                        db.commit()
                        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                        bad=copy.deepcopy(delivery)
                        bad['sync']['eventsDigest']=sc.digest([dict(seq=start+i,at=at,state=state,detail=detail)
                            for i,(state,detail) in enumerate(sequence)])
                        bad['deliveryWitnessDigest']=sc.digest(stored_authority_witness(db))
                        with self.assertRaisesRegex(Denied,h.ERROR):
                            h.verify_delivery_history(db,review=review,delivery=bad)
                # Even a new successfully executed identical semantic request
                # may not enter the one-sync suffix.
                fx.now+=1
                fx.sync(fx.proposal['number'],bc.MERGE_292,fx.proposal['headSha'],fx.merge,uid())
                delivery['deliveryWitnessDigest']=fx.witness()
                with fx.snapshot() as db,self.assertRaisesRegex(Denied,h.ERROR):
                    h.verify_delivery_history(db,review=review,delivery=delivery)
                fx.now+=1
                inspect=fx.submit('workspace','inspect',{'task':fx.task},{},
                    {'data':{}},recover=mode)
                with fx.snapshot() as db,self.assertRaisesRegex(Denied,h.ERROR):
                    h._row(db,h.receipt_pin(inspect),None,fx.original['request']['policyVersion'])

    def test_diagnostic_reconciliation_does_not_admit_prior_uncertain_attempt(self):
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            fx=HistoryFixture(tmp,stack,self.fx.proposal,body='bounded fixture')
            review={**self.review,'authorityWitnessDigest':fx.pre['authorityWitnessDigest'],'continuity':fx.pre['continuity']}
            fx.now=fx.merged_at+5
            params=dict(number=fx.proposal['number'],expectedHeadSha=bc.MERGE_292,
                        expectedPrHeadSha=fx.proposal['headSha'],expectedMergeSha=fx.merge)
            fx.preview=dict(operation='update_main_from_pr',repository=h.REPO,params=params,
                            mergeSha=fx.merge,externalPullNumber=params['number'])
            adapter=fx.core.adapters['workspace']
            with patch.object(adapter,'apply',side_effect=RuntimeError('fixture uncertain first attempt')):
                first=fx.core.submit(h.ACTOR,dict(requestId=fx.sync_id,service='workspace',
                    operation='update_main_from_pr',target=h.REPO,params=params,reason='fixture',expectedVersion=0))
            self.assertEqual(first['state'],'UNCERTAIN')
            self.assertIsNone(first['result'])
            delivery=fx.delivery(review,request_id=uid(),recover='diagnostic')
            with fx.snapshot() as db:
                # The successful later UUID is individually valid.
                h._row(db,delivery['sync'],('workspace','update_main_from_pr'),fx.original['request']['policyVersion'])
                with self.assertRaisesRegex(Denied,h.ERROR):
                    h.verify_delivery_history(db,review=review,delivery=delivery)


class NativeDiagnosticRegression(unittest.TestCase):
    """Reuse the P1 real TLS/Core/Worker/Git fault scenario in mandatory CI."""
    def run_late_receipt(self,race):
        import time
        from threading import Event
        import test_native_workflow as native
        from fortis_approvals.clients.retries import RetryPolicy
        from fortis_approvals.workflow.intents import IntentClient
        from fortis_approvals.workflow import error_diagnostics as diag
        c=native.NativeTLS('test_visual_issues_capabilities_are_policy_scoped')
        c.setUp();self.addCleanup(c.doCleanups)
        c.flow.worker_observability=True
        c.flow.automatic_recovery=True
        c.flow.intents=IntentClient(c.flow,root=c.fixture.root/'isolated-intents',
            retry_policy=RetryPolicy(sleep=lambda _:None))
        c.flow.github.intent_client=c.flow.intents
        c.create();head=c.edit_commit()['headSha']
        self.assertEqual(c.flow.publish('sandbox','real-cycle',None,head,reason='Offline recovery fixture publication')['state'],'EXECUTED')
        self.assertEqual(c.flow.github.create_pull_request('sandbox','task/real-cycle','main','Offline Review',draft=False,reason='Offline fixture only')['state'],'EXECUTED')
        merge=c._owner_ui_merged_pr(head);ident=uid()
        params=dict(expectedHeadSha=c.fixture.base,number=1,expectedPrHeadSha=head,expectedMergeSha=merge)
        c.machine.get_app().workspace.wait_seconds=2
        original=c.worker._execute;record=diag.record_adapter_failure
        observed=Event();release=Event();exited=Event();calls=[]
        def late(job,*args):
            result=original(job,*args)
            if job['operation']=='update_main_from_pr':
                calls.append(1)
                # Wait for the actual adapter diagnostic, not wall-clock luck.
                if not observed.wait(12):raise AssertionError('FIXTURE_DIAGNOSTIC_NOT_OBSERVED')
                if not race:
                    deadline=time.monotonic()+8
                    while c.flow.result(ident,reconcile=False)['state']!='UNCERTAIN':
                        if time.monotonic()>deadline:raise AssertionError('FIXTURE_UNCERTAIN_NOT_OBSERVED')
                        time.sleep(.05)
            return result
        def observe(core,request_id,stage,exc):
            record(core,request_id,stage,exc)
            if request_id==ident:
                observed.set()
                if race:
                    # Keep Core.execute between ERROR_OBSERVED and its final
                    # state transition until real same-UUID reconciliation.
                    release.wait(15)
                exited.set()
        try:
            with patch.object(c.worker,'_execute',side_effect=late),patch.object(diag,'record_adapter_failure',side_effect=observe):
                try:
                    out=c.flow.intents.command('update_main_from_pr','sandbox',params,request_id=ident,reason='Offline exact semantic sync')
                finally:
                    release.set()
                self.assertTrue(exited.wait(5))
            self.assertEqual(out['state'],'EXECUTED',out)
            self.assertEqual(out['attemptIds'],[ident]);self.assertEqual(calls,[1])
            self.assertEqual(native.git(c.fixture.primary,'rev-parse','HEAD'),merge)
            self.assertEqual(native.git(c.fixture.primary,'status','--porcelain'),'')
            d=c.flow.details(ident)
            self.assertEqual(d['worker']['state'],'DONE')
            self.assertEqual(d['receipt']['result']['requestId'],ident)
            grammar=[*h.NORMAL_EVENTS[:-1],('ERROR_OBSERVED',{'stage':'WORKSPACE_ADAPTER','code':'RUNTIME_ERROR'})]
            if not race:grammar.append(('UNCERTAIN',{}))
            grammar.append(('EXECUTED',{'recovered':True}))
            self.assertEqual([(e['state'],e['detail']) for e in d['events']],grammar)
            pin=h.receipt_pin(d)
            with patch.multiple(h,ACTOR=d['request']['actor'],REPO='sandbox'):
                with c.core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    row=h._row(db,pin,('workspace','update_main_from_pr'),d['request']['policyVersion'])
                    # Exercise semantic binding as well as event grammar.
                    h._sync(row,number=1,base=params['expectedHeadSha'],head=head,merge=merge,merged_at=0)
                    for bad in ({**pin,'receiptDigest':'0'*64},{**pin,'eventsDigest':'0'*64}):
                        with self.assertRaisesRegex(Denied,h.ERROR):h._row(db,bad,('workspace','update_main_from_pr'),d['request']['policyVersion'])
            for bad in ({**d,'receipt':None},{**d,'worker':{**d['worker'],'state':'FAILED'}},
                        {**d,'receipt':{**d['receipt'],'result':{**d['receipt']['result'],'requestId':uid()}}}):
                with self.assertRaises(Denied):h.receipt_pin(bad)
            print('NATIVE_DIAGNOSTIC_RECONCILIATION_PASS race='+str(race)+' events='+','.join(e['state'] for e in d['events']),flush=True)
        finally:
            release.set()

    def test_late_receipt_after_uncertain(self):self.run_late_receipt(False)
    def test_late_receipt_before_uncertain(self):self.run_late_receipt(True)
