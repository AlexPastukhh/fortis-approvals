"""One isolated controller composition. Docker observations are fixture facts.

The real PowerShell functions run in a child interpreter. Its Docker Python
boundary is bridged to the actual adapter functions, not precomputed receipts.
Historical #298 lineage/provider evidence is the existing synthetic fixture.
"""
import base64
import copy
from contextlib import ExitStack, closing, nullcontext, redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from fortis_approvals.core import Denied
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc, maintenance_contract as mc
from fortis_approvals.registry import owner_functional_v1_bootstrap as boot, protected_transition as pt
from fortis_approvals.registry.release_event_journal import ReleaseEventJournal
from fortis_approvals.extensions import maintenance_interlock_reader as ir
from fortis_approvals.extensions.composite_authority import ContextEnrollment, ReviewedEnrollmentAddition, project_enrollment_review_authority
from fortis_approvals.extensions.semantic_enrollment import SemanticEnrollment
from fortis_approvals.extensions.composite_successor import CompositeUnifiedCore, ReviewedHistory, ReviewedHistoryEvidence
from fortis_approvals.extensions.composite_preservation import inspect_companion
from fortis_approvals.extensions.transition_authority import authority_witness
from fortis_approvals.extensions.successor_runtime import ProtectedRegistrySuccessor
from fortis_approvals.deploy import github_pilot_helpers as h
from fortis_approvals import r7_registry_reader_mount as mount
from fortis_approvals.tests.test_composite_successor import snapshot
from fortis_approvals.tests.test_orphaned_worker_claim_release import OrphanedClaimStateTests

def uid():return str(uuid.uuid4())
def sha(raw):return hashlib.sha256(raw).hexdigest()
def put(path,value,mode=0o600):
    raw=value if isinstance(value,bytes) else sc.canonical(value).encode()
    path.write_bytes(raw);path.chmod(mode)
    return sha(raw)
def rootpin(path):return dict(device=path.stat().st_dev,inode=path.stat().st_ino)
def read(path):return json.loads(path.read_text())

# Capture the owning checker before the outer linked fixture patches it.
from fortis_approvals.integrations.registry_contracts import merge_evidence as _evidence_module
from fortis_approvals.extensions import successor_source_delivery as _delivery_module
_real_evidence_check=_evidence_module.check_directory

def admission_mount_fixture(root,reader):
    """Only synthetic OS mount and UID observations; real directory checker."""
    root.chmod(0o2750)
    real_lstat=Path.lstat;real_read=Path.read_bytes;real_statvfs=os.statvfs
    def fixture_lstat(path):
        s=real_lstat(path)
        if path==root:
            return SimpleNamespace(st_mode=s.st_mode,st_uid=reader._reader[0],
                                   st_gid=reader._registry[2],st_dev=s.st_dev,st_ino=s.st_ino)
        return s
    def fixture_read(path):
        if path==Path('/proc/self/mountinfo'):
            return b'1 2 0:42 / '+os.fsencode(root)+b' ro - ext4 /dev/fixture rw\n'
        return real_read(path)
    def fixture_statvfs(path):
        if Path(path)==root:return SimpleNamespace(f_flag=os.ST_RDONLY)
        return real_statvfs(path)
    stack=ExitStack()
    stack.enter_context(patch.object(_evidence_module,'MOUNT',root))
    stack.enter_context(patch.object(_evidence_module,'check_directory',_real_evidence_check))
    stack.enter_context(patch.object(Path,'lstat',fixture_lstat))
    stack.enter_context(patch.object(Path,'read_bytes',fixture_read))
    stack.enter_context(patch.object(os,'statvfs',fixture_statvfs))
    return stack

def exercise(test,lin,req,normal,cfg,old_r,retained,seed,baseline,previous,prior_pin,
             *,core,gateway_root,gateway_profile,old_composition,new_source,old_peer,validator,forward=False,manual_edges=0,next_epoch=None,prior_run=None,base_previous_scope=None,base_predecessor=None,compile_replay=None):
    root=lin.root/('linked-v3' if prior_run else 'linked');root.mkdir(mode=0o700)
    from fortis_approvals.tests.test_registry_source_lineage import original_298_source
    old_checkout=original_298_source(root/'original-298-source') if prior_run is None else None
    # The fixture profile binds both independently exercised components to
    # one real journal and Core. No stored authority value is replaced.
    old_g=root/'old-g';shutil.copytree(gateway_root,old_g)
    old_r=Path(old_r);cfg=copy.deepcopy(cfg)
    pins=cfg['semantic'];writer=cfg['sourceWrite']
    for k in ('target','interlockDigest','validatorRevision','impactBinding','buildPins'):
        writer[k]=old_composition[k]
    writer['ownerActor']=old_composition['ownerPrincipal']
    writer['ownerName']='owner'
    writer['policyAuthorityDigest']=old_composition['successorDigest']
    pins.setdefault('readGrants',[{'actor':'agent-1','operation':'get_component','subject':lin.subjects[0]}])
    gp={**gateway_profile,'readerUid':cfg['readerUid'],'readerGid':cfg['readerGid'],
        'semanticProfileDigest':pins['successorProfileDigest'],
        'semanticGeneration':pins['generation'],'semanticInternalActor':pins['internalActor'],
        'socketPath':cfg['socketPath'],'plannerKeySha256':pins['peerKeyDigest'],
        'semanticFrameKeySha256':pins['frameKeyDigest']}
    for src,dst in [('semantic-peer.key','planner.key'),('semantic-frame.key','semantic-frame.key')]:
        put(old_g/dst,(old_r/src).read_bytes())
    old_g_pin=put(old_g/'profile.json',gp)
    old_r_pin=put(old_r/'profile.json',cfg)
    old=ProtectedRegistrySuccessor(old_composition,source_digest=gp['gatewaySourceDigest'])
    old_sem=old.semantic.metadata()['grants'];ctx=old.context.metadata()['grants']
    if prior_run is None:
        row=next(r for r in old_sem if r['service']=='registry' and r['operation']=='get_component')
        addition=next({**row,'subject':s} for s in lin.subjects if {**row,'subject':s} not in old_sem)
        sem=old_sem+[addition]
    else:
        test.assertEqual(old_composition['target'],'fortis-approvals')
        sem=old_sem+[{'actor':old_composition['ownerPrincipal'],'service':'release','operation':op,
                      'target':'fortis-approvals','subject':{'repository':cfg['scope']['repository']}}
                     for op in ('check_ordinary','read_handoff')]
    def pin(rows):return sc.digest({'schemaVersion':1,'sourceDigest':new_source,'grants':sorted(rows,key=sc.canonical)})
    next_c=ContextEnrollment.from_reviewed_rows(ctx,source_digest=new_source,expected_digest=pin(ctx))
    next_s=SemanticEnrollment(sem,source_digest=new_source,expected_digest=pin(sem))
    admission={'baseline':[[list(k),v if type(v) is str else 'CONDITIONAL'] for k,v in sorted(core.authority.baseline.items(),key=lambda row:repr(row[0]))],
        'choices':[[list(k),sorted(v)] for k,v in sorted(core.authority.choices.items())],
        'scope':core.authority.scope_binding}
    successor=project_enrollment_review_authority(admission,expected_predecessor_digest=core.authority.sha,
        previous_context=old.context,previous_semantic=old.semantic,enrollment=next_c,semantic=next_s,
        review={'schemaVersion':3,'ownerPrincipal':old_composition['ownerPrincipal']} if prior_run else None)
    witness=snapshot(core,lambda db:authority_witness(core,db))
    companion=sc.digest(snapshot(core,inspect_companion))
    history=snapshot(core,lambda db:ReviewedHistory(core,db,expected_witness_digest=sc.digest(witness)))
    v=OrphanedClaimStateTests();v.setUp();test.addCleanup(v.doCleanups)
    gs,gt=v.source,v.target
    if prior_run is None:
        with sqlite3.connect(gs/'private/native-git/workflow.sqlite') as db:db.execute('DELETE FROM jobs')
    else:
        # Preserve the actual first delivered source, including sync receipts
        # and policy history. The fixture volume itself remains isolated.
        shutil.rmtree(gs)
        shutil.copytree(prior_run['state'],gs)
    ident=dict(uid=os.geteuid(),gid=os.getegid())
    original=lin.store
    checkpoint=pt.enrollment_checkpoint(lin.domain,baseline)
    # Synthetic provider observations: same reviewed historical fixture as
    # test_enrollment_edge_on_completed_298_format_clone, no fake live facts.
    from test_native_workflow import git
    fx=lin._linked_sync_git
    test.assertEqual(req['proposal']['baseSha'],git(fx.primary,'rev-parse','HEAD'))
    local_seed=fx.root/'seed'
    impact={'fixture':'provider Git boundary'}
    edges=[];bundles={};provider_prs={}
    base=req['proposal']['baseSha']
    for index in range(manual_edges or 1):
        p,o=copy.deepcopy(req['proposal']),copy.deepcopy(req['observation'])
        task='registry-ordinary-release-ready-20261130' if index==0 else f'manual-delivery-fixture-{index+1}'
        if prior_run:task='fixture-release-handoff-epoch-'+str(index)
        merged_at=(3001 if prior_run else 2001)+index
        number=900+index if prior_run and index else (301 if next_epoch else p['number'])+index
        p.update(number=number,baseSha=base,expectedSourceRevision=baseline['sourceRevision']+index)
        git(local_seed,'checkout','-b','task/'+task)
        (local_seed/'enrollment.txt').write_text(f'isolated enrollment edge {index}\n')
        git(local_seed,'add','enrollment.txt')
        git(local_seed,'commit','-m','fixture enrollment')
        head=git(local_seed,'rev-parse','HEAD')
        tree=git(local_seed,'rev-parse',head+'^{tree}')
        git(local_seed,'checkout','main')
        git(local_seed,'merge','--no-ff','-m','fixture owner merge',head)
        merge=git(local_seed,'rev-parse','HEAD')
        p.update(headSha=head,treeSha=tree)
        o.update(number=p['number'],headSha=head,treeSha=tree,mergeSha=merge,mainSha=merge,parents=[base,head])
        git(local_seed,'update-ref','refs/heads/transfer',merge)
        bundle=root/f'native-sync-{index}.bundle'
        git(local_seed,'bundle','create',str(bundle),'refs/heads/transfer')
        bundles[merge]=bundle
        body='linked isolated enrollment edge';p['bodyDigest']=o['bodyDigest']=sha(body.encode())
        runs=[];checks=[]
        for i,(path,jobs) in enumerate((('source-ci.yml',('offline-tests','audit-projections')),('release-impact.yml',('release-impact',))),1):
            job_rows=[]
            for j,name in enumerate(jobs,1):
                n=i*10+j;job_rows.append(dict(name=name,id=n,status='completed',conclusion='success'))
                checks.append(dict(name=name,checkRunId=n,runId=i,attempt=1,workflowId=i,headSha=head,conclusion='success',appId=15368,appSlug='github-actions'))
            runs.append(dict(workflowPath='.github/workflows/'+path,workflowSha256='a'*64,jobs=job_rows,runId=i,attempt=1,workflowId=i))
        ci={'schemaVersion':1,**{k:p[k] for k in ('repository','number','baseSha','headSha')},'policyDigest':'1'*64,
            'rulesDigest':'2'*64,'runs':runs,'checks':checks,'validatorRevision':writer['validatorRevision'],
            'validatedImpactDigest':sc.digest(impact),'compositionDigest':'4'*64}
        p['ciDigest']=o['ciDigest']=sc.digest(ci)
        pr={'number':p['number'],'state':'closed','merged':True,'draft':False,'merge_commit_sha':merge,
            'head':{'sha':head,'ref':'task/'+task,'repo':{'full_name':p['repository']}},
            'base':{'sha':base,'ref':'main','repo':{'full_name':p['repository']}},
            'merged_by':{'login':p['repository'].split('/')[0]},'body':body,
            'merged_at':datetime.fromtimestamp(merged_at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
        if prior_run and forward and manual_edges==8:
            # Model the raw provider payload of a large real chain. Every
            # record remains under the unchanged per-record limit; the
            # last occupies that limit exactly. Never export actual data.
            size=65536 if index==manual_edges-1 else 24000
            pr['fixturePadding']=''
            pr['fixturePadding']='x'*(size-len(sc.canonical(pr).encode()))
            test.assertEqual(len(sc.canonical(pr).encode()),size)
        provider_prs[p['number']]=pr
        edges.append(dict(proposal=p,observation=o,ci=ci,body=body,task=task,
            ownerMergeBase64=base64.b64encode(sc.canonical(pr).encode()).decode(),mergedAt=merged_at))
        base=merge
    evroot=root/'evidence';evroot.mkdir(mode=0o700)
    # Real Core -> WorkspaceAdapter -> Store claim -> Worker Git bundle/ff
    # -> DONE -> confirmed Core result. Only provider and transport are fixtures.
    from fortis_approvals.workflow.adapters import WorkspaceAdapter
    from fortis_approvals.workflow.store import Store
    from fortis_approvals.workflow.worker import Worker
    from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
    from fortis_approvals.extensions.bootstrap_delivery_history import ACTOR, REPO, verify_enrollment_delivery
    owner=p['repository'].split('/')[0]
    git(fx.primary,'remote','set-url','origin','https://github.com/'+p['repository']+'.git')
    class BundleEndpoint:
        def post(self,path,params):
            test.assertEqual(path,'/v1/git/fetch')
            expected=params['expectedSha']
            test.assertEqual(params,dict(repository=REPO,ref='main',expectedSha=expected))
            raw=bundles[expected].read_bytes()
            return dict(repository=REPO,ref='main',sha=expected,bundleSha256=sha(raw),bundle=base64.b64encode(raw).decode())
    worker=Worker(owner=owner,repositories={REPO:fx.primary},worktrees={REPO:fx.worktrees},gateway=BundleEndpoint())
    store=Store(gs/'private/native-git')
    native=core.adapters['github']
    adapter=WorkspaceAdapter(core=core,github=native,store=store,actor=ACTOR)
    enqueue=store.enqueue
    def execute_job(actor,payload):
        enqueue(actor,payload)
        ident=payload['requestId']
        job=store.claim(actor,ident)
        test.assertEqual(job['state'],'CLAIMED')
        result,error=worker.execute(job)
        test.assertIsNone(error)
        store.finish(actor,ident,job['claim'],result,error)
    def get_pr(method,path,**kw):
        test.assertEqual(method,'GET')
        test.assertIn('/pulls/',path)
        pr=provider_prs[int(path.rsplit('/',1)[1])]
        return {**pr,'title':'isolated enrollment','html_url':'https://github.com/'+pr['base']['repo']['full_name']+'/pull/'+str(pr['number'])}
    gate=MaintenanceGate(instance_id=normal['registryInstanceId'],scope_digest=normal['scopeDigest'],
        generation=normal['generation'],read_interlock=lambda:(normal,sc.digest(normal)),
        read_holds=lin.domain.maintenance_snapshot)
    # Each edge is a real synthetic Git merge and a real isolated Core/native
    # sync. Review v2 is constructed only after the actual terminal sync.
    for edge in edges:
        p,o=edge['proposal'],edge['observation']
        merge=o['mergeSha']
        binding=dict(number=p['number'],baseSha=p['baseSha'],headSha=p['headSha'],mergeSha=merge,mergedAt=edge['mergedAt'])
        witness=snapshot(core,lambda db:authority_witness(core,db))
        payload=dict(requestId=uid(),service='workspace',operation='update_main_from_pr',target=REPO,
            params=dict(number=p['number'],expectedHeadSha=p['baseSha'],expectedPrHeadSha=p['headSha'],expectedMergeSha=merge),
            expectedVersion=0,reason='Isolated reviewed source sync')
        with patch.dict(core.adapters,{'workspace':adapter}),patch.object(core,'_maintenance',gate), \
             patch.object(native,'_api',side_effect=get_pr),patch.object(native,'_ref',return_value={'object':{'sha':merge}}), \
             patch.object(store,'enqueue',side_effect=execute_job):
            test.assertEqual(core._policy(ACTOR,payload),'ALLOW')
            result=core.submit(ACTOR,payload)
        test.assertEqual(result['state'],'EXECUTED',result)
        test.assertEqual(result['result']['data']['headSha'],merge)
        test.assertEqual(git(fx.primary,'rev-parse','HEAD'),merge)
    with closing(sqlite3.connect(core.path)) as src,closing(sqlite3.connect(gs/'private/approvals.sqlite')) as dst:src.backup(dst)
    def derive(private,expected=None):
        with closing(sqlite3.connect((private/'approvals.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            return verify_enrollment_delivery(db,reviewed=witness,binding=binding,expected=expected)
    sync=derive(gs/'private')
    test.assertNotEqual(sc.digest(sync['witness']),sc.digest(witness))
    test.assertEqual(sync['witness'],snapshot(core,lambda db:authority_witness(core,db)))
    # Manual delivery reviews the already-completed sync, not a fabricated
    # historical premerge review. Exercise the actual same Core/worker rows.
    manual_binding={**binding,'reviewedAfterSync':True}
    def derive_manual(private,reviewed=sync['witness'],expected=None):
        with closing(sqlite3.connect((private/'approvals.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            return verify_enrollment_delivery(db,reviewed=reviewed,binding=manual_binding,expected=expected)
    manual_sync=derive_manual(gs/'private')
    test.assertEqual(manual_sync,{**sync,'binding':manual_binding})
    test.assertEqual(derive_manual(gs/'private',expected=manual_sync),manual_sync)
    with test.assertRaises(Denied):derive_manual(gs/'private',reviewed=witness)
    print('LINKED_MANUAL_POST_SYNC_WITNESS_PASS',flush=True)
    for kind,table,sql in (
        ('prefix','approvals.sqlite',"UPDATE events SET at=at+1 WHERE seq=(SELECT MIN(seq) FROM events)"),
        ('policy','approvals.sqlite',"UPDATE owner_local_policy_v2_meta SET revision=revision+1"),
        ('suffix','approvals.sqlite',"INSERT INTO events(request_id,at,state,detail) SELECT request_id,at,state,detail FROM events ORDER BY seq DESC LIMIT 1"),
        ('receipt','native-git/workflow.sqlite',"UPDATE jobs SET result='{}'")):
        drift=root/('drift-'+kind);shutil.copytree(gs/'private',drift)
        with sqlite3.connect(drift/table) as db:db.execute(sql)
        with test.assertRaises(Denied,msg=kind):derive(drift,sync)
        with test.assertRaises(Denied,msg=kind):derive_manual(drift,expected=manual_sync)
    print('LINKED_NATIVE_SYNC_AND_DRIFT_DENIAL_PASS',flush=True)
    if manual_edges:
        witness=manual_sync['witness'];sync=manual_sync
        companion=sc.digest(snapshot(core,inspect_companion))
        history=snapshot(core,lambda db:ReviewedHistory(core,db,expected_witness_digest=sc.digest(witness)))
    final=edges[-1];p,o=final['proposal'],final['observation'];merge=o['mergeSha']
    bundle_sha=put(evroot/'enrollment-main.bundle',bundles[merge].read_bytes())
    review=dict(schemaVersion=3 if prior_run else 2 if manual_edges else 1,checkpoint=checkpoint,proposal=p,task=final['task'],
        actionRevision='5'*40,predecessorAuthorityDigest=core.authority.sha,successorAuthorityDigest=sc.digest(successor),
        contextDigest=pin(ctx),semanticDigest=pin(sem),authorityWitnessDigest=sc.digest(witness))
    delivery=dict(edges=edges,bundleSha256=bundle_sha)
    if manual_edges:review['deliveryDigest']=sc.digest(delivery)
    if prior_run:review.update(ownerPrincipal=old_composition['ownerPrincipal'],predecessorEdge=old_composition['enrollmentEdge'])
    version=review['schemaVersion']
    review['ownerReviewProofDigest']=put(evroot/'enrollment-owner-review.json',dict(schema=f'fortis-registry-enrollment-edge-v{version}',
        decision='APPROVE_EXACT_ENROLLMENT_EDGE',reviewContentDigest=sc.digest(review),reviewedAt=final['mergedAt']+1 if manual_edges else 2000))
    revpin=put(evroot/'enrollment-review.json',review)
    evidence=dict(schemaVersion=version,reviewDigest=revpin,delivery=delivery) if manual_edges else dict(schemaVersion=1,
        reviewDigest=revpin,observation=o,ci=final['ci'],body=final['body'],bundleSha256=bundle_sha,
        ownerMergeBase64=final['ownerMergeBase64'],mergedAt=final['mergedAt'])
    evpin=put(evroot/'enrollment-evidence.json',evidence)
    if prior_run and forward and manual_edges==8:
        size=(evroot/'enrollment-evidence.json').stat().st_size
        test.assertGreater(size,262144)
        test.assertLessEqual(size,pt.MAX_ENROLLMENT_EVIDENCE_BYTES)
        print('LINKED_V3_LARGE_EVIDENCE_BYTES',size,flush=True)

    receipt=h.inspect_state(gs,github=True,native=True,**ident)
    en=dict(sourceDigest=new_source,semantic=sem,semanticDigest=pin(sem),context=ctx,contextDigest=pin(ctx),authorityDigest=sc.digest(successor))
    keys=root/'keys';keys.mkdir(mode=0o700)
    peer_bytes=b'm'*32 if prior_run else b'j'*32;frame_bytes=b'n'*32 if prior_run else b'k'*32
    for n,data in [('semantic-peer.key',peer_bytes),('planner.key',peer_bytes),('semantic-frame.key',frame_bytes)]:put(keys/n,data)
    spec=dict(schema='fortis-first-enrollment-input-v2',reviewDigest=revpin,evidenceDigest=evpin,authorityWitness=witness,
        companionDigest=companion,peerKeyDigest=sha(peer_bytes),frameKeyDigest=sha(frame_bytes),enrollment=en)
    roots={k:root/k for k in ('state','registry','gateway','backup','validator','socket','delivery')}
    for path in roots.values():path.mkdir(mode=0o700)
    # Validator proof is real Git elsewhere; here bind exact fixture mount.
    shutil.copytree(validator,roots['validator']/'validator.git')
    roots['socket'].chmod(0o2710);roots['delivery'].chmod(0o2750)
    root_pins={k:rootpin(v) for k,v in roots.items() if k!='delivery'};root_pins['evidence']=rootpin(roots['delivery'])
    old_delivery=root/'old-delivery';old_delivery.mkdir(mode=0o2750)
    inter=root/'interlock';latest=root/'latest'
    for path in (inter,latest):path.mkdir(mode=0o755)
    put(inter/'record.json',normal,0o444);put(latest/'record.json',mc.latest_projection(normal,committed=True,registry_digest=None),0o444)
    old_nonce=gp['releaseNonce'];new_nonce=uid();old_id=old_nonce.replace('-','');new_id=new_nonce.replace('-','')
    old_run='1'*32;new_run='2'*32;old_volume='fortis-github-pilot-state-'+old_run;new_volume='fortis-github-pilot-state-'+new_run
    old_image='sha256:'+'1'*64;gimage='sha256:'+'a'*64;rimage='sha256:'+'b'*64
    artifacts=dict(gateway=gimage[7:],registry=rimage[7:])
    runtime=dict(runId=old_run,pilotId='1'*64,pilotName='old-gateway',stateVolume=old_volume,image=old_image,
        registryReleaseNonce=old_nonce,registryProfileDigest=old_g_pin,registryReaderVolume='fortis-r7-registry-reader-'+old_id,
        maintenanceGeneration=normal['generation'],registryDelivery=dict(latestPin=True,profileDigest=old_g_pin,
            companionDigest=old_composition['companionDigest'],generation=normal['generation'],
            sourceDelivery={**rootpin(old_delivery),'policyAuthorityDigest':core.authority.sha},
            registryCheckpoint={'profileDigest':pins['successorProfileDigest']}))
    if forward:
        runtime.update(pilotName='fortis-gateway',originalPilotName='old-gateway',restartPolicy='unless-stopped')
    source_record=root/'source.json';source_hash=put(source_record,dict(runtime=runtime,schema='fortis-extension-release-v1',phase='Complete',activated=True,probesPassed=True,bootstrapMaterials=dict(registryProfileDigest=old_r_pin),
        bootstrapReceiver=dict(id='2'*64,profileDigest=old_r_pin,image='sha256:'+'2'*64,generation=normal['generation'])))
    if forward:source_hash=source_hash.upper()
    source=dict(path=str(source_record),hash=source_hash,runtime=runtime)
    primary=root/'primary.json';put(primary,dict(sourceRecord=str(source_record),sourceHash=source_hash,runtime=runtime))
    source_pointer=root/'current.json';put(source_pointer,dict(record=str(source_record)))
    spec_path=root/'enrollment-input.json';input_hash=put(spec_path,spec)
    spec={**spec,'deliverySync':sync}
    auth=dict(schemaVersion=3 if prior_run else 2,deliveryWitnessDigest=sc.digest(sync['witness']),attemptId=uid(),sourceRecordDigest=source_hash.lower(),targetNonce=new_nonce,targetGeneration=('8' if prior_run else '9')*64,
        recordedAt=(3002 if prior_run else 2002),normalDigest=sc.digest(normal),originalCheckpoint=checkpoint,gatewayReceiptDigest=sc.digest(receipt),
        reviewDigest=revpin,evidenceDigest=evpin,authorityWitnessDigest=sc.digest(witness),
        predecessorAuthorityDigest=core.authority.sha,successorAuthorityDigest=sc.digest(successor))
    if prior_run:auth['predecessorEdge']=old_composition['enrollmentEdge']
    def phase(**kw):
        a=mc.validate_record(read(inter/'record.json'));b=read(latest/'record.json')
        assert a['registryInstanceId']==kw['instance_id'] and a['scopeDigest']==kw['scope_digest'] and a['generation']==kw['generation']
        assert b==mc.latest_projection(a,committed=True,registry_digest=b['registryDigest'])
        return a,b
    seed.side_effect=phase
    def config(profile):
        if forward and (roots['registry']/'profile.json').exists():
            new=read(roots['registry']/'profile.json')
            if sc.digest(new)==profile:return new,roots['registry'],new['semantic']
        assert profile==old_r_pin
        return cfg,old_r,pins
    with ExitStack() as st:
        from fortis_approvals.integrations.registry_contracts import transition_contract as tr
        from fortis_approvals.r7_unified_server import _installed_policy_source_digest
        import fortis_approvals.r7_unified_server as server
        if not prior_run:st.enter_context(patch.object(tr,'ENROLLMENT_BASE',baseline['sourceCursor']))
        st.enter_context(patch.object(pt,'_verify_git',return_value=impact))
        if manual_edges:
            # Keep the actual manual batch validation and bundle import; only
            # the already isolated provider/Impact verifier is a fixture seam.
            st.enter_context(patch.object(pt,'_verify_imported_git',return_value=impact))
        st.enter_context(patch.object(pt,'_retained_source_evidence',side_effect=retained))
        st.enter_context(patch.object(boot,'_successor_inputs',side_effect=config))
        st.enter_context(patch.object(boot,'STATE_PATH',original.path))
        st.enter_context(patch.object(mount,'_check_owner_readonly_mount'))
        st.enter_context(patch.object(pt,'_check_owner_readonly_mount'))
        st.enter_context(patch.object(mount,'_exact_mountinfo',return_value=True))
        st.enter_context(patch.object(mount,'GatewayRegistryUnixCandidateRead',side_effect=lambda **_:copy.copy(old_peer)))
        st.enter_context(patch.object(ir.InterlockReservations,'exclusive',return_value=nullcontext(True)))
        st.enter_context(patch.object(server,'_installed_policy_source_digest',return_value=new_source))
        if prior_run:
            linked_reader,_,_=mount._load_sealed_registry_reader(old_g,old_nonce,gp['gatewaySourceDigest'])
            writer=_delivery_module.SuccessorSourceDelivery
            with admission_mount_fixture(old_delivery,linked_reader):
                replayed=compile_replay(linked_reader,gs/'private/approvals.sqlite',core.authority.sha,rootpin(old_delivery))
            test.assertIs(_delivery_module.SuccessorSourceDelivery,writer)
            print('LINKED_V3_STOCK_RO_EVIDENCE_MOUNT_PASS',flush=True)
            test.assertEqual(replayed,admission)
            print('LINKED_V3_STOCK_INCUMBENT_ADMISSION_REPLAY_PASS',flush=True)
            projected=mount.preview_expanding_gateway_authority(incumbent_nonce=old_nonce,
                incumbent_source_digest=gp['gatewaySourceDigest'],incumbent_profile_digest=old_g_pin,
                incumbent_admission=admission,enrollment={k:v for k,v in en.items() if k!='authorityDigest'},
                new_source_digest=new_source,incumbent_core=gs/'private/approvals.sqlite',normal=normal,root=old_g)
            test.assertEqual(projected['successorAuthorityDigest'],sc.digest(successor))
            test.assertEqual(projected['authorityWitness'],witness)
            preview_spec={'schema':'fortis-first-enrollment-preview-v2','proposal':p,
                'ci':final['ci'],'body':final['body'],'actionRevision':review['actionRevision'],
                'headBundleDigest':bundle_sha,'delivery':delivery,'incumbentAdmission':admission,
                'enrollment':{k:v for k,v in en.items() if k!='authorityDigest'},
                'peerKeyDigest':spec['peerKeyDigest'],'frameKeyDigest':spec['frameKeyDigest']}
            preview_root=root/'preview';preview_root.mkdir(mode=0o700)
            put(preview_root/'enrollment-head.bundle',bundles[merge].read_bytes())
            from fortis_approvals.tests.registry_image_fixture import run as registry_image
            def image_preview(spec=preview_spec, deny=None, **extra):
                return registry_image('preview_expanding_registry',old_r_pin,config=(cfg,old_r,pins),
                    state=original.path,phase=(normal,mc.latest_projection(normal,committed=True,registry_digest=None)),
                    provider_impact=impact,transition_fixture=True,deny=deny,
                    kwargs=dict(normal=normal,spec=spec,gateway={**projected,'root':str(old_g)},
                                evidence_root=preview_root,key_root=keys,**extra))
            if forward and manual_edges==8:
                oversized=copy.deepcopy(preview_spec)
                for edge in oversized['delivery']['edges']:
                    pr=sc.loads_strict(base64.b64decode(edge['ownerMergeBase64']))
                    pr['fixturePadding']=''
                    pr['fixturePadding']='x'*(65536-len(sc.canonical(pr).encode()))
                    edge['ownerMergeBase64']=base64.b64encode(sc.canonical(pr).encode()).decode()
                image_preview(spec=oversized,deny='SOURCE_ENROLLMENT_EVIDENCE_SIZE_LIMIT')
            preview=image_preview()
            test.assertEqual(preview['reviewContent'],{k:v for k,v in review.items() if k!='ownerReviewProofDigest'})
            test.assertFalse(preview['deploymentAuthorized'])
            for changes in ({'predecessorEdge':{**review['predecessorEdge'],'reviewDigest':'0'*64}},
                            {'ownerPrincipal':'unreviewed-owner'}):
                bad={**review,**changes}
                # Wrong epoch pin is rejected before use of its evidence.
                with test.assertRaises(Denied):
                    pt.reviewed_enrollment_edge(evroot,cfg,lin.domain,
                        review_digest=sc.digest(bad),evidence_digest=evpin)
            material_pin='9'*64
            bound=image_preview(machine_material_adoption_digest=material_pin)
            self_review=bound['reviewContent']
            test.assertEqual(self_review,{**preview['reviewContent'],'machineMaterialAdoptionDigest':material_pin})
            test.assertEqual(bound['reviewContentDigest'],sc.digest(self_review))
            proof=dict(schema='fortis-registry-enrollment-edge-v3',decision='APPROVE_EXACT_ENROLLMENT_EDGE',
                       reviewContentDigest=bound['reviewContentDigest'],reviewedAt=final['mergedAt']+1)
            pt._enrollment_owner_decision(self_review,{'delivery':delivery},proof)
            for changed in ({k:v for k,v in self_review.items() if k!='machineMaterialAdoptionDigest'},
                            {**self_review,'machineMaterialAdoptionDigest':'8'*64}):
                with test.assertRaises(Denied):
                    pt._enrollment_owner_decision(changed,{'delivery':delivery},proof)
            print('LINKED_V3_MACHINE_MATERIAL_REVIEW_PASS',flush=True)
            print('LINKED_V3_STOCK_PREVIEW_PASS',flush=True)
        registry_check=boot.inspect_expanding_registry(old_r_pin,normal=normal,review_digest=revpin,
            evidence_digest=evpin,source_sha=merge,gateway_receipt=receipt,evidence_root=evroot,key_root=keys,
            peer_key_digest=spec['peerKeyDigest'],frame_key_digest=spec['frameKeyDigest'])
        # Seed the durable fixture only from the actual Check producer. The
        # PowerShell driver independently runs the real controller binding,
        # compares it, then consumes the same digest in State RW/RO.
        test.assertEqual(registry_check['review'],review)
        test.assertEqual(registry_check['syncBinding'],sync['binding'])
        if manual_edges:
            broken=copy.deepcopy(delivery)
            broken['edges'][0]['proposal']['expectedSourceRevision']+=1
            with test.assertRaises(Denied):
                pt._manual_delivery(cfg,lin.domain,broken,bundles[merge].read_bytes(),action_revision=review['actionRevision'])
            with test.assertRaises(Denied):
                boot.inspect_expanding_registry(old_r_pin,normal=normal,review_digest=revpin,
                    evidence_digest='0'*64,source_sha=merge,gateway_receipt=receipt,evidence_root=evroot,key_root=keys,
                    peer_key_digest=spec['peerKeyDigest'],frame_key_digest=spec['frameKeyDigest'])
        x=dict(schema='fortis-first-enrollment-check-v1',inputPath=str(spec_path),inputHash=input_hash.upper(),spec=spec,normal=normal,authorization=auth,
            artifacts=artifacts,roots=root_pins,registryProfile=cfg,registryProfileDigest=old_r_pin,review=review,
            requestDigest=registry_check['requestDigest'])
        binding=dict(primaryPointerHash=sha(primary.read_bytes()),expandingCheck=x,sourceRecord=str(source_record),sourceHash=source_hash,sourceSha=o['mergeSha'],
            confirmWorkerQuiescent=True,allowUncertainGrowth=False,acceptUnverifiedRestore=False,preserveApprovedRequest=False,
            registryReleaseNonce=new_nonce,image=gimage,registryProfileDigest=old_g_pin,
            preserveUncertainRequests='',requireExactUncertain=True)
        test.assertEqual(receipt['summary']['uncertainRequestIds'],[])
        check_path=root/'check.json'
        check_hash=put(check_path,dict(schema='fortis-extension-image-check-v1',phase='Ready',binding=binding,sourceReceipt=receipt))
        attempt_path=root/'attempt.json' if not forward else root/new_run/'record.json'
        if forward:attempt_path.parent.mkdir(mode=0o700)
        nr=dict(runId=new_run,pilotName='new-gateway',pilotId=None,image=gimage,stateVolume=new_volume,
            registryReleaseNonce=new_nonce,registryProfileDigest=old_g_pin)
        if forward:nr['releaseNonce']=uid()
        put(attempt_path,dict(probes='[]',schema='fortis-extension-release-v1',phase='Prepared',activated=False,probesPassed=False,
            expandingHandover=True,source=source,runtime=nr,sourceReceipt=receipt,configurationDigest='4'*64,
            bootstrapCheckRecord=str(check_path),bootstrapCheckHash=check_hash,
            bootstrapOwnerGo=dict(schemaVersion=1,checkDigest=check_hash,sourceRecordDigest=source_hash.lower(),
                attemptId=auth['attemptId'],targetGeneration=auth['targetGeneration'])))
        pointer=root/'pointer.json';put(pointer,dict(schema=1,record=str(attempt_path)))
        anchor=root/'maintenance-publication-v3.json'
        put(anchor,dict(schema='fortis-successor-maintenance-publication-v2',state='Committed',sourceRecordHash=source_hash,
            record=normal,digest=sc.digest(normal),registryDigest=None,previous=previous,previousRegistryDigest=prior_pin))
        volumes={old_volume:gs,new_volume:gt,'fortis-r7-registry-reader-'+old_id:old_g,
            'fortis-r7-registry-reader-'+new_id:roots['gateway'],'fortis-registry-state-e13b-'+old_id:original.path.parent,
            'fortis-registry-config-e13b-'+old_id:old_r,'fortis-registry-state-e13b-'+new_id:roots['state'],
            'fortis-registry-config-e13b-'+new_id:roots['registry'],'fortis-registry-enrollment-'+new_id:evroot,
            'fortis-registry-next-keys-'+new_id:keys,'fortis-r7-registry-next-keys-'+new_id:keys,
            'fortis-registry-bootstrap-backup-'+new_id:roots['backup'],'fortis-registry-source-'+new_id:roots['validator'],
            'fortis-registry-read-'+new_id:roots['socket'],'fortis-registry-source-evidence-'+new_id:roots['delivery'],
            'fortis-registry-read-'+old_id:roots['socket'],'fortis-registry-source-evidence-'+old_id:old_delivery,
            'fortis-r7-maintenance-interlock-v3':inter,'fortis-r7-maintenance-anchor-v3':latest}
        lost=set()
        state_calls=[]
        state_writes=[]
        if forward:
            backup_gateway=root/'gateway-backup';backup_gateway.mkdir(mode=0o700)
            volumes['fortis-gateway-backup-'+new_run]=backup_gateway
        activation=None
        if forward:
            from fortis_approvals.extensions.staging import ReleaseGate
            activation=ReleaseGate(nr['releaseNonce'],'4'*64,marker=gt/'.fortis-release-activation.json')
        def gate_status():
            # Root ownership is an external fact in the Linux CI fixture;
            # actual marker bytes, mode, nonce and configuration are checked.
            real=os.fstat
            def owner(fd):
                row=real(fd)
                return SimpleNamespace(st_uid=0,st_mode=row.st_mode,st_nlink=row.st_nlink,st_size=row.st_size)
            with patch.object(os,'fstat',side_effect=owner):
                return activation.record_status()

        def publisher(value):
            real=os.fstat
            def owner(fd):
                v=real(fd)
                return SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o555 if stat.S_ISDIR(v.st_mode) else v.st_mode,
                    st_nlink=v.st_nlink,st_size=v.st_size,st_dev=v.st_dev,st_ino=v.st_ino)
            with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',side_effect=owner):
                result=h.successor_interlock_publish(value,root=inter,latest_root=latest)
            if value.get('cancellation') and value['mode'] in ('publish','commit') and value['mode'] not in lost:
                lost.add(value['mode']);raise OSError('LINKED_LOST_'+value['mode'].upper())
            return result
        next_context={}
        staged_core={}
        def prepare_next():
            final=read(inter/'record.json')
            test.assertEqual(final['phase'],'NORMAL')
            test.assertEqual(read(latest/'record.json'),mc.latest_projection(final,committed=True,registry_digest=None))
            test.assertEqual(read(attempt_path)['phase'],'Complete')
            test.assertEqual(read(primary)['sourceRecord'],str(attempt_path))
            test.assertEqual(read(anchor)['sourceRecordHash'].lower(),sha(attempt_path.read_bytes()))
            test.assertEqual(gate_status(),{'active':True,'markerPresent':True})
            rcfg=read(roots['registry']/'profile.json')
            journal=ReleaseEventJournal(roots['state']/original.path.name,instance_id=rcfg['instanceId'],scope=rcfg['scope'],
                expected_legacy=rcfg['semantic']['legacyWitness'],transition_digest=rcfg['semantic']['transitionDigest'])
            target_domain=pt.staged_domain(journal,roots['registry'],rcfg['semantic'])
            test.assertEqual(target_domain.maintenance_snapshot()['holds'],[])
            test.assertEqual(target_domain.snapshot()['sourceCursor'],merge)
            test.assertEqual(target_domain.snapshot()['sourceRevision'],baseline['sourceRevision']+(manual_edges or 1))
            accounted=target_domain.snapshot()['sourceOperations']
            test.assertEqual({k:accounted[k] for k in baseline['sourceOperations']},baseline['sourceOperations'])
            if manual_edges:
                new_rows=sorted((v for k,v in accounted.items() if k not in baseline['sourceOperations']),key=lambda v:v[1]['sourceRevision'])
                test.assertEqual(len(new_rows),manual_edges)
                test.assertTrue(all(v[1]['schemaVersion']==(6 if prior_run else 5) for v in new_rows))
                test.assertEqual(new_rows[-1][1]['requestDigest'],registry_check['requestDigest'])
            print('LINKED_FORWARD_NORMAL_JOURNAL_PASS',flush=True)
            if next_epoch:
                next_context.update(final=final,domain=target_domain,view=target_domain.snapshot(),
                    registry=rcfg,core=staged_core['core'],state=gt,verified=True)
                return {'nextEpoch':True}
            # A new ordinary edge, not a repeat of the just-installed Desired.
            # Provider/owner approval is an explicit isolated input; the real
            # journal validates and appends the exact source request.
            targets=[{'subject':subject,'actions':['image-rebuild']} for subject in lin.subjects[:2]]
            with patch.object(lin,'domain',target_domain):
                next_req=lin.merge(number=max(row[0]['proposal']['number'] for row in accounted.values())+1,targets=targets)
            git(local_seed,'checkout','-b','task/fixture-next-ordinary')
            (local_seed/'ordinary.txt').write_text('next ordinary release\n')
            git(local_seed,'add','ordinary.txt')
            git(local_seed,'commit','-m','next ordinary fixture')
            next_head=git(local_seed,'rev-parse','HEAD')
            next_tree=git(local_seed,'rev-parse','HEAD^{tree}')
            git(local_seed,'checkout','main')
            git(local_seed,'merge','--no-ff','-m','next ordinary merge',next_head)
            next_sha=git(local_seed,'rev-parse','HEAD')
            next_req['proposal'].update(headSha=next_head,treeSha=next_tree)
            next_req['observation'].update(headSha=next_head,treeSha=next_tree,
                mergeSha=next_sha,mainSha=next_sha,parents=[merge,next_head])
            with patch.object(target_domain,'_source_verify',lambda req:req==next_req):
                target_domain.register_source(next_req)
            next_view=target_domain.snapshot()
            test.assertEqual(next_view['sourceCursor'],next_sha)
            test.assertEqual(next_view['sourceRevision'],baseline['sourceRevision']+(manual_edges or 1)+1)
            gprofile=read(roots['gateway']/'profile.json')
            gcomp=read(roots['gateway']/'successor.json')
            next_nonce=uid()
            next_digest=sha(b'next ordinary source fixture')
            nrroot=root/'ordinary-registry';ngroot=root/'ordinary-gateway';nkroot=root/'ordinary-keys'
            for directory in (nrroot,ngroot,nkroot):directory.mkdir(mode=0o700)
            for name,data in [('semantic-peer.key',b'g'*32),('planner.key',b'g'*32),('semantic-frame.key',b'h'*32)]:
                put(nkroot/name,data)
            peer_digest,frame_digest=sha(b'g'*32),sha(b'h'*32)
            def flags(path):
                return SimpleNamespace(f_flag=0 if Path(path) in (nrroot,ngroot) else os.ST_RDONLY)
            with ExitStack() as ordinary:
                ordinary.enter_context(patch.object(boot,'STATE_PATH',journal.path))
                ordinary.enter_context(patch.object(os,'statvfs',side_effect=flags))
                reg=boot.prepare_ordinary_registry_material(sc.digest(rcfg),source_sha=next_sha,normal=final,
                    peer_key_digest=peer_digest,frame_key_digest=frame_digest,verify_only=False,
                    expected_target=rootpin(nrroot),target=nrroot,key_root=nkroot)
                gw=mount.prepare_ordinary_gateway_material(incumbent_nonce=new_nonce,
                    incumbent_source_digest=gprofile['gatewaySourceDigest'],incumbent_profile_digest=sc.digest(gprofile),
                    registry_profile=rcfg,registry_profile_digest=sc.digest(rcfg),new_source_digest=next_digest,
                    nonce=next_nonce,peer_key_digest=peer_digest,frame_key_digest=frame_digest,
                    companion_digest=gcomp['companionDigest'],incumbent_core=gt/'private/approvals.sqlite',
                    normal=final,verify_only=False,expected_target=rootpin(ngroot),root=roots['gateway'],
                    target=ngroot,key_root=nkroot)
                test.assertEqual(gw['registryProfileDigest'],reg['profileDigest'])
                test.assertFalse(reg['deploymentAuthorized'])
                test.assertFalse(gw['deploymentAuthorized'])
                if prior_run and forward and manual_edges==8:
                    names=pt.enrollment_material_names(rcfg['semantic']['enrollment']['edge'])
                    name=next(k for k,v in names.items() if v=='enrollment-evidence.json')
                    test.assertGreater((nrroot/name).stat().st_size,262144)
                    test.assertEqual((nrroot/name).read_bytes(),(roots['registry']/name).read_bytes())
                    test.assertEqual(sha((nrroot/name).read_bytes()),evpin)
                    print('LINKED_V3_LARGE_EVIDENCE_ORDINARY_RETENTION_PASS',flush=True)
                ncfg=read(nrroot/'profile.json')
                with patch.object(boot,'_successor_inputs',return_value=(ncfg,nrroot,ncfg['semantic'])), \
                     patch.object(boot,'_BOOTSTRAP_INCUMBENT_CONFIG',roots['registry']/'profile.json'):
                    rr=boot.inspect_ordinary_pair(reg['profileDigest'],incumbent_profile_sha256=sc.digest(rcfg),
                        source_sha=next_sha,normal=final)
                    with test.assertRaises(Denied):
                        boot.inspect_ordinary_pair(reg['profileDigest'],incumbent_profile_sha256=sc.digest(rcfg),
                            source_sha=merge,normal=final)
            next_roots={name:root/('next-'+name) for name in ('gateway','registry','state','backup')}
            for directory in next_roots.values():directory.mkdir(mode=0o700)
            next_id=next_nonce.replace('-','')
            volumes.update({
                'fortis-r7-registry-reader-'+next_id+'-prepared':ngroot,
                'fortis-r7-registry-reader-'+next_id:next_roots['gateway'],
                'fortis-registry-config-e13b-'+next_id+'-prepared':nrroot,
                'fortis-registry-config-e13b-'+next_id:next_roots['registry'],
                'fortis-registry-state-e13b-'+next_id:next_roots['state'],
                'fortis-registry-bootstrap-backup-'+next_id:next_roots['backup'],
            })
            next_context.update(final=final,domain=target_domain,view=next_view,registry=rcfg,
                prepared=ncfg,registry_root=nrroot,gateway_root=ngroot,roots=next_roots,
                source=next_sha,source_digest=next_digest,nonce=next_nonce,
                registry_receipt=rr,companion=gw['companion'])
            return dict(nonce=next_nonce,sourceSha=next_sha,sourceDigest=next_digest,
                registryProfile=reg['profileDigest'],volumes=list(volumes))
        def rpc(msg):
            kind=msg['kind']
            if kind=='prepare_next':
                assert forward and not next_context
                return prepare_next()
            if kind=='verify_next':
                checked=msg['checked']
                intent=checked['intent']
                test.assertEqual(intent['normal'],next_context['final'])
                test.assertEqual(intent['compatibility']['registry'],next_context['registry_receipt'])
                test.assertEqual(intent['compatibility']['gateway']['companion'],next_context['companion'])
                test.assertEqual(checked['intentDigest'],sc.digest(intent))
                test.assertEqual(checked['pairDigest'],sc.digest(mc.ordinary_pair_intent(intent)))
                test.assertEqual(next_context['domain'].snapshot(),next_context['view'])
                next_context['verified']=True
                return True
            if kind=='gate':
                assert forward and msg['nonce']==nr['releaseNonce'] and msg['configurationDigest']=='4'*64
                if msg['activate']:
                    assert gate_status()=={'active':False,'markerPresent':False}
                    real=os.fstat
                    def owner(fd):
                        row=real(fd)
                        return SimpleNamespace(st_uid=0,st_mode=row.st_mode,st_nlink=row.st_nlink,st_size=row.st_size)
                    with patch.object(os,'geteuid',return_value=0),patch.object(os,'fstat',side_effect=owner):
                        activation.activate()
                return gate_status()
            if kind=='delivery':
                from fortis_approvals.registry import protected_source_write as psw, semantic_unix_service as sus
                from fortis_approvals.registry import local_candidate_read_service as entry
                from fortis_approvals.extensions import successor_runtime as sr
                from fortis_approvals.extensions.semantic_gateway import GatewayRegistrySemanticTransport
                from fortis_approvals.integrations.registry_contracts import merge_evidence as me
                from fortis_approvals.registry import release_event_journal as rej
                is_new=msg['nonce']==new_nonce
                assert msg['image']==(gimage if is_new else old_image) and msg['latest']
                regroot=roots['registry'] if is_new else old_r
                gwroot=roots['gateway'] if is_new else old_g
                stored=read(regroot/'profile.json')
                path=roots['state']/original.path.name if is_new else original.path
                # Both containers see the same configured state path. Map
                # that physical path to the correct isolated volume, without
                # editing the sealed profile or its checked digest.
                def journal(config_path,*args,**kw):
                    assert str(config_path)==stored['registryStatePath']
                    return ReleaseEventJournal(path,*args,**kw)
                captured=[]
                with ExitStack() as live:
                    live.enter_context(patch.object(rej,'ReleaseEventJournal',side_effect=journal))
                    live.enter_context(patch.object(psw,'SOURCE_MOUNT',roots['validator']))
                    live.enter_context(patch.object(psw,'_check_owner_readonly_mount'))
                    live.enter_context(patch.object(psw,'read_latest_interlock',side_effect=phase))
                    live.enter_context(patch.object(sr,'read_latest_interlock',side_effect=phase))
                    live.enter_context(patch.object(me,'MOUNT',roots['delivery'] if is_new else old_delivery))
                    live.enter_context(patch.object(me,'check_directory'))
                    live.enter_context(patch.object(sus,'_private_socket_dir'))
                    live.enter_context(patch.object(entry,'_readonly_owner_runtime',return_value=regroot))
                    live.enter_context(patch.object(entry.os,'statvfs',return_value=SimpleNamespace(f_flag=0)))
                    live.enter_context(patch.object(sus.PrivateSemanticUnixService,'serve',lambda service:captured.append(service)))
                    live.enter_context(patch.object(ir.InterlockReservations,'reserve',return_value=nullcontext(True)))
                    print('LINKED_RECEIVER_SCOPE',[(r['subject']) for r in sem],lin.subjects,flush=True)
                    entry.main(['--owner-config',str(regroot/'profile.json'),'--expected-profile-sha256',sc.digest(stored)])
                    service=captured[0]
                    pg=read(gwroot/'profile.json')
                    def exchange(transport,frame,**kw):
                        return sc.canonical(service.frames.dispatch(frame)).encode()+b'\n'
                    live.enter_context(patch.object(GatewayRegistrySemanticTransport,'_exchange',exchange))
                    live.enter_context(patch.object(mount,'_check_live_peer'))
                    result=mount.reviewed_successor_delivery(expected_release_nonce=pg['releaseNonce'],
                        expected_source_digest=pg['gatewaySourceDigest'],expected_interlock_digest=msg['digest'],
                        incumbent_core=gs/'private/approvals.sqlite' if msg.get('incumbent',is_new) else None,root=gwroot)
                    if not is_new and not prior_run:
                        old_code="""
import json,sys
from unittest.mock import patch
from contextlib import nullcontext
sys.path.insert(0,sys.argv[1])
from fortis_approvals.integrations.registry_contracts.maintenance_contract import latest_startup
from fortis_approvals.extensions.maintenance_gate import MaintenanceGate
from fortis_approvals.extensions.maintenance_interlock_reader import InterlockReservations
record,projection,holds=json.load(sys.stdin)
latest_startup(record,projection,holds)
gate=MaintenanceGate(instance_id=record['registryInstanceId'],scope_digest=record['scopeDigest'],
 generation=record['generation'],read_interlock=lambda:(record,projection['interlockDigest']),
 read_holds=lambda:holds,shared_reservations=InterlockReservations(),read_latest=lambda:(record,projection))
with patch.object(InterlockReservations,'reserve',return_value=nullcontext(True)):
 assert gate.verify_startup(release_active=True)==(record,holds,projection)
print('LINKED_ORIGINAL_298_STARTUP_CONTRACT_PASS')
"""
                        old_run=subprocess.run([sys.executable,'-I','-c',old_code,old_checkout],
                            input=sc.canonical([read(inter/'record.json'),read(latest/'record.json'),service.frames.service.domain.maintenance_snapshot()]),text=True,capture_output=True)
                        test.assertEqual(old_run.returncode,0,old_run.stderr)
                        print(old_run.stdout.strip(),flush=True)
                    return json.loads(sc.canonical(result))
            if kind=='stage_core':
                h.clone_state(gs,gt,github=True,native=True,**ident)
                adapter=copy.copy(core.adapters['registry'])
                base=prior_run['base'] if prior_run else None
                candidate=CompositeUnifiedCore(gt/'private/approvals.sqlite',adapters={**core.adapters,'registry':adapter},
                    policies=dict(base.baseline if base else core.policies),authenticator=core.auth,owner_verifier=core.owner_verifier,policy_version=core._baseline_policy_version)
                adapter.core=candidate;candidate.bind_maintenance(core._gate())
                exp=ReviewedEnrollmentAddition(previous_context=old.context,previous_semantic=old.semantic,review=review,expected_digest=revpin)
                sealed=read(roots['gateway']/'policy-history.json')
                evidence=ReviewedHistoryEvidence(sealed,expected_digest=sc.digest(sealed))
                def restore(target):
                    if not prior_run:
                        return snapshot(target,lambda db:evidence.restore(target,db,current=core.authority,
                            previous_scope=None,predecessor=None,prior_history=history))
                    from fortis_approvals.extensions.owner_policy_engine_v2 import PolicyAdmission
                    current=PolicyAdmission(target,dict(base.choices),scope_binding=base.scope_binding)
                    actual,choices,scope=snapshot(target,lambda db:evidence.restore_enrollment(target,db,
                        current=current,previous_scope=base_previous_scope,predecessor=base_predecessor))
                    test.assertEqual(actual.incumbent.sha,core.authority.sha)
                    test.assertEqual(choices,dict(core.authority.choices))
                    return actual
                actual_history=restore(candidate)
                choices={tuple(k):set(v) for k,v in successor['choices']}
                for k,v in successor['baseline']:
                    if tuple(k) not in candidate.policies:
                        test.assertEqual(v,'DENY');candidate.policies[tuple(k)]=v
                candidate.install_reviewed(history=actual_history,enrollment=next_c,semantic_enrollment=next_s,
                    choices=choices,scope_binding=successor['scope'],expected_predecessor_digest=core.authority.sha,
                    expected_successor_digest=sc.digest(successor),expected_companion_digest=companion,transition=True,expansion=exp)
                staged=snapshot(candidate,lambda db:evidence.verify_successor_storage(db,sc.digest(successor),release_active=False))
                # Real second startup of the already-staged epoch, not another install.
                adapter2=copy.copy(core.adapters['registry'])
                reopened=CompositeUnifiedCore(gt/'private/approvals.sqlite',
                    adapters={**core.adapters,'registry':adapter2},policies=dict(base.baseline if base else core.policies),
                    authenticator=core.auth,owner_verifier=core.owner_verifier,policy_version=core._baseline_policy_version)
                adapter2.core=reopened;reopened.bind_maintenance(core._gate())
                restored=restore(reopened)
                for k,v in successor['baseline']:
                    if tuple(k) not in reopened.policies:reopened.policies[tuple(k)]=v
                reopened.install_reviewed(history=restored,enrollment=next_c,semantic_enrollment=next_s,
                    choices=choices,scope_binding=successor['scope'],
                    expected_predecessor_digest=core.authority.sha,expected_successor_digest=sc.digest(successor),
                    expected_companion_digest=companion,transition=True,expansion=exp)
                test.assertEqual(snapshot(reopened,lambda db:evidence.verify_successor_storage(
                    db,sc.digest(successor),release_active=False)),staged)
                staged_core['core']=reopened
                if prior_run:
                    from fortis_approvals.integrations.registry_contracts.semantic_wire import enrollment_choices
                    for op in ('check_ordinary','read_handoff'):
                        k=(old_composition['ownerPrincipal'],'release',op,'fortis-approvals')
                        test.assertEqual(reopened.authority.choices[k],enrollment_choices(k))
                        test.assertEqual(reopened.authority.baseline[k],'DENY')
                    test.assertEqual({k:v for k,v in reopened.authority.choices.items() if k in core.authority.choices},
                                     dict(core.authority.choices))
                    test.assertEqual(len(reopened.authority.choices),len(core.authority.choices)+2)
                    print('LINKED_V3_EXACT_CHOICES_AND_DEFAULT_DENY_PASS',flush=True)
                print('LINKED_STAGED_EPOCH_REOPEN_PASS',flush=True)
                return h.inspect_state(gt,github=True,native=True,**ident)
            if kind=='effect':
                dbpath=gt/'private/github-receipts.sqlite'
                saved=root/'fixture-before-effect.sqlite'
                if msg['add']:
                    shutil.copyfile(dbpath,saved)
                    with sqlite3.connect(dbpath) as db:db.execute("INSERT INTO receipts VALUES ('extra','unexpected')")
                else:
                    # Restore the disposable fixture byte-for-byte, not just
                    # logical rows (SQLite page headers also enter the receipt).
                    shutil.copyfile(saved,dbpath)
                return True
            if kind=='retry_roots':
                nonce=uid();suffix=nonce.replace('-','')
                rr=root/'retry';rr.mkdir(mode=0o700)
                new={k:rr/k for k in ('state','registry','gateway','backup','validator','socket','delivery')}
                for d in new.values():d.mkdir(mode=0o700)
                shutil.copytree(validator,new['validator']/'validator.git')
                new['socket'].chmod(0o2710);new['delivery'].chmod(0o2750)
                volumes.update({'fortis-r7-registry-reader-'+suffix:new['gateway'],
                    'fortis-registry-state-e13b-'+suffix:new['state'],'fortis-registry-config-e13b-'+suffix:new['registry'],
                    'fortis-registry-enrollment-'+suffix:evroot,'fortis-registry-next-keys-'+suffix:keys,
                    'fortis-r7-registry-next-keys-'+suffix:keys,'fortis-registry-bootstrap-backup-'+suffix:new['backup'],
                    'fortis-registry-source-'+suffix:new['validator'],'fortis-registry-read-'+suffix:new['socket'],
                    'fortis-registry-source-evidence-'+suffix:new['delivery']})
                return dict(nonce=nonce,volumes=list(volumes),check=str(rr/'check.json'),attempt=str(rr/'attempt.json'),
                    sourceSha=o['mergeSha'],spec=str(spec_path),sourceDigest=new_source,registryProfile=old_r_pin)
            if kind=='receipt':
                assert msg['volume'] in (old_volume,new_volume,'fortis-gateway-backup-'+new_run)
                if not forward:assert msg['volume']==old_volume
                actual=h.inspect_state(volumes[msg['volume']],github=True,native=True,
                    preserve_uncertain_ids=msg['uncertain'],require_exact_uncertain=msg['exact'],**ident)
                if msg['volume']==old_volume:test.assertEqual(actual,receipt)
                return json.loads(sc.canonical(actual))
            if kind=='verify_retry':
                old_attempt=read(attempt_path)
                second=read(Path(msg['attempt']))
                assert old_attempt['phase']=='Returned'
                before=old_attempt['bootstrapBegin']['first']['authorization'];after=second['bootstrapBegin']['first']['authorization']
                test.assertEqual(after['edgeReceipt'],before['edgeReceipt'])
                test.assertNotEqual(after['attemptId'],before['attemptId'])
                test.assertNotEqual(after['targetGeneration'],before['targetGeneration'])
                test.assertNotEqual(after['targetNonce'],before['targetNonce'])
                test.assertEqual(after['originalCheckpoint'],before['originalCheckpoint'])
                test.assertEqual(after['normalDigest'],old_attempt['expandingReturn']['digest'])
                return True
            args=msg['args'];value=json.loads(msg['input']);image=next(a for a in args if a.startswith('sha256:'))
            code=base64.b64decode(args[-1].split("b64decode('")[1].split("'")[0]).decode()
            mounts={};writable=set()
            for i,a in enumerate(args):
                if a=='--mount':
                    fields=args[i+1].split(',');name=fields[1][7:];dest=fields[2][7:];mounts[dest]=volumes[name]
                    if 'readonly' not in fields:writable.add(volumes[name])
            if 'reviewed_successor_delivery' in code:
                is_new=value['nonce']==new_nonce
                assert image==(gimage if is_new else old_image)
                assert mounts['/run/r7-registry-reader']==(roots['gateway'] if is_new else old_g)
                assert mounts['/run/fortis-registry-source-evidence']==(roots['delivery'] if is_new else old_delivery)
                assert mounts['/run/fortis-registry-read']==roots['socket']
                assert mounts['/run/r7-maintenance']==inter and mounts['/run/r7-maintenance-anchor']==latest
                assert not writable and not value['runningSource']
                assert (not value['inspectIncumbent'] or is_new)
                if value['inspectIncumbent']:assert mounts['/source']==gs
                return rpc(dict(kind='delivery',nonce=value['nonce'],image=image,digest=value['interlockDigest'],latest=True,incumbent=value['inspectIncumbent']))
            if 'state_helpers.py' in code:
                assert image==gimage
                action=value['action']
                if action=='successor_interlock_publish':return publisher(value)
                if action=='clone' and forward:
                    assert mounts['/source']==gt and mounts['/target']==backup_gateway
                    return json.loads(sc.canonical(h.clone_state(gt,backup_gateway,github=True,native=True,**ident)))
                if action=='expanding_cancel_plan':
                    rec=mc.expanding_cancel_record(value['previous'],value['proof']);return dict(record=rec,digest=sc.digest(rec))
                if action=='expanding_sync_readback':
                    return h.expanding_sync_readback(value,source=mounts['/source'],**ident)
                if action=='expanding_gateway_return':
                    return h.expanding_gateway_return(value,source=mounts['/source'],target=mounts.get('/target',gt),**ident)
                raise AssertionError(action)
            with ExitStack() as local:
                empty=mount.inspect_bootstrap_empty_profile_target
                local.enter_context(patch.object(mount,'inspect_bootstrap_empty_profile_target',side_effect=lambda path=Path('/target'):empty(mounts[str(path)])))
                from fortis_approvals.integrations.registry import read_contract as rc
                pk=rc.private_planner_key
                local.enter_context(patch.object(rc,'private_planner_key',side_effect=lambda path,*args:pk(keys/Path(path).name if Path(path).parent==Path('/run/fortis-registry-next-keys') else path,*args)))
                local.enter_context(patch.object(os,'statvfs',side_effect=lambda p:SimpleNamespace(f_flag=0 if Path(p) in writable else os.ST_RDONLY)))
                if forward and next_context and 'reviewed_bootstrap_gateway' in code:
                    assert image=='sha256:'+'c'*64 and not writable
                    actual=mount.reviewed_bootstrap_gateway
                    local.enter_context(patch.object(server,'_installed_policy_source_digest',return_value=next_context['source_digest']))
                    local.enter_context(patch.object(mount,'reviewed_bootstrap_gateway',side_effect=lambda **kw:actual(**{
                        **kw,'incumbent_core':mounts['/source']/'private/approvals.sqlite',
                        'root':mounts['/run/r7-registry-reader'],'incumbent_root':mounts['/run/r7-registry-incumbent-reader']})))
                elif forward and next_context and 'inspect_ordinary_pair' in code:
                    assert image=='sha256:'+'d'*64 and not writable
                    local.enter_context(patch.object(boot,'STATE_PATH',next_context['domain'].store.path))
                    local.enter_context(patch.object(boot,'_successor_inputs',return_value=(next_context['prepared'],
                        mounts['/run/fortis-registry-runtime'],next_context['prepared']['semantic'])))
                    local.enter_context(patch.object(boot,'_BOOTSTRAP_INCUMBENT_CONFIG',mounts['/run/fortis-registry-incumbent-runtime']/'profile.json'))
                elif forward and ('frozen_pair_backup' in code or 'complete_frozen_pair' in code or 'project_paired_completion' in code):
                    assert image==rimage
                    if 'frozen_pair_backup' in code:
                        actual=boot.frozen_pair_backup
                        local.enter_context(patch.object(boot,'STATE_PATH',roots['state']/original.path.name))
                        local.enter_context(patch.object(boot,'frozen_pair_backup',side_effect=lambda *a,**kw:actual(*a,**kw,target=mounts['/target'])))
                    elif 'complete_frozen_pair' in code:
                        local.enter_context(patch.object(boot,'STATE_PATH',roots['state']/original.path.name))
                elif value.get('role'):
                    assert image==rimage
                    pair=boot.expanding_pair_material;reg=boot.prepare_expanding_registry_material;inspect=boot.inspect_expanding_registry
                    local.enter_context(patch.object(boot,'inspect_expanding_registry',side_effect=lambda *a,**kw:inspect(*a,**kw,evidence_root=evroot,key_root=keys)))
                    local.enter_context(patch.object(boot,'expanding_pair_material',side_effect=lambda *a,**kw:pair(*a,**kw,target=mounts['/state-target'],evidence_root=evroot)))
                    def registry_material(profile,**kw):
                        kwargs=dict(**kw,state_target=mounts['/state-target'],target=mounts['/target'],
                                    evidence_root=evroot,key_root=keys)
                        if prior_run:
                            return registry_image('prepare_expanding_registry_material',profile,
                                config=config(profile),state=original.path,
                                phase=(read(inter/'record.json'),read(latest/'record.json')),
                                provider_impact=impact,transition_fixture=True,writable=writable,kwargs=kwargs)
                        return reg(profile,**kwargs)
                    local.enter_context(patch.object(boot,'prepare_expanding_registry_material',side_effect=registry_material))
                    # Physical root identities only; the producer still
                    # independently opens and hashes every sealed file.
                    local.enter_context(patch.object(boot,'inspect_expanding_receiver_roots',side_effect=lambda cfg:{k:rootpin(mounts[dest]) for k,dest in (('validator','/run/fortis-registry-source'),('socket','/run/fortis-registry-read'),('evidence','/run/fortis-registry-source-evidence'))}))
                else:
                    assert image==gimage
                    gw=mount.prepare_expanding_gateway_material
                    local.enter_context(patch.object(mount,'prepare_expanding_gateway_material',side_effect=lambda **kw:gw(**{**kw,'incumbent_core':gs/'private/approvals.sqlite','root':old_g,'target':mounts['/target'],'key_root':keys})))
                output=io.StringIO()
                with patch.object(sys,'stdin',io.StringIO(msg['input'])),redirect_stdout(output):
                    exec(compile(code,'<actual-controller-helper>','exec'),{})
                actual=json.loads(output.getvalue())
                if manual_edges and value.get('role')=='State':
                    verify=value['verifyOnly']
                    test.assertEqual(writable,set() if verify else {mounts['/state-target']})
                    state_calls.append(verify)
                    if not verify:state_writes.append(mounts['/state-target'])
                    if not verify and state_calls==[False]:
                        raise OSError('LINKED_LOST_STATE_ACK')
                return actual
        fixture=dict(forward=forward,root=str(root),source=source,check=str(check_path),checkHash=check_hash,attempt=str(attempt_path),
            pointer=str(pointer),primary=str(primary),sourcePointer=str(source_pointer),image=gimage,registryImage=rimage,oldRegistryImage='sha256:'+'2'*64,
            oldNonce=old_nonce,newNonce=new_nonce,oldSourceDigest=gp['gatewaySourceDigest'],volumes=list(volumes),
            oldCommit=baseline['sourceCursor'],
            sourceSha=merge,spec=str(spec_path),sourceDigest=new_source,registryProfile=old_r_pin,
            oldRegistryVolume='fortis-registry-state-e13b-'+old_id,newRegistryVolume='fortis-registry-state-e13b-'+new_id)
        f=root/'fixture.json';put(f,fixture)
        script=Path(__file__).with_name('expanding_controller_fixture.ps1')
        proc=subprocess.Popen([os.environ['FORTIS_EXPANDING_CONTROLLER_PWSH'],'-NoProfile','-File',str(script),str(f)],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1,
            env={**os.environ,'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT':'1'})
        output=[]
        try:
            for line in proc.stdout:
                if not line.startswith('RPC:'):output.append(line);continue
                try:result=rpc(json.loads(line[4:]));answer=dict(ok=True,output=result)
                except Exception as exc:
                    import traceback
                    answer=dict(ok=False,error=str(exc));output.append(traceback.format_exc())
                proc.stdin.write(json.dumps(answer,separators=(',',':'))+'\n');proc.stdin.flush()
            code=proc.wait(timeout=10)
            print(''.join(output))
            test.assertEqual(code,0,''.join(output))
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
            proc.stdin.close();proc.stdout.close()
        test.assertEqual(lin.domain.snapshot(),baseline)
        if manual_edges:
            test.assertEqual(state_calls[:2],[False,True])
            if prior_run and not forward:
                # The stock Return test deliberately creates a fresh checked
                # attempt with distinct target volumes. One RW per target;
                # lost ACK for the first target only uses RO readback.
                test.assertEqual(state_calls.count(False),2)
                test.assertEqual(len(set(state_writes)),2)
                test.assertEqual(state_writes[0],roots['state'])
                test.assertIn('retry',state_writes[1].parts)
            else:test.assertEqual(state_calls.count(False),1)
            test.assertIn('RELEASE_EXPANDING_BEGIN_READBACK',''.join(output))
            print('LINKED_MANUAL_STATE_RW_RO_LOST_ACK_PASS',flush=True)
        if forward:
            test.assertEqual(lost,set())
            test.assertEqual(next_context['domain'].snapshot(),next_context['view'])
            test.assertEqual(read(inter/'record.json'),next_context['final'])
            test.assertTrue(next_context.get('verified'))
        else:test.assertEqual(lost,{'publish','commit'})
    if next_epoch:
        first_core=next_context['core']
        first_domain=next_context['domain']
        old_cfg=next_context['registry']
        # The second source starts from the actual first installed epoch,
        # not a re-labelled #298 baseline or an invented registry receipt.
        lin.domain=first_domain;lin.store=first_domain.store
        baseline2=first_domain.snapshot()
        # A lower, unused PR number is legitimate when the actual
        # first-parent merge order, source revision and receipt agree.
        used={row[0]['proposal']['number'] for row in baseline2['sourceOperations'].values()}
        lower=next(n for n in range(p['number']-1,0,-1) if n not in used)
        test.assertLess(lower,p['number'])
        req2=lin.merge(number=lower,targets=[{'subject':s,'actions':['image-rebuild']} for s in lin.subjects[:2]])
        final2=next_context['final']
        exercise(test,lin,req2,final2,old_cfg,roots['registry'],retained,seed,baseline2,
            read(anchor)['previous'],read(anchor)['previousRegistryDigest'],core=first_core,
            gateway_root=roots['gateway'],gateway_profile=read(roots['gateway']/'profile.json'),
            old_composition=read(roots['gateway']/'successor.json'),new_source=sha(b'next reviewed handoff epoch'),
            old_peer=old_peer,validator=validator,forward=next_epoch=='next_epoch_forward',
            manual_edges=8 if next_epoch=='next_epoch_forward' else 1,
            prior_run={'state':gt,'base':core._reviewed_history.incumbent},
            base_previous_scope=base_previous_scope,base_predecessor=base_predecessor,compile_replay=compile_replay)
