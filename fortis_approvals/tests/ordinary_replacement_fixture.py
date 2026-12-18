"""Linked stock replacement: real Core, Registry, publisher and Executor.
Windows ACL/Docker image observations and the PowerShell subprocess transport
are local fixture seams. No installed controller or production effect.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import threading
from unittest.mock import patch

from fortis_approvals.core import Denied
from fortis_approvals.deploy import github_pilot_helpers as stock
from fortis_approvals.extensions import ordinary_material_publication as pub
from fortis_approvals.extensions import release_handoff_owner_mount as gateway
from fortis_approvals.extensions.bootstrap_delivery_history import _tip
from fortis_approvals.extensions.composite_preservation import inspect_companion
from fortis_approvals.extensions.owner_release_handoff import signed, PREFIX
from fortis_approvals.extensions.transition_authority import stored_authority_witness
from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc, semantic_contract as sc


def put(path, data):
    path.write_bytes(sc.canonical(data).encode())
    path.chmod(0o600)


def get(path):
    return sc.loads_strict(path.read_bytes())

def stock_process(case,data,mode,env,rpc):
    file=case.root/'replacement-input.json';put(file,data)
    result=None
    env={**env,'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT':'1','POWERSHELL_TELEMETRY_OPTOUT':'1'}
    with subprocess.Popen([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
         '-File',str(Path(__file__).with_suffix('.ps1')),'-InputFile',str(file),'-Mode',mode],
         stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env) as proc:
        for line in proc.stdout:
            try:message=json.loads(line)
            except ValueError:continue
            try:
                value=rpc(message['op'],message.get('value'))
                if message['op']=='result':result=message['value']
                reply={'ok':True,'value':value}
            except Exception as exc:
                reply={'ok':False,'error':str(exc)}
                print('REPLACEMENT_RPC_ERROR',message['op'],type(exc).__name__,str(exc),flush=True)
            proc.stdin.write(sc.canonical(reply)+'\n');proc.stdin.flush()
        if proc.wait(timeout=10)!=0:raise RuntimeError(proc.stderr.read())
    case.assertIsNotNone(result);return result



def composite_history(case,*,portal_phases=False):
    """Actual composite parent/children and Registry socketpair source wire.
    GitHub observations and fixture authority enrollment remain synthetic."""
    from .test_merge_source_transport import SourceTransportTests
    from ..extensions.composite_executor import CompositeCoreMixin,Admission
    from ..extensions.owner_policy_engine_v2 import UnifiedPolicyCore
    from ..extensions.composite_journal import install_schema
    from ..extensions.release_check_approval import POLICY_OPERATIONS
    from ..owner_portal import OwnerPortal
    from ..registry.protected_source_write import ProtectedSourceWrite
    from ..integrations.registry_contracts.semantic_wire import enrollment_choices
    from ..extensions import owner_policy_engine_v2 as policy
    import uuid
    class LocalCore(CompositeCoreMixin,UnifiedPolicyCore):pass
    lin=SourceTransportTests('test_registered_resource_candidate')
    lin.setUp();case.addCleanup(lin.doCleanups);case.lin=lin
    actor=case.actor;target='fortis-approvals'
    coords={case.coordinate:'DENY',case.read_coordinate:'DENY',
        (actor,'release','merge_and_register',target):'ASK',
        (actor,'release','prepare_ordinary',target):'ALLOW',
        (actor,'release','prepare_ordinary_resources',target):'ALLOW',
        (actor,'registry','get_component',target):'ALLOW',
        (actor,'registry','plan_batch',target):'ALLOW'}
    if portal_phases:
        coords.update({(actor,'release',op,target):'ASK' for op in POLICY_OPERATIONS.values()})
    case.core=LocalCore(Path(case.temp.name)/'composite-drift.sqlite',
        adapters={'release':lin.adapter,'registry':object()},policies=coords,
        authenticator=case.core.auth,owner_verifier=case.owner)
    case.core.install_policy_authority({key:enrollment_choices(key) for key in coords})
    for rev,(coord,decision) in enumerate(((case.coordinate,'ASK'),(case.read_coordinate,'ALLOW'))):
        change={'actor':coord[0],'provider':coord[1],'operation':coord[2],'scope':'exact','target':coord[3],
                'expectedRevision':rev,'expectedPolicyVersion':case.core.policy_version,
                'expectedPolicy':'DENY','desiredPolicy':decision,'reasonCode':'LOCAL_FIXTURE_ONLY',
                'purpose':policy._PURPOSE,'requestId':str(uuid.uuid4()),
                'authorityDigest':case.core.authority.sha,'sourceDigest':sc.digest({'fixture':'composite-drift-source'}),
                'credentialGenerationDigest':'1'*64,'expiresAt':int(time.time())+60}
        case.core.commit_verified_change(change,case.owner.owner,now=time.time,verified=lambda:True)
    with case.core._db() as db:
        db.execute('BEGIN IMMEDIATE');install_schema(db)
    lin.core=case.core;lin.adapter.core=case.core
    lin.binding.policy_authority_digest=case.core.authority.sha
    lin.binding.admission=lambda a,t,s:Admission('ASK',a==actor and t==target,
        'ASK' if s['ordinal']==0 else 'ALLOW','a'*64)
    preview=lin.provider.preview
    lin.provider.preview=lambda a,p:preview('owner-actor',p) if a==actor else preview(a,p)
    lin.frames.authorize=lambda a,act,b:a in (actor,'internal')
    writer=object.__new__(ProtectedSourceWrite)
    writer._config={'ownerActor':actor,'ownerName':case.owner.owner,'target':target,
                    'policyAuthorityDigest':case.core.authority.sha}
    writer._repository=case.job['repository'];writer._profile_digest=sc.digest(lin.successor)
    writer._internal='internal';writer._phase=lambda:lin.ctrl.record
    case.source_writer=writer
    lin.frames.source_authorize=lambda a,act,b:lin.source_allowed and writer.authorize(a,act,b)
    case.base=OwnerPortal(case.core,case.owner)
    case.portal=case.base
    parent=commit_registration(case,lin.proposed)
    case.job['releaseId']=parent['requestId']
    with case.core._db() as db:
        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
        witness=stored_authority_witness(db);companion=inspect_companion(db)
        rowid,seq=(x or 0 for x in _tip(db))
    return lin,witness,companion,{'requestRowid':rowid,'eventSeq':seq}


def commit_registration(case,proposal):
    """Owner-approved composite, not a direct Registry registration."""
    lin=case.lin
    p=proposal['proposal'];o=proposal['observation']
    material=lin.provider.material
    p.update(bodyDigest=hashlib.sha256(material['body'].encode()).hexdigest(),
             impactDigest=hashlib.sha256('schemaVersion: 1'.encode()).hexdigest(),
             pathsDigest=sc.digest(material['paths']),ciDigest=sc.digest(material['ci']))
    o.update({k:p[k] for k in ('bodyDigest','impactDigest','pathsDigest','ciDigest')})
    material['validatedProjectionDigest']=sc.digest({k:p[k] for k in
        ('classification','targets','dependencies','profileDigest')})
    lin.proposed=proposal;lin.provider.observation=o
    parent=case.core.submit(case.actor,{**lin.request(),'target':'fortis-approvals'})
    case.assertEqual(parent['state'],'PENDING')
    body={'requestId':parent['requestId'],'decision':'approve'}
    code,b=case.json_call('POST','/v1/owner/decision/begin',body)
    case.assertEqual(code,200,b)
    code,row=case.json_call('POST','/v1/owner/decision/finish',
        {**body,'ceremonyId':b['ceremonyId'],'response':case.key.assert_(b)})
    case.assertEqual(code,200,row);case.assertEqual(row['state'],'EXECUTED',row)
    receipt=lin.binding.completed_registration(case.owner.owner,case.actor,row['requestId'],
        case.job['repository'],'fortis-approvals')
    case.assertEqual(receipt['sourceCursor'],lin.domain.snapshot()['sourceCursor'])
    return row


def authorize_phases(case):
    from ..extensions.release_check_approval import PHASES
    ids=[]
    for phase in PHASES:
        code,b=case.json_call('POST',PREFIX+'/begin',{'job':case.job,'phase':phase})
        case.assertEqual(code,200,b)
        body={'job':case.job,'phase':phase,'approvalId':b['approvalId'],
              'fingerprint':b['fingerprint'],'ceremonyId':b['ceremonyId'],'response':case.key.assert_(b)}
        code,row=case.json_call('POST',PREFIX+'/finish',body)
        case.assertEqual(code,200,row);case.assertEqual(row['state'],'AUTHORIZED')
        ids.append(b['approvalId'])
    return ids


def run(case,*,original_state='DISPATCHED',historical_drift=False,mixed=False,without_drift=False):
    from fortis_powershell_executor import protected_release_host as win

    controller=Path(__file__).parents[1]/'deploy/Manage-Integrations.ps1'
    case.job['controllerSha256']=hashlib.sha256(controller.read_bytes()).hexdigest()
    case.linked_drift=historical_drift
    case.prepare(executor=True,intent_version=2,age=10,keep_held=original_state=='HELD',portal_phases=historical_drift)
    old=case.job.copy(); intent=case.intent; manifest=case.manifest
    release=old['releaseId']; ident=old['actionId']
    ctx=mc.resolve_launch_context(old,manifest,intent)
    checked=intent['compatibility']
    base=case.root/'Fortis'/'GatewayReleases';base.mkdir(parents=True)
    root=case.root/'Fortis'/'OwnerShell'/'release-handoff';root.mkdir(parents=True)
    mount=case.root/'publication';mount.mkdir(mode=0o700)
    archive_path=base/('maintenance-unused-'+ctx['attemptId']+'.json')
    before=case.lin.domain.snapshot()
    # Actual durable DISPATCHED mapping, then a loss before the pair begin.
    def interrupted():
        case.auth['effectProof']=case.store.issue_check_effect(old,ctx)
        case.fence('open');case.fence('seal');case.project()
        raise InterruptedError('fixture lost original dispatch')
    if original_state=='DISPATCHED':
        with case.assertRaises(InterruptedError):
            case.worker.run_once(ident,after_dispatch=interrupted)
        expiry=case.auth['effectProof']['claims']['expiresAt']
    else:
        case.assertEqual(case.client.status(ident)['state'],original_state)
        expiry=case.core._read(case.auth['approvalId'])['expiresAt']
        with patch.object(case.core,'clock',return_value=expiry),case.assertRaises(Denied):
            case.core._release_check_approval.current(case.auth['approvalId'],case.owner.owner,case.actor,old,case.auth['admissionDigest'])
    original_auth=case.auth.copy()
    recovered={**original_auth,'handoffProof':signed({**original_auth['handoffProof']['claims'],
        'issuedAt':expiry,'expiresAt':expiry+60},case.binding.proof_key,'recover')}
    def recover(job,context,permit,*,lifetime):
        case.assertEqual(job,old);case.assertEqual(context,ctx)
        case.assertTrue(permit(context))
        # Same owning revoke/readback and archive DTO already exercised by
        # the accepted stock original recovery test; do not repeat it.
        with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else case.identity['uid']):
            stock.successor_begin_intent({'action':'successor_begin_intent',
                'mode':'revoke-expired-handoff','intent':intent,'checkAuthorization':recovered},
                root=case.mount,latest_root=case.latest)
        result={'context':case.context if original_state=='DISPATCHED' else None,'absence':case.begin(readback=True)}
        put(archive_path,result)
        return result
    case.controller.recover_unused=recover
    with patch('time.time',return_value=expiry),patch.object(case.core,'clock',return_value=expiry),patch.object(case.store,'clock',return_value=expiry):
        case.store.request_recovery(old,recovered['handoffProof'])
        case.worker.run_once(ident)
    original=case.client.status(ident)
    case.assertEqual(original['stopReason'],'PROTECTED_UNUSED')
    case.assertEqual(case.lin.domain.snapshot(),before)
    archive=get(archive_path)
    g={'job':old,'manifest':manifest,'intent':intent}
    w={**g,'contextBinding':ctx}
    inventory={'schemaVersion':1,'actions':[w],'current':{release:ident}}
    put(root/'materials.json',inventory)
    put(mount/'materials.json',pub.project_windows(inventory))
    h=object.__new__(win.ProtectedHost)
    h.root=root;h.controller=controller;h.store=case.store
    h.key=case.binding.proof_key;h.bearer='fixture-distinct-release-bearer-only'
    h.release_pin=case.store.existing_ledger.pin
    h.boundary=case.store.boundary;h._source_wait=None;h._preparation_diagnostics={}
    settings={}
    for k in ('config','probes'):
        path=root/k;path.write_text('fixture')
        settings.update({k:str(path),k+'Sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    h.profile={'owner':case.owner.owner,'actor':case.actor,'controllerSha256':old['controllerSha256'],
        'settings':settings,'phaseMode':'portal','preparationMode':'automatic'}
    put(root/'profile.json',h.profile)
    for path,data in ((root/'proof-key',h.key),(root/'bearer',h.bearer.encode()),
                      (mount/'proof-key',h.key),(mount/'bearer',h.bearer.encode())):
        path.write_bytes(data);path.chmod(0o600)
    for name in ('server-ca.pem','client-cert.pem','client-key.pem'):
        path=mount/name;path.write_bytes(b'fixture');path.chmod(0o600)
    put(mount/'profile.json',{'schemaVersion':2,'owner':case.owner.owner,'actor':case.actor,
        'authorityDigest':case.core.authority.sha,'credentialGeneration':'1'*64,
        'port':12345,'peerKeyDigest':'2'*64})
    loader=object.__new__(gateway.ProtectedReleaseMount);loader.root=mount
    case.stack.enter_context(patch.object(gateway,'_check_owner_readonly_mount'))
    case.stack.enter_context(patch.object(pub,'_mount',side_effect=lambda path,*_:path.lstat()))
    case.stack.enter_context(patch.object(win,'private',side_effect=lambda path:Path(path).exists() and not Path(path).is_symlink()))
    if historical_drift:
        profile=get(mount/'profile.json');profile['peerKeyDigest']=hashlib.sha256(b'p'*32).hexdigest()
        put(mount/'profile.json',profile)
    loader.profile,_,loader._static=loader._load()
    case.assertEqual(loader.material(old),{'manifest':manifest,'intent':intent})
    put(base/'maintenance-publication-v3.json',{'schema':'fortis-successor-maintenance-publication-v2',
        'state':'Committed','record':case.normal})
    source={'hash':manifest['sourceRecordDigest'],'runtime':{'runId':manifest['sourceRunId'],
        'image':'sha256:'+'1'*64,'registryReleaseNonce':ctx['targetNonce'],
        'registryProfileDigest':checked['gateway']['incumbentProfileDigest'],'registryDelivery':{}}}
    publication={'schema':'fortis-successor-maintenance-publication-v2','state':'Committed',
        'record':case.normal,'digest':manifest['normalDigest']}
    pins={'releaseId':release,'sourceRecordDigest':manifest['sourceRecordDigest'],
        'normalDigest':manifest['normalDigest'],'sourceSha':old['sourceSha'],
        'gatewayImage':'sha256:'+manifest['artifacts']['gateway'],
        'registryImage':'sha256:'+manifest['artifacts']['registry'],
        'targetNonce':ctx['targetNonce'],'peerKeyDigest':checked['registry']['binding']['peerKeyDigest'],
        'frameKeyDigest':checked['registry']['binding']['frameKeyDigest'],
        'controllerSha256':old['controllerSha256']}
    roots={**checked['roots'],'preparedGateway':{'device':1,'inode':100},
           'preparedRegistry':{'device':1,'inode':101}}
    prep_path=base/('ordinary-preparation-'+release+'.json')
    resource_path=base/('ordinary-resources-'+release+'.json')
    candidate={'releaseId':release,'sourceSha':old['sourceSha'],'sourceCursor':old['sourceSha']}
    prep={'schema':'fortis-ordinary-preparation-publication-v1','phase':'PUBLISHED',
          'pins':pins,'baseDigest':'1'*64,'plan':{'roots':roots,'authorization':intent['authorization']},
          'prepared':{'checkMaterial':{'gateway':g,'executor':w},'deploymentAuthorized':False}}
    resources={'schema':'fortis-ordinary-resource-preparation-v1','phase':'PUBLISHED',
               'candidate':candidate,'targetNonce':ctx['targetNonce'],
               'sourceRecordDigest':pins['sourceRecordDigest'],'controllerSha256':pins['controllerSha256']}
    put(prep_path,prep);put(resource_path,resources)
    data={'releaseBase':str(base),'hostRoot':str(root),'source':source,
          'localAppData':str(case.root),'releaseId':release,'actionId':ident}
    fault=[];calls=[];authorized=[True];fresh=[];drift=[True]
    extra_rpc=[None]
    def rpc(op,v):
        if extra_rpc[0] is not None and op in ('original-peer','retirement-authority','state-helper'):
            return extra_rpc[0](op,v)
        calls.append(op)
        if op=='equal':return v['left']==v['right']
        if op=='sha':return hashlib.sha256(v.encode()).hexdigest()
        if op=='publication':return publication
        if op=='source-pair':return {'receiver':{'profileDigest':checked['registry']['incumbentProfileDigest']}}
        if op=='original-peer':
            case.assertEqual(v,{'intentDigest':ctx['intentDigest'],'readback':True})
            with patch('time.time',return_value=expiry):
                return case.begin(readback=True)
        if op=='candidate':return None
        if op=='source-status':
            case.assertEqual(v,candidate)
            return {'condition':'EXACT','requiredSha':old['sourceSha'],'observedSha':old['sourceSha']}
        if op=='prepare-authority':
            case.assertEqual(v,pins)
            if not authorized[0]:raise Denied('fixture current preparation authority denied')
            if mixed:return case.authority.check({'schemaVersion':1,'nonce':str(__import__('uuid').uuid4()),
                                                   'operation':'prepare_ordinary','pins':v})
            return True
        if op=='image':
            return {'Id':v,'Os':'linux','Architecture':'amd64',
                'Config':{'User':'20002:20002' if v==pins['registryImage'] else '10001:10001',
                          'Entrypoint':[],'Labels':{'org.opencontainers.image.revision':old['sourceSha']}}}
        if op=='gateway-material':
            case.assertEqual(v,roots['preparedGateway'])
            with case.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                witness=stored_authority_witness(db);companion=inspect_companion(db)
                rowid,seq=(x or 0 for x in _tip(db))
            if mixed:case.witness=witness
            c={**checked['gateway'],'companion':{'schemaDigest':companion['schemaDigest'],
                'companionDigest':sc.digest(companion),'authorityWitnessDigest':sc.digest(witness)}}
            return {'material':c,'finalRoot':roots['gateway'],'historyPrefix':{'requestRowid':rowid,'eventSeq':seq}}
        if op=='registry-material':
            case.assertEqual(v['preparedRoot'],roots['preparedRegistry'])
            c={**checked,'gateway':v['gateway']}
            if drift[0]:
                c['roots']={**c['roots'],'gateway':{**c['roots']['gateway'],'inode':999999}}
            case.assertEqual(case.lin.domain.snapshot(),before)
            auth={**v['authorization'],'compatibilityDigest':sc.digest(c),'normalDigest':sc.digest(v['normal'])}
            i={'schemaVersion':v['intentSchemaVersion'],'normal':v['normal'],'authorization':auth,'compatibility':c}
            pair=mc.ordinary_pair_intent(i)
            material=mc.ordinary_check_material(v['releaseId'],v['sourceRunId'],v['controllerSha256'],i)
            fresh.append(material)
            return {'intent':i,'intentDigest':sc.digest(i),'pairDigest':sc.digest(pair),
                'registryDigest':sc.digest(c['registry']['holdSnapshot']),'checkMaterial':material}
        if op=='registry-preflight':
            return {'registryCheckpoint':{**manifest['checkpoint'],'registryDigest':sc.digest(checked['registry']['holdSnapshot'])},
                'sourceDelivery':{'policyAuthorityDigest':checked['registry']['binding']['authorityDigest']}}
        if op=='write':
            path=Path(v['path']);case.assertTrue(path.parent in (base,root))
            if path==root/'materials.json' and fault==['before-pointer']:
                fault.clear();raise OSError('fixture before Windows pointer')
            put(path,v['record']);return True
        if op=='publish':
            if v['mode']=='publish' and fault==['after-pointer']:
                fault.clear()
                with patch.object(pub.os,'replace',side_effect=OSError('fixture lost Gateway replace')):
                    return pub.publish(v,root=mount)
            return pub.publish(v,root=mount)
        if op=='result':return True
        raise AssertionError(op)
    def launch(mode,env,job=None):
        data['actionId']=ident if job is None else job['actionId']
        return stock_process(case,data,mode,env,rpc)
    h._launch_result=lambda argv,lifetime,env,_:launch(
        {'PrepareRegisteredOrdinary':'Prepare','ResumeOrdinaryPreparation':'Resume'}[argv[argv.index('-Action')+1]],env)
    h._call=lambda job,mode,lifetime:launch('Settle',os.environ,job)
    case.stack.enter_context(patch.object(win,'powershell',return_value='fixture-windows-powershell'))
    if historical_drift:
        def same_checkpoint(delegate=None):
            drift[0]=False
            extra_rpc[0]=delegate
            try:h.prepare_registered()
            finally:extra_rpc[0]=None
            return h.inventory()[0][h.inventory()[1][release]]
        run_accepted_drift(case,h,loader,base,root,mount,source,publication,expiry,archive_path,archive,
                           same_checkpoint=same_checkpoint if mixed else None,without_drift=without_drift)
        return
    with case.assertRaisesRegex(RuntimeError,'RELEASE_HANDOFF_REPLACEMENT_EVIDENCE_CHANGED'):
        h.prepare_registered()
    case.assertEqual(get(prep_path),prep)
    case.assertEqual(h.inventory()[1],{release:ident})
    case.assertEqual(loader.inventory()[1],{release:ident})
    drift[0]=False;fresh.clear();fault[:]=['before-pointer']
    with case.assertRaisesRegex(RuntimeError,'fixture before Windows pointer'):
        h.prepare_registered()
    saved=get(prep_path);new=saved['prepared']['checkMaterial']['executor']['job']
    case.assertEqual(saved['phase'],'PREPARED')
    case.assertEqual(h._preparation_candidate(),(release,None))
    case.assertEqual(loader.inventory()[1],{release:ident})
    case.assertEqual(h.inventory()[1],{release:ident})
    case.assertEqual(len(fresh),1)
    authorized[0]=False
    with case.assertRaisesRegex(RuntimeError,'current preparation authority denied'):
        h.settle_materials()
    case.assertEqual(get(prep_path),saved)
    authorized[0]=True;fault[:]=['after-pointer']
    with case.assertRaisesRegex(RuntimeError,'fixture lost Gateway replace'):
        h.settle_materials()
    case.assertEqual(h._preparation_candidate(),(release,new))
    case.assertEqual(h.inventory()[1],{release:new['actionId']})
    case.assertTrue((mount/pub.PENDING).is_file())
    with case.assertRaises(Denied):loader.inventory()
    authorized[0]=False # original Windows-first settlement is not a new preparation
    h.settle_materials()
    case.assertEqual(h._preparation_candidate(),None)
    case.assertEqual(loader.inventory()[1],{release:new['actionId']})
    case.assertEqual(h.inventory()[1],{release:new['actionId']})
    case.assertEqual(get(prep_path),{**saved,'phase':'PUBLISHED'})
    case.assertEqual(get(resource_path),resources)
    case.assertEqual(get(base/('ordinary-replacement-preparation-'+ident+'.json')),prep)
    case.assertEqual(get(base/('ordinary-replacement-resources-'+ident+'.json')),resources)
    case.assertEqual(get(archive_path),archive)
    case.assertEqual(case.client.status(ident),original)
    case.assertEqual(case.lin.domain.snapshot(),before)
    case.assertEqual(len(fresh),1)
    case.assertEqual(loader.material(old),{'manifest':manifest,'intent':intent})
    case.assertEqual(h.entry(old),w)
    # Fresh owner decision on the new current action; historical approval
    # cannot release it. Real owner WebAuthn and retained Core prefix.
    case.job=new;case.manifest=saved['prepared']['checkMaterial']['gateway']['manifest']
    case.intent=saved['prepared']['checkMaterial']['gateway']['intent']
    case.store.admission=h.admission
    # Production keeps the same mounted resolver across inventory changes.
    case.binding.history.material=loader.material
    case.authority.material=loader.material
    body=case.finish_body()
    case.assertNotEqual(body['approvalId'],original['approvalId'])
    code,result=case.json_call('POST',PREFIX+'/finish',body)
    case.assertEqual(code,200,result)
    case.assertEqual(case.client.status(new['actionId'])['state'],'RELEASED')
    case.assertEqual(case.client.status(ident),original)
    with case.store.db(readonly=True) as db:
        row=case.store.row(db,new['actionId'])
        link=case.store.replacement_for(db,row)
        case.assertEqual(link['priorActionId'],ident)
        case.assertTrue(case.store.ledger_complete(db))
    case.controller.validate_replacement=h.validate_replacement
    case.assertTrue(h.validate_replacement(new,h.resolve(new),link))
    # A new admissible action reaches durable dispatch under the actual
    # worker's predecessor check. No fixture Windows process launched.
    with case.assertRaises(InterruptedError):
        case.worker.run_once(new['actionId'],after_dispatch=lambda:(_ for _ in ()).throw(InterruptedError('fixture new dispatch')))
    case.assertEqual(case.client.status(new['actionId'])['state'],'DISPATCHED')
    case.assertEqual(case.client.status(ident),original)
    case.assertEqual(case.controller.calls,0)
    print('STOCK_REPLACEMENT_ORIGINAL_PREFIX_FRESH_ACTION_PASS',flush=True)


def run_stale(case,phase,*,fresh=False):
    from contextlib import ExitStack
    from fortis_powershell_executor import protected_release_host as win
    controller=Path(__file__).parents[1]/'deploy/Manage-Integrations.ps1'
    case.job['controllerSha256']=hashlib.sha256(controller.read_bytes()).hexdigest()
    case.intent,case.manifest,case.witness,case.history=case._exact_history_fixture(intent_version=2)
    case.root=Path(case.temp.name);case.normal=case.intent['normal']
    case.stack=ExitStack();case.addCleanup(case.stack.close)
    case.current=lambda:(case.normal,{})
    case.attach_executor()
    job=case.job;manifest=case.manifest;i=case.intent;c=i['compatibility']
    release=job['releaseId'];nonce=manifest['targetNonce']
    base=case.root/'Fortis'/'GatewayReleases';base.mkdir(parents=True)
    root=case.root/'Fortis'/'OwnerShell'/'release-handoff';root.mkdir(parents=True)
    mount=case.root/'publication';mount.mkdir(mode=0o700)
    empty={'schemaVersion':1,'actions':[],'current':{}}
    put(root/'materials.json',empty);put(mount/'materials.json',empty)
    h=object.__new__(win.ProtectedHost)
    h.root=root;h.controller=controller;h.store=case.store;h.key=case.binding.proof_key
    h.bearer='fixture-distinct-release-bearer-only';h.release_pin=case.store.existing_ledger.pin
    h.boundary=case.store.boundary;h._source_wait=None;h._preparation_diagnostics={}
    settings={}
    for k in ('config','probes'):
        path=root/k;path.write_text('fixture')
        settings.update({k:str(path),k+'Sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    h.profile={'owner':case.owner.owner,'actor':case.actor,'controllerSha256':job['controllerSha256'],
        'settings':settings,'phaseMode':'portal','preparationMode':'automatic'}
    put(root/'profile.json',h.profile)
    for path,data in ((root/'proof-key',h.key),(root/'bearer',h.bearer.encode()),
                      (mount/'proof-key',h.key),(mount/'bearer',h.bearer.encode())):
        path.write_bytes(data);path.chmod(0o600)
    for name in ('server-ca.pem','client-cert.pem','client-key.pem'):
        (mount/name).write_bytes(b'fixture');(mount/name).chmod(0o600)
    put(mount/'profile.json',{'schemaVersion':2,'owner':case.owner.owner,'actor':case.actor,
        'authorityDigest':case.core.authority.sha,'credentialGeneration':'1'*64,
        'port':12345,'peerKeyDigest':'2'*64})
    case.stack.enter_context(patch.object(pub,'_mount',side_effect=lambda path,*_:path.lstat()))
    case.stack.enter_context(patch.object(win,'private',side_effect=lambda path:Path(path).exists() and not Path(path).is_symlink()))
    case.stack.enter_context(patch.object(win,'powershell',return_value='fixture-windows-powershell'))
    normal={'schema':'fortis-successor-maintenance-publication-v2','state':'Committed',
            'record':case.normal,'digest':manifest['normalDigest']}
    put(base/'maintenance-publication-v3.json',normal)
    pins={'releaseId':release,'sourceRecordDigest':manifest['sourceRecordDigest'],
          'normalDigest':manifest['normalDigest'],'sourceSha':job['sourceSha'],
          'gatewayImage':'sha256:'+manifest['artifacts']['gateway'],
          'registryImage':'sha256:'+manifest['artifacts']['registry'],
          'targetNonce':nonce,'peerKeyDigest':c['registry']['binding']['peerKeyDigest'],
          'frameKeyDigest':c['registry']['binding']['frameKeyDigest'],'controllerSha256':job['controllerSha256']}
    source={'hash':pins['sourceRecordDigest'],'runtime':{'runId':manifest['sourceRunId'],
            'image':'sha256:'+'1'*64,'registryReleaseNonce':nonce,'registryDelivery':{}}}
    candidate={k:pins[k] for k in ('releaseId','sourceSha','normalDigest')}
    candidate.update(sourceRevision=manifest['checkpoint']['sourceRevision'],sourceCursor=manifest['checkpoint']['sourceCursor'],
        treeSha='a'*40,catalogSha256='b'*64,registrationDigest='c'*64,proposalDigest='d'*64,
        buildBinding={'fixture':'original resource input binding','inputs':{'controllerSha256':job['controllerSha256']}})
    checkpoint={**manifest['checkpoint'],'registryDigest':sc.digest(c['registry']['holdSnapshot'])}
    current={**candidate,'sourceRevision':candidate['sourceRevision']+1,'sourceCursor':'e'*40}
    live={**checkpoint,'sourceRevision':current['sourceRevision'],'sourceCursor':current['sourceCursor']}
    if fresh:
        desired={k:v['desired'] for k,v in case.lin.domain.snapshot()['states'].items()}
        case.lin.domain.register_source(case.lin.merge(number=290,targets=[]))
        view=case.lin.domain.snapshot()
        case.assertEqual({k:v['desired'] for k,v in view['states'].items()},desired)
        current.update(sourceRevision=view['sourceRevision'],sourceCursor=view['sourceCursor'])
        live={k:view[k] for k in manifest['checkpoint']}
        live['registryDigest']=sc.digest(case.lin.domain.maintenance_snapshot())
    roles=('gateway-image','registry-image','registry-prepared','registry-config','registry-state','registry-backup',
           'validator','socket','evidence','gateway-prepared','gateway-reader','registry-keys','gateway-keys','initialize-roots')
    receipts={role:{'fixtureRole':role} for role in roles}
    receipts.update({'gateway-image':{'image':pins['gatewayImage']},'registry-image':{'image':pins['registryImage']},
        'initialize-roots':{k:pins[k] for k in ('peerKeyDigest','frameKeyDigest')}})
    resources={'schema':'fortis-ordinary-resource-preparation-v1','phase':'READY','candidate':candidate,
        'targetNonce':nonce,'sourceRecordDigest':pins['sourceRecordDigest'],'controllerSha256':pins['controllerSha256'],
        'steps':[{'role':role,'state':'CONFIRMED','receipt':receipts[role]} for role in roles]}
    prep={'schema':'fortis-ordinary-preparation-publication-v1','phase':phase,'pins':pins,'baseDigest':sc.digest(empty),
        'plan':{'checkpointDigest':sc.digest(checkpoint)},'prepared':None}
    if phase=='PREPARED':
        material=mc.ordinary_check_material(release,manifest['sourceRunId'],job['controllerSha256'],i)
        prep['prepared']={'checkMaterial':material,'deploymentAuthorized':False}
    pp=base/('ordinary-preparation-'+release+'.json');rp=base/('ordinary-resources-'+release+'.json')
    pa=base/('ordinary-unpublished-preparation-'+nonce+'.json')
    ra=base/('ordinary-unpublished-resources-'+nonce+'.json')
    terminal=base/('ordinary-unpublished-retirement-'+nonce+'.json')
    put(pp,prep);put(rp,resources)
    data={'releaseBase':str(base),'hostRoot':str(root),'source':source,'localAppData':str(case.root),
          'releaseId':release,'actionId':job['actionId'],'failAfterResourceMove':False}
    observations=[];deny_resource=[True]
    def rpc(op,v):
        if op=='equal':return v['left']==v['right']
        if op=='sha':return hashlib.sha256(v.encode()).hexdigest()
        if op=='publication':return normal
        if op=='candidate':return current
        if op=='registry-preflight':return {'registryCheckpoint':live}
        if op=='resource-read':
            observations.append(v['role'])
            return {'changed':True} if deny_resource[0] else receipts[v['role']]
        if op=='publish':return pub.publish(v,root=mount)
        if op=='write':
            case.assertEqual(Path(v['path']),terminal);put(terminal,v['record']);return True
        if op=='result':return True
        raise AssertionError(op)
    h._launch_result=lambda argv,lifetime,env,_:stock_process(case,data,'Resume',env,rpc)
    before=case.lin.domain.snapshot()
    with case.assertRaisesRegex(RuntimeError,'RELEASE_ORDINARY_PREPARATION_ORIGINAL_READBACK_REQUIRED'):
        h.settle_materials()
    case.assertEqual(get(pp),prep);case.assertEqual(get(rp),resources)
    case.assertFalse(terminal.exists())
    deny_resource[0]=False;observations.clear();data['failAfterResourceMove']=True
    with case.assertRaisesRegex(RuntimeError,'FIXTURE_AFTER_RESOURCE_ARCHIVE'):
        h.settle_materials()
    case.assertEqual(get(pp),prep);case.assertEqual(get(ra),resources)
    case.assertFalse(rp.exists());case.assertTrue(terminal.exists())
    case.assertEqual(observations,list(roles[:-1]))
    data['failAfterResourceMove']=False;observations.clear()
    h.settle_materials()
    case.assertEqual(observations,[])
    case.assertEqual(get(pa),prep);case.assertEqual(get(ra),resources)
    case.assertEqual(h._preparation_candidate(),None);case.assertEqual(h._resource_candidate(),None)
    case.assertEqual(get(root/'materials.json'),empty);case.assertEqual(get(mount/'materials.json'),empty)
    case.assertEqual(case.lin.domain.snapshot(),before)
    with case.store.db(readonly=True) as db:
        case.assertTrue(case.store.ledger_complete(db))
        case.assertFalse(db.execute('SELECT 1 FROM release_actions').fetchone())
    print('STOCK_STALE_UNPUBLISHED_'+phase+'_RETIRED_PASS',flush=True)
    if fresh:
        continue_after_stale(case,h,root,mount,base,pp,rp,pa,ra,terminal,data,current,live,roles,pins,c,prep,resources)


def continue_after_stale(case,h,root,mount,base,pp,rp,pa,ra,terminal,data,current,live,roles,pins,c,prep,resources):
    """Actual stock producer/publication after archive; native effects are RPC seams."""
    import copy
    import uuid
    effects={}
    permitted=[False]
    terminal_before=terminal.read_bytes()
    fresh_nonce=[None]
    root_receipt={'peerKeyDigest':'7'*64,'frameKeyDigest':'8'*64}
    before=case.lin.domain.snapshot()
    def observe_nonce(nonce):
        case.assertNotEqual(nonce,pins['targetNonce'])
        if fresh_nonce[0] is None:fresh_nonce[0]=nonce
        case.assertEqual(nonce,fresh_nonce[0])
    def create(role,nonce):
        observe_nonce(nonce)
        record=get(rp)
        case.assertEqual(record['candidate'],current)
        step=next(s for s in record['steps'] if s['role']==role)
        case.assertEqual(step['state'],'DISPATCHED')
        case.assertTrue(permitted[0]);case.assertNotIn(role,effects)
        effects[role]=({'image':'sha256:'+('4' if role=='gateway-image' else '5')*64}
            if role.endswith('-image') else root_receipt if role=='initialize-roots' else {'fixtureRole':role,'nonce':nonce})
        return effects[role]
    def rpc(op,v):
        if op=='equal':return v['left']==v['right']
        if op=='sha':return hashlib.sha256(v.encode()).hexdigest()
        if op=='publication':return get(base/'maintenance-publication-v3.json')
        if op=='candidate':return None if get(root/'materials.json')['current'] else current
        if op=='source-pair':return {}
        if op=='source-status':
            case.assertEqual(v,current);return {'condition':'EXACT'}
        if op=='resource-authority':
            case.assertEqual(v['record']['candidate'],current)
            observe_nonce(v['record']['targetNonce'])
            case.assertIn(v['role'],roles)
            if not permitted[0]:raise Denied('FIXTURE_NEW_RESOURCE_AUTHORITY_DENIED')
            return True
        if op=='resource-read':
            observe_nonce(v['nonce']);return effects.get(v['role'])
        if op=='resource-create':return create(v['role'],v['nonce'])
        if op=='roots':
            observe_nonce(v['nonce'])
            return create('initialize-roots',v['nonce']) if v['initialize'] else effects.get('initialize-roots')
        if op=='prepare-authority':
            case.assertTrue(permitted[0]);observe_nonce(v['targetNonce'])
            case.assertEqual(v['sourceSha'],current['sourceSha']);return True
        if op=='write':
            path=Path(v['path']);case.assertIn(path,(pp,rp,root/'materials.json'))
            put(path,v['record']);return True
        if op=='fresh-material':
            observe_nonce(v['targetNonce']);case.assertEqual(set(effects),set(roles))
            checked=copy.deepcopy(c)
            checked['roots']={k:{'device':9,'inode':100+j} for j,k in enumerate(c['roots'])}
            checked['artifacts']={'gateway':'4'*64,'registry':'5'*64}
            checked['gateway']['releaseNonce']=fresh_nonce[0]
            binding={**checked['registry']['binding'],**root_receipt}
            checked['registry']['binding']=binding;checked['gateway']['binding']=binding
            checked['registry']['checkpoint']={k:live[k] for k in c['registry']['checkpoint']}
            checked['registry']['holdSnapshot']=case.lin.domain.maintenance_snapshot()
            with case.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                checked['gateway']['companion']['authorityWitnessDigest']=sc.digest(stored_authority_witness(db))
                row,event=(x or 0 for x in _tip(db))
            auth={**case.intent['authorization'],'attemptId':str(uuid.uuid4()),
                  'targetNonce':fresh_nonce[0],'targetGeneration':'9'*64,
                  'compatibilityDigest':sc.digest(checked),'historyPrefix':{'requestRowid':row,'eventSeq':event}}
            intent={**case.intent,'authorization':auth,'compatibility':checked}
            material=mc.ordinary_check_material(current['releaseId'],case.manifest['sourceRunId'],pins['controllerSha256'],intent)
            return {'plan':{'checkpointDigest':sc.digest(live)},'prepared':{'checkMaterial':material,'deploymentAuthorized':False}}
        if op=='publish':return pub.publish(v,root=mount)
        if op=='result':return True
        raise AssertionError(op)
    h._launch_result=lambda argv,lifetime,env,_:stock_process(case,data,'Fresh',env,rpc)
    with case.assertRaisesRegex(RuntimeError,'FIXTURE_NEW_RESOURCE_AUTHORITY_DENIED'):
        h.prepare_registered()
    case.assertEqual(effects,{})
    permitted[0]=True
    h.prepare_registered()
    case.assertEqual(set(effects),set(roles))
    case.assertEqual(get(rp)['phase'],'PUBLISHED')
    case.assertEqual(get(pp)['phase'],'PUBLISHED')
    loader=object.__new__(gateway.ProtectedReleaseMount);loader.root=mount
    case.stack.enter_context(patch.object(gateway,'_check_owner_readonly_mount'))
    loader.profile,_,loader._static=loader._load()
    material=get(pp)['prepared']['checkMaterial']
    job=material['executor']['job'];ident=job['actionId']
    case.assertEqual(h.inventory()[1],{current['releaseId']:ident})
    case.assertEqual(loader.inventory()[1],{current['releaseId']:ident})
    case.assertEqual(loader.material(job),{'manifest':material['gateway']['manifest'],'intent':material['gateway']['intent']})
    case.assertEqual(material['gateway']['manifest']['checkpoint'],{k:live[k] for k in c['registry']['checkpoint']})
    case.assertEqual(job['sourceSha'],pins['sourceSha'])
    case.assertNotEqual(job['actionId'],data['actionId'])
    case.assertEqual(get(pa),prep);case.assertEqual(get(ra),resources)
    case.assertEqual(terminal.read_bytes(),terminal_before)
    case.assertEqual(case.lin.domain.snapshot(),before)
    print('STALE_ARCHIVE_FRESH_PRODUCER_BOTH_LOADERS_PASS',flush=True)


def run_accepted_drift(case,h,loader,base,root,mount,source,publication,expiry,archive_path,archive,*,same_checkpoint=None,without_drift=False):
    """Two original terminal proofs, two source edges and a fresh CHECK.
    The initial historical proof is from the stock owning helpers. The
    second, still-dispatched action uses the actual stock recovery function.
    All source registration is via Core + original child receipt + Registry.
    """
    import copy
    import uuid
    from dataclasses import replace
    from types import SimpleNamespace
    from ..extensions import maintenance_interlock_reader as ir
    from ..registry import protected_source_write as source_write
    from fortis_powershell_executor import protected_release_host as win
    from fortis_powershell_executor.release_handoff import ReleaseDenied
    lin=case.lin;template=copy.deepcopy(case.intent);controller=h.controller
    original_job=copy.deepcopy(case.job)
    original_status=case.client.status(original_job['actionId'])
    normal=publication['record'];hp=base/('maintenance-'+case.manifest['sourceRunId']+'.json')
    put(hp,archive['context'])
    loader.proof_key=h.key;loader.client=case.client
    successor=SimpleNamespace(target='fortis-approvals',repository=original_job['repository'],
        owner_principal=case.actor,successor_digest=case.core.authority.sha,
        gate=case.gate,transport=lin.transport,semantic=SimpleNamespace(allows=lambda a,s,o,t,subject:
            a==case.actor and s=='release' and o in ('prepare_ordinary','prepare_ordinary_resources')
            and t=='fortis-approvals' and subject=={'repository':original_job['repository']}))
    binding,authority=loader.bind(case.core,case.base,successor,lambda:'1'*64)
    case.history.material=loader.material
    now=[expiry+1]
    case.stack.enter_context(patch('time.time',side_effect=lambda:now[0]))
    case.core.clock=lambda:now[0];case.store.clock=lambda:now[0]
    case.binding=replace(binding,history=case.history,admission=case.history.admission,clock=lambda:now[0])
    case.portal=case.compose()
    for k in ('material','credentials','prepare_admission','resource_candidate','retirement_candidate','accepted_anchor','selection'):
        setattr(case.authority,k,getattr(authority,k))
    original_check=case.authority.check
    def diagnostic_check(value):
        try:return original_check(value)
        except Exception:
            import traceback;traceback.print_exc()
            raise
    case.authority.check=diagnostic_check
    anchor=ir.authorize_accepted_anchor
    case.stack.enter_context(patch.object(ir,'authorize_accepted_anchor',side_effect=lambda *a,**kw:anchor(*a,root=case.socket_root,**kw)))
    context_reader=ir.read_context_anchor
    def read_context(**kw):return context_reader(root=case.latest,**kw)
    case.stack.enter_context(patch.object(ir,'read_context_anchor',side_effect=read_context))
    case.stack.enter_context(patch.object(gateway,'read_context_anchor',side_effect=read_context))
    case.stack.enter_context(patch.object(source_write,'read_latest_interlock',side_effect=lambda **kw:case.current()))
    case.gate._context_recovery=loader.context_recovery
    case.client.status_release=h.status_release
    case.client.preparation_status=h.preparation_status
    recovery_proofs=[]
    def recover_request(job,proof):
        recovery_proofs.append(proof)
        return case.store.request_recovery(job,proof)
    case.client.recover=recover_request
    def readiness(ident):
        e=h.inventory()[0][ident];m=e['manifest']
        return dict(job=e['job'],artifacts=m['artifacts'],rootsReady=True,upstreamsReady=True,
                    quiescence=True,ownerGateAvailable=True,ownerGateMode='portal',
                    prepared=dict(gatewayProfileDigest=m['gatewayProfileDigest'],registryProfileDigest=m['registryProfileDigest'],deploymentAuthorized=False))
    case.client.readiness=readiness
    case.store.admission=h.admission;case.store.drift_predecessor=h.drift_predecessor
    case.controller.resolve=h.resolve;case.controller.durable_preparation=h.durable_preparation
    case.controller.validate_replacement=h.validate_replacement
    case.controller.validate_drift_absence=h.validate_drift_absence
    lin.binding.gate=case.gate;case.source_writer._phase=lambda:case.current()[0]
    pp=lambda r:base/('ordinary-preparation-'+r+'.json')
    rp=lambda r:base/('ordinary-resources-'+r+'.json')
    data={'releaseBase':str(base),'hostRoot':str(root),'source':source,
          'localAppData':str(case.root),'releaseId':original_job['releaseId'],'actionId':original_job['actionId']}
    effects={};fault=[];terminal=[]
    lin._fixture_owner.fixture_controller_sha=hashlib.sha256(controller.read_bytes()).hexdigest()
    def request(operation,**kw):
        build=operation in ('ordinary_candidate','ordinary_resource')
        if build:kw['controllerSha256']=lin._fixture_owner.fixture_controller_sha
        return case.authority.check({'schemaVersion':2 if build else 1,'nonce':str(uuid.uuid4()),'operation':operation,**kw})
    def role_receipt(role,nonce):
        prefix=hashlib.sha256(nonce.encode()).hexdigest()
        if role=='gateway-image':return {'image':'sha256:'+sc.digest([nonce,'g'])}
        if role=='registry-image':return {'image':'sha256:'+sc.digest([nonce,'r'])}
        if role=='initialize-roots':return {'peerKeyDigest':sc.digest([nonce,'peer']),'frameKeyDigest':sc.digest([nonce,'frame'])}
        return {'fixtureRole':role,'nonce':nonce}
    def create(role,nonce):
        key=(nonce,role);case.assertNotIn(key,effects)
        effects[key]=role_receipt(role,nonce);return effects[key]
    def fresh_material(pins):
        c=copy.deepcopy(template['compatibility']);v=lin.domain.snapshot()
        nonce=pins['targetNonce']
        c['roots']={k:{'device':9,'inode':1000+100*len(terminal)+i} for i,k in enumerate(c['roots'])}
        c['artifacts']={k:pins[k+'Image'][7:] for k in ('gateway','registry')}
        c['gateway']['releaseNonce']=nonce
        # The incumbent binding is immutable; only prepared resource
        # identities and target nonce differ. Model native image roots.
        b={**c['registry']['binding'],'peerKeyDigest':pins['peerKeyDigest'],'frameKeyDigest':pins['frameKeyDigest']}
        c['registry']['binding']=b;c['gateway']['binding']=b
        c['registry']['checkpoint']={k:v[k] for k in c['registry']['checkpoint']}
        c['registry']['holdSnapshot']=lin.domain.maintenance_snapshot()
        c['registry']['items']={k:lin.params(i) for i,k in enumerate(('gateway','registry'))}
        with case.core._db() as db:
            db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
            witness=stored_authority_witness(db);companion=inspect_companion(db)
            rowid,seq=(x or 0 for x in _tip(db))
        case.witness=witness
        c['gateway']['companion']={'schemaDigest':companion['schemaDigest'],'companionDigest':sc.digest(companion),
                                  'authorityWitnessDigest':sc.digest(witness)}
        auth={**template['authorization'],'attemptId':str(uuid.uuid4()),'targetNonce':nonce,
              'targetGeneration':sc.digest([nonce,'generation']),'recordedAt':now[0],
              'compatibilityDigest':sc.digest(c),'historyPrefix':{'requestRowid':rowid,'eventSeq':seq}}
        intent={**template,'compatibility':c,'authorization':auth}
        material=mc.ordinary_check_material(pins['releaseId'],case.manifest['sourceRunId'],pins['controllerSha256'],intent)
        return {'plan':{'checkpointDigest':sc.digest(v)},'prepared':{'checkMaterial':material,'deploymentAuthorized':False}}
    def rpc(op,v):
        if op=='equal':return v['left']==v['right']
        if op=='sha':return hashlib.sha256(v.encode()).hexdigest()
        if op=='publication':return publication
        if op=='source-pair':return {}
        if op=='candidate':return request('ordinary_candidate')
        if op=='source-status':return {'condition':'EXACT','requiredSha':v['sourceCursor'],'observedSha':v['sourceCursor']}
        if op=='resource-authority':
            r=v['record']
            return request('ordinary_resource',candidate=r['candidate'],targetNonce=r['targetNonce'],effect=v['role'])
        if op=='resource-read':return effects.get((v['nonce'],v['role']))
        if op=='resource-create':return create(v['role'],v['nonce'])
        if op=='roots':return create('initialize-roots',v['nonce']) if v['initialize'] else effects.get((v['nonce'],'initialize-roots'))
        if op=='prepare-authority':return request('prepare_ordinary',pins=v)
        if op=='fresh-material':return fresh_material(v)
        if op=='original-peer':return case.writer.controller_begin(lin.domain,v)
        if op=='retirement-authority':
            if fault==['missing-predecessor']:
                v.pop('contextPredecessor',None)
                # Keep the fault until the stock pre-publication context check.
                fault.clear()
            return request('ordinary_retirement',**v)
        if op=='write':put(Path(v['path']),v['record']);return True
        if op=='publish':
            if v['mode']=='retire-publish' and fault==['publication']:
                fault.clear()
                with patch.object(pub.os,'replace',side_effect=OSError('fixture retirement publication lost')):
                    return pub.publish(v,root=mount)
            return pub.publish(v,root=mount)
        if op=='state-helper':
            with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else case.identity['uid']):
                if fault==['anchor']:
                    fault.clear()
                    rename=os.rename
                    def interrupt(src,dst,*a,**kw):
                        if src=='context.json':raise OSError('fixture retirement anchor interrupted')
                        return rename(src,dst,*a,**kw)
                    with patch.object(stock.os,'rename',side_effect=interrupt):
                        return stock.successor_begin_intent(v,root=case.mount,latest_root=case.latest)
                result=stock.successor_begin_intent(v,root=case.mount,latest_root=case.latest)
                if fault==['settlement-ack']:
                    fault.clear()
                    raise OSError('fixture settlement ACK lost')
                return result
        if op=='result':return True
        raise AssertionError(op)
    original_launch=h._launch_result
    h._launch_result=lambda argv,lifetime,env,_:stock_process(case,data,'Fresh',env,rpc)
    def retire(interrupt=False):
        old=copy.deepcopy(case.job);ctx=h.resolve(old)
        ap=base/('maintenance-unused-'+ctx['attemptId']+'.json')
        saved=ap.read_bytes();status=case.client.status(old['actionId'])
        old_begin=(case.latest/'begin.json').read_bytes()
        old_context=(case.latest/'context.json').read_bytes()
        with case.store.db(readonly=True) as db:
            p=h._protected_replacement_proofs(db,*h.inventory())
            case.assertEqual(len(p),1)
            case.assertEqual(h._unused_preparation_proofs(db,*h.inventory()),[])
        proof={**p[0],'archive':get(ap)}
        previous=proof.pop('contextPredecessor',None)
        context_attempt=ctx['attemptId']
        if previous is not None:
            previous['proof']['archive']=get(base/('maintenance-unused-'+previous['link']['priorAttemptId']+'.json'))
            context_attempt=previous['link']['priorAttemptId']
            case.assertIsNone(proof['archive']['context'])
            case.assertEqual(previous['proof']['archive']['context'],get(hp))
            case.assertEqual(previous['proof']['archive']['context']['intent']['authorization']['attemptId'],context_attempt)
            case.assertNotEqual(context_attempt,ctx['attemptId'])
        readback=case.begin(readback=True)
        case.assertFalse(readback['exactPredecessor'])
        with case.assertRaises(Denied):
            request('ordinary_retirement',job=old,proof={**proof,'mac':'0'*64},readback=readback)
        with case.assertRaises(Denied):
            request('ordinary_retirement',job=old,proof=proof,readback={**readback,'checkpoint':{**readback['checkpoint'],'eventDigest':'f'*64}})
        with case.assertRaises(Denied):case.begin()
        if previous is not None:
            forged=copy.deepcopy(previous);forged['proof']['mac']='0'*64
            with case.assertRaises(Denied):
                request('ordinary_retirement',job=old,proof=proof,readback=readback,contextPredecessor=forged)
            wrong=copy.deepcopy(previous);wrong['link']['priorAttemptId']=ctx['attemptId']
            with case.assertRaises(Denied):
                request('ordinary_retirement',job=old,proof=proof,readback=readback,contextPredecessor=wrong)
            fault[:]=['missing-predecessor']
            with case.assertRaisesRegex(RuntimeError,'RELEASE_PREPARATION_RETIREMENT_CHANGED'):
                h.prepare_registered()
            case.assertEqual(h.inventory()[1],{old['releaseId']:old['actionId']})
        if interrupt:
            fault[:]=['publication']
            with case.assertRaisesRegex(RuntimeError,'fixture retirement publication lost'):h.prepare_registered()
            case.assertEqual(h.inventory()[1],{})
            with case.assertRaises(Denied):loader.inventory()
            case.assertTrue((mount/pub.PENDING).is_file())
            fault[:]=['anchor']
            with case.assertRaisesRegex(RuntimeError,'fixture retirement anchor interrupted'):h.prepare_registered()
            case.assertEqual((case.latest/'begin.json').read_bytes(),old_begin)
            case.assertTrue((case.latest/'context.json').exists())
        h.prepare_registered()
        e=h.inventory()[0][old['actionId']];marker=e['acceptedRetirement']
        case.assertEqual(h.inventory()[1],{});case.assertEqual(loader.inventory()[1],{})
        case.assertEqual(marker['proof']['archive'],get(ap))
        case.assertEqual(ap.read_bytes(),saved)
        case.assertEqual(case.client.status(old['actionId']),status)
        case.assertEqual((case.latest/('begin-retired-'+ctx['attemptId']+'.json')).read_bytes(),old_begin)
        case.assertEqual((case.latest/('context-retired-'+context_attempt+'.json')).read_bytes(),old_context)
        if previous is not None:
            case.assertFalse((case.latest/('context-retired-'+ctx['attemptId']+'.json')).exists())
            case.assertEqual(marker['contextPredecessor'],previous)
            case.assertEqual(get(base/('maintenance-retired-'+context_attempt+'.json')),
                             previous['proof']['archive']['context'])
            case.assertFalse((base/('maintenance-retired-'+ctx['attemptId']+'.json')).exists())
        case.assertFalse(hp.exists())
        case.assertEqual(case.client.status_release(old['releaseId']),{'releaseId':old['releaseId'],'state':'NOT_FOUND'})
        code,visible=case.json_call('GET',PREFIX+'/status/'+old['actionId'])
        case.assertEqual(code,200,visible);case.assertEqual(visible['stopReason'],'PROTECTED_UNUSED')
        code,visible=case.json_call('GET',PREFIX+'/by-release/'+old['releaseId'])
        case.assertEqual(code,200,visible);case.assertEqual(visible['state'],'NOT_FOUND')
        with case.assertRaises((Denied,FileNotFoundError)):case.begin()
        # A missing/forged authenticated marker must not become a fresh
        # preparation permission on either inventory.
        for path,owner in ((root/'materials.json',h),(mount/'materials.json',loader)):
            value=get(path);bad=copy.deepcopy(value)
            bad['actions'][-1]['acceptedRetirement']['mac']='0'*64
            put(path,bad)
            try:
                with case.assertRaises((Denied,ReleaseDenied)):owner.inventory()
            finally:put(path,value)
            missing=copy.deepcopy(value);del missing['actions'][-1]['acceptedRetirement']
            put(path,missing)
            try:
                with case.assertRaises((Denied,ReleaseDenied)):owner.inventory()
            finally:put(path,value)
            if previous is not None:
                missing=copy.deepcopy(value)
                missing['actions']=[a for a in missing['actions']
                    if a['job']['actionId']!=previous['link']['priorActionId']]
                put(path,missing)
                try:
                    with case.assertRaises((Denied,ReleaseDenied)):owner.inventory()
                finally:put(path,value)
        terminal.append((old,status,marker,saved))
        print('ACCEPTED_DRIFT_RETIREMENT_PASS',old['actionId'],sc.digest(marker),flush=True)
    def fresh(release):
        candidate=request('ordinary_candidate')
        case.assertEqual(candidate['releaseId'],release)
        data['releaseId']=release
        h.prepare_registered()
        e=h.inventory()[0][h.inventory()[1][release]]
        case.assertEqual(loader.inventory()[1],h.inventory()[1])
        case.assertEqual(e['driftPredecessor']['priorActionId'],terminal[-1][0]['actionId'])
        case.assertEqual(e['driftPredecessor']['retirementDigest'],sc.digest(terminal[-1][2]))
        admit(e)
    def admit(e):
        release=e['job']['releaseId']
        case.job=e['job'];case.manifest=e['manifest'];case.intent=e['intent'];case.pair=mc.ordinary_pair_intent(case.intent)
        case.assertEqual(case.json_call('POST',PREFIX+'/begin',{'job':case.job})[0],403)
        authorize_phases(case)
        body=case.finish_body();case.assertNotIn(body['approvalId'],[x[1]['approvalId'] for x in terminal])
        code,response=case.request('POST',PREFIX+'/finish',body)
        case.assertEqual(code,200);case.assertEqual(json.loads(next(response))['state'],'HELD');response.close()
        code,row=case.json_call('POST',PREFIX+'/continue',{'job':case.job,'approvalId':body['approvalId']})
        case.assertEqual(code,200,row)
        case.assertEqual(case.client.status(case.job['actionId'])['state'],'RELEASED')
        row=case.core._read(body['approvalId']);adm=row['request']['params']['admissionDigest']
        case.auth=dict(job=case.job,manifest=case.manifest,owner=case.owner.owner,actor=case.actor,
            approvalId=row['requestId'],admissionDigest=adm,
            decisionDigest=case.core._release_check_approval.current(row['requestId'],case.owner.owner,case.actor,case.job,adm),
            handoffProof=case.client.proof)
        c=case.intent['compatibility'];a=case.intent['authorization']
        case.context=dict(schema='fortis-successor-maintenance-check-v2',sourceRecordHash=a['sourceRecordDigest'],
            targetSourceSha=case.job['sourceSha'],targetImageId='sha256:'+c['artifacts']['gateway'],
            targetRegistryImage='sha256:'+c['artifacts']['registry'],targetNonce=a['targetNonce'],
            intent=case.intent,intentDigest=sc.digest(case.intent),pairDigest=sc.digest(case.pair),
            begin=None,registryDigest=None,draining=None,payload=None,replacement=None,nativeRead={},
            preflightBinding={},handoffIntentDigest=sc.digest(case.intent),checkAuthorization=case.auth)
        if 'driftPredecessor' in e:case.context['driftPredecessor']=e['driftPredecessor']
        if 'replacement' in e:case.context['replacement']=e['replacement']
        with case.store.db(readonly=True) as db:
            link=case.store.replacement_for(db,case.store.row(db,case.job['actionId']))
            if 'driftPredecessor' in e:case.assertEqual(link['retirementDigest'],e['driftPredecessor']['retirementDigest'])
            else:case.assertEqual(link['priorAttemptId'],e['replacementAttemptId'])
            case.assertTrue(case.store.ledger_complete(db))
        print('FRESH_PHASE_CHECK_ADMISSION_PASS',release,case.job['actionId'],flush=True)
    def recover_current(*,lose_revoke_ack=False):
        now[0]=case.auth['effectProof']['claims']['expiresAt']
        lose=[lose_revoke_ack]
        original=case.auth.copy()
        code,row=case.json_call('POST',PREFIX+'/recover',{k:case.job[k] for k in ('releaseId','actionId')}|{'approvalId':original['approvalId']})
        case.assertEqual(code,200,row);case.assertEqual(len(recovery_proofs),1)
        def recover(job,context,permit,*,lifetime):
            candidate=dict(intent=case.intent,intentDigest=context['intentDigest'],pairDigest=context['pairDigest'],
                           checkAuthorization={**original,'handoffProof':recovery_proofs[-1]})
            entry=h.entry(job)
            for k in ('replacement','replacementAttemptId','driftPredecessor'):
                if k in entry:candidate[k]=entry[k]
            file=case.root/'accepted-drift-recovery.json'
            put(file,dict(releaseBase=str(base),source=source,candidate=candidate,
                image=case.context['targetImageId'],registryImage=case.context['targetRegistryImage'],sourceSha=job['sourceSha']))
            def call(op,v):
                if op=='publication':return publication
                if op=='equal':return v['left']==v['right']
                if op=='read-private':return get(Path(v))
                if op=='owner-confirm':return 'RETIRE EXPIRED SUCCESSOR '+candidate['intentDigest']
                if op=='recover-permit':return permit(context)
                if op=='project':
                    with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else case.identity['uid']):
                        result=stock.successor_begin_intent(v,root=case.mount,latest_root=case.latest)
                    if lose[0]:
                        lose[0]=False
                        raise OSError('fixture original revoke ACK lost')
                    return result
                if op=='peer':return case.writer.controller_begin(lin.domain,{'intentDigest':v['intentDigest'],'readback':v['readback']})
                if op=='write-private':put(Path(v['path']),v['record']);return True
                if op=='recovery-complete':return True
                raise AssertionError(op)
            with subprocess.Popen([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
                 '-File',str(Path(__file__).with_name('ordinary_handoff_check_fixture.ps1')),'-InputFile',str(file),'-RecoverUnused'],
                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                 env={**os.environ,'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT':'1','POWERSHELL_TELEMETRY_OPTOUT':'1'}) as proc:
                for line in proc.stdout:
                    try:m=json.loads(line)
                    except ValueError:continue
                    try:reply={'ok':True,'value':call(m['op'],m.get('value'))}
                    except Exception as exc:
                        import traceback;traceback.print_exc();reply={'ok':False,'error':str(exc)}
                    proc.stdin.write(sc.canonical(reply)+'\n');proc.stdin.flush()
                case.assertEqual(proc.wait(timeout=10),0,proc.stderr.read())
            return get(base/('maintenance-unused-'+context['attemptId']+'.json'))
        case.controller.recover_unused=recover
        case.worker.run_once(case.job['actionId'])
        if lose_revoke_ack:
            case.assertFalse(lose[0])
            case.assertEqual(case.client.status(case.job['actionId'])['state'],'DISPATCHED')
            case.assertTrue(case.begin(readback=True)['revoked'])
            revoked=(case.latest/'begin.json').read_bytes()
            case.worker.run_once(case.job['actionId'])
            case.assertEqual((case.latest/'begin.json').read_bytes(),revoked)
            print('MIXED_ORIGINAL_REVOKE_ACK_SETTLED_PASS',flush=True)
        case.assertEqual(case.client.status(case.job['actionId'])['stopReason'],'PROTECTED_UNUSED')
        return get(base/('maintenance-unused-'+case.context['intent']['authorization']['attemptId']+'.json'))
    if same_checkpoint is not None:
        # Keep both exact original context copies, while the fresh
        # same-checkpoint action is accepted but never writes its own.
        old_context=(case.latest/'context.json').read_bytes()
        old_windows=hp.read_bytes()
        h._launch_result=original_launch
        entry=same_checkpoint()
        h._launch_result=lambda argv,lifetime,env,_:stock_process(case,data,'Fresh',env,rpc)
        case.assertEqual(entry['replacementAttemptId'],archive['context']['intent']['authorization']['attemptId'])
        admit(entry)
        def interrupted():
            case.auth['effectProof']=case.store.issue_check_effect(case.job,h.resolve(case.job))
            raise InterruptedError('mixed replacement before context write')
        with case.assertRaises(InterruptedError):case.worker.run_once(case.job['actionId'],after_dispatch=interrupted)
        recovered=recover_current(lose_revoke_ack=True)
        case.assertIsNone(recovered['context']);case.assertTrue(recovered['absence']['exactPredecessor'])
        case.assertEqual((case.latest/'context.json').read_bytes(),old_context)
        case.assertEqual(hp.read_bytes(),old_windows)
        with case.assertRaises(Denied):case.begin()
        if without_drift:
            prior=lin.domain.snapshot()
            old=copy.deepcopy(case.job);ctx=h.resolve(old)
            a1=base/('maintenance-unused-'+ctx['attemptId']+'.json')
            saved=a1.read_bytes();status=case.client.status(old['actionId'])
            revoked=(case.latest/'begin.json').read_bytes()
            with case.store.db(readonly=True) as db:
                proofs=h._protected_replacement_proofs(db,*h.inventory())
            proof={**proofs[0],'archive':get(a1)}
            previous=proof.pop('contextPredecessor')
            previous['proof']['archive']=get(archive_path)
            observed=case.begin(readback=True)
            forged=copy.deepcopy(previous);forged['link']['priorAttemptId']=ctx['attemptId']
            with case.assertRaises(Denied):
                request('ordinary_retirement',job=old,proof=proof,readback=observed,contextPredecessor=forged)
            h._launch_result=original_launch
            fault[:]=['missing-predecessor']
            with case.assertRaisesRegex(RuntimeError,'RELEASE_HANDOFF_PROTECTED_MOUNT_REQUIRED'):
                same_checkpoint(rpc)
            case.assertEqual(h.inventory()[1],{old['releaseId']:old['actionId']})
            case.assertEqual(hp.read_bytes(),old_windows)
            fault[:]=['settlement-ack']
            with case.assertRaisesRegex(RuntimeError,'fixture settlement ACK lost'):
                same_checkpoint(rpc)
            case.assertEqual(h.inventory()[1],{old['releaseId']:old['actionId']})
            case.assertFalse((case.latest/'context.json').exists())
            case.assertEqual((case.latest/('context-retired-'+entry['replacementAttemptId']+'.json')).read_bytes(),old_context)
            case.assertEqual(hp.read_bytes(),old_windows)
            case.assertEqual((case.latest/'begin.json').read_bytes(),revoked)
            with case.assertRaises(Denied):case.begin()
            next_entry=same_checkpoint(rpc)
            case.assertEqual(next_entry['replacementAttemptId'],ctx['attemptId'])
            case.assertEqual(next_entry['manifest']['checkpoint'],entry['manifest']['checkpoint'])
            case.assertEqual(lin.domain.snapshot(),prior)
            case.assertEqual((base/('maintenance-retired-'+entry['replacementAttemptId']+'.json')).read_bytes(),old_windows)
            case.assertFalse(hp.exists())
            case.assertEqual(a1.read_bytes(),saved)
            case.assertEqual(archive_path.read_bytes(),sc.canonical(archive).encode())
            case.assertEqual(case.client.status(old['actionId']),status)
            case.assertEqual(case.client.status(original_job['actionId']),original_status)
            admit(next_entry)
            case.stock_release_base=base;case.stock_replacement_entry=next_entry
            invoke=case.controller.invoke
            def diagnostic_invoke(*a,**kw):
                try:return invoke(*a,**kw)
                except Exception:
                    import traceback;traceback.print_exc()
                    raise
            case.controller.invoke=diagnostic_invoke
            case.worker.run_once(case.job['actionId'])
            case.assertEqual(case.client.status(case.job['actionId'])['state'],'CHECK_SEALED')
            case.assertEqual(case.client.status_release(old['releaseId'])['actionId'],case.job['actionId'])
            case.assertEqual(case.client.status(old['actionId']),status)
            with case.store.db(readonly=True) as db:case.assertTrue(case.store.ledger_complete(db))
            print('MIXED_RETAINED_CONTEXT_SAME_CHECKPOINT_FRESH_CHECK_PASS',flush=True)
            return
        prior=lin.domain.snapshot()
        commit_registration(case,lin.merge(number=290,targets=[]))
        case.assertEqual({k:v['desired'] for k,v in prior['states'].items()},
                         {k:v['desired'] for k,v in lin.domain.snapshot()['states'].items()})
        retire(interrupt=True)
        case.assertEqual(case.client.status(original_job['actionId']),original_status)
        case.assertEqual(archive_path.read_bytes(),sc.canonical(archive).encode())
        case.assertEqual((base/('maintenance-retired-'+entry['replacementAttemptId']+'.json')).read_bytes(),old_windows)
        fresh(original_job['releaseId'])
        case.worker.run_once(case.job['actionId'])
        case.assertEqual(case.client.status(case.job['actionId'])['state'],'CHECK_SEALED')
        case.assertEqual(case.client.status_release(original_job['releaseId'])['actionId'],case.job['actionId'])
        case.assertEqual(case.client.status(original_job['actionId']),original_status)
        with case.store.db(readonly=True) as db:case.assertTrue(case.store.ledger_complete(db))
        print('MIXED_REPLACEMENT_RETAINED_CONTEXT_DRIFT_FRESH_CHECK_PASS',flush=True)
        return
    # First drift is a real no-deployment composite; Desired is unchanged.
    prior=lin.domain.snapshot()
    nd=commit_registration(case,lin.merge(number=290,targets=[]))
    after=lin.domain.snapshot()
    case.assertEqual({k:v['desired'] for k,v in prior['states'].items()},{k:v['desired'] for k,v in after['states'].items()})
    case.assertNotEqual(nd['requestId'],original_job['releaseId'])
    retire(interrupt=True)
    case.assertEqual(archive_path.read_bytes(),terminal[0][3])
    fresh(original_job['releaseId'])
    # Interrupt the next accepted action after exact original projection.
    def interrupt():
        case.auth['effectProof']=case.store.issue_check_effect(case.job,h.resolve(case.job))
        # Deliberately test the new retained contextFence through both
        # actual startup readers before settling the exact original.
        case.fence('open')
        r,p=case.current()
        case.assertTrue(loader.context_recovery(r,p))
        case.gate.verify_startup(release_active=True)
        case.writer.verify_startup(lin.domain,lin.domain.snapshot())
        put(hp,case.context)
        case.fence('seal');case.project()
        raise InterruptedError('fixture second original dispatch')
    with case.assertRaises(InterruptedError):case.worker.run_once(case.job['actionId'],after_dispatch=interrupt)
    before=lin.domain.snapshot()
    deployment=commit_registration(case,lin.merge(number=291,targets=[{'subject':s,'actions':['image-rebuild']} for s in lin.subjects]))
    case.assertNotEqual({k:v['desired'] for k,v in before['states'].items()},
                        {k:v['desired'] for k,v in lin.domain.snapshot()['states'].items()})
    case.assertFalse(recover_current()['absence']['exactPredecessor'])
    retire()
    fresh(deployment['requestId'])
    case.worker.run_once(case.job['actionId'])
    case.assertEqual(case.client.status(case.job['actionId'])['state'],'CHECK_SEALED')
    case.assertEqual(case.client.status_release(case.job['releaseId'])['actionId'],case.job['actionId'])
    case.assertEqual(case.client.status_release(original_job['releaseId']),
                     {'releaseId':original_job['releaseId'],'state':'NOT_FOUND'})
    # A deleted cross-release link must fail even in the ledger alone.
    import sqlite3
    with sqlite3.connect(case.store.path) as db:
        db.row_factory=sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        db.execute('DELETE FROM release_replacements WHERE action_id=?',(case.job['actionId'],))
        case.assertFalse(case.store.ledger_complete(db))
        db.rollback()
    with case.store.db(readonly=True) as db:case.assertTrue(case.store.ledger_complete(db))
    for job,status,marker,saved in terminal:
        case.assertEqual(case.client.status(job['actionId']),status)
        case.assertEqual((base/('maintenance-unused-'+status['contextBinding']['attemptId']+'.json')).read_bytes(),saved)
    print('ACCEPTED_ACTION_DRIFT_NO_DEPLOYMENT_NEW_DESIRED_FRESH_CHECK_PASS',flush=True)
