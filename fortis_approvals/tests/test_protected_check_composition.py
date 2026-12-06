"""One real Core/authority/Registry/stock-state route on disposable local storage.

The WebAuthn fixture, mount ownership, host file paths and OS identities are
synthetic. Kernel AF_UNIX credentials and flock, Core history, owning helper,
Registry write/readback, state inspector and clone are not replaced.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import time
import threading
import unittest
import uuid
from contextlib import ExitStack,closing,contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from fortis_approvals.core import Denied
from fortis_approvals.extensions import release_authority_peer as peer
from fortis_approvals.extensions import maintenance_interlock_reader as ir
from fortis_approvals.extensions.release_check_approval import sealed_check_history
from fortis_approvals.extensions.owner_release_handoff import signed,PREFIX,AUDIENCE
from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc,semantic_contract as sc
from fortis_approvals.registry.protected_source_write import ProtectedSourceWrite,SOURCE_MOUNT
from fortis_approvals.deploy import github_pilot_helpers as host
from fortis_approvals.tests.test_owner_release_handoff import OwnerReleaseTests
from fortis_approvals.tests.test_orphaned_worker_claim_release import OrphanedClaimStateTests

class ProtectedCheckComposition(unittest.TestCase):
    # Reuse the exact existing virtual-owner fixture without inheriting tests.
    setUp=OwnerReleaseTests.setUp
    enroll=OwnerReleaseTests.enroll
    login=OwnerReleaseTests.login
    call=OwnerReleaseTests.call
    compose=OwnerReleaseTests.compose
    request=OwnerReleaseTests.request
    json_call=OwnerReleaseTests.json_call
    finish_body=OwnerReleaseTests.finish_body
    _history_core=OwnerReleaseTests._history_core
    _bind_history_intent=OwnerReleaseTests._bind_history_intent
    _exact_history_fixture=OwnerReleaseTests._exact_history_fixture

    def prepare(self,executor=False,*,intent_version=1,age=0,independent=False,transport_delay=0,keep_held=False,portal_phases=False):
        self.intent,self.manifest,self.witness,self.history=self._exact_history_fixture(recorded_at=int(time.time())-age,intent_version=intent_version,portal_phases=portal_phases)
        self.independent=independent
        if independent:self.observe_independent()
        self.normal=self.intent['normal'];self.pair=mc.ordinary_pair_intent(self.intent)
        self.root=Path(self.temp.name)
        self.mount=self.root/'check-interlock';self.mount.mkdir()
        (self.mount/'publish.lock').touch(mode=0o600)
        self.latest=self.root/'check-anchor';self.latest.mkdir()
        self.socket_root=self.root/'peer';self.socket_root.mkdir(mode=0o711);self.socket_root.chmod(0o711)
        self.identity=dict(uid=os.geteuid(),gid=os.getegid())
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        actual_stat=os.fstat
        def owner_stat(fd):
            info=actual_stat(fd)
            p=Path(os.readlink('/proc/self/fd/'+str(fd)))
            if p not in (self.mount,self.latest) and p.parent not in (self.mount,self.latest):return info
            return SimpleNamespace(st_uid=0,st_mode=(stat.S_IFDIR|0o555) if stat.S_ISDIR(info.st_mode) else info.st_mode,
                st_nlink=info.st_nlink,st_size=info.st_size,st_dev=info.st_dev,st_ino=info.st_ino)
        self.stack.enter_context(patch.object(os,'fstat',side_effect=owner_stat))
        self.stack.enter_context(patch('fortis_approvals.r7_registry_reader_mount._exact_mountinfo',return_value=True))
        self.stack.enter_context(patch.object(ir,'_check_owner_readonly_mount'))
        self.stack.enter_context(patch.object(peer,'_exact_mountinfo',return_value=True))
        self.stack.enter_context(patch.object(ir,'_exact_mountinfo',return_value=True))
        self.stack.enter_context(patch.object(peer,'GATEWAY_UID',self.identity['uid']))
        self.stack.enter_context(patch.object(ir,'GATEWAY_UID',self.identity['uid']))
        self.stack.enter_context(patch.object(peer,'GATEWAY_GID',self.identity['gid']))
        self.stack.enter_context(patch.object(ir,'GATEWAY_GID',self.identity['gid']))
        self.stack.enter_context(patch.object(peer,'_key',return_value=b'p'*32))
        self.stack.enter_context(patch.object(ir,'_key',return_value=b'p'*32))
        original_read=ir.read_controller_begin
        self.stack.enter_context(patch.object(ir,'read_controller_begin',side_effect=lambda **kw:original_read(root=self.latest,**kw)))
        self.publish(self.normal,None)
        self.shared=ir.InterlockReservations(self.mount)
        pins=dict(instance_id=self.normal['registryInstanceId'],scope_digest=self.normal['scopeDigest'],generation=self.normal['generation'])
        self.pins=pins
        self.gate=ir.MaintenanceGate(**pins,read_interlock=lambda:(self.current()[0],self.current()[1]['interlockDigest']),
            read_latest=self.current,read_holds=self.lin.domain.maintenance_snapshot,shared_reservations=self.shared)
        # Recompose Portal with the same exact Core and gate. The transport
        # fixture still asserts reservation held at accept and drained at release.
        self.client.gate=self.gate;self.access.gate=self.gate
        if executor:self.attach_executor()
        self.portal=self.compose()
        if transport_delay:
            self.binding=replace(self.binding,clock=lambda:int(time.time())-transport_delay)
            self.store.clock=self.binding.clock
            self.portal=self.compose()
        if portal_phases:
            from .ordinary_replacement_fixture import authorize_phases
            authorize_phases(self)
        first=self.finish_body()
        code,response=self.request('POST',PREFIX+'/finish',first)
        self.assertEqual(code,200);self.assertEqual(json.loads(next(response))['state'],'HELD');response.close()
        self.assertEqual(self.client.releases,0)
        if independent:self.observe_independent()
        if intent_version==2:
            if transport_delay:
                self.binding=replace(self.binding,clock=time.time)
                self.store.clock=time.time
                self.portal=self.compose()
            original=self.core._read(first['approvalId'])
            code,ready=self.json_call('GET',PREFIX+'/readiness/'+self.job['releaseId'])
            self.assertEqual(code,200,ready)
            self.assertEqual(ready['heldContinuation'],{'approvalId':first['approvalId']})
            self.assertEqual(self.json_call('POST',PREFIX+'/begin',{'job':self.job})[0],403)
            if not keep_held:
                code,result=self.json_call('POST',PREFIX+'/continue',{'job':self.job,'approvalId':first['approvalId']})
                self.assertEqual(code,200,result)
            self.assertEqual(self.core._read(first['approvalId']),original)
            second=first
        else:
            second=self.finish_body()
            self.assertEqual(self.json_call('POST',PREFIX+'/finish',second)[0],200)
        self.assertEqual(self.client.releases,0 if keep_held else 1)
        ident=second['approvalId'];row=self.core._read(ident);admission=row['request']['params']['admissionDigest']
        audit=self.core._release_check_approval.current(ident,self.owner.owner,self.actor,self.job,admission)
        auth=dict(job=self.job,manifest=self.manifest,owner=self.owner.owner,actor=self.actor,approvalId=ident,
                  admissionDigest=admission,decisionDigest=audit)
        now=int(time.time())
        claims=dict(schemaVersion=1,audience=AUDIENCE,stage='accept',jobDigest=sc.digest(self.job),
                    owner=self.owner.owner,actor=self.actor,approvalId=ident,admissionDigest=admission,
                    decisionDigest=audit,issuedAt=now,expiresAt=now+60)
        auth['handoffProof']=self.client.proof if executor else signed(claims,self.binding.proof_key,'accept')
        if intent_version==2 and not executor:
            auth['effectProof']=signed({**claims,'issuedAt':now,'expiresAt':now+300},self.binding.proof_key,'effect')
        self.auth=auth
        self.credential_ok=True
        self.material=lambda job:{'manifest':self.manifest,'intent':self.intent} if job==self.job else {}
        self.authority=peer.AuthorityPeer(core=self.core,material=self.material,gate=self.gate,
            credentials=lambda:self.credential_ok,owner=self.owner.owner,actor=self.actor,
            key_digest=hashlib.sha256(b'p'*32).hexdigest(),proof_key=self.binding.proof_key,root=self.socket_root)
        self.authority.start();self.addCleanup(self.authority.close)
        real_authorize=peer.authorize
        self.stack.enter_context(patch.object(peer,'authorize',side_effect=lambda i,a,**kw:real_authorize(i,a,root=self.socket_root,**kw)))
        self.stack.enter_context(patch.object(ir,'authorize',side_effect=lambda i,a,**kw:real_authorize(i,a,root=self.socket_root,**kw)))
        c=self.intent['compatibility'];a=self.intent['authorization']
        self.context=dict(schema='fortis-successor-maintenance-check-v2',sourceRecordHash=a['sourceRecordDigest'],
            targetSourceSha=self.job['sourceSha'],targetImageId='sha256:'+c['artifacts']['gateway'],
            targetRegistryImage='sha256:'+c['artifacts']['registry'],targetNonce=a['targetNonce'],
            intent=self.intent,intentDigest=sc.digest(self.intent),pairDigest=sc.digest(self.pair),
            begin=None,registryDigest=None,draining=None,payload=None,replacement=None,nativeRead={},
            preflightBinding={},handoffIntentDigest=sc.digest(self.intent),checkAuthorization=self.auth)
        self.writer=object.__new__(ProtectedSourceWrite);w=self.writer
        w._root=SOURCE_MOUNT;w._dynamic=True;w._pins=pins
        w._profile_digest=c['registry']['binding']['profileDigest'];w._config={'policyAuthorityDigest':self.core.authority.sha,'ownerActor':self.actor}
        w._internal=c['registry']['binding']['internalActor'];w.reservations=self.shared
        self.stack.enter_context(patch.object(w,'_phase',side_effect=lambda:ir.read_latest_interlock(**pins,root=self.mount,latest_root=self.latest)[0]))

    def observe_independent(self):
        row=self.core.submit(self.actor,dict(requestId=str(uuid.uuid4()),service='fixture-observer',
            operation='read',target='fixture',params={'observation':'local'},expectedVersion=0,reason='Independent fixture observation'))
        self.assertEqual(row['state'],'EXECUTED')

    def attach_executor(self):
        # Optional cross-repository test: actual durable Executor ledger
        # and consumer, with only the Windows process boundary modeled.
        from fortis_powershell_executor.release_handoff import ReleaseHandoffStore
        from fortis_powershell_executor.release_effect_boundary import HostEffectBoundary
        from fortis_powershell_executor.owner_shell import ShellWorker
        from fortis_powershell_executor.release_check_worker import ReleaseCheckWorker
        from fortis_approvals.extensions.ordinary_handoff_readback import resolve_launch_context
        case=self
        class Transport:
            releases=0
            def accept(self,job,proof):
                self.proof=proof
                case.assertEqual(case.gate.drain_status()['reservations'],1)
                return case.store.accept(job,proof)
            def release(self,job,proof):
                case.assertEqual(case.gate.drain_status()['reservations'],0)
                self.releases+=1
                return case.store.release(job,proof)
            def status(self,ident):return case.store.status(ident,owner=case.owner.owner,actor=case.actor)
            def status_release(self,ident):return case.store.status_release(ident,owner=case.owner.owner,actor=case.actor)
        boundary=HostEffectBoundary(self.root/'effect.lock',trusted=lambda _:True,
                    normal=lambda:self.current()[0]['phase']=='NORMAL',shell_disabled=True)
        @contextmanager
        def admission(job,claims,stage):
            yield job==self.job and self.credential_ok
        self.credential_ok=True
        from fortis_powershell_executor.existing_ledger import ExistingLedger,legacy_history
        release_path=self.root/'release.sqlite'
        ReleaseHandoffStore(release_path,key=self.binding.proof_key,
                  admission=admission,boundary=boundary,initialize=True)
        self.store=ReleaseHandoffStore(release_path,key=self.binding.proof_key,
                  admission=admission,boundary=boundary,
                  ledger_pin=ExistingLedger.observe(release_path,readonly=False))
        shell_path=self.root/'shell.sqlite'
        ShellWorker(shell_path,runner=lambda _:self.fail('generic shell effect'))
        guard=ExistingLedger(shell_path,ExistingLedger.observe(shell_path,readonly=True),
                             readonly=True,validate=legacy_history)
        shell=ShellWorker(shell_path,runner=lambda _:self.fail('generic shell effect'),
                          release_boundary=boundary,existing_ledger=guard)
        boundary.bind(self.store,shell)
        self.client=Transport()
        self.binding=replace(self.binding,client=self.client)
        # Production owning helpers remain the authority; the adapter only
        # models the fixed stock controller sequence on the Linux fixture.
        class Controller:
            calls=0
            def resolve(self,job):return resolve_launch_context(job,case.manifest,case.intent)
            def durable_preparation(self,job):return case.intent['schemaVersion']==2
            def invoke(self,job,context,permit,*,lifetime):
                self.calls+=1
                if self.durable_preparation(job):
                    case.auth['effectProof']=case.store.issue_check_effect(job,context)
                case.stock_controller(lifetime)
            def readback(self,job,context):
                return getattr(case,'outcome',None)
        self.controller=Controller()
        self.worker=ReleaseCheckWorker(self.store,self.controller)

    def stock_controller(self,lifetime):
        # Actual stock PS functions under the stock FileShare.None lock.
        # Docker/Windows owner prompt and volume mounts are test boundaries.
        volumes=OrphanedClaimStateTests();volumes.setUp();self.addCleanup(volumes.doCleanups)
        source,target=volumes.source,volumes.target
        shutil.copyfile(self.core.path,source/'private/approvals.sqlite')
        with sqlite3.connect(source/'private/native-git/workflow.sqlite') as db:db.execute('DELETE FROM jobs')
        release=getattr(self,'stock_release_base',self.root/'host');release.mkdir(exist_ok=True)
        candidate=dict(intent=self.intent,intentDigest=sc.digest(self.intent),pairDigest=sc.digest(self.pair),
                       checkAuthorization=self.auth)
        if 'driftPredecessor' in self.context:candidate['driftPredecessor']=self.context['driftPredecessor']
        if hasattr(self,'stock_replacement_entry'):
            entry=self.stock_replacement_entry
            for k in ('replacement','replacementAttemptId'):candidate[k]=entry[k]

        data=dict(actualFreeze=True,releaseBase=str(release),
                  source={'hash':self.manifest['sourceRecordDigest'],'runtime':{'runId':self.manifest['sourceRunId'],'stateVolume':'fixture'}},
                  candidate=candidate,report={'configurationDigest':'a'*64},
                  image=self.context['targetImageId'],registryImage=self.context['targetRegistryImage'],
                  sourceSha=self.job['sourceSha'])
        input_file=release/'fixture-input.json';input_file.write_text(sc.canonical(data))
        fixture=Path(__file__).with_name('ordinary_handoff_check_fixture.ps1')
        ps=os.environ['FORTIS_ORDINARY_PREPARATION_PWSH']
        env={**os.environ,'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT':'1','POWERSHELL_TELEMETRY_OPTOUT':'1'}
        frozen=None;finish=None
        def rpc(op,v):
            nonlocal frozen,finish
            if op in ('source-check','native-read'):return True
            if op=='source-rows':return {k:{'Id':k+'-fixture','State':{'Status':'running'}} for k in ('gateway','registry')}
            if op=='publication':
                r,p=self.current()
                return dict(schema='fortis-successor-maintenance-publication-v2',state=p['state'],
                            record=r,digest=sc.digest(r),registryDigest=p['registryDigest'])
            if op=='equal':return v['left']==v['right']
            if op=='owner-confirm':
                self.assertIn('BEGIN SUCCESSOR ',v)
                return 'BEGIN SUCCESSOR '+candidate['intentDigest']
            if op=='context-fence':
                self.assertTrue(v['stockLockHeld'])
                self.assertEqual(v['context']['checkAuthorization'],self.auth)
                self.context=v['context']
                return self.fence('open' if v['stage']=='context-open' else 'seal')
            if op=='write-private':
                path=Path(v['path']);self.assertEqual(path.parent,release)
                path.write_text(sc.canonical(v['record']))
                return True
            if op=='read-private':return json.loads(Path(v).read_text())
            if op=='permit':
                self.assertTrue(v['stockLockHeld'])
                return True
            if op=='project':
                self.assertEqual(v['checkAuthorization'],self.auth)
                if hasattr(self,'stock_replacement_entry'):
                    self.assertEqual(v['mode'],'replace')
                    self.assertEqual(v['absence'],candidate['replacement'])
                    with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
                        return host.successor_begin_intent(v,root=self.mount,latest_root=self.latest)
                return self.project()
            if op=='peer':
                if hasattr(self,'stock_replacement_entry') and v['intentDigest']==candidate['replacement']['intentDigest']:
                    self.assertTrue(v['readback']);self.assertFalse(v['drain'])
                    return self.writer.controller_begin(self.lin.domain,dict(intentDigest=v['intentDigest'],readback=True))
                self.assertEqual(v['intentDigest'],candidate['intentDigest'])
                return self.gate.drain_status() if v['drain'] else self.begin(readback=v['readback'])
            if op=='publish':
                self.publish(v['record'],v['registryDigest']);return sc.digest(v['record'])
            if op=='freeze':
                print('STOCK_FREEZE_INPUT',type(v).__name__,list(v) if isinstance(v,dict) else repr(v)[:80],flush=True)
                value=self.stock_freeze(v,source)
                if v['action']=='successor_freeze_inspect':frozen=value
                return value
            if op=='complete':finish=v;return True
            raise AssertionError(op)
        with subprocess.Popen([ps,'-NoProfile','-NonInteractive','-File',str(fixture),'-InputFile',str(input_file)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env,pass_fds=(lifetime,)) as proc:
            try:
                for line in proc.stdout:
                    try:
                        message=json.loads(line)
                    except ValueError:
                        continue
                    try:result=dict(ok=True,value=rpc(message['op'],message.get('value')))
                    except Exception as exc:
                        print('STOCK_RPC_ERROR',message['op'],type(exc).__name__,str(exc),'fields',list(message.get('value') or {}),flush=True)
                        import traceback;traceback.print_exc()
                        result=dict(ok=False,error=str(exc))
                    proc.stdin.write(sc.canonical(result)+'\n');proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=10),0,proc.stderr.read())
            finally:
                if proc.poll() is None:proc.kill()
        self.assertEqual(finish['status'],'CHECK_SEALED')
        self.assertIsNotNone(frozen)
        self.verify_copy(frozen,source,target)
        self.outcome=dict(state='CHECK_SEALED',attemptId=finish['attemptId'],intentDigest=candidate['intentDigest'],
                          pairDigest=candidate['pairDigest'],receiptDigest=sc.digest(frozen['seal']))

    def stock_freeze(self,payload,volume):
        real_path=host.Path;real_inspect=host.inspect_state;real_latest=ir.read_latest_interlock
        with patch.object(host,'Path',side_effect=lambda p:volume if str(p)=='/source' else real_path(p)), \
             patch('fortis_approvals.r7_registry_reader_mount._check_owner_readonly_mount'), \
             patch.object(ir,'InterlockReservations',return_value=self.shared), \
             patch.object(ir,'read_latest_interlock',side_effect=lambda **kw:real_latest(**self.pins,root=self.mount,latest_root=self.latest,allow_context_fence=True)), \
             patch.object(host,'inspect_state',side_effect=lambda *a,**kw:real_inspect(*a,**kw,**self.identity)):
            return host.successor_freeze_inspect(payload)

    def verify_copy(self,frozen,source,target):
        proof=frozen['seal']['handoffHistory']
        self.assertEqual(proof['preWitnessDigest'],sc.digest(self.witness))
        self.assertNotEqual(proof['preWitnessDigest'],proof['postWitnessDigest'])
        self.assertEqual(len(proof['approvalIds']),4 if getattr(self,'linked_drift',False) else 1 if self.intent['schemaVersion']==2 else 2)
        self.assertEqual(host.clone_state(source,target,github=True,native=True,**self.identity),frozen['sourceReceipt'])
        verify={k:x for k,x in frozen['payload'].items() if k!='drain'}
        verify.update(action='successor_freeze_apply_verify',interlockDigest=sc.digest(frozen['transitions']['checked']),
                      checkSeal=frozen['seal'],draining=frozen['transitions']['draining'],frozen=frozen['transitions']['frozen'])
        self.assertEqual(self.stock_freeze(verify,target)['seal'],frozen['seal'])
        with sqlite3.connect(target/'private/approvals.sqlite') as db:
            db.execute("UPDATE events SET at=at+1 WHERE seq=(SELECT MIN(seq) FROM events)")
        with self.assertRaises((Denied,RuntimeError)):self.stock_freeze(verify,target)
        print('STOCK_PS_CHECK_CLONE_PASS',sc.digest(self.job),sc.digest(self.intent),
              proof['preWitnessDigest'],proof['postWitnessDigest'],sc.digest(frozen['seal']),flush=True)

    def publish(self,record,registry):
        for path,value in ((self.mount/'record.json',record),(self.latest/'record.json',mc.latest_projection(record,committed=True,registry_digest=registry))):
            if path.exists():path.unlink()
            path.write_text(sc.canonical(value));path.chmod(0o444)

    def current(self):
        return ir.read_latest_interlock(instance_id=self.normal['registryInstanceId'],scope_digest=self.normal['scopeDigest'],
            generation=self.normal['generation'],root=self.mount,latest_root=self.latest,allow_context_fence=True)

    def fence(self,mode):
        with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
            return host.successor_context_fence(dict(action='successor_context_fence',mode=mode,context=self.context),
                root=self.mount,latest_root=self.latest)

    def project(self):
        with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
            return host.successor_begin_intent(dict(action='successor_begin_intent',intent=self.intent,checkAuthorization=self.auth),
                root=self.mount,latest_root=self.latest)

    def begin(self,readback=False):
        return self.writer.controller_begin(self.lin.domain,dict(intentDigest=sc.digest(self.intent),readback=readback))

    def test_exact_three_effects_pending_and_stock_copy(self):
        self.prepare()
        self.effects()

    def test_executor_to_owning_effects(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1':self.skipTest('explicit local cross-repository fixture')
        self.prepare(executor=True)
        self.assertEqual(self.client.status(self.job['actionId'])['state'],'RELEASED')
        self.worker.run_once(self.job['actionId'])
        self.assertEqual(self.client.status(self.job['actionId'])['state'],'CHECK_SEALED')
        self.worker.run_once(self.job['actionId'])
        self.assertEqual(self.controller.calls,1)

    def test_stock_wait_source_exact_resume(self):
        if not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local stock fixture required')
        root=Path(self.temp.name)/'source-wait';root.mkdir()
        release,action=str(uuid.uuid4()),str(uuid.uuid4())
        fixture=Path(__file__).with_name('ordinary_source_wait_fixture.ps1')
        p=subprocess.run([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
            '-File',str(fixture),'-Area',str(root),'-ReleaseId',release,'-ActionId',action],
            capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        rows=[json.loads(line) for line in p.stdout.splitlines() if line.startswith('{')]
        self.assertEqual([r['sourceWait']['condition'] for r in rows[:-2]],
            ['STALE','UNKNOWN','DIRTY','OFF_MAIN','ORIGIN_CHANGED','PIN_CHANGED','UNKNOWN'])
        self.assertTrue(all(r['releaseId']==release and r['deploymentAuthorized'] is False
            and r['sourceWait']['requiredSha']=='b'*40 for r in rows[:-2]))
        self.assertEqual(rows[-2],{'state':'PUBLISHED','releaseId':release,'actionId':action,'deploymentAuthorized':False})
        self.assertEqual(rows[-1],{'state':'NONE','deploymentAuthorized':False})
        self.assertIn('STOCK_WAIT_SOURCE_EXACT_RESUME_PASS',p.stdout)
        print(p.stdout,flush=True)

    def test_preparing_append_only_receipt(self):
        from fortis_approvals.extensions.release_check_approval import preparation_history_witness
        self._exact_history_fixture(intent_version=2)
        def read(prior=None,tamper=False):
            with self.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                sha=hashlib.sha256(self.core.path.read_bytes()).hexdigest()
                receipt={'sha256':{'approvals.sqlite':sha,'owner.sqlite':'f'*64 if tamper else 'e'*64},
                         'summary':{'requests':db.execute('SELECT COUNT(*) FROM requests').fetchone()[0],
                                    'events':db.execute('SELECT COUNT(*) FROM events').fetchone()[0],
                                    'requestStates':dict(db.execute('SELECT state,COUNT(*) FROM requests GROUP BY state'))}}
                return preparation_history_witness(db,receipt,sha,prior=prior)
        self.observe_independent()
        prior=read()
        self.observe_independent()
        self.assertEqual(read(prior),prior)
        with self.assertRaises(Denied):read(prior,tamper=True)
        with self.core._db() as db:
            db.execute("UPDATE events SET at=at+1")
        with self.assertRaises(Denied):read(prior)
        print('PREPARING_EXACT_APPEND_ONLY_RECEIPT_PASS',flush=True)

    def test_delayed_v2_owning_effects(self):
        self.prepare(intent_version=2,age=601,independent=True)
        self.effects()
        print('DELAYED_V2_OWNING_EFFECTS_PASS',flush=True)

    def test_drift_original_fence_and_registry_prefix(self):
        self.prepare(intent_version=2)
        self.fence('open');self.fence('seal');self.project()
        prior=self.lin.domain.snapshot()
        desired={k:v['desired'] for k,v in prior['states'].items()}
        self.lin.domain.register_source(self.lin.merge(number=290,targets=[]))
        current=self.lin.domain.snapshot()
        self.assertEqual({k:v['desired'] for k,v in current['states'].items()},desired)
        self.assertEqual(current['sourceRevision'],prior['sourceRevision']+1)
        self.assertNotEqual(current['eventDigest'],prior['eventDigest'])
        expiry=self.auth['effectProof']['claims']['expiresAt']
        claims={**self.auth['handoffProof']['claims'],'issuedAt':expiry,'expiresAt':expiry+60}
        recovered={**self.auth,'handoffProof':signed(claims,self.binding.proof_key,'recover')}
        with patch('time.time',return_value=expiry),patch.object(self.core,'clock',return_value=expiry):
            with self.assertRaises(Denied):self.begin()
            with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
                host.successor_begin_intent({'action':'successor_begin_intent','mode':'revoke-expired-handoff',
                    'intent':self.intent,'checkAuthorization':recovered},root=self.mount,latest_root=self.latest)
            observed=self.begin(readback=True)
            self.assertEqual(observed['result'],'PROTECTED_PAIR_BEGIN_NOT_APPLIED')
            self.assertIs(observed['exactPredecessor'],False)
            self.assertTrue(observed['revoked'] and observed['expired'])
            self.assertIsNone(observed['receipts']);self.assertEqual(observed['holdSnapshot']['holds'],[])
            self.assertEqual(observed['checkpoint'],{k:current[k] for k in self.pair['checkpoint']})
            self.assertEqual(self.begin(readback=True),observed)
            with self.assertRaises(Denied):self.begin()
        forged={**self.pair['checkpoint'],'eventDigest':'f'*64}
        with self.assertRaisesRegex(Denied,'REGISTRY_PROTECTED_BEGIN_PREFIX_CHANGED'):
            self.lin.domain._protected_checkpoint_prefix(current,forged)
        self.assertEqual(self.lin.domain.snapshot(),current)
        print('DRIFT_ORIGINAL_FENCE_REPLAY_PREFIX_PASS',flush=True)

    def test_accepted_drift_composite_history_and_publication(self):
        # A-only mandatory case. The signed terminal DTO models the
        # sibling ledger; the full owning A/E chain is a separate linked
        # local fixture, not a single-repository CI dependency.
        import copy,hmac
        from .ordinary_replacement_fixture import commit_registration
        from ..extensions import ordinary_material_publication as pub
        from ..extensions.release_check_approval import sealed_check_history
        self.linked_drift=True
        self.prepare(intent_version=2,portal_phases=True)
        self.lin.binding.gate=self.gate
        self.source_writer._phase=lambda:self.current()[0]
        self.fence('open');self.fence('seal');self.project()
        expiry=self.auth['effectProof']['claims']['expiresAt']
        recovered={**self.auth,'handoffProof':signed({**self.auth['handoffProof']['claims'],
            'issuedAt':expiry,'expiresAt':expiry+60},self.binding.proof_key,'recover')}
        with patch('time.time',return_value=expiry),patch.object(self.core,'clock',return_value=expiry):
            with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
                host.successor_begin_intent({'action':'successor_begin_intent','mode':'revoke-expired-handoff',
                    'intent':self.intent,'checkAuthorization':recovered},root=self.mount,latest_root=self.latest)
            original=self.begin(readback=True)
            self.assertTrue(original['exactPredecessor'])
            prior=self.lin.domain.snapshot()
            parent=commit_registration(self,self.lin.merge(number=290,targets=[]))
            readback=self.begin(readback=True)
            self.assertFalse(readback['exactPredecessor'])
            self.assertEqual({k:v['desired'] for k,v in prior['states'].items()},
                             {k:v['desired'] for k,v in self.lin.domain.snapshot()['states'].items()})
            with self.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                with self.assertRaises(Denied):sealed_check_history(db,self.intent,self.auth)
                sealed_check_history(db,self.intent,self.auth,historical_merge=True)
            # Original evidence stays immutable. No fresh authority is
            # derived from the historical approval or the modeled MAC.
            with self.assertRaises(Denied):self.begin()
            from ..extensions.ordinary_handoff_readback import resolve_launch_context
            g={'job':self.job,'manifest':self.manifest,'intent':self.intent}
            ctx=resolve_launch_context(**g)
            w={**g,'contextBinding':ctx}
            material={'gateway':g,'executor':w}
            archive={'context':self.context,'absence':original}
            outcome={'state':'STOP_BEFORE_EFFECT',**{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')},
                     'receiptDigest':sc.digest(original),'archiveDigest':sc.digest(archive)}
            status={'releaseId':self.job['releaseId'],'actionId':self.job['actionId'],'jobDigest':sc.digest(self.job),
                    'state':'STOP_BEFORE_EFFECT','approvalId':self.auth['approvalId'],'stopReason':'PROTECTED_UNUSED',
                    'contextBinding':ctx,'controllerOutcome':outcome}
            claims={'schemaVersion':1,'jobDigest':sc.digest(self.job),'ledgerPinDigest':'1'*64,'statusDigest':sc.digest(status)}
            key=self.binding.proof_key
            proof={'claims':claims,'status':status,'archive':archive,'mac':hmac.new(key,pub.REPLACEMENT_DOMAIN+
                     sc.canonical(claims).encode(),hashlib.sha256).hexdigest()}
            marker=pub.accepted_retirement_marker(g,proof,readback,'2'*64,key)
            empty={'schemaVersion':1,'actions':[],'current':{}}
            plan=pub.plan(empty,empty,material,pub.preflight(empty,empty,self.job['releaseId']))
            retired=pub.retirement_plan(plan['gateway'],plan['windows'],self.job,marker,key=key,now=expiry)
            self.assertEqual(retired['gateway']['current'],{})
            self.assertEqual(retired['gateway']['actions'],[{**g,'acceptedRetirement':marker}])
            with self.assertRaises(Denied):
                pub.retirement_plan(plan['gateway'],plan['windows'],self.job,{**marker,'mac':'0'*64},key=key,now=expiry)
            with self.assertRaises(Denied):pub.accepted_retirement_marker(g,proof,original,'2'*64,key)
            self.assertEqual(archive['absence'],original)
            # Mandatory A-only DTO verification of the mixed branch. The
            # linked fixture separately proves real E ledger/stock settlement.
            import uuid
            next_intent=copy.deepcopy(self.intent)
            next_intent['authorization'].update(attemptId=str(uuid.uuid4()),
                recordedAt=self.intent['authorization']['recordedAt']+1)
            material2=mc.ordinary_check_material(self.job['releaseId'],self.manifest['sourceRunId'],
                                                self.job['controllerSha256'],next_intent)
            g2,w2=material2['gateway'],material2['executor']
            ctx2=w2['contextBinding']
            link={'releaseId':self.job['releaseId'],'actionId':g2['job']['actionId'],
                  'jobDigest':sc.digest(g2['job']),'priorActionId':self.job['actionId'],
                  'priorJobDigest':sc.digest(self.job),'priorAttemptId':ctx['attemptId'],
                  'priorReceiptDigest':outcome['receiptDigest'],'priorArchiveDigest':outcome['archiveDigest']}
            w2.update(replacement=original,replacementAttemptId=ctx['attemptId'])
            inventory=pub.plan(plan['gateway'],plan['windows'],material2,
                pub.preflight(plan['gateway'],plan['windows'],self.job['releaseId'],replacement=proof,key=key),
                replacement=proof,key=key)
            archive2={'context':None,'absence':{**original,'intentDigest':ctx2['intentDigest']}}
            outcome2={'state':'STOP_BEFORE_EFFECT',**{k:ctx2[k] for k in ('attemptId','intentDigest','pairDigest')},
                      'receiptDigest':sc.digest(archive2['absence']),'archiveDigest':sc.digest(archive2)}
            status2={**status,'actionId':g2['job']['actionId'],'jobDigest':sc.digest(g2['job']),
                     'approvalId':str(uuid.uuid4()),'contextBinding':ctx2,'controllerOutcome':outcome2}
            claims2={**claims,'jobDigest':status2['jobDigest'],'statusDigest':sc.digest(status2)}
            proof2={'claims':claims2,'status':status2,'archive':archive2,'mac':hmac.new(key,pub.REPLACEMENT_DOMAIN+
                     sc.canonical(claims2).encode(),hashlib.sha256).hexdigest()}
            readback2={**readback,'intentDigest':ctx2['intentDigest']}
            retained={'link':link,'proof':proof}
            exact=pub.accepted_retirement_marker(g2,proof2,archive2['absence'],'2'*64,key,
                        context_predecessor=retained,same_checkpoint=True)
            self.assertEqual(pub.accepted_retirement_checked(g2,exact,key,same_checkpoint=True),exact)
            with self.assertRaises(Denied):
                pub.retirement_plan(inventory['gateway'],inventory['windows'],g2['job'],exact,key=key,now=expiry)
            with self.assertRaises(Denied):
                pub.accepted_retirement_marker(g2,proof2,archive2['absence'],'2'*64,key,same_checkpoint=True)
            with self.assertRaises(Denied):
                pub.accepted_retirement_marker(g2,proof2,readback2,'2'*64,key,
                    context_predecessor=retained,same_checkpoint=True)
            with self.assertRaises(Denied):
                pub.accepted_retirement_checked(g2,{**exact,'contextPredecessor':{**retained,
                    'link':{**link,'priorAttemptId':ctx2['attemptId']}}},key,same_checkpoint=True)
            print('MIXED_SAME_CHECKPOINT_SETTLEMENT_PROOF_PASS',flush=True)
            mixed=pub.accepted_retirement_marker(g2,proof2,readback2,'2'*64,key,context_predecessor=retained)
            finished=pub.retirement_plan(inventory['gateway'],inventory['windows'],g2['job'],mixed,key=key,now=expiry)
            self.assertEqual(finished['gateway']['current'],{})
            self.assertEqual(finished['gateway']['actions'],[g,{**g2,'acceptedRetirement':mixed}])
            self.assertEqual(pub.retained_context_predecessor(g2,proof2,retained,key),self.context)
            with self.assertRaises(Denied):
                pub.accepted_retirement_marker(g2,proof2,readback2,'2'*64,key,
                    context_predecessor={**retained,'proof':{**proof,'mac':'0'*64}})
            with self.assertRaises(Denied):
                pub.accepted_retirement_marker(g2,proof2,readback2,'2'*64,key,
                    context_predecessor={**retained,'link':{**link,'priorAttemptId':ctx2['attemptId']}})
            with self.assertRaises(Denied):
                pub.accepted_retirement_checked(g2,{k:v for k,v in mixed.items() if k!='contextPredecessor'},key)
            with self.assertRaises(Denied):
                pub.validate_inventory({**finished['gateway'],'actions':finished['gateway']['actions'][1:]})
            print('MIXED_CONTEXT_PREDECESSOR_PROOF_PASS',flush=True)
            # A corrupted composite parent/child receipt is not an allowed
            # generic historical release row. Roll back the isolated copy.
            import sqlite3
            db=sqlite3.connect(self.core.path);db.row_factory=sqlite3.Row
            try:
                db.execute('BEGIN IMMEDIATE')
                db.execute("UPDATE requests SET result=? WHERE id=?",('{}',parent['requestId']))
                with self.assertRaises(Denied):sealed_check_history(db,self.intent,self.auth,historical_merge=True)
            finally:db.rollback();db.close()
        print('ACCEPTED_DRIFT_COMPOSITE_HISTORY_PUBLICATION_PASS',flush=True)

    def test_v2_stock_expired_original_recovery(self):
        if not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):self.skipTest('explicit PS fixture required')
        self.prepare(intent_version=2,age=601)
        before=self.lin.domain.snapshot()
        self.fence('open');self.fence('seal');self.project()
        release=self.root/'recovery-host';release.mkdir()
        original=release/('maintenance-'+self.manifest['sourceRunId']+'.json')
        original.write_text(sc.canonical(self.context))
        expiry=self.auth['effectProof']['claims']['expiresAt']
        claims={**self.auth['handoffProof']['claims'],'issuedAt':expiry,'expiresAt':expiry+60}
        recovered={**self.auth,'handoffProof':signed(claims,self.binding.proof_key,'recover')}
        candidate=dict(intent=self.intent,intentDigest=sc.digest(self.intent),pairDigest=sc.digest(self.pair),
                       checkAuthorization=recovered)
        file=release/'fixture-input.json'
        file.write_text(sc.canonical(dict(releaseBase=str(release),source={'hash':self.manifest['sourceRecordDigest'],
            'runtime':{'runId':self.manifest['sourceRunId']}},candidate=candidate,
            image=self.context['targetImageId'],registryImage=self.context['targetRegistryImage'],
            sourceSha=self.job['sourceSha'])))
        fixture=Path(__file__).with_name('ordinary_handoff_check_fixture.ps1')
        writes=[];results=[]
        def rpc(op,v):
            if op=='publication':
                r,p=self.current()
                return dict(schema='fortis-successor-maintenance-publication-v2',state=p['state'],
                            record=r,digest=sc.digest(r),registryDigest=p['registryDigest'])
            if op=='equal':return v['left']==v['right']
            if op=='read-private':return json.loads(Path(v).read_text())
            if op=='owner-confirm':return 'RETIRE EXPIRED SUCCESSOR '+candidate['intentDigest']
            if op=='recover-permit':return v==candidate
            if op=='project':
                self.assertEqual(v['mode'],'revoke-expired-handoff')
                with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
                    return host.successor_begin_intent(v,root=self.mount,latest_root=self.latest)
            if op=='peer':
                self.assertTrue(v['readback']);return self.begin(readback=True)
            if op=='write-private':
                path=Path(v['path']);self.assertEqual(path.parent,release)
                self.assertEqual(v['record']['context'],self.context)
                path.write_text(sc.canonical(v['record']));writes.append(path);return True
            if op=='recovery-complete':results.append(v);return True
            raise AssertionError(op)
        with patch('time.time',return_value=expiry),patch.object(self.core,'clock',return_value=expiry):
            for _ in range(2):
                with subprocess.Popen([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
                        '-File',str(fixture),'-InputFile',str(file),'-RecoverUnused'],stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
                    for line in proc.stdout:
                        try:message=json.loads(line)
                        except ValueError:continue
                        try:reply=dict(ok=True,value=rpc(message['op'],message.get('value')))
                        except Exception as exc:reply=dict(ok=False,error=str(exc))
                        proc.stdin.write(sc.canonical(reply)+'\n');proc.stdin.flush()
                    self.assertEqual(proc.wait(timeout=10),0,proc.stderr.read())
        self.assertEqual(len(writes),1);self.assertEqual(results[0],results[1])
        self.assertTrue(results[0]['revoked']);self.assertTrue(results[0]['expired'])
        self.assertIsNone(results[0]['receipts'])
        self.assertEqual(before,self.lin.domain.snapshot())
        self.assertEqual(json.loads(original.read_text()),self.context)
        print('V2_STOCK_PROTECTED_UNUSED_ORIGINAL_PASS',flush=True)

    def test_v2_effect_expiry_before_begin_and_lost_ack(self):
        self.prepare(intent_version=2,age=601,independent=True)
        before=self.lin.domain.snapshot()
        self.fence('open');self.fence('seal');self.project()
        expiry=self.auth['effectProof']['claims']['expiresAt']
        # At the boundary, no writer can turn a stale permit into a begin.
        with patch('time.time',return_value=expiry),patch.object(self.core,'clock',return_value=expiry):
            with self.assertRaises(Denied):self.begin()
            observed=self.begin(readback=True)
            self.assertIsNone(observed['receipts'])
            self.assertTrue(observed['expired'])
        self.assertEqual(before,self.lin.domain.snapshot())
        # Original writer commits once; model an ACK loss AFTER that
        # transaction, then read the same receipt even after expiry.
        actual=self.lin.domain.protected_begin_pair
        def lost(*args,**kw):
            actual(*args,**kw)
            raise RuntimeError('fixture lost paired begin ACK')
        with patch.object(self.lin.domain,'protected_begin_pair',side_effect=lost):
            with self.assertRaises(RuntimeError):self.begin()
        with patch('time.time',return_value=expiry),patch.object(self.core,'clock',return_value=expiry):
            readback=self.begin(readback=True)
            self.assertEqual(readback,self.begin(readback=True))
            self.assertEqual(readback,self.begin())
        self.assertEqual(len(self.lin.domain.maintenance_snapshot()['holds']),2)
        print('V2_EFFECT_EXPIRY_ORIGINAL_READBACK_PASS',flush=True)

    def test_stock_replacement_original_prefix_fresh_action(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository replacement fixture')
        from .ordinary_replacement_fixture import run
        run(self)

    def test_stock_stale_unpublished_preparing(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository stale fixture')
        from .ordinary_replacement_fixture import run_stale
        run_stale(self,'PREPARING')

    def test_stock_stale_unpublished_prepared(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository stale fixture')
        from .ordinary_replacement_fixture import run_stale
        run_stale(self,'PREPARED')

    def test_stock_accepted_action_drift_to_fresh_check(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository drift fixture')
        from .ordinary_replacement_fixture import run
        run(self,historical_drift=True)

    def test_stock_mixed_replacement_retained_context_drift(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository mixed drift fixture')
        from .ordinary_replacement_fixture import run
        run(self,historical_drift=True,mixed=True)

    def test_stock_mixed_same_checkpoint_retained_context(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository replacement fixture')
        from .ordinary_replacement_fixture import run
        run(self,historical_drift=True,mixed=True,without_drift=True)

    def test_stale_archive_fresh_producer(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit cross-repo PowerShell fixture required')
        from .ordinary_replacement_fixture import run_stale
        run_stale(self,'PREPARED',fresh=True)

    def test_stock_invalidated_held_to_replacement(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository replacement fixture')
        from .ordinary_replacement_fixture import run
        run(self,original_state='HELD')

    def test_stock_invalidated_released_to_replacement(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1' or not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):
            self.skipTest('explicit local cross-repository replacement fixture')
        from .ordinary_replacement_fixture import run
        run(self,original_state='RELEASED')

    def test_delayed_v2_actual_stock(self):
        if os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1':self.skipTest('explicit local cross-repository fixture')
        self.prepare(executor=True,intent_version=2,age=601,independent=True,transport_delay=61)
        self.assertEqual(self.client.status(self.job['actionId'])['state'],'RELEASED')
        self.worker.run_once(self.job['actionId'])
        self.assertEqual(self.client.status(self.job['actionId'])['state'],'CHECK_SEALED')
        self.worker.run_once(self.job['actionId'])
        self.assertEqual(self.controller.calls,1)
        print('DELAYED_V2_ACTUAL_STOCK_PASS',flush=True)

    def test_stock_pending_settlement(self):
        self.stock_pending_settlement(1)

    def test_v2_stock_pending_settlement(self):
        self.stock_pending_settlement(2)

    def stock_pending_settlement(self,version):
        if not os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH'):self.skipTest('explicit PS fixture required')
        self.prepare(intent_version=version,age=601 if version==2 else 0)
        before=self.lin.domain.snapshot()
        self.fence('open')
        release=self.root/'recovery-host';release.mkdir()
        candidate=dict(intent=self.intent,intentDigest=sc.digest(self.intent),pairDigest=sc.digest(self.pair))
        data=dict(releaseBase=str(release),source={'hash':self.manifest['sourceRecordDigest'],
            'runtime':{'runId':self.manifest['sourceRunId']}},candidate=candidate,
            handoff={'intent':self.intent,'contextBinding':candidate,'authorization':self.auth},
            image=self.context['targetImageId'],registryImage=self.context['targetRegistryImage'],
            sourceSha=self.job['sourceSha'])
        file=release/'fixture-input.json';file.write_text(sc.canonical(data))
        fixture=Path(__file__).with_name('ordinary_handoff_check_fixture.ps1')
        writes=[];settlements=[]
        def rpc(op,v):
            if op=='context-readback':
                rec,proj=self.current()
                if 'contextFence' not in proj:return {'state':'COMMITTED'}
                return {'state':'PENDING','anchor':ir.read_context_anchor(root=self.latest,record=rec,projection=proj)}
            if op=='equal':return v['left']==v['right']
            if op=='write-private':
                path=Path(v['path']);self.assertEqual(path.parent,release)
                self.assertEqual(v['record'],self.context);path.write_text(sc.canonical(v['record']));writes.append(path)
                return True
            if op=='read-private':return json.loads(Path(v).read_text())
            if op=='context-settle':
                self.assertEqual(v['context'],self.context)
                with patch.object(os,'geteuid',side_effect=lambda:0 if threading.current_thread() is threading.main_thread() else self.identity['uid']):
                    return host.successor_context_fence(v,root=self.mount,latest_root=self.latest)
            if op=='settled':settlements.append(v);return True
            raise AssertionError(op)
        for expected in ('SETTLED','NO_PENDING'):
            with subprocess.Popen([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
                    '-File',str(fixture),'-InputFile',str(file),'-SettlePending'],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
                for line in proc.stdout:
                    try:message=json.loads(line)
                    except ValueError:continue
                    try:reply=dict(ok=True,value=rpc(message['op'],message.get('value')))
                    except Exception as exc:reply=dict(ok=False,error=str(exc))
                    proc.stdin.write(sc.canonical(reply)+'\n');proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=10),0,proc.stderr.read())
            self.assertEqual(settlements[-1]['state'],expected)
        self.assertEqual(len(writes),1)
        self.assertEqual(before,self.lin.domain.snapshot())
        self.assertFalse((self.latest/'begin.json').exists())
        print('STOCK_PENDING_ORIGINAL_SETTLED_ONCE_PASS',sc.digest(self.context),flush=True)

    def effects(self):
        before=self.lin.domain.snapshot()
        self.credential_ok=False
        with self.assertRaises((Denied,RuntimeError)):self.fence('open')
        self.assertEqual(before,self.lin.domain.snapshot())
        self.assertFalse((self.latest/'context.json').exists())
        self.credential_ok=True
        opened=self.fence('open')
        self.assertEqual(opened['state'],'FENCED')
        rec,projection=self.current();self.assertIn('contextFence',projection)
        original=ir.read_context_anchor(root=self.latest,record=rec,projection=projection)
        self.assertEqual(original['context'],self.context)
        self.assertEqual(self.gate.effective_status()['stateFreeze'],True)
        with self.assertRaises(Denied):
            with self.gate.reserve():self.fail('Pending mutation')
        with self.assertRaises(Denied):self.gate.verify_startup(release_active=True)
        self.gate._context_recovery=lambda r,p:ir.read_context_anchor(root=self.latest,record=r,projection=p)==original
        self.gate.verify_startup(release_active=True)
        # Restart the actual peer, recover only the exact original anchor.
        self.authority.close()
        self.authority=peer.AuthorityPeer(core=self.core,material=self.material,gate=self.gate,
            credentials=lambda:self.credential_ok,owner=self.owner.owner,actor=self.actor,
            key_digest=hashlib.sha256(b'p'*32).hexdigest(),proof_key=self.binding.proof_key,root=self.socket_root)
        self.authority.start();self.addCleanup(self.authority.close)
        self.assertEqual(self.fence('seal')['state'],'SEALED')
        self.credential_ok=False
        with self.assertRaises((Denied,RuntimeError)):self.project()
        self.assertFalse((self.latest/'begin.json').exists())
        self.credential_ok=True;self.assertFalse(self.project()['revoked'])
        self.credential_ok=False
        with self.assertRaises(Denied):self.begin()
        self.assertEqual(before,self.lin.domain.snapshot())
        self.credential_ok=True
        original_begin=self.begin()
        self.assertEqual(original_begin,self.begin(readback=True))
        self.assertEqual(original_begin,self.begin())
        self.assertEqual(len(self.lin.domain.maintenance_snapshot()['holds']),2)
        self.publish(original_begin['draining'],original_begin['registryDigest'])
        self.verify_frozen_copy(original_begin)

    def verify_frozen_copy(self,begin):
        volumes=OrphanedClaimStateTests();volumes.setUp();self.addCleanup(volumes.doCleanups)
        source,target=volumes.source,volumes.target
        shutil.copyfile(self.core.path,source/'private/approvals.sqlite')
        with sqlite3.connect(source/'private/native-git/workflow.sqlite') as db:db.execute('DELETE FROM jobs')
        c=self.intent['compatibility']['gateway']['companion'];record=begin['draining'];a=record['attempt']
        receipt=host.inspect_state(source,github=True,native=True,**self.identity)
        self.assertEqual(receipt['summary']['requestStates']['EXECUTED'],(3 if self.intent['schemaVersion']==2 else 4) if self.independent else 2)
        drain=self.gate.drain_status();self.assertTrue(drain['ready'])
        value=dict(action='successor_freeze_inspect',instanceId=self.normal['registryInstanceId'],
            scopeDigest=self.normal['scopeDigest'],generation=self.normal['generation'],interlockDigest=sc.digest(record),
            registryDigest=begin['registryDigest'],companionDigest=c['companionDigest'],coreSchemaDigest=c['schemaDigest'],
            preserveUncertainIds=[],preserveClaimedIds=[],attemptId=a['attemptId'],restrictionDigest=a['restrictionDigest'],
            subject=a['subject'],targetSourceSha=self.job['sourceSha'],latestPin=True,drain=drain,
            prepare=dict(intentDigest=sc.digest(self.intent),sourceRecordDigest=self.manifest['sourceRecordDigest'],
                         ownerConfirmed=True,begin=begin),checkAuthorization=self.auth)
        real_path=host.Path;real_inspect=host.inspect_state;real_latest=ir.read_latest_interlock
        def freeze(payload,volume):
            with patch.object(host,'Path',side_effect=lambda p:volume if str(p)=='/source' else real_path(p)), \
                 patch('fortis_approvals.r7_registry_reader_mount._check_owner_readonly_mount'), \
                 patch.object(ir,'InterlockReservations',return_value=self.shared), \
                 patch.object(ir,'read_latest_interlock',side_effect=lambda **kw:real_latest(**self.pins,root=self.mount,latest_root=self.latest,allow_context_fence=True)), \
                 patch.object(host,'inspect_state',side_effect=lambda *a,**kw:real_inspect(*a,**kw,**self.identity)):
                return host.successor_freeze_inspect(payload)
        frozen=freeze(value,source)
        self.assertEqual(frozen['sourceReceipt'],receipt)
        proof=frozen['seal']['handoffHistory']
        self.assertEqual(proof['preWitnessDigest'],sc.digest(self.witness))
        self.assertNotEqual(proof['preWitnessDigest'],proof['postWitnessDigest'])
        self.assertEqual(len(proof['approvalIds']),4 if getattr(self,'linked_drift',False) else 1 if self.intent['schemaVersion']==2 else 2)
        for phase in ('frozen','checked'):self.publish(frozen['transitions'][phase],begin['registryDigest'])
        self.assertEqual(host.clone_state(source,target,github=True,native=True,**self.identity),receipt)
        verify={k:x for k,x in frozen['payload'].items() if k!='drain'}
        verify.update(action='successor_freeze_apply_verify',interlockDigest=sc.digest(frozen['transitions']['checked']),
                      checkSeal=frozen['seal'],draining=record,frozen=frozen['transitions']['frozen'])
        self.assertEqual(freeze(verify,target)['seal'],frozen['seal'])
        with sqlite3.connect(target/'private/approvals.sqlite') as db:
            db.execute("UPDATE events SET at=at+1 WHERE seq=(SELECT MIN(seq) FROM events)")
        with self.assertRaises((Denied,RuntimeError)):freeze(verify,target)
        self.outcome=dict(state='CHECK_SEALED',attemptId=a['attemptId'],intentDigest=sc.digest(self.intent),
                      pairDigest=sc.digest(self.pair),receiptDigest=sc.digest(frozen['seal']))
        print('PROTECTED_CHECK_STOCK_COPY_PASS' ,sc.digest(self.job),sc.digest(self.intent),proof['preWitnessDigest'],
              proof['postWitnessDigest'],sc.digest(begin['receipts']),sc.digest(frozen['seal']),flush=True)

if __name__=='__main__':unittest.main()
