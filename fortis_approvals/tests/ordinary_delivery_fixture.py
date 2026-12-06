"""Linked Registry -> stock typed reader -> actual Executor continuation.

Test-only host observations. The Registry lifecycle is supplied by the
owning SourceLineageTests fixture, which performs the real paired journal
operations, staging, backup, completion and original receipt readback.
This file models the Windows records/phase dispatch transport, not native
execution, real Portal decisions, installation, ACL or production effects.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from fortis_approvals.extensions.owner_release_handoff import AUDIENCE, signed
from fortis_approvals.integrations.registry_contracts import semantic_contract as sc


class TypedDeliveryFixture:
    def __init__(self, case, root, *, linked=True, v2=False):
        self.case, self.root, self.linked, self.v2 = case, root, linked, v2
        self.phase_receipts=[]
        if v2:
            self.reserve_delivery=self._reserve_delivery
            self.gate_root=root/'Fortis'/'OwnerShell'/'release-handoff'
            self.gates={}
        self.observations=[]
        self.root.mkdir()
        self.source_path = root / ('a'*32) / 'record.json'
        self.source_path.parent.mkdir()
        self.source_runtime = {'runId':'a'*32}
        if v2:
            self.source_runtime['stateVolume']='fortis-github-pilot-state-'+'a'*32
            self.gate_root.mkdir(parents=True)
        self.source_digest = self.write(self.source_path, {'runtime':self.source_runtime})
        self.controller_digest = self.sha(Path(__file__).parents[1]/'deploy/Manage-Integrations.ps1')
        self.source = {'path':str(self.source_path),'hash':self.source_digest,'runtime':self.source_runtime}
        self.current = self.source
        self.phase = 'NORMAL'
        self.calls = []
        self.key = b'fixture-typed-delivery-key-only!!'
        self.owner, self.actor = 'fixture-owner', 'fixture-actor'

    def authority_pins(self):
        from fortis_approvals.tests.test_owner_release_handoff import OwnerReleaseTests
        owner=OwnerReleaseTests()
        owner.setUp()
        self.case.addCleanup(owner.doCleanups)
        self.approvals=owner
        witness,companion,self.history_prefix=owner._history_core(portal_phases=True)
        self.owner,self.actor=owner.owner.owner,owner.actor
        self.key=owner.binding.proof_key
        return dict(schemaDigest=companion['schemaDigest'],companionDigest=sc.digest(companion),
                    authorityWitnessDigest=sc.digest(witness))

    def approve_phases(self,claims):
        from fortis_approvals.extensions.owner_release_handoff import PREFIX
        from fortis_approvals.extensions.release_check_approval import PHASES
        o=self.approvals
        o.job=self.job
        o._bind_history_intent(self.entry['intent'],self.entry['manifest'],portal_phases=True)
        self.phase_ids={}
        for phase in PHASES:
            code,data=o.json_call('POST',PREFIX+'/begin',{'job':self.job,'phase':phase})
            self.case.assertEqual(code,200,data)
            body={'job':self.job,'phase':phase,'approvalId':data['approvalId'],
                  'fingerprint':data['fingerprint'],'ceremonyId':data['ceremonyId'],
                  'response':o.key.assert_(data)}
            code,result=o.json_call('POST',PREFIX+'/finish',body)
            self.case.assertEqual(code,200,result)
            self.phase_ids[phase]=data['approvalId']
        body=o.finish_body()
        code,result=o.json_call('POST',PREFIX+'/finish',body)
        self.case.assertEqual(code,200,result)
        row=o.core._read(body['approvalId'])
        admission=row['request']['params']['admissionDigest']
        audit=o.core._release_check_approval.current(row['requestId'],self.owner,self.actor,self.job,admission)
        return dict(claims,approvalId=row['requestId'],admissionDigest=admission,decisionDigest=audit)

    @staticmethod
    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write(self, path, value):
        path.write_bytes(sc.canonical(value).encode())
        return self.sha(path)

    def bind_worker(self, *, initial=False):
        from fortis_powershell_executor.release_handoff import ReleaseHandoffStore
        from fortis_powershell_executor.release_effect_boundary import HostEffectBoundary
        from fortis_powershell_executor.release_check_worker import ReleaseCheckWorker
        from fortis_powershell_executor.existing_ledger import ExistingLedger, legacy_history
        from fortis_powershell_executor.owner_shell import ShellWorker

        boundary = HostEffectBoundary(self.root/'effect.lock', trusted=lambda _:True,
            normal=lambda:self.phase=='NORMAL',shell_disabled=True)
        @contextmanager
        def admission(job, claims, stage):
            yield job == self.job and claims['owner']==self.owner and claims['actor']==self.actor

        release, legacy = self.root/'release.sqlite', self.root/'legacy.sqlite'
        if initial:
            ReleaseHandoffStore(release,key=self.key,admission=admission,boundary=boundary,initialize=True)
            ShellWorker(legacy,runner=lambda _:self.case.fail('shell not admitted in fixture'))
            self.release_pin=ExistingLedger.observe(release,readonly=False)
            self.legacy_pin=ExistingLedger.observe(legacy,readonly=True)
        self.store=ReleaseHandoffStore(release,key=self.key,admission=admission,
            boundary=boundary,ledger_pin=self.release_pin)
        shell=ShellWorker(legacy,runner=lambda _:self.case.fail('shell not admitted in fixture'),
            release_boundary=boundary,existing_ledger=ExistingLedger(legacy,self.legacy_pin,
                readonly=True,validate=legacy_history))
        boundary.bind(self.store,shell)
        self.worker=ReleaseCheckWorker(self.store,self)

    def resolve(self,job):
        self.case.assertEqual(job,self.job)
        return self.binding

    def start(self, material, original_check):
        self.entry=material['executor']
        self.job,self.binding=self.entry['job'],self.entry['contextBinding']
        self.original_check=original_check
        if self.linked:self.bind_worker(initial=True)
        now=int(time.time())
        claims={'schemaVersion':1,'audience':AUDIENCE,'jobDigest':sc.digest(self.job),
            'owner':self.owner,'actor':self.actor,'approvalId':str(uuid.uuid4()),
            'admissionDigest':'1'*64,'decisionDigest':'2'*64,'issuedAt':now,'expiresAt':now+60}
        if self.v2:claims=self.approve_phases(claims)
        proof=signed(claims,self.key,'accept')
        self.authorization={**{k:claims[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest')},
            'job':self.job,'manifest':self.entry['manifest'],'handoffProof':proof}
        if self.linked:
            self.store.accept(self.job,proof)
            self.store.release(self.job,signed(claims,self.key,'release'))
            self.worker.run_once(self.job['actionId'])
            self.assert_pending('Apply','CHECK_SEALED')
        else:
            # Required A-only CI case: actual owning Registry and stock
            # readback, no claim of Executor or native effect admission.
            with self.case.assertRaisesRegex(OSError,'fixture CHECK ACK lost'):
                self.invoke(self.job,self.binding,lambda *_:True,lifetime=None)
            self.observe_phase('CHECK_SEALED')
            if self.v2:self.admit_phase('Apply')
        return self.check_result

    def invoke(self,job,context,permit,*,lifetime):
        self.case.assertEqual(self.calls,[])
        self.case.assertEqual(context,self.binding)
        for stage in ('context','projection','begin'):
            self.case.assertTrue(permit(context,stage))
        self.calls.append('Check')
        if self.v2:
            from fortis_approvals.extensions.release_check_approval import sealed_check_history
            o=self.approvals
            if self.linked:
                effect=self.store.issue_check_effect(job,context)
            else:
                # A-only selection: synthetic transport permit, not Executor
                # evidence. The linked case above signs its durable mapping.
                c=self.authorization['handoffProof']['claims']
                now=int(time.time())
                effect=signed(dict(c,issuedAt=now,expiresAt=now+300),self.key,'effect')
            self.authorization['effectProof']=effect
            with o.core._db() as db:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                self.seal=sealed_check_history(db,self.entry['intent'],self.authorization)
            self.frozen=(o.core.path.read_bytes(),o.owner.path.read_bytes())
        self.check_result=self.original_check()
        _,begin,check,record=self.check_result
        self.context={'intent':self.entry['intent'],'intentDigest':context['intentDigest'],
            'pairDigest':context['pairDigest'],'checkAuthorization':self.authorization,
            'begin':begin,'payload':{'fixture':True}}
        self.write(self.root/('maintenance-'+context['sourceRunId']+'.json'),self.context)
        self.check_path=self.root/('check-'+context['attemptId']+'.json')
        record_data={'schema':'fortis-extension-image-check-v1',
            'phase':'Ready','binding':{'ordinaryIntentDigest':context['intentDigest']},
            'maintenanceSeal':{**check,'handoffHistory':{'authorization':self.authorization}}}
        if self.v2:
            self.case.assertEqual(check['handoffHistory'],self.seal)
            record_data['maintenanceSeal']=check
            record_data['sourceReceipt']={'sha256':{'owner.sqlite':self.sha(self.approvals.owner.path)}}
        self.check_digest=self.write(self.check_path,record_data)
        self.set_phase(record)
        raise OSError('fixture CHECK ACK lost after original begin and retained check')

    def readback(self,job,context):
        self.case.assertEqual(context,self.binding)
        if not hasattr(self,'check_result'):return None
        row=self.stock_read()
        self.case.assertEqual(row['phase'],'CHECK_SEALED')
        return {'state':'CHECK_SEALED','receiptDigest':row['checkDigest'],
            **{k:context[k] for k in ('attemptId','intentDigest','pairDigest')}}

    def resume(self,*a,**kw):
        self.case.fail('original CHECK must not be re-invoked')

    def delivery_evidence(self,job,context,*,lifetime):
        self.case.assertEqual(job,self.job)
        self.case.assertEqual(context,self.binding)
        return self.stock_read()

    def advance_delivery(self,job,context,action,*,lifetime):
        self.case.assertEqual(self.calls, ['Check','Apply','Backup','Promote'][:len(self.calls)])
        self.case.assertEqual(action,['Check','Apply','Backup','Promote'][len(self.calls)])
        if self.v2:self.admit_phase(action)
        self.calls.append(action)
        # Native host dispatch is the fixture seam. The caller subsequently
        # performs the actual owning Registry stage/backup/completion once.
        # The durable Executor pending must survive the missing transport ACK.
        raise OSError('fixture phase ACK unavailable: '+action)

    def set_phase(self,record):
        self.phase=record['phase']
        self.publication={'schema':'fortis-successor-maintenance-publication-v2',
            'state':'Committed','record':record,'digest':sc.digest(record)}

    def status(self):
        return self.store.status(self.job['actionId'],owner=self.owner,actor=self.actor)

    def assert_pending(self,action,phase):
        status=self.status()
        self.case.assertEqual(status['state'],'CHECK_SEALED')
        self.case.assertEqual(status['deliveryOutcome']['phase'],phase)
        self.case.assertEqual(status['deliveryOutcome']['pending'],action)

    def observe_phase(self,phase):
        row=self.stock_read()
        self.case.assertEqual(row['phase'],phase)
        self.observations.append(row)

    def staged(self,record):
        if self.linked:
            self.assert_pending('Apply','CHECK_SEALED')
            self.case.assertEqual(self.calls,['Check','Apply'])
        ident=self.binding['attemptId']
        m=self.entry['manifest']
        self.runtime={'runId':ident.replace('-',''),'image':'sha256:'+m['artifacts']['gateway'],
            'registryReleaseNonce':m['targetNonce'],'pilotId':'a'*64,'stateVolume':'fixture-state'}
        if self.v2:self.runtime['stateVolume']='fortis-github-pilot-state-'+self.runtime['runId']
        self.apply_path=self.root/self.runtime['runId']/'record.json'
        self.apply_path.parent.mkdir()
        self.apply_digest=self.write(self.apply_path,{'ordinaryHandover':{'fixture':True},
            'source':self.source,'bootstrapCheckRecord':str(self.check_path),'bootstrapCheckHash':self.check_digest,
            'bootstrapOwnerGo':{'attemptId':ident,'intentDigest':self.binding['intentDigest'],
                'checkDigest':self.check_digest,'targetGeneration':record['generation']},
            'runtime':self.runtime,'bootstrapReceiver':{'id':'b'*64,'image':'sha256:'+m['artifacts']['registry']},
            'phase':'Complete','activated':True,'probesPassed':True})
        self.current={'path':str(self.apply_path),'hash':self.apply_digest,'runtime':self.runtime}
        self.set_phase(record)
        if self.linked:
            self.worker.run_once(self.job['actionId'])
            self.assert_pending(None,'STAGED_TARGET_FROZEN')
            self.case.assertEqual(self.calls,['Check','Apply'])
            self.worker.continue_original('current')
            self.assert_pending('Backup','STAGED_TARGET_FROZEN')
        else:
            self.observe_phase('STAGED_TARGET_FROZEN')
            if self.v2:self.admit_phase('Backup')

    def backed_up(self,record,backup,gateway_receipt):
        if self.linked:
            self.assert_pending('Backup','STAGED_TARGET_FROZEN')
            self.case.assertEqual(self.calls,['Check','Apply','Backup'])
        self.backup_receipt=gateway_receipt
        self.backup_path=self.root/('primary-backup-'+self.runtime['runId'])/'record.json'
        self.backup_path.parent.mkdir()
        self.backup_digest=self.write(self.backup_path,{'schema':'fortis-primary-backup-v1','phase':'Complete',
            'sourceRecord':str(self.apply_path),'sourceHash':self.apply_digest,'containerId':self.runtime['pilotId'],
            'image':self.runtime['image'],'stateVolume':self.runtime['stateVolume'],
            'registryReserve':{'holdSnapshot':backup['holdSnapshot']},
            'backupVolume':'fixture-backup','receipt':gateway_receipt})
        self.write(self.root/'primary-backup.json',{'record':str(self.backup_path)})
        self.set_phase(record)
        if self.linked:
            self.worker.run_once(self.job['actionId'])
            self.assert_pending(None,'BACKUP_FROZEN')
            self.case.assertEqual(self.calls,['Check','Apply','Backup'])
            self.worker.continue_original('current')
            self.assert_pending('Promote','BACKUP_FROZEN')
        else:
            self.observe_phase('BACKUP_FROZEN')
            if self.v2:self.admit_phase('Promote')

    def completed(self,completion,expected):
        if self.linked:
            from fortis_powershell_executor.release_handoff import ReleaseDenied
            self.assert_pending('Promote','BACKUP_FROZEN')
            self.case.assertEqual(self.calls,['Check','Apply','Backup','Promote'])
        self.write(self.apply_path.parent/'bootstrap-completion.json',{
            'backupDigest':self.backup_digest,'proof':{'pending':completion['pending'],'evidence':completion['evidence']},
            'close':{'readback':completion['readback'],'normal':completion['normal']}})
        self.set_phase(completion['normal'])
        if self.linked:self.bind_worker()
        # A changed original record is not a successful post-dispatch
        # readback; retain the exact pending action across restart.
        before=self.backup_path.read_bytes()
        bad=json.loads(before);bad['sourceHash']='0'*64
        self.write(self.backup_path,bad)
        if self.linked:
            self.worker.run_once(self.job['actionId'])
            self.assert_pending('Promote','BACKUP_FROZEN')
        else:
            with self.case.assertRaisesRegex(RuntimeError,'RELEASE_HANDOFF_BACKUP_UNKNOWN'):self.stock_read()
        self.backup_path.write_bytes(before)
        self.completion_digest=sc.digest(completion['readback'])
        if self.linked:
            self.worker.run_once(self.job['actionId'])
            self.assert_pending(None,'NORMAL')
            self.case.assertEqual(self.status()['deliveryOutcome']['completionDigest'],self.completion_digest)
            self.worker.run_once(self.job['actionId'])
            with self.case.assertRaises(ReleaseDenied):self.worker.continue_original('current')
            self.case.assertEqual(self.calls,['Check','Apply','Backup','Promote'])
            result=self.worker._delivery_outcome(self.job['actionId'])['delivery']
        else:
            self.observe_phase('NORMAL')
            result={'confirmed':self.observations,'pending':None}
        self.case.assertEqual(result,{'confirmed':expected,'pending':None})
        return result

    def _reserve_delivery(self,job,context,action,predecessor,*,lifetime=None):
        self.case.assertEqual(job,self.job)
        self.case.assertEqual(context,self.binding)
        ident=str(uuid.uuid4())
        path=self.gate_root/('delivery-'+job['actionId']+'-'+ident+'.json')
        row=dict(schemaVersion=2,gateId=ident,jobDigest=sc.digest(job),
                 intentDigest=context['intentDigest'],action=action,predecessor=predecessor,state='RESERVED')
        self.write(path,row)
        self.gates[action]=(ident,path)
        return ident

    def admit_phase(self,action):
        if not self.linked:self._reserve_delivery(self.job,self.binding,action,self.stock_read())
        ident,path=self.gates[action]
        self.stock_read(action=action,gate_id=ident)
        self.case.assertEqual(json.loads(path.read_bytes())['state'],'EFFECT_ADMITTED')

    def verify_phase_authority(self):
        self.case.assertEqual(self.phase_receipts,[self.phase_ids[p] for p in ('Apply','Backup','Promote') for _ in range(2)])
        o=self.approvals
        self.case.assertEqual((o.core.path.read_bytes(),o.owner.path.read_bytes()),self.frozen)

    def stock_read(self,*,action=None,gate_id=None):
        file=self.root/'readback-input.json'
        data={'releaseBase':str(self.root),'handoff':self.entry}
        if action:data.update(action=action,gateId=gate_id,localAppData=str(self.root))
        self.write(file,data)
        results=[]
        def rpc(op,v):
            if op=='equal':return sc.canonical(v['left'])==sc.canonical(v['right'])
            if op=='current-source':return self.current
            if op in ('source-publication','runtime-publication'):return self.publication
            if op=='post-context':return None if self.phase=='NORMAL' else {'fixture':True}
            if op=='container':
                self.case.assertIn(v,('a'*64,'b'*64))
                return {'Id':v,'State':{'Status':'running','Health':{'Status':'healthy'}}}
            if op=='admit':
                self.case.assertEqual(v['runtime'],self.runtime)
                self.case.assertEqual(v['gateway']['Id'],self.runtime['pilotId'])
                return True
            if op=='backup-receipt':
                self.case.assertEqual(v,'fixture-backup');return self.backup_receipt
            if op=='typed-readback':results.append(v);return True
            if op=='canonical':return sc.canonical(v)
            if op=='conditional':
                from fortis_approvals.extensions.release_check_approval import frozen_phase_authorization,owner_credential_digest
                o=self.approvals
                self.case.assertEqual(v['ownerDbSha256'],self.sha(o.owner.path))
                self.case.assertEqual(v['history'],self.seal)
                with o.core._db() as db:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                    receipt=frozen_phase_authorization(db,v['intent'],v['authorization'],v['history'],v['phase'],
                        v['predecessor'],now=int(o.core.clock()),credential_digest=owner_credential_digest(o.owner.path,self.owner))
                self.phase_receipts.append(receipt['approvalId'])
                return receipt
            if op=='gate-write':
                path=self.gates[action][1]
                self.case.assertEqual(Path(v['path']),path)
                self.write(path,v['value']);return True
            raise AssertionError(op)
        fixture=Path(__file__).with_name('ordinary_delivery_readback_fixture.ps1')
        with subprocess.Popen([os.environ['FORTIS_ORDINARY_PREPARATION_PWSH'],'-NoProfile','-NonInteractive',
                '-File',str(fixture),'-InputFile',str(file)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,text=True) as proc:
            for line in proc.stdout:
                try:message=json.loads(line)
                except ValueError:continue
                try:reply={'ok':True,'value':rpc(message['op'],message.get('value'))}
                except Exception as exc:reply={'ok':False,'error':str(exc)}
                proc.stdin.write(sc.canonical(reply)+'\n');proc.stdin.flush()
            if proc.wait(timeout=10)!=0:
                raise RuntimeError(proc.stderr.read())
        self.case.assertEqual(len(results),1)
        return results[0]
