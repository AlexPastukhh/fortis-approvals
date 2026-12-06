"""PR4b auto-release: offline, read-only preflight and safety source gates."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
import pathlib
import tempfile
import types
from unittest.mock import patch
from fortis_approvals.core import Denied
from fortis_approvals.integrations.registry_contracts import merge_evidence as me
from fortis_approvals.extensions import successor_source_delivery as module
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
SOURCE=(ROOT/'fortis_approvals/deploy/Manage-Integrations.ps1').read_text()
SHA='c7eb0cab1d8261bb6ba0bbd4c004185ef55bbb72'


def read_code():
    start=SOURCE.index("        $ReadCode=@'\n")+len("        $ReadCode=@'\n")
    end=SOURCE.index("\n'@\n",start)
    return SOURCE[start:end].replace('__EXACT_HEAD_SHA__',SHA).replace(
        'from fortis_approvals.workflow.client import default_client',
        'default_client=lambda: __fake_client__')


class FakeClient:
    def __init__(self):
        self.sha=SHA
        self.branch_pages={1:[{'name':'main','sha':self.sha}]}
        self.branch_calls=[]
        self.rows=[
            {'requestId':'11111111-1111-4111-8111-111111111111','state':'UNCERTAIN'},
            {'requestId':'22222222-2222-4222-8222-222222222222','state':'UNCERTAIN'},
        ]
        self.claims=[{'requestId':'33333333-3333-4333-8333-333333333333','jobState':'CLAIMED'}]
        self.incomplete=False
        self.github=self;self.gateway=self

    def list_branches(self,repo,*,page,per_page):
        assert repo=='fortis-approvals' and per_page==100
        self.branch_calls.append(page)
        return {'items':self.branch_pages.get(page,[])}

    def post(self,path,payload):
        assert path=='/v1/workspace/capabilities' and payload=={}
        return {'globalRequestInventory':{'crossActorDetails':True}}

    def list_requests(self,*,offset,limit,unresolved_only):
        assert offset==0 and limit==100 and unresolved_only is True
        return dict(items=self.rows,total=len(self.rows)+(1 if self.incomplete else 0),
                    offset=0,nextOffset=None,truncated=False,unresolvedOnly=True)

    def activity(self,*,offset,limit):
        assert offset==0 and limit==100
        return dict(items=self.claims,total=len(self.claims),offset=0,
                    nextOffset=None,truncated=False)


def run_read(fake):
    buf=StringIO()
    with redirect_stdout(buf):
        exec(compile(read_code(),'<offline-auto-read>','exec'),{'__fake_client__':fake})
    return json.loads(buf.getvalue())


class AutoOwnerSourceTests(unittest.TestCase):
    def test_stock_typed_context_cannot_be_consumed_by_manual_check(self):
        import os
        import subprocess
        from tempfile import TemporaryDirectory
        pwsh=os.getenv('FORTIS_ORDINARY_PREPARATION_PWSH')
        if not pwsh:self.skipTest('explicit isolated PowerShell fixture required')
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'maintenance-fixture.json').write_text('{}')
            script=r'''
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($env:FORTIS_TEST_STOCK,[ref]$null,[ref]$null)
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Prepare-SuccessorMaintenanceContext'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$ReleaseBase=$env:FORTIS_TEST_ROOT
$Source=@{runtime=@{runId='fixture'}}
$Digest='a'*64
$script:Stored=[pscustomobject]@{intentDigest=$Digest;handoffIntentDigest=$Digest}
function Read-Private {param($Path) $script:Stored}
function Write-Private {throw 'UNEXPECTED_MUTATION'}
function Read-Host {throw 'UNEXPECTED_PROMPT'}
function State-Helper {throw 'UNEXPECTED_PROJECTION'}
function Read-OrdinarySuccessorSource {throw 'UNEXPECTED_PROVIDER_READ'}
function Assert-Failure([scriptblock]$Call,[string]$Expected) {
    $Caught=$null
    try {$null=& $Call} catch {$Caught=$_.Exception.Message}
    if($Caught -cne $Expected){throw "expected $Expected got $Caught"}
}
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null} 'RELEASE_HANDOFF_ORIGINAL_CONTEXT_REQUIRED'
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null -HandoffResume -HandoffIntentDigest ('b'*64)} 'RELEASE_HANDOFF_INTENT_CHANGED'
$script:Stored.handoffIntentDigest='b'*64
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null} 'RELEASE_HANDOFF_INTENT_CHANGED'
$script:Stored=[pscustomobject]@{intentDigest=$Digest}
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null -HandoffResume -HandoffIntentDigest $Digest} 'RELEASE_HANDOFF_INTENT_CHANGED'
# The legacy untyped manual route still reaches its existing pin checks;
# a matching typed original may likewise proceed to those checks.
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null} 'RELEASE_SUCCESSOR_ORDINARY_CONTEXT_CHANGED'
$script:Stored=[pscustomobject]@{intentDigest=$Digest;handoffIntentDigest=$Digest}
Assert-Failure {Prepare-SuccessorMaintenanceContext $Source $null -HandoffResume -HandoffIntentDigest $Digest} 'RELEASE_SUCCESSOR_ORDINARY_CONTEXT_CHANGED'
Write-Output 'TYPED_CONTEXT_MANUAL_RETRY_DENIED_BEFORE_EFFECT'
'''
            env={**os.environ,'FORTIS_TEST_ROOT':str(root),
                 'FORTIS_TEST_STOCK':str(ROOT/'fortis_approvals/deploy/Manage-Integrations.ps1')}
            r=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-Command',script],
                env=env,capture_output=True,text=True,timeout=30)
            self.assertEqual(0,r.returncode,r.stdout+r.stderr)
            self.assertIn('TYPED_CONTEXT_MANUAL_RETRY_DENIED_BEFORE_EFFECT',r.stdout)
            self.assertEqual('{}',(root/'maintenance-fixture.json').read_text())

    def test_ordinary_preparation_controller_adapter(self):
        import os
        import subprocess
        pwsh=os.getenv('FORTIS_ORDINARY_PREPARATION_PWSH')
        if not pwsh:self.skipTest('explicit isolated PowerShell fixture required')
        result=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-File',
            str(ROOT/'fortis_approvals/tests/ordinary_preparation_fixture.ps1')],
            cwd=ROOT,capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('ORDINARY_PREPARE_DTO_MOUNTS_SEQUENCE_PASS',result.stdout)
        self.assertIn('ORDINARY_PREPARE_ROOT_ALIAS_PREWRITE_PASS',result.stdout)
        self.assertIn('ORDINARY_PREPARING_ORIGINAL_RESUME_PASS',result.stdout)
        self.assertIn('TYPED_PHASE_DECLINE_AND_DRIFT_PASS',result.stdout)
        self.assertIn('STOCK_DURABLE_PHASE_GATE_PASS',result.stdout)
        self.assertIn('STOCK_PHASE_AUTHORIZATION_BEFORE_ORIGINAL_RECORD_PASS',result.stdout)
        self.assertIn('STOCK_OFFLINE_MATERIAL_SETTLEMENT_PASS',result.stdout)
        self.assertIn('ORDINARY_PREPARATION_AUTHORITY_EFFECT_ORDER_PASS',result.stdout)
        self.assertIn('FORTIS_SUCCESSOR_ORDINARY_RETURN_SELFTEST_PASS',result.stdout)
        self.assertIn('ORDINARY_PREPARATION_LIVE_PEER_SCOPE_PASS',result.stdout)
        self.assertIn('STOCK_RESOURCE_ORIGINAL_READBACK_PASS',result.stdout)
        material=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-File',
            str(ROOT/'fortis_approvals/tests/machine_material_adoption_fixture.ps1')],
            cwd=ROOT,capture_output=True,text=True,timeout=30)
        self.assertEqual(material.returncode,0,material.stdout+material.stderr)
        self.assertIn('BINDING_INHERITANCE_AND_ROLLBACK_PASS',material.stdout)
        self.assertIn('FROZEN_CHECK_APPLY_BINDING_PASS',material.stdout)
        self.assertIn('EXACT_ADOPTION_LINEAGE_AND_PAIR_NEGATIVES_PASS',material.stdout)
        shell=subprocess.run([pwsh,'-NoProfile','-NonInteractive','-File',
            str(ROOT/'fortis_approvals/tests/ordinary_shell_admission_fixture.ps1')],
            cwd=ROOT,capture_output=True,text=True,timeout=30)
        self.assertEqual(shell.returncode,0,shell.stdout+shell.stderr)
        self.assertIn('PROTECTED_PROFILE_CAPABILITY_PASS',shell.stdout)
        self.assertIn('SHARED_SHELL_PHASE_RESTART_RETURN_INHERITANCE_PASS',shell.stdout)


        # Compare the actual controller argv against the real loader defaults,
        # not a second literal of the controller's mount destinations.
        from fortis_approvals import powershell_owner_mount as machine
        from fortis_approvals.integrations.github import publisher_owner_mount as publisher
        from fortis_approvals import r7_registry_reader_mount as reader
        from fortis_approvals.integrations.registry_contracts import merge_evidence
        from fortis_approvals.extensions import maintenance_interlock_reader as maintenance
        from inspect import signature
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from fortis_approvals.tests.test_powershell_owner_mount import PROFILE, FakeTransport
        machine_path=str(signature(machine.load_machine_shell_mount).parameters['root'].default)
        publisher_path=str(signature(publisher.load_owner_publisher_mount).parameters['root'].default)
        self.assertEqual(machine_path,str(machine.MOUNT))
        self.assertEqual(publisher_path,str(publisher.MOUNT))
        rows=[json.loads(line.split(' ',1)[1]) for line in result.stdout.splitlines()
              if line.startswith('ADMISSION_MOUNT_ARGUMENTS ')]
        self.assertEqual(len(rows),4)
        self.assertEqual({(r['publisher'],r['machine']) for r in rows},
                         {(False,False),(False,True),(True,False),(True,True)})
        for row in rows:
            with self.subTest(publisher=row['publisher'],machine=row['machine']):
                expected={'/incumbent':'incumbent-state',str(reader.MOUNT):'incumbent-reader',
                          '/run/fortis-secrets':'fixture-vault',
                          str(merge_evidence.MOUNT):'fortis-registry-source-evidence-87654321123442348234123456789abc',
                          str(maintenance.MOUNT):'fortis-r7-maintenance-interlock-v3',
                          str(maintenance.LATEST_MOUNT):'fortis-r7-maintenance-anchor-v3'}
                if row['publisher']:expected[publisher_path]='fortis-r7-publisher-activation'
                if row['machine']:expected[machine_path]='fortis-r7-machine-powershell'
                args=row['arguments']
                self.assertEqual(args[:args.index('--mount')],
                    ['run','--rm','-i','--pull=never','--network','none','--read-only','--user','10001:10001',
                     '--cap-drop','ALL','--security-opt','no-new-privileges:true','--pids-limit','32','--memory','768m',
                     '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=256m,uid=10001,gid=10001,mode=0700'])
                mounted=[args[i+1] for i,a in enumerate(args) if a=='--mount']
                self.assertCountEqual(mounted,
                    [f'type=volume,source={v},target={k},readonly,volume-nocopy' for k,v in expected.items()])
                # Project only optional mounted roots from the captured argv
                # into a disposable directory; exercise real loaders with
                # synthetic credentials and an inert machine TLS transport.
                with TemporaryDirectory() as tmp:
                    root=Path(tmp)
                    for spec in mounted:
                        fields=dict(x.split('=',1) for x in spec.split(',') if '=' in x)
                        target=root/fields['target'].lstrip('/')
                        if fields['source']=='fortis-r7-machine-powershell':
                            target.mkdir(parents=True,mode=0o700)
                            files={n:(json.dumps(PROFILE) if n=='profile.json' else 'synthetic-stand-in')
                                   for n in machine.FILES}
                        elif fields['source']=='fortis-r7-publisher-activation':
                            target.mkdir(parents=True,mode=0o700)
                            files={'profile.json':json.dumps(dict(schemaVersion=1,enabled=True,
                                actor=publisher.ACTOR,repository=publisher.REPOSITORY,revision='a'*64,
                                validatorRevision='b'*40,registryDelegation=True)), 'grant':'a'*64}
                        else:continue
                        for name,content in files.items():
                            f=target/name;f.write_text(content);f.chmod(0o600)
                    with patch.object(machine,'MachineShellTransport',return_value=FakeTransport()):
                        adapter=machine.load_machine_shell_mount(expected_actor=PROFILE['actor'],
                            root=root/machine_path.lstrip('/'))
                    profile,grant=publisher.load_owner_publisher_mount(root=root/publisher_path.lstrip('/'))
                    self.assertEqual(adapter is not None,row['machine'])
                    self.assertEqual(profile is not None,row['publisher'])
                    self.assertEqual(grant is not None,row['publisher'])
                    if adapter is not None:self.assertIsNone(adapter.core)

    def test_expanding_retains_incumbent_optional_owner_mounts(self):
        admission=SOURCE.split('function Read-EnrollmentAdmission {',1)[1].split('\nfunction ',1)[0]
        preview=SOURCE.split('function Read-ExpandingPremergeInput {',1)[1].split('\nfunction ',1)[0]
        from fortis_approvals.powershell_owner_mount import MOUNT as machine_mount
        from fortis_approvals.integrations.github.publisher_owner_mount import MOUNT as publisher_mount
        self.assertIn("if($PublisherVolume){$Mounts['"+str(publisher_mount)+"']=$PublisherVolume}",admission)
        self.assertIn("if($MachineVolume){$Mounts['"+str(machine_mount)+"']=$MachineVolume}",admission)
        self.assertIn("(publisher_profile is not None)==p['publisherMounted']",admission)
        self.assertIn("(machine_shell is not None)==p['machineMounted']",admission)
        self.assertIn('(Image-PublisherMount-Preflight -ImageId $script:Image) -cne (Read-PublisherActivationDigest $Source.runtime)',preview)
        self.assertIn('(Image-MachinePowerShell-Preflight -ImageId $script:Image -Name (Read-MachinePowerShellVolume $Source.runtime)) -cne (Read-MachinePowerShellDigest $Source.runtime)',preview)
        self.assertIn('$EnablePublisherMount -or $script:PublisherActivationVolume -cne (Read-PublisherActivationVolume $SourceForOwnerShell.runtime)',SOURCE)
        self.assertIn('$RegistryCrashRecovery -or $PreserveApprovedRequest -or $EnablePublisherMount -or',SOURCE)
        self.assertNotIn('RELEASE_EXPANDING_PUBLISHER_ACTIVE',SOURCE)

    def test_successful_expanding_delivery_uses_paired_post_lifecycle(self):
        primary=(ROOT/'fortis_approvals/deploy/Primary-Gateway.ps1').read_text()
        post=primary.split('function Read-BootstrapPostContext {',1)[1].split('\nfunction ',1)[0]
        promote=primary.split('function Promote-BootstrapPair {',1)[1].split('\nfunction ',1)[0]
        resume=SOURCE.split('function Resume-Target {',1)[1].split('\nfunction ',1)[0]
        for function in (post,promote):
            self.assertIn("$Intent.ContainsKey('expanding')" if function==post else "$Context.intent.ContainsKey('expanding')",function)
        self.assertIn('$Context.intent.check.binding.primaryPointerHash',promote)
        self.assertIn('Read-BootstrapReceiver $Intent',resume)
        self.assertIn('Assert-PairedFrozenSource $Intent',resume)
        self.assertIn('Invoke-PairedReadOnlyFrozenProbe',resume)
        self.assertIn('STAGED_TARGET_FROZEN',resume)
        self.assertIn('primaryPointerHash=$PrimaryHash',SOURCE)

    def test_auto_check_reuses_protected_config_and_exact_scopes(self):
        for marker in (
            '[switch]$Auto','RELEASE_AUTO_MANUAL_ARGUMENTS_DENIED',
            '$Build=[switch]$true',
            'Get-SourceRecord  # ACL checked, validates prior scopes',
            '$script:AutoConfigText=[string]$Source.runtime.extensionsConfig',
            '$SourceRecord=Read-Private $Source.path',
            '$script:AutoProbeText=$SourceRecord.probes',
            'RELEASE_AUTO_CONFIG_NOT_RETAINED',
            'if($Auto){$ConfigText=$script:AutoConfigText}',
            'if($Auto){$ProbeText=$script:AutoProbeText}',
            '$ConfigHash=Sha256-Utf8 $script:AutoConfigText',
            '$script:PreserveUncertainExact=($script:PreserveUncertainRequests -ne \'\')',
            '$script:PreserveClaimedExact=($script:PreserveClaimedJobs -ne \'\')',
            'Save-Checked-Image $Source $Report $CheckReceipt',
        ):
            with self.subTest(marker=marker):self.assertIn(marker,SOURCE)

    def test_auto_check_apply_enable_same_sealed_growth_helper_by_default(self):
        auto=SOURCE.split('if($Auto){',1)[1].split('if($Pull -and -not $Build)',1)[0]
        self.assertIn('$AllowUncertainGrowth=[switch]$true',auto)
        self.assertIn("if($Action -cin @('Check','Apply'))",auto)
        self.assertIn('RELEASE_AUTO_CHECK_GROWTH_WITNESS_REQUIRED',auto)
        self.assertIn('$SavedCheck.binding.allowUncertainGrowth',auto)
        self.assertIn('$null -eq $SavedCheck.growthWitness',auto)
        self.assertIn('$OriginalIds=@(Parse-PreservedUncertainRequests',auto)
        self.assertIn('$SavedCheck.binding.preserveUncertainRequests',auto)
        self.assertIn('$ObservedIds=@($Snapshot.uncertain)',auto)
        self.assertIn('RELEASE_AUTO_UNCERTAIN_SCOPE_REDUCED',auto)
        self.assertIn('$script:PreserveUncertainRequests=$OriginalIds -join',auto)
        self.assertIn('Snapshot-Uncertain-Growth $Source.runtime.stateVolume',SOURCE)
        self.assertIn('original=$Checked.sourceReceipt;witness=$Checked.growthWitness',SOURCE)
        self.assertIn('preserveUncertainIds=@(Effective-Uncertain-Ids)',SOURCE)
        # Explicit manual flags are STILL denied in -Auto. Only internal
        # owner-confirmed -Auto Check/Apply enables the shared witness.
        self.assertIn('$PreserveApprovedRequest -or $AllowUncertainGrowth -or',auto)
        self.assertIn("if($EnablePublisherMount -and ($Auto",SOURCE)
        self.assertIn('RELEASE_AUTO_OWNER_REVIEW_REQUIRED',SOURCE)
        self.assertIn('RELEASE_AUTO_QUIESCENCE_NOT_ATTESTED',SOURCE)
        self.assertIn('RELEASE_AUTO_OWNER_GO_REQUIRED',SOURCE)

    def test_successor_checked_profile_is_bound_and_verified_before_source_stop(self):
        store=SOURCE.split('function Save-Checked-Image',1)[1].split(
            'function Assert-Checked-Image-Binding',1)[0]
        verify=SOURCE.split('function Verify-Checked-Image',1)[1].split(
            'function Assert-CheckedImagePreflightSelfTest',1)[0]
        self.assertIn("binding=(Checked-Image-Binding $Source $Report $Maintenance)",store)
        self.assertIn("$Record['maintenanceSeal']=$Seal",store)
        self.assertLess(verify.index('Read-SuccessorMaintenanceContext $Source'),
                        verify.index('Assert-Checked-Image-Binding $Record.binding $Expected'))
        self.assertLess(verify.index('Same-Json $Record.maintenanceSeal $Maintenance.checkSeal'),
                        verify.index('Read-SuccessorFreezeSeal $Maintenance'))
        prepare=SOURCE.index('Verify-Checked-Image $SourceForOwnerShell $Report -PrepareSuccessorStop')
        save=SOURCE.index('Save-SuccessorApplyStopIntent $StopIntent',prepare)
        stop=SOURCE.index("throw 'RELEASE_SUCCESSOR_STAGED_HANDOVER_UNAVAILABLE'",save)
        self.assertLess(prepare,save)
        self.assertLess(save,stop)
        self.assertLess(stop,SOURCE.index("Step 'STOP_SOURCE';Assert-Release-Production"))

    def test_ordinary_entrypoint_uses_protected_check_and_exact_stopped_source(self):
        dispatch=SOURCE[ SOURCE.index("if($Report.status -cne 'READY')"): ]
        self.assertLess(dispatch.index('Assert-PairedReleaseProbes $SourceForOwnerShell'),
                        dispatch.index('Invoke-OrdinaryCheck $SourceForOwnerShell $OrdinaryCandidate $Report'))
        ordinary=SOURCE.split('function Invoke-OrdinaryCheck {',1)[1].split('function Complete-OrdinarySuccessorCheck {',1)[0]
        self.assertLess(ordinary.index('Assert-Previous-Image-Retained $Source'),
                        ordinary.index('Prepare-SuccessorMaintenanceContext $Source $Candidate -Report $Report'))
        self.assertIn('RELEASE_PRIOR_ATTEMPT_REQUIRES_RESUME_OR_RETURN',ordinary)
        self.assertIn("if(-not $OrdinaryPairRequested){",dispatch)
        self.assertIn("if($Bootstrap289 -and $Action -ceq 'Apply')",dispatch)
        preflight=dispatch.split("Step 'REPO_CLIENT_PREFLIGHT'",1)[1].split("Step 'PREVIOUS_IMAGE_RETENTION_PREFLIGHT'",1)[0]
        self.assertIn('binding.ordinaryNativeRead',preflight)
        self.assertIn("if($Rows.gateway.State.Status -ceq 'running'){Assert-NativeRepoRead}",preflight)
        self.assertIn("Read-OrdinarySuccessorSource $Source -PublicationRecovery",preflight)
        self.assertNotIn("Docker-Text @('start'",preflight)
        self.assertLess(dispatch.index('Save-OrdinaryPreparedAttempt $Source $Report $StopIntent'),
                        dispatch.index('Invoke-BootstrapPreparedTransition'))
        resume=SOURCE.split('\nfunction Resume-Target {',1)[1].split('\nfunction ',1)[0]
        self.assertIn('Assert-NativeRepoRead',resume)
        self.assertIn('Invoke-PairedReadOnlyFrozenProbe $C $P $ProbeInput',resume)
        helper=SOURCE.split('\nfunction Invoke-PairedReadOnlyFrozenProbe {',1)[1].split('\nfunction ',1)[0]
        self.assertIn('from fortis_approvals.extensions.cli import frozen_probe',helper)
        self.assertIn('readonly,volume-nocopy',helper)
        self.assertIn("'container:'+$C.Id",helper)
        self.assertLess(resume.index('Invoke-PairedReadOnlyFrozenProbe'),resume.index("Step 'ACTIVATE'"))

    def test_paired_upstream_probe_precedes_nonce_record_and_stop(self):
        dispatch=SOURCE[ SOURCE.index("Step 'SOURCE_STATE_PREFLIGHT_COMPLETE'"): ]
        self.assertLess(dispatch.index('Assert-OrdinaryUpstreamBeforeStop $Source'),
                        dispatch.index('Protect-Directory $Directory'))
        self.assertLess(dispatch.index('Protect-Directory $Directory'),
                        dispatch.index('Save-OrdinaryPreparedAttempt $Source'))
        self.assertLess(dispatch.index('Save-OrdinaryPreparedAttempt $Source'),
                        dispatch.index('Invoke-BootstrapPreparedTransition'))
        helper=SOURCE.split('\nfunction Assert-OrdinaryUpstreamBeforeStop {',1)[1].split('\nfunction ',1)[0]
        self.assertIn('PRESTOP_READ_PROBES_PASS',helper)
        self.assertIn('PRESTOP_ALREADY_STOPPED_NO_PROBE',helper)
        self.assertIn('Same-Json (Read-SuccessorPublication $Source).anchor $Publication',helper)
        self.assertNotIn('Save-',helper)

    def test_successor_publication_keeps_pending_intent_until_exact_readback(self):
        publish=SOURCE.split('\nfunction Publish-SuccessorInterlock {',1)[1].split(
            '\nfunction Read-SuccessorMaintenanceContext {',1)[0]
        check=SOURCE.split('function Read-SuccessorMaintenanceContext',1)[1].split('function Ensure-Vault',1)[0]
        self.assertIn("if(-not (Same-Json $Anchor.next $Next))",publish)
        self.assertLess(publish.index("state='Pending'"),publish.index("mode='readback'"))
        self.assertLess(publish.index("mode='readback'"),publish.index("$Payload.mode='publish'"))
        self.assertLess(publish.index("$Actual.position -cne 'NEXT'"),publish.index("state='Committed'"))
        self.assertEqual(publish.count('-FlushToDisk'),2)
        self.assertIn("$Publication.state -cne 'Committed'",check)
        self.assertIn("Same-Json $Publication.record $Transitions.checked",check)

    def test_successor_check_starts_pause_before_snapshot_and_never_reports_ready_at_draining(self):
        flow=SOURCE.split("if($Action -eq 'Check'){\n    $CheckReceipt",1)[1].split(
            'if(Test-Path -LiteralPath $AttemptPointer)',1)[0]
        assert_start=flow.index('Start-SuccessorMaintenanceCheck $Source $CurrentMaintenance')
        waiting=flow.index("status='MAINTENANCE_DRAINING'",assert_start)
        capture=flow.index('Read-SuccessorFreezeSeal $SuccessorMaintenance',waiting)
        save=flow.index('Save-Checked-Image $Source $Report $CheckReceipt',capture)
        self.assertLess(flow.index('return',waiting),capture)
        finish=flow.index('Complete-SuccessorMaintenanceCheck $Source $CurrentMaintenance $Stored',save)
        self.assertLess(finish,flow.index("-NotePropertyName checkedImageRecord",finish))
        self.assertIn("$Record['maintenanceTransitions']=$Transitions",SOURCE)
        complete=SOURCE.split('function Complete-SuccessorMaintenanceCheck',1)[1].split(
            'function Assert-SuccessorCheckSealSelfTest',1)[0]
        freeze=complete.index('Publish-SuccessorInterlock $Source $Transitions.frozen')
        checked=complete.index('Publish-SuccessorInterlock $Source $Transitions.checked')
        readback=complete.index('Read-SuccessorFreezeSeal $Verify')
        self.assertLess(freeze,checked)
        self.assertLess(checked,readback)
        self.assertIn('Same-Json $Final.sourceReceipt $Stored.sourceReceipt',complete)
        self.assertIn('Successor-CheckRecordPath $Maintenance.attemptId',SOURCE)
        self.assertIn("if(-not (Same-Json (Read-Private $Path) $Record))",SOURCE)
        self.assertIn('Assert-SuccessorCheckStartSelfTest',SOURCE)

    def test_successor_apply_reuses_check_context_and_persists_exact_stop_intent(self):
        context=SOURCE.split('function Read-SuccessorMaintenanceContext',1)[1].split(
            'function New-SuccessorApplyVerifyPayload',1)[0]
        self.assertIn("Payload.action -cne 'successor_freeze_inspect'",context)
        self.assertIn('$Stored=Read-Private $ExpectedPath',context)
        self.assertIn('Same-Json $Publication.record $Transitions.checked',context)
        self.assertIn('New-SuccessorApplyVerifyPayload $Payload $Stored.maintenanceSeal',context)
        store=SOURCE.split('function Save-SuccessorApplyStopIntent',1)[1].split(
            '# Offline fixture',1)[0]
        self.assertIn("Join-Path $Directory 'apply-stop.json'",store)
        self.assertIn('Write-Private $Path $Intent -FlushToDisk',store)
        self.assertIn('Same-Json (Read-Private $Path) $Intent',store)

    def test_auto_check_refuses_old_unwitnessed_pointer(self):
        auto=SOURCE.split('if($Auto){',1)[1].split('if($Pull -and -not $Build)',1)[0]
        check=auto.index('$SavedCheck=Read-Private $CheckedImageRecord')
        refusal=auto.index('RELEASE_AUTO_CHECK_GROWTH_WITNESS_REQUIRED',check)
        read=auto.index('$Snapshot=Repo-JSON $ReadCode',refusal)
        self.assertLess(check,refusal)
        self.assertLess(refusal,read)
        self.assertIn("-not $SavedCheck.binding.allowUncertainGrowth",auto)
        self.assertIn('$SavedCheck.binding.allowUncertainGrowth -isnot [bool]',auto)
        self.assertIn('$null -eq $SavedCheck.sourceReceipt',auto)

    def test_auto_apply_original_scope_not_replaced_by_recent_repo_read(self):
        auto=SOURCE.split('if($Auto){',1)[1].split('if($Pull -and -not $Build)',1)[0]
        idx=auto.index("if($Action -eq 'Apply'){",auto.index('$Snapshot=Repo-JSON $ReadCode'))
        compare=auto.index("if($Missing.Count -or $ObservedIds.Count -lt $OriginalIds.Count)",idx)
        sealed=auto.index("$script:PreserveUncertainRequests=$OriginalIds -join ','",compare)
        check_path=auto.index("} else {" + chr(10) + "            # Check is bound to its final offline snapshot",sealed)
        self.assertLess(compare,sealed)
        self.assertLess(sealed,check_path)
        self.assertNotIn('$script:PreserveUncertainRequests=$ObservedIds',auto)
        self.assertIn("RELEASE_AUTO_OWNER_REVIEW_REQUIRED",auto)
        self.assertIn('$script:PreserveClaimedJobs=@($Snapshot.claimed)',auto)

    def test_owner_go_required_and_existing_guards_not_bypassed(self):
        for marker in (
            'Type QUIESCENT','RELEASE_AUTO_QUIESCENCE_NOT_ATTESTED',
            'Type APPLY','RELEASE_AUTO_OWNER_GO_REQUIRED',
            'RELEASE_AUTO_OWNER_REVIEW_REQUIRED',
            'RELEASE_AUTO_CHECK_BINDING_INVALID','Read-Private $script:AutoCheckPointer',
            'Write-Private $script:AutoCheckPointer',
            'Verify-Checked-Image $SourceForOwnerShell $Report',
            'Assert-Checked-Source-Receipt $script:R.sourceReceipt',
            'RELEASE_PREVIOUS_IMAGE_MISSING',
            'Assert-Previous-Image-Retained $Source',
            'RELEASE_PRIOR_ATTEMPT_REQUIRES_RESUME_OR_RETURN',
            "if($Action -eq 'Backup'){\n"
            "    Backup-Primary\n"
            "    if($script:TypedHandoff){Write-TypedHandoffResult (Read-TypedDelivery $script:TypedHandoff)}\n"
            "    return\n}",
            "if($Action -eq 'Promote'){\n"
            "    Promote-Primary\n"
            "    if($script:TypedHandoff){Write-TypedHandoffResult (Read-TypedDelivery $script:TypedHandoff)}\n"
            "    return\n}",
        ):
            with self.subTest(marker=marker):
                self.assertTrue(marker in SOURCE, "Missing controller guard: " + marker)
        phase=SOURCE.index("$Declined=Confirm-TypedDeliveryPhase $script:TypedHandoff $HandoffMode")
        approved=SOURCE.index("RELEASE_APPROVED_BACKUP_PROMOTE_REQUIRES_QUIESCENCE")
        claimed=SOURCE.index("RELEASE_CLAIMED_BACKUP_PROMOTE_REQUIRES_QUIESCENCE")
        decline=SOURCE.index("if($Declined){Write-TypedHandoffResult $Declined;return}",phase)
        for action in ('Backup','Promote'):
            dispatch=SOURCE.index("if($Action -eq '"+action+"'){\n")
            self.assertLess(phase,decline)
            self.assertLess(decline,dispatch)
            self.assertLess(approved,dispatch)
            self.assertLess(claimed,dispatch)
        for disallowed in ('reconcile(','.publish(','.submit(','.execute('):
            self.assertNotIn(disallowed,read_code())

    def test_branch_inventory_paginates_beyond_100(self):
        fake=FakeClient()
        fake.branch_pages={
            1:([{'name':f'branch-{i:03d}','sha':'a'*40} for i in range(99)] +
               [{'name':'main','sha':SHA}]),
            2:[{'name':f'task-branch-{i:03d}','sha':'b'*40} for i in range(31)],
        }
        data=run_read(fake)
        self.assertEqual(fake.branch_calls,[1,2])
        self.assertEqual(data['sourceSha'],SHA)

    def test_branch_inventory_page_limit_fails_closed(self):
        fake=FakeClient()
        fake.branch_pages={
            page:[{'name':f'branch-{page}-{i}','sha':'a'*40} for i in range(100)]
            for page in range(1,21)
        }
        with self.assertRaisesRegex(RuntimeError,'RELEASE_BRANCH_PAGE_LIMIT'):
            run_read(fake)

    def test_branch_inventory_rejects_duplicate_names(self):
        fake=FakeClient()
        fake.branch_pages={
            1:([{'name':f'branch-{i:03d}','sha':'a'*40} for i in range(99)] +
               [{'name':'main','sha':SHA}]),
            2:[{'name':'main','sha':SHA}],
        }
        with self.assertRaisesRegex(RuntimeError,'RELEASE_BRANCH_DUPLICATE'):
            run_read(fake)

    def test_inventory_growth_detected_without_manual_uuid(self):
        fake=FakeClient()
        self.assertEqual(len(run_read(fake)['uncertain']),2)
        self.assertEqual(len(run_read(fake)['claimed']),1)
        fake.rows.append({'requestId':'44444444-4444-4444-8444-444444444444',
                          'state':'UNCERTAIN'})
        self.assertEqual(len(run_read(fake)['uncertain']),3)

    def test_incomplete_read_unexpected_job_and_remote_mismatch_stop(self):
        fake=FakeClient();fake.incomplete=True
        with self.assertRaisesRegex(AssertionError,'RELEASE_INVENTORY_INCOMPLETE'):
            run_read(fake)
        fake=FakeClient()
        fake.branch_pages={1:[{'name':'main','sha':'a'*40}]}
        with self.assertRaisesRegex(RuntimeError,'RELEASE_REMOTE_MAIN_MISMATCH'):
            run_read(fake)
        fake=FakeClient();fake.claims=[{'requestId':'x','jobState':'QUEUED'}]
        with self.assertRaisesRegex(AssertionError,'RELEASE_ACTIVITY_UNEXPECTED_JOB'):
            run_read(fake)

    def test_approved_pending_and_dispatched_are_exposed_not_hidden(self):
        fake=FakeClient()
        for state in ('APPROVED','PENDING','DISPATCHED'):
            fake.rows.append({'requestId':state,'state':state})
        data=run_read(fake)
        self.assertEqual(data['approved'],['APPROVED'])
        self.assertEqual(data['pending'],['PENDING'])
        self.assertEqual(data['dispatched'],['DISPATCHED'])
        for token in ('@($Snapshot.pending).Count','@($Snapshot.dispatched).Count',
                      '@($Snapshot.approved).Count'):
            self.assertIn(token,SOURCE)


class AdmissionReplayMountTests(unittest.TestCase):
    def setUp(self):
        code=SOURCE.split('function Read-EnrollmentAdmission {',1)[1].split("$Code=@'\n",1)[1].split("\n'@",1)[0]
        self.scope={'__name__':'fixture_admission'}
        exec(compile(code,'<stock-admission-mount>','exec'),self.scope)
        self.original=module.SuccessorSourceDelivery
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)/'evidence';self.root.mkdir(mode=0o750);self.root.chmod(0o2750)
        self.uid,self.gid=os.getuid(),os.getgid()
        self.reader=types.SimpleNamespace(_reader=(self.uid,99999),_registry=(0,99998,self.gid))
        self.enterContext(patch.object(me,'MOUNT',self.root))
        self.mount_mode=b'ro';self.fs_flags=os.ST_RDONLY
        real_read=pathlib.Path.read_bytes;real_statvfs=os.statvfs
        def read(path):
            if path==pathlib.Path('/proc/self/mountinfo'):
                return b'1 2 0:42 / '+os.fsencode(self.root)+b' '+self.mount_mode+b' - ext4 /dev/fixture rw\n'
            return real_read(path)
        def flags(path):
            if pathlib.Path(path)==self.root:return types.SimpleNamespace(f_flag=self.fs_flags)
            return real_statvfs(path)
        self.enterContext(patch.object(pathlib.Path,'read_bytes',read))
        self.enterContext(patch.object(os,'statvfs',flags))
        s=self.root.stat();self.pin={'device':s.st_dev,'inode':s.st_ino}
    def construct(self,cls,**kwargs):
        return cls(backend=None,repository='AlexPastukhh/fortis-approvals',state_root=self.root.parent,producer_uid=kwargs.get('uid',self.uid),registry_gid=kwargs.get('gid',self.gid))
    def readonly(self,**changes):
        return self.construct(self.scope['replay_delivery_type'](self.reader,{**self.pin,**changes}))
    def test_actual_constructor_missing_mount_and_rw_mode(self):
        self.root.rmdir()
        with self.assertRaises(FileNotFoundError):self.construct(self.original)
        self.root.mkdir();self.root.chmod(0o2750)
        with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_MOUNT_DENIED'):self.construct(self.original)
        self.mount_mode=b'rw';self.fs_flags=0
        self.assertIs(type(self.construct(self.original)),self.original)
    def test_exact_ro_and_no_effects(self):
        replay=self.readonly();replay.check_mount()
        for method in ('review','merged','_fetch'):
            with self.assertRaisesRegex(RuntimeError,'ADMISSION_REPLAY_DELIVERY_EFFECT_DENIED'):getattr(replay,method)()
        self.assertIs(module.SuccessorSourceDelivery,self.original)
    def test_bad_inode_or_device(self):
        for key in ('inode','device'):
            with self.assertRaisesRegex(Denied,'ADMISSION_REPLAY_EVIDENCE_BINDING_CHANGED'):self.readonly(**{key:self.pin[key]+1})
    def test_writable_or_inconsistent_mount(self):
        for mode,flags in ((b'rw',0),(b'ro',0),(b'rw',os.ST_RDONLY)):
            self.mount_mode,self.fs_flags=mode,flags
            with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_MOUNT_DENIED'):self.readonly()
    def test_bad_owner_mode_or_missing(self):
        replay_type=self.scope['replay_delivery_type'](self.reader,self.pin)
        with self.assertRaisesRegex(Denied,'ADMISSION_REPLAY_EVIDENCE_BINDING_CHANGED'):self.construct(replay_type,uid=self.uid+1)
        self.root.chmod(0o750)
        with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_MOUNT_DENIED'):self.readonly()
        self.root.rmdir()
        with self.assertRaises(FileNotFoundError):self.readonly()
    def test_symlink(self):
        moved=self.root.with_name('moved');self.root.rename(moved);self.root.symlink_to(moved)
        with self.assertRaisesRegex(Denied,'SOURCE_EVIDENCE_MOUNT_DENIED'):self.readonly()


if __name__=='__main__':
    unittest.main()
