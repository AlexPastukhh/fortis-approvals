# Local-only controlled host boundary. Loads owning functions by AST; never
# runs the top-level Windows dispatcher, Docker, real prompts or vault.
param([Parameter(Mandatory=$true)][string]$InputFile,[switch]$ResumeOriginal,[switch]$RecoverUnused,[switch]$ValidateReplacement,[switch]$SettlePending)
$ErrorActionPreference='Stop'
$Data=Get-Content -LiteralPath $InputFile -Raw | ConvertFrom-Json
$ast=[Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($Name in @('Open-ReleaseControllerLock','Invoke-OrdinaryCheck','Read-OrdinaryUnusedHandoff','Assert-OrdinaryHandoffReplacement','Prepare-SuccessorMaintenanceContext',
    'Read-OrdinaryNativePreflight','Start-SuccessorMaintenanceCheck','Read-OrdinarySuccessorFreeze',
    'Complete-OrdinarySuccessorCheck','Complete-SuccessorMaintenanceCheck','Settle-TypedContext','Read-TypedContextAnchor',
    'Read-ReleaseHandoffFlag')){
    # Do not select nested self-test stubs which precede the production
    # definition (notably Read-OrdinaryNativePreflight).
    $Nodes=@($ast.EndBlock.Statements|Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $Name})
    if($Nodes.Count -ne 1){throw "FIXTURE_FUNCTION_MISSING_OR_AMBIGUOUS $Name"}
    . ([scriptblock]::Create($Nodes[0].Extent.Text))
}
function Rpc {
    param([string]$Op,$Value=$null)
    [Console]::Out.WriteLine((ConvertTo-Json @{op=$Op;value=$Value} -Compress -Depth 60))
    $Raw=[Console]::ReadLine()
    if($null -eq $Raw){throw 'FIXTURE_WORKER_LOST'}
    $R=ConvertFrom-Json $Raw
    if(-not $R.ok){throw ('FIXTURE_RPC_FAILED '+$R.error)}
    return $R.value
}
$ReleaseBase=$Data.releaseBase
$Source=$Data.source
$script:FixtureCandidate=$Data.candidate
$Report=$Data.report
$AttemptPointer=Join-Path $ReleaseBase 'attempt-pointer.json'
$script:Image=$Data.image
$script:RegistryBoundReleaseNonce=$Data.candidate.intent.authorization.targetNonce
$SuccessorRegistryImage=$Data.registryImage
$SuccessorRegistryProfileSha256=$script:FixtureCandidate.intent.compatibility.registry.profileDigest
$SourceSha=$Data.sourceSha
$ConfirmWorkerQuiescent=$true
$script:PreserveUncertainRequests='';$script:PreserveClaimedJobs=''
function Assert-Previous-Image-Retained {param($Source) $null=Rpc 'source-check'}
function Read-OrdinarySuccessorSource {param($Source,[switch]$PublicationRecovery) Rpc 'source-rows'}
function Assert-NativeRepoRead {$null=Rpc 'native-read'}
function Read-SuccessorPublication {param($Source) @{anchor=(Rpc 'publication')}}
function Same-Json {param($A,$B,$Scope='root') Rpc 'equal' @{left=$A;right=$B}}
function Read-Host {param($Prompt) Rpc 'owner-confirm' $Prompt}
function Write-Private {param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk){throw 'FIXTURE_CONTEXT_NOT_DURABLE'}
    $Hold=Rpc 'write-private' @{path=$Path;record=$Value}
    if($Hold -is [string] -and $Hold -ceq 'hold-child'){
        # Controlled fixture: deliberately survive parent loss with both
        # inherited host lease and stock lock, no effect while waiting.
        $Deadline=[DateTime]::UtcNow.AddSeconds(20)
        while(-not (Test-Path -LiteralPath $Data.childRelease) -and [DateTime]::UtcNow -lt $Deadline){Start-Sleep -Milliseconds 50}
        throw 'FIXTURE_CHILD_RELEASED'
    }
}
function Read-Private {param($Path) Rpc 'read-private' $Path}
function State-Helper {param($Payload,$Mounts,[switch]$Root)
    if($SettlePending -and $Payload.action -ceq 'successor_context_readback' -and -not $Root){return (Rpc 'context-readback' $Payload)}
    if($SettlePending -and $Payload.action -ceq 'successor_context_fence' -and $Root){return (Rpc 'context-settle' $Payload)}
    if(-not $Root -or $Payload.action -cne 'successor_begin_intent'){throw 'FIXTURE_UNEXPECTED_HELPER'}
    Rpc 'project' $Payload
}
function Invoke-SuccessorControllerPeer {param($Source,$IntentDigest,[switch]$Readback,[switch]$Drain)
    Rpc 'peer' @{intentDigest=$IntentDigest;readback=[bool]$Readback;drain=[bool]$Drain}
}
function Publish-SuccessorInterlock {param($Source,$Next,$RegistryDigest)
    Rpc 'publish' @{record=$Next;registryDigest=$RegistryDigest}
}
function Parse-PreservedUncertainRequests {param($InputText) if($InputText){throw 'FIXTURE_PRESERVED_IDS'}}
function Checked-Image-Binding {param($Source,$Report,$Maintenance)
    $Out=[ordered]@{sourceHash=$Source.hash;configurationDigest=$Report.configurationDigest}
    if($Maintenance){$Out.ordinaryIntentDigest=$script:FixtureCandidate.intentDigest};return $Out
}
function Successor-CheckRecordPath {param($AttemptId)
    if($AttemptId -cne $script:FixtureCandidate.intent.authorization.attemptId){throw 'FIXTURE_CHECK_ATTEMPT_CHANGED'}
    return (Join-Path $ReleaseBase ('check-'+$AttemptId+'.json'))
}
function Save-Checked-Image {param($Source,$Report,$Receipt,$Maintenance,$Seal,$Stages)
    $P=Successor-CheckRecordPath $Maintenance.attemptId
    Write-Private $P @{schema='fortis-extension-image-check-v1';phase='Ready'
        binding=(Checked-Image-Binding $Source $Report $Maintenance);sourceReceipt=$Receipt
        maintenanceSeal=$Seal;maintenanceTransitions=$Stages} -FlushToDisk
    return $P
}
function Assert-Checked-Image-Binding {param($A,$B)
    if(-not (Same-Json $A $B)){throw 'FIXTURE_CHECK_BINDING_CHANGED'}
}
function Read-SuccessorFreezeSeal {param($Payload,$Volume,$Mount)
    Rpc 'freeze' $Payload
}
function New-SuccessorApplyVerifyPayload {param($Payload,$Seal,$Transitions,$Digest)
    # This is read-only verification of the Check seal, NOT Apply.
    @{action='fixture-check-verify';interlockDigest=$Digest;attemptId=$Payload.attemptId}
}
if($Data.actualFreeze){
    $Nodes=@($ast.EndBlock.Statements|Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'New-SuccessorApplyVerifyPayload'})
    if($Nodes.Count -ne 1){throw 'FIXTURE_FUNCTION_MISSING_OR_AMBIGUOUS New-SuccessorApplyVerifyPayload'}
    . ([scriptblock]::Create($Nodes[0].Extent.Text))
}
$ControllerLock=Open-ReleaseControllerLock
try {
    $Admission={
        param($C,$Stage,$Context,$Fence)
        if($C.intentDigest -cne $script:FixtureCandidate.intentDigest){throw 'FIXTURE_INTENT_CHANGED'}
        # Verify the same stock lock really excludes a second opener.
        $Second=$null
        try{$Second=Open-ReleaseControllerLock}catch{}
        if($Second){$Second.Dispose();throw 'FIXTURE_STOCK_LOCK_NOT_EXCLUSIVE'}
        if($Stage -cin @('context-open','context-seal')){
            return (Rpc 'context-fence' @{stage=$Stage;candidate=$C;context=$Context;fence=$Fence;stockLockHeld=$true})
        }
        Rpc 'permit' @{stage=$Stage;candidate=$C;stockLockHeld=$true}
    }
    if($SettlePending){
        $Result=Settle-TypedContext $Source $Data.handoff
        $null=Rpc 'settled' $Result
        return
    }elseif($ValidateReplacement){
        $Path=Join-Path $ReleaseBase ('maintenance-'+$Source.runtime.runId+'.json')
        $PriorContext=if(Test-Path -LiteralPath $Path){Read-Private $Path}else{$null}
        Assert-OrdinaryHandoffReplacement $Source $script:FixtureCandidate $PriorContext
        $null=Rpc 'replacement-complete' @{attemptId=$script:FixtureCandidate.intent.authorization.attemptId
            intentDigest=$script:FixtureCandidate.intentDigest}
        return
    }elseif($RecoverUnused){
        $Result=Read-OrdinaryUnusedHandoff $Source $script:FixtureCandidate $Report -RecoveryAdmission {param($C) Rpc 'recover-permit' $C}
        $null=Rpc 'recovery-complete' $Result
        return
    }elseif($ResumeOriginal){
        $Result=Invoke-OrdinaryCheck $Source $null $Report -HandoffIntentDigest $script:FixtureCandidate.intentDigest -HandoffResume
    }else{
        $Result=Invoke-OrdinaryCheck $Source $script:FixtureCandidate $Report -HandoffIntentDigest $script:FixtureCandidate.intentDigest -HandoffAdmission $Admission
    }
    $null=Rpc 'complete' $Result
} finally {$ControllerLock.Dispose()}
