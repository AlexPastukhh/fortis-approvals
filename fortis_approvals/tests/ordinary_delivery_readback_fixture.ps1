# Passive stock typed delivery readback over disposable fixture records.
# No Windows controller dispatcher, Docker, credentials or external effects.
param([Parameter(Mandatory=$true)][string]$InputFile)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Data=Get-Content -LiteralPath $InputFile -Raw | ConvertFrom-Json
$ast=[Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($Name in @('Read-TypedHandoffSource','Read-TypedHandoffEvidence','Read-TypedDelivery',
                   'Read-ConditionalPhaseApproval','Confirm-TypedDeliveryPhase','Set-TypedDeliveryEffectAdmitted')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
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
$AttemptPointer=Join-Path $ReleaseBase 'attempt-pointer.json'
function Read-Private {param($Path) Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
function Same-Json {param($A,$B,$Scope='root') Rpc 'equal' @{left=$A;right=$B}}
function Successor-CheckRecordPath {param($Id)
    if($Id -cne $Data.handoff.contextBinding.attemptId){throw 'FIXTURE_ATTEMPT_CHANGED'}
    return (Join-Path $ReleaseBase ('check-'+$Id+'.json'))
}
function Get-SourceRecord {Rpc 'current-source'}
function Read-SuccessorPublication {param($Source) @{anchor=(Rpc 'source-publication' $Source)}}
function Read-BootstrapPostContext {param($Current) Rpc 'post-context' $Current}
function Read-SuccessorRuntimePublication {param($Runtime) Rpc 'runtime-publication' $Runtime}
function Container {param($Id) Rpc 'container' $Id}
function Admit {param($Gateway,$Runtime) $null=Rpc 'admit' @{gateway=$Gateway;runtime=$Runtime}}
function Receipt {param($Volume) Rpc 'backup-receipt' $Volume}
function Invoke-SuccessorControllerPeer {throw 'FIXTURE_BEGIN_MUST_BE_RETAINED'}
function Return-BootstrapPreparedPair {throw 'FIXTURE_RETURN_NOT_IN_SCOPE'}
function Get-BoundedReleaseTree {param($Value) $Value}
function Sort-ExpandingTree {param($Value) $Value}
function ConvertTo-BoundedReleaseJson {param($Value) Rpc 'canonical' $Value}
function Sha256-Utf8 {param([string]$Value)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-','').ToLowerInvariant() }
    finally {$sha.Dispose()}
}
function Assert-Volume {param($Volume) if(-not $Volume){throw 'FIXTURE_VOLUME_MISSING'}}
function State-Helper {param($Value,$Mounts) Rpc 'conditional' $Value}
function Write-Private {param($Path,$Value,[switch]$FlushToDisk) $null=Rpc 'gate-write' @{path=$Path;value=$Value}}
# Match the owning typed controller wrapper: the exact immutable inventory
# entry is retained separately from its projected launch fields.
$Handoff=@{entry=$Data.handoff}
foreach($p in $Data.handoff.PSObject.Properties){$Handoff[$p.Name]=$p.Value}
if($Data.PSObject.Properties['action']){
    $env:LOCALAPPDATA=$Data.localAppData
    $HandoffDeliveryId=$Data.gateId
    $script:TypedHandoff=$Handoff
    $script:TypedHandoff.profile=[pscustomobject]@{phaseMode='portal'}
    $script:Image='fixture'
    $script:TypedDeliveryGate=$null
    $script:TypedDeliveryApproval=$null
    Confirm-TypedDeliveryPhase $script:TypedHandoff $Data.action
    Set-TypedDeliveryEffectAdmitted $Data.action
}
$Result=Read-TypedDelivery $Handoff
$null=Rpc 'typed-readback' $Result
