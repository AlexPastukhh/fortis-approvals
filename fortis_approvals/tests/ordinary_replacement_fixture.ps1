# Disposable Linux fixture for the actual stock replacement publisher.
# Native ACL, Docker, source observations and host transport are fixture seams.
param([Parameter(Mandatory=$true)][string]$InputFile,
      [ValidateSet('Prepare','Settle','Resume','Fresh')][string]$Mode='Prepare')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Data=Get-Content -LiteralPath $InputFile -Raw|ConvertFrom-Json
$script:ControllerPath=Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($script:ControllerPath,[ref]$null,[ref]$null)
foreach($Name in @('Invoke-RegisteredOrdinaryPreparation','Invoke-OrdinaryProtectedReplacement',
    'Read-OrdinarySuccessorCompatibility','Publish-OrdinaryPreparedMaterial','Settle-OrdinaryPreparedMaterial',
    'Invoke-ProtectedOrdinaryPreparation','Retire-StaleUnpublishedOrdinaryPreparation',
    'Move-OrdinaryRetirementRecord','Read-OrdinaryRetirementRecord','Complete-OrdinaryPreparationRetirement',
    'Read-OrdinaryContextSettlement','Complete-OrdinaryContextSettlement','State-Helper',
    'Invoke-OrdinaryPreparationRetirement','Get-OrdinaryResourceNames','Invoke-OrdinaryResourceStep')){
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
$ReleaseBase=$Data.releaseBase;$HostRoot=$Data.hostRoot
$Source=$Data.source;$script:Image=$Source.runtime.image
$script:TypedPreparation=$true
$env:LOCALAPPDATA=$Data.localAppData
function Get-FileHash {param([AllowEmptyString()][string]$LiteralPath,[string]$Algorithm)
    if(-not $LiteralPath){$LiteralPath=$script:ControllerPath}
    Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm $Algorithm
}
function Read-Private {param($Path)
    if($Data.PSObject.Properties['failAfterResourceMove'] -and $Data.failAfterResourceMove -and
       (Split-Path $Path -Leaf) -ceq ('ordinary-preparation-'+$Data.releaseId+'.json') -and
       @(Get-ChildItem -LiteralPath $ReleaseBase -Filter 'ordinary-unpublished-resources-*.json').Count){
        throw 'FIXTURE_AFTER_RESOURCE_ARCHIVE'
    }
    Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json
}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk){throw 'FIXTURE_NOT_DURABLE'}
    $null=Rpc 'write' @{path=$Path;record=$Value}
}
function Same-Json {param($A,$B,$Scope='root') Rpc 'equal' @{left=$A;right=$B}}
function Same-ExpandingJson {param($A,$B,$Scope='root') Same-Json $A $B $Scope}
function ConvertTo-BoundedReleaseJson {param($Value) ConvertTo-Json -InputObject $Value -Compress -Depth 60}
function Sort-ExpandingTree {param($Value) $Value}
function Get-BoundedReleaseTree {param($Value) $Value}
function Read-OrdinaryNamedResource {param($Record,$Role,$Name) Rpc 'resource-read' @{role=$Role;name=$Name;nonce=$Record.targetNonce}}
function New-OrdinaryNamedResource {param($Record,$Role,$Name) $null=Rpc 'resource-create' @{role=$Role;name=$Name;nonce=$Record.targetNonce}}
function Invoke-OrdinaryResourceRoots {param($Record,$Names,$Image,[switch]$Initialize)
    Rpc 'roots' @{nonce=$Record.targetNonce;initialize=[bool]$Initialize}
}
function Assert-OrdinaryBuildBinding {param($Candidate,$ControllerSha) if($Candidate.buildBinding.inputs.controllerSha256 -cne $ControllerSha){throw 'FIXTURE_CONTROLLER_CHANGED'}}
function New-OrdinaryBuildContext {param($Record) # Explicit Docker/context fixture seam.
}
function Assert-OrdinaryResourceCapacity {}
function Assert-OrdinaryPreparationAdmission {}
function Sha256-Utf8 {param([string]$Text) Rpc 'sha' $Text}
function Read-SuccessorPublication {param($Source) @{anchor=(Rpc 'publication')}}
function Read-OrdinarySuccessorSource {param($Source) Rpc 'source-pair'}
function Invoke-SuccessorControllerPeer {param($Source,$IntentDigest,[switch]$Readback)
    Rpc 'original-peer' @{intentDigest=$IntentDigest;readback=[bool]$Readback}
}
function Invoke-OrdinaryMaterialPublication {param($Request) Rpc 'publish' $Request}
function Invoke-OrdinaryResourceAuthority {param($Source,$Record,$Role,$RetireJob,$AcceptedProof,$AcceptedReadback,$ContextPredecessor)
    if($RetireJob){
        $Body=@{job=$RetireJob;proof=$AcceptedProof;readback=$AcceptedReadback}
        if($ContextPredecessor){$Body.contextPredecessor=$ContextPredecessor}
        return (Rpc 'retirement-authority' $Body)
    }
    if($Record){$null=Rpc 'resource-authority' @{record=$Record;role=$Role}}else{Rpc 'candidate'}
}
function Read-OrdinaryResourceSourceStatus {param($Candidate) Rpc 'source-status' $Candidate}
function Assert-OrdinaryResourceSource {param($Candidate) if((Read-OrdinaryResourceSourceStatus $Candidate).condition -cne 'EXACT'){throw 'FIXTURE_SOURCE'}}
function Assert-OrdinaryPreparationAuthority {param($Pins,$Source) $null=Rpc 'prepare-authority' $Pins}
# Exercise the stock State-Helper mount and fixed argv checks too. Only
# Docker's subprocess and the native volume observations are fixture seams.
$script:PreserveApprovedRequest=''
function Assert-ApprovedScopeForwarded {}
function Code64 {param($Code) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))}
function Private-Process {
    param($Arguments,$InputText)
    $Payload=ConvertFrom-Json $InputText
    if($Payload.action -cne 'successor_begin_intent' -or
       $Payload.mode -cnotin @('retire-drift','settle-replacement')){throw 'FIXTURE_UNEXPECTED_HELPER'}
    foreach($Mount in @('type=volume,source=fortis-check-authority,target=/run/fortis-check-authority,readonly,volume-nocopy',
        'type=volume,source=fortis-check-peer,target=/run/fortis-check-peer,readonly,volume-nocopy',
        'type=volume,source=fortis-r7-maintenance-interlock-v3,target=/run/r7-maintenance,readonly,volume-nocopy',
        'type=volume,source=fortis-r7-maintenance-anchor-v3,target=/run/r7-maintenance-anchor,volume-nocopy')){
        if(@($Arguments|Where-Object {$_ -ceq $Mount}).Count -ne 1){throw 'FIXTURE_SETTLEMENT_AUTHORITY_MOUNT_REQUIRED'}
    }
    if($Arguments -cnotcontains '0:0' -or $Arguments -cnotcontains 'none' -or
       $Arguments -cnotcontains '--read-only'){throw 'FIXTURE_SETTLEMENT_HELPER_BOUNDARY_CHANGED'}
    ConvertTo-Json -InputObject (Rpc 'state-helper' $Payload) -Compress -Depth 60
}
function Assert-Release-Production {}
function Assert-CorrectiveTargetHolders {}
function Assert-Volume {}
function Assert-OnlyWriter {}
function Assert-ReleaseVolumeHolders {}
function Assert-SuccessorRuntimeDelivery {}
function Docker-Json {param($Args2) Rpc 'image' $Args2[2]}
function Test-InspectEmptyArrayField {param($Value,$Name) @($Value.$Name).Count -eq 0}
function Read-PairedGatewayMaterial {
    param($Source,[switch]$Ordinary,[switch]$CaptureHistory,$PreparedRoot)
    if(-not $Ordinary -or -not $CaptureHistory){throw 'FIXTURE_FRESH_WITNESS_REQUIRED'}
    Rpc 'gateway-material' $PreparedRoot
}
function Python-Code {param($Arguments,$Code,$InputText)
    if(-not $Code.Contains('inspect_ordinary_pair')){throw 'FIXTURE_UNEXPECTED_HELPER'}
    ConvertTo-Json -InputObject (Rpc 'registry-material' (ConvertFrom-Json $InputText)) -Compress -Depth 60
}
function Image-RegistrySuccessor-Preflight {Rpc 'registry-preflight'}
function Get-SourceRecord {$Source}
function Read-TypedHandoffSource {param($Handoff)
    if($Handoff.manifest.sourceRecordDigest -cne $Source.hash){throw 'FIXTURE_SOURCE_CHANGED'}
    return $Source
}
function Invoke-OrdinaryPreparation {param($Source,[switch]$PublishProtected,$PreparationRecord,$PreparationPath)
    if($Mode -cne 'Fresh' -or -not $PublishProtected){throw 'FIXTURE_REBUILD_FORBIDDEN'}
    $Fresh=Rpc 'fresh-material' $PreparationRecord.pins
    $PreparationRecord.plan=$Fresh.plan
    Write-Private $PreparationPath $PreparationRecord -FlushToDisk
    return $Fresh.prepared
}
if($Mode -cin @('Prepare','Fresh')){$Result=Invoke-RegisteredOrdinaryPreparation $Source $HostRoot}
elseif($Mode -ceq 'Settle'){
    $Inventory=Read-Private (Join-Path $HostRoot 'materials.json')
    $Entry=@($Inventory.actions|Where-Object {$_.job.actionId -ceq $Data.actionId})[0]
    $Handoff=@{job=$Entry.job;manifest=$Entry.manifest;contextBinding=$Entry.contextBinding;entry=$Entry}
    $Result=Settle-OrdinaryPreparedMaterial $Handoff
}else{
    $OrdinaryReleaseId=$Data.releaseId
    $Saved=Read-Private (Join-Path $ReleaseBase ('ordinary-preparation-'+$OrdinaryReleaseId+'.json'))
    $Pins=$Saved.pins;$script:Image=$Pins.gatewayImage;$SuccessorRegistryImage=$Pins.registryImage
    $SourceSha=$Pins.sourceSha;$RegistryReleaseNonce=$Pins.targetNonce
    $OrdinaryPeerKeySha256=$Pins.peerKeyDigest;$OrdinaryFrameKeySha256=$Pins.frameKeyDigest
    $Result=Retire-StaleUnpublishedOrdinaryPreparation $Saved $Source $HostRoot
    if(-not $Result){
        $Result=Invoke-ProtectedOrdinaryPreparation $Source $HostRoot
        $Result=@{state='PUBLISHED';releaseId=$OrdinaryReleaseId;actionId=$Result.checkMaterial.executor.job.actionId;deploymentAuthorized=$false}
    }
}
$null=Rpc 'result' $Result
