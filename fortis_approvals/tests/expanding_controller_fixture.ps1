# Isolated PowerShell driver; no Docker or host command can leave this script.
param([string]$FixturePath)
$ErrorActionPreference='Stop'
$script:FixtureConfig=Get-Content -Raw -LiteralPath $FixturePath|ConvertFrom-Json
$ReleaseBase=$script:FixtureConfig.root;$script:RecordPath=$script:FixtureConfig.attempt;$AttemptPointer=$script:FixtureConfig.pointer;$script:Image=$script:FixtureConfig.image
$script:PreserveApprovedRequest=$false
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
$names=@('Test-Release-Json-Key','Get-Release-Json-ChildScope','ConvertTo-BoundedReleaseValue','Get-BoundedReleaseTree',
'Compare-BoundedReleaseTree','Sort-ExpandingTree','Same-ExpandingJson','Same-Json','Copy-BoundedReleaseJson',
'Read-OrdinarySuccessorSource','Read-ExpandingCompatibility','Read-BootstrapFrozenIntent','Read-ExpandingFrozenIntent','Read-ExpandingStoppedPair','Seal-ExpandingFinalProfiles',
'Publish-ExpandingFrozenPhases','Prepare-ExpandingFrozenPair','Invoke-ExpandingRegistryHelper','Invoke-ExpandingGatewayMaterial',
'Read-ExpandingGatewayReturnProof','Read-ExpandingFenceRow','Get-ExpandingCancellationProof','Restore-ExpandingSourcePair',
'Publish-SuccessorLatestInterlock','Publish-SuccessorInterlock','Read-SuccessorPublication','Test-SuccessorLatestDelivery',
'Start-BootstrapReceiver','Read-BootstrapReceiver','Read-BootstrapGatewayCandidate','Return-BootstrapPreparedPair','Return-Source',
'Image-RegistrySuccessor-Preflight','Assert-RegistrySuccessorCompanionPreflight','Assert-SuccessorRuntimeDelivery','Set-BootstrapContainerState','Assert-PairedFrozenSource','Assert-BootstrapNoReceiver','State-Helper','Python-Code','Assert-ApprovedScopeForwarded')
foreach($n in $names){
    $node=$ast.Find({param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq $n},$false)
    if(-not $node){throw "MISSING_FUNCTION $n"}
    . ([scriptblock]::Create($node.Extent.Text))
}
function Read-Private($Path){Get-Content -Raw -LiteralPath $Path|ConvertFrom-Json}
function Write-Private($Path,$Value,[switch]$FlushToDisk){[IO.File]::WriteAllText($Path,(ConvertTo-BoundedReleaseJson $Value))}
function Save([switch]$FlushToDisk){Write-Private $script:RecordPath $script:R -FlushToDisk}
# PS7 lacks the Windows .NET Framework JavaScriptSerializer. The actual
# bounded tree, exact comparison and controller DTOs remain in use.
function ConvertTo-BoundedReleaseJson($Value,[string]$Scope='root'){ConvertTo-Json -InputObject (Get-BoundedReleaseTree $Value $Scope) -Depth 100 -Compress}
function ConvertFrom-BoundedPrivateJson($Value){ConvertFrom-Json -InputObject $Value}
function Code64($Code){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))}
function Rpc($Value){
    [Console]::WriteLine('RPC:'+(ConvertTo-Json -InputObject $Value -Depth 100 -Compress))
    $reply=[Console]::ReadLine()|ConvertFrom-Json
    if(-not $reply.ok){throw $reply.error}
    return $reply.output
}
function Private-Process($Arguments,$InputText,[int]$WaitTimeoutMs=0){
    ConvertTo-Json -InputObject (Rpc @{kind='helper';args=$Arguments;input=$InputText}) -Depth 100 -Compress
}
function Step($Name){Write-Host $Name}
function Write-ReleaseTiming($Name){}
function Assert-Release-Production{}
function Assert-CorrectiveGateAbsent($P){}
function Assert-CorrectiveRegistryContainer {}
function Assert-CorrectiveTargetHolders {}
function Assert-OperationalMaintenanceHolders {}
function Assert-ReleaseVolumeHolders {}
function Read-GatewayNetworks {}
function Admit {}
function Admit-Source {}
function Wait-CorrectiveRegistryListener($Id){if((Container $Id).State.Status -ne 'running'){throw 'FIXTURE_LISTENER'}}
function Wait-Healthy($Id){if((Container $Id).State.Status -ne 'running'){throw 'FIXTURE_HEALTH'}}
function Assert-Volume($V){if($script:FixtureConfig.volumes -cnotcontains $V){throw "UNKNOWN_VOLUME $V"}}
function Assert-OnlyWriter($V,$Allowed=''){
    foreach($Row in $script:Rows.Values){
        if($Row.State.Status -eq 'running' -and $Row.Id -cne $Allowed -and @($Row.Mounts|Where-Object{$_.Name -ceq $V -and $_.RW}).Count){
            throw "UNEXPECTED_WRITER $V"
        }
    }
}
function Image-Registry-Source-Digest($ImageId){if($ImageId -cne $script:FixtureConfig.source.runtime.image){throw 'BAD_SOURCE_IMAGE'};$script:FixtureConfig.oldSourceDigest}
function Row($Id,$Name,$Image,$Volume,$Status,$Restart,$AttemptId=''){
    [pscustomobject]@{Id=$Id;Name=$Name;Image=$Image;State=[pscustomobject]@{Status=$Status;StartedAt='0001-01-01T00:00:00Z';Health=@{Status='healthy'}};
        HostConfig=[pscustomobject]@{RestartPolicy=[pscustomobject]@{Name=$Restart;MaximumRetryCount=0}};
        Config=[pscustomobject]@{Labels=[pscustomobject]@{'io.fortis.bootstrap-attempt'=$AttemptId;'org.opencontainers.image.revision'='a15358777a5a240ebe570baab43e26e31d6f3a46'}};
        Mounts=@([pscustomobject]@{Name=$Volume;Type='volume';RW=$true})}
}
$script:Rows=@{}
$script:Rows['1'*64]=Row ('1'*64) 'old-gateway' $script:FixtureConfig.source.runtime.image $script:FixtureConfig.source.runtime.stateVolume 'running' 'unless-stopped'
$script:Rows['2'*64]=Row ('2'*64) 'old-registry' $script:FixtureConfig.oldRegistryImage $script:FixtureConfig.oldRegistryVolume 'running' 'unless-stopped'
function Container($Id){$r=@($script:Rows.Values|Where-Object{$_.Id -ceq $Id -or $_.Name -ceq $Id});if($r.Count -ne 1){throw "UNKNOWN_CONTAINER $Id"};return $r[0]}
$PrimaryPointer=$script:FixtureConfig.primary;$Pointer=$script:FixtureConfig.sourcePointer;$ConfirmWorkerQuiescent=$true
function Docker-Json($Arguments){
    $image=$Arguments[-1]
    $commit=if($image -ceq $script:FixtureConfig.source.runtime.image){'a15358777a5a240ebe570baab43e26e31d6f3a46'}else{$script:RetrySourceSha}
    [pscustomobject]@{Id=$image;Os='linux';Architecture='amd64';Config=[pscustomobject]@{User='20002:20002';Entrypoint=@();Labels=[pscustomobject]@{'org.opencontainers.image.revision'=$commit}}}
}
function Receipt($Volume,[switch]$Exact,[switch]$ExactClaimed,[switch]$ExactApproved){Rpc @{kind='receipt';volume=$Volume}}
function Assert-NativeRepoRead{}
function Sha256-Utf8($Text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Docker-Text($Arguments){
    if(($Arguments -join ' ') -ceq 'ps -a --format {{.Names}}'){return (($script:Rows.Values|ForEach-Object{$_.Name}) -join "`n")}
    if($Arguments[0] -ceq 'volume'){return ($script:FixtureConfig.volumes -join "`n")}
    if($Arguments[0] -ceq 'create'){
        $n=$Arguments[[Array]::IndexOf($Arguments,'--name')+1]
        if($Arguments -cnotcontains $script:FixtureConfig.registryImage -or $Arguments -cnotcontains 'fortis_approvals.registry.local_candidate_read_service'){throw 'FIXTURE_RECEIVER_IMAGE'}
        $id='3'*64;$script:Rows[$id]=Row $id $n $script:FixtureConfig.registryImage $script:FixtureConfig.newRegistryVolume 'created' 'no' (Read-Private $script:RecordPath).bootstrapOwnerGo.attemptId
        return $id
    }
    $row=Container $Arguments[-1]
    switch -CaseSensitive ($Arguments[0]){
        'update' {$row.HostConfig.RestartPolicy.Name=$Arguments[1].Substring(10)}
        'stop' {if($row.HostConfig.RestartPolicy.Name -cne 'no'){throw 'FIXTURE_RESTART_ENABLED'};$row.State.Status='exited'}
        'start' {$row.State.Status='running'}
        default {throw "FIXTURE_DOCKER $Arguments"}
    }
}
$source=$script:FixtureConfig.source;$script:R=Read-Private $script:RecordPath
$script:RetrySourceSha=$script:FixtureConfig.sourceSha;$SourceSha=$script:FixtureConfig.sourceSha
$SuccessorRegistryImage=$script:FixtureConfig.registryImage;$SuccessorRegistryProfileSha256=$script:FixtureConfig.registryProfile
$ExpandingEnrollmentRecord=$script:FixtureConfig.spec;$script:RegistryBoundReleaseNonce=$script:FixtureConfig.newNonce;$script:RegistryGatewaySourceDigest=$script:FixtureConfig.sourceDigest
$null=Read-ExpandingCompatibility $source (Read-Private $script:FixtureConfig.check).binding.expandingCheck
Write-Host 'LINKED_POST_SYNC_CHECK_PASS'
$material=Prepare-ExpandingFrozenPair $source $script:FixtureConfig.check $script:FixtureConfig.checkHash
Write-Host 'LINKED_MATERIAL_ADAPTERS_AND_APPLY_STOP_PASS'
$delivery=Start-BootstrapReceiver $source $script:FixtureConfig.check $script:FixtureConfig.checkHash -Sealed $material
$script:R=Read-Private $script:RecordPath
$script:R.runtime.registryProfileDigest=$material.gatewayProfileDigest
$script:R.runtime|Add-Member -NotePropertyName registryDelivery -NotePropertyValue $delivery
$script:R.runtime|Add-Member -NotePropertyName maintenanceGeneration -NotePropertyValue $material.generation
$script:R.runtime.pilotId='4'*64
$script:R.phase='Staged';Save -FlushToDisk
$script:Rows['4'*64]=Row ('4'*64) 'new-gateway' $script:FixtureConfig.image $script:R.runtime.stateVolume 'running' 'no'
$staged=Rpc @{kind='stage_core'}
Write-Host 'LINKED_STAGED_RECEIPT_PASS'
$null=Rpc @{kind='effect';add=$true}
try{Return-Source;throw 'UNEXPECTED_RETURN'}catch{if($_.Exception.Message -notmatch 'PILOT_EXPANDING_RETURN_EFFECT_CHANGED'){throw}}
Write-Host 'LINKED_EXTRA_EFFECT_DENIED'
$null=Rpc @{kind='effect';add=$false}
foreach($fault in @('LINKED_LOST_PUBLISH','LINKED_LOST_COMMIT')){
    $script:R=Read-Private $script:RecordPath
    try{Return-Source;throw 'MISSING_FAULT'}catch{if($_.Exception.Message -notmatch $fault){throw}}
    Write-Host $fault
}
$script:R=Read-Private $script:RecordPath;Return-Source
if((Read-Private $script:RecordPath).phase -cne 'Returned'){throw 'NOT_RETURNED'}
$Retry=Rpc @{kind='retry_roots'}
$script:FixtureConfig.volumes=$Retry.volumes
$script:RetrySourceSha=$Retry.sourceSha;$SourceSha=$Retry.sourceSha
$SuccessorRegistryImage=$script:FixtureConfig.registryImage;$SuccessorRegistryProfileSha256=$Retry.registryProfile
$ExpandingEnrollmentRecord=$Retry.spec;$script:RegistryBoundReleaseNonce=$Retry.nonce;$script:RegistryGatewaySourceDigest=$Retry.sourceDigest
$x=Read-ExpandingCompatibility $source
$null=Read-ExpandingCompatibility $source $x
$check=Read-Private $script:FixtureConfig.check
$check.binding.expandingCheck=$x;$check.binding.registryReleaseNonce=$Retry.nonce
$check.sourceReceipt=$script:ExpandingReceipt
Write-Private $Retry.check $check
$hash=(Get-FileHash $Retry.check -Algorithm SHA256).Hash
$attempt=Read-Private $script:FixtureConfig.attempt
foreach($field in @('expandingReturn','bootstrapBegin','bootstrapMaterials','expandingCompanion','bootstrapReceiver','bootstrapDelivery')){$attempt.PSObject.Properties.Remove($field)}
$attempt.runtime.PSObject.Properties.Remove('registryDelivery')
$attempt.runtime.PSObject.Properties.Remove('maintenanceGeneration')
$attempt.phase='Prepared';$attempt.runtime.pilotId=$null;$attempt.runtime.runId=('5'*32);$attempt.runtime.pilotName='retry-gateway';$attempt.runtime.stateVolume=('fortis-github-pilot-state-'+('5'*32));$attempt.runtime.registryReleaseNonce=$Retry.nonce
$attempt.runtime.registryProfileDigest=$check.binding.registryProfileDigest
$attempt.bootstrapCheckRecord=$Retry.check;$attempt.bootstrapCheckHash=$hash
$attempt.bootstrapOwnerGo.checkDigest=$hash.ToLowerInvariant()
$attempt.bootstrapOwnerGo.attemptId=$x.authorization.attemptId
$attempt.bootstrapOwnerGo.targetGeneration=$x.authorization.targetGeneration
$script:RecordPath=$Retry.attempt;$script:R=$attempt;Save -FlushToDisk
Write-Private $AttemptPointer @{schema=1;record=$Retry.attempt}
# This is a fresh protected Check + new exact Prepared, never Resume of Returned.
$null=Prepare-ExpandingFrozenPair $source $Retry.check $hash
$null=Rpc @{kind='verify_retry';attempt=$Retry.attempt}
Write-Host 'LINKED_RETURN_AND_EXACT_EDGE_RETRY_PASS' 
