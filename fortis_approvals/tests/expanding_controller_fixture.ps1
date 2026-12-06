# Isolated PowerShell driver; no Docker or host command can leave this script.
param([string]$FixturePath)
$ErrorActionPreference='Stop'
# Load the same owning metadata guard used by the controller, not a mock.
$metadataAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Run-GitHub-Pilot-E2E.ps1'),[ref]$null,[ref]$null)
$metadataNode=$metadataAst.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq 'Test-InspectEmptyArrayField'},$false)
if(-not $metadataNode){throw 'METADATA_GUARD_MISSING'}
. ([scriptblock]::Create($metadataNode.Extent.Text))

$script:FixtureConfig=Get-Content -Raw -LiteralPath $FixturePath|ConvertFrom-Json
$ReleaseBase=$script:FixtureConfig.root;$script:RecordPath=$script:FixtureConfig.attempt;$AttemptPointer=$script:FixtureConfig.pointer;$script:Image=$script:FixtureConfig.image
$script:PreserveApprovedRequest=$false
$script:PreserveUncertainRequests='';$script:PreserveUncertainExact=$false
$script:PreserveClaimedExact=$false;$script:PreserveApprovedExact=$false
$ForwardParameters=@{};$PreserveUncertainRequests=''
$MachineMaterialAdoptionRecord='';$MachineMaterialAdoptionSha256=''
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
$names=@('Test-Release-Json-Key','Get-Release-Json-ChildScope','ConvertTo-BoundedReleaseValue','Get-BoundedReleaseTree',
'Compare-BoundedReleaseTree','Sort-ExpandingTree','Same-ExpandingJson','Same-Json','Copy-BoundedReleaseJson',
'Read-MachinePowerShellBinding','Assert-MachinePowerShellBindingEqual','Assert-ReviewedMachineMaterialInput','Assert-ExpandingMachineMaterialBinding','Read-ReleaseHandoffFlag','Read-OrdinaryCompleteSourceRecord','Read-OrdinarySuccessorSource','Read-ExpandingCompatibility','Read-FreshEnrollmentReceipt','Bind-CheckedEnrollmentUncertainScope','Parse-PreservedUncertainRequests','Read-PreservedUncertainRequests','Read-BootstrapFrozenIntent','Read-ExpandingFrozenIntent','Read-ExpandingStoppedPair','Seal-ExpandingFinalProfiles',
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
function Write-Private($Path,$Value,[switch]$FlushToDisk,[string]$JsonScope='root'){[IO.File]::WriteAllText($Path,(ConvertTo-BoundedReleaseJson $Value $JsonScope))}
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
function Private-Process($Arguments,$InputText,[int]$WaitTimeoutMs=0,[switch]$DiagnosticDockerClone){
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
        Config=[pscustomobject]@{Labels=[pscustomobject]@{'io.fortis.bootstrap-attempt'=$AttemptId;'org.opencontainers.image.revision'=$script:FixtureConfig.oldCommit}};
        Mounts=@([pscustomobject]@{Name=$Volume;Type='volume';RW=$true})}
}
$script:Rows=@{}
$script:Rows['1'*64]=Row ('1'*64) 'old-gateway' $script:FixtureConfig.source.runtime.image $script:FixtureConfig.source.runtime.stateVolume 'running' 'unless-stopped'
$script:Rows['2'*64]=Row ('2'*64) 'old-registry' $script:FixtureConfig.oldRegistryImage $script:FixtureConfig.oldRegistryVolume 'running' 'unless-stopped'
function Container($Id){$r=@($script:Rows.Values|Where-Object{$_.Id -ceq $Id -or $_.Name.TrimStart('/') -ceq $Id.TrimStart('/')});if($r.Count -ne 1){throw "UNKNOWN_CONTAINER $Id"};return $r[0]}
$PrimaryPointer=$script:FixtureConfig.primary;$Pointer=$script:FixtureConfig.sourcePointer;$ConfirmWorkerQuiescent=$true
function Docker-Json($Arguments){
    if($Arguments[0] -ceq 'volume'){
        if(-not $script:BackupCreated -or $Arguments[-1] -cne ('fortis-gateway-backup-'+$script:R.runtime.runId)){throw 'FIXTURE_VOLUME_INSPECT'}
        return @{Labels=@{'io.fortis.primary-backup'=$script:R.runtime.runId}}
    }
    $image=$Arguments[-1]
    $commit=if($image -ceq $script:FixtureConfig.source.runtime.image){$script:FixtureConfig.oldCommit}else{$script:RetrySourceSha}
    [pscustomobject]@{Id=$image;Os='linux';Architecture='amd64';Config=[pscustomobject]@{User='20002:20002';Entrypoint=@();Labels=[pscustomobject]@{'org.opencontainers.image.revision'=$commit}}}
}
function Receipt($Volume,[switch]$Exact,[switch]$ExactClaimed,[switch]$ExactApproved){
    Rpc @{kind='receipt';volume=$Volume;uncertain=@(Parse-PreservedUncertainRequests $script:PreserveUncertainRequests);exact=[bool]$Exact}
}
function Assert-NativeRepoRead{}
function Sha256-Utf8($Text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Docker-Text($Arguments){
    if(($Arguments -join ' ') -ceq 'ps -a --format {{.Names}}'){return (($script:Rows.Values|ForEach-Object{$_.Name.TrimStart('/')}) -join "`n")}
    if($Arguments[0] -ceq 'volume'){
        if($script:FixtureConfig.forward){
            if($Arguments[1] -ceq 'create'){
                if($script:BackupCreated -or $Arguments[-1] -cne ('fortis-gateway-backup-'+$script:R.runtime.runId)){throw 'FIXTURE_BACKUP_VOLUME'}
                $script:BackupCreated=$true;return $Arguments[-1]
            }
            if(-not $script:BackupCreated){return (($script:FixtureConfig.volumes|Where-Object{$_ -notlike 'fortis-gateway-backup-*'}) -join "`n")}
        }
        return ($script:FixtureConfig.volumes -join "`n")
    }
    if($Arguments[0] -ceq 'rename'){
        $row=Container $Arguments[1]
        $row.Name='/'+$Arguments[2];return
    }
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
if($script:FixtureConfig.forward){$script:Rows['1'*64].Name='/fortis-gateway';$script:BackupCreated=$false}
$script:RetrySourceSha=$script:FixtureConfig.sourceSha;$SourceSha=$script:FixtureConfig.sourceSha
$SuccessorRegistryImage=$script:FixtureConfig.registryImage;$SuccessorRegistryProfileSha256=$script:FixtureConfig.registryProfile
$ExpandingEnrollmentRecord=$script:FixtureConfig.spec;$script:RegistryBoundReleaseNonce=$script:FixtureConfig.newNonce;$script:RegistryGatewaySourceDigest=$script:FixtureConfig.sourceDigest
$checked=Read-Private $script:FixtureConfig.check
Bind-CheckedEnrollmentUncertainScope $source $checked
$null=Read-ExpandingCompatibility $source $checked.binding.expandingCheck
if(-not $script:PreserveUncertainExact -or $script:PreserveUncertainRequests -cne '' -or
   -not (Same-ExpandingJson $checked.sourceReceipt $script:ExpandingReceipt -Scope receipt)){
    throw 'LINKED_ENROLLMENT_EXACT_SCOPE_CHANGED'
}
Write-Host 'LINKED_POST_SYNC_CHECK_PASS'
$material=Prepare-ExpandingFrozenPair $source $script:FixtureConfig.check $script:FixtureConfig.checkHash
Write-Host 'LINKED_MATERIAL_ADAPTERS_AND_APPLY_STOP_PASS'
$delivery=Start-BootstrapReceiver $source $script:FixtureConfig.check $script:FixtureConfig.checkHash -Sealed $material
$script:R=Read-Private $script:RecordPath
$script:R.runtime.registryProfileDigest=$material.gatewayProfileDigest
if($script:FixtureConfig.forward){
    $RuntimeId=$script:R.runtime.registryReleaseNonce.Replace('-','')
    $script:R.runtime|Add-Member -NotePropertyName registryReaderVolume -NotePropertyValue ('fortis-r7-registry-reader-'+$RuntimeId)
    $script:R.runtime|Add-Member -NotePropertyName registrySocketVolume -NotePropertyValue ('fortis-registry-read-'+$RuntimeId)
}
$script:R.runtime|Add-Member -NotePropertyName registryDelivery -NotePropertyValue $delivery
$script:R.runtime|Add-Member -NotePropertyName maintenanceGeneration -NotePropertyValue $material.generation
$script:R.runtime.pilotId='4'*64
$script:R.phase='Staged';Save -FlushToDisk
$script:Rows['4'*64]=Row ('4'*64) 'new-gateway' $script:FixtureConfig.image $script:R.runtime.stateVolume 'running' 'no'
$staged=Rpc @{kind='stage_core'}
Write-Host 'LINKED_STAGED_RECEIPT_PASS'
if($script:FixtureConfig.forward){
    # Load real activation and post-activation controllers. Only physical
    # Docker, ACL, network and operator-observation boundaries are fixtures.
    $postAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Primary-Gateway.ps1'),[ref]$null,[ref]$null)
    foreach($n in @('Resume-Target','Assert-SourceUnchanged','Read-SuccessorRuntimePublication','Read-OrdinarySuccessorCompatibility','Read-PairedGatewayMaterial')){
        $node=$ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq $n},$false)
        if(-not $node){throw "MISSING_FUNCTION $n"};. ([scriptblock]::Create($node.Extent.Text))
    }
    foreach($n in @('Read-BootstrapPostContext','Enter-BootstrapPostPhase','Invoke-BootstrapRegistryOffline','Backup-Primary',
                   'Project-BootstrapCompletion','Admit-BootstrapPromotedGateway','Restart-BootstrapPrimaryPair',
                   'Complete-BootstrapPrimary','Promote-BootstrapPair')){
        $node=$postAst.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq $n},$false)
        if(-not $node){throw "MISSING_FUNCTION $n"};. ([scriptblock]::Create($node.Extent.Text))
    }
    function Read-CorrectiveAttemptPair {}
    function Complete-ActionCoreNetwork($C,$P){return $C}
    function Read-OwnerShellFlag($P){return $false}
    function Repo-JSON($Code){@{configurationDigest=$script:R.configurationDigest}}
    function Image-CLI($Command,$InputText,$StateVolume){
        if($Command[0] -cne 'gate-record-status' -or $StateVolume -cne $script:R.runtime.stateVolume){throw 'FIXTURE_GATE_SCOPE'}
        $p=$InputText|ConvertFrom-Json
        Rpc @{kind='gate';nonce=$p.nonce;configurationDigest=$p.configurationDigest;activate=$false}
    }
    function Running-CLI($Id,$Command,$InputText,[switch]$Root){
        if($Id -cne $script:R.runtime.pilotId){throw 'FIXTURE_RUNNING_CLI_SCOPE'}
        switch -CaseSensitive ($Command[0]){
            'gate-status' {
                $g=Rpc @{kind='gate';nonce=$script:R.runtime.releaseNonce;configurationDigest=$script:R.configurationDigest;activate=$false}
                return @{active=$g.active;configurationDigest=$script:R.configurationDigest}
            }
            'catalog' {return @{configurationDigest=$script:R.configurationDigest;operations=@()}}
            'activate' {
                if(-not $Root -or -not (Read-Private $script:RecordPath).probesPassed){throw 'FIXTURE_ACTIVATE_BEFORE_PROBES'}
                return (Rpc @{kind='gate';nonce=$script:R.runtime.releaseNonce;configurationDigest=$script:R.configurationDigest;activate=$true})
            }
            default {throw 'FIXTURE_RUNNING_CLI_UNKNOWN'}
        }
    }
    function Assert-CorrectiveGateAbsent($P){
        $g=Rpc @{kind='gate';nonce=$P.releaseNonce;configurationDigest=$script:R.configurationDigest;activate=$false}
        if($g.active -or $g.markerPresent){throw 'FIXTURE_GATE_ALREADY_ACTIVE'}
    }
    function Invoke-PairedReadOnlyFrozenProbe($C,$P,$InputText){
        $ProbeRequest=$InputText|ConvertFrom-Json
        if($ProbeRequest.interlockDigest -cne $P.registryDelivery.sourceDelivery.interlockDigest -or $ProbeRequest.profileDigest -cne $P.registryDelivery.profileDigest){throw 'FIXTURE_PROBE_BINDING'}
        return @{status='READ_PROBES_PASS';count=@($ProbeRequest.probes).Count}
    }
    function Protect-Directory($Path){$null=[IO.Directory]::CreateDirectory($Path)}
    function Approved-Ids {}
    function Get-SourceRecord {
        $Path=(Read-Private $Pointer).record;$record=Read-Private $Path
        $P=$record.runtime;$primary=Read-Private $PrimaryPointer
        if($primary.sourceRecord -ceq $Path){$P=$primary.runtime}
        return @{path=$Path;hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash;runtime=$P}
    }
    $script:Rows['4'*64].Name='/'+$script:R.runtime.pilotName
    Resume-Target
    if((Read-Private $script:RecordPath).phase -cne 'Complete'){throw 'FIXTURE_ACTIVATION_INCOMPLETE'}
    try{Return-Source;throw 'FIXTURE_ACTIVE_RETURN_ALLOWED'}catch{if($_.Exception.Message -cne 'RELEASE_ACTIVE_RETURN_REQUIRES_REVIEW'){throw}}
    Write-Host 'LINKED_FORWARD_ACTIVATION_PASS'
    Backup-Primary
    $src=Get-SourceRecord;$Context=Read-BootstrapPostContext $src
    $BackupPath=(Read-Private (Join-Path $ReleaseBase 'primary-backup.json')).record
    Promote-BootstrapPair $Context $BackupPath (Read-Private $BackupPath)
    $Action='Backup'
    $src=Get-SourceRecord
    if(Read-BootstrapPostContext $src){throw 'FIXTURE_NORMAL_NOT_ORDINARY'}
    $null=Read-OrdinarySuccessorSource $src
    Write-Host 'LINKED_FORWARD_CONTROLLER_NORMAL_PASS'
    $Next=Rpc @{kind='prepare_next'}
    if($Next.nextEpoch){return}
    $script:FixtureConfig.volumes=$Next.volumes
    $script:Image='sha256:'+('c'*64)
    $SuccessorRegistryImage='sha256:'+('d'*64)
    $script:RetrySourceSha=$Next.sourceSha;$SourceSha=$Next.sourceSha
    $script:RegistryBoundReleaseNonce=$Next.nonce
    $script:RegistryGatewaySourceDigest=$Next.sourceDigest
    $script:RegistryReaderVolume='fortis-r7-registry-reader-'+$Next.nonce.Replace('-','')
    $SuccessorRegistryProfileSha256=$Next.registryProfile
    function Image-Registry-Source-Digest($ImageId){
        if($ImageId -cne $script:FixtureConfig.image){throw 'BAD_CURRENT_SOURCE_IMAGE'}
        $script:FixtureConfig.sourceDigest
    }
    $NextCheck=Read-OrdinarySuccessorCompatibility $src (Read-SuccessorPublication $src).anchor
    $null=Rpc @{kind='verify_next';checked=$NextCheck}
    Write-Host 'LINKED_FORWARD_NEXT_ORDINARY_COMPATIBILITY_PASS'
    return
}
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
