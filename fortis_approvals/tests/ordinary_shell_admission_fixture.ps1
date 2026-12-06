# Synthetic host seam only. No Docker or Windows effects.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($Name in @('Read-ProtectedShellProfile','Read-ExpectedOwnerShellOneShot','Read-OrdinaryCompleteSourceRecord',
    'Read-CompatibleOrdinaryShellPair','Assert-ShellAdmissionMount','Read-OrdinaryShellAdmission',
    'Read-RegistryMountBinding','Read-MachinePowerShellBinding','Assert-MachinePowerShellBindingEqual','Read-OwnerShellFlag',
    'Read-ReleaseHandoffFlag','Test-SuccessorLatestDelivery','Invoke-SuccessorControllerPeer')){
    $Node=$ast.Find({param($N) $N -is [Management.Automation.Language.FunctionDefinitionAst] -and $N.Name -ceq $Name},$false)
    if(-not $Node){throw "MISSING_FUNCTION $Name"}
    . ([scriptblock]::Create($Node.Extent.Text))
}
function Same-Json($A,$B){(ConvertTo-Json $A -Depth 30 -Compress) -ceq (ConvertTo-Json $B -Depth 30 -Compress)}
function Copy-Json($A){ConvertFrom-Json (ConvertTo-Json $A -Depth 30 -Compress)}
function Put($Path,$Value){[IO.File]::WriteAllText($Path,(ConvertTo-Json $Value -Depth 30 -Compress))}
function Hash($Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Read-Private($Path){Get-Content -Raw -LiteralPath $Path|ConvertFrom-Json}
function Assert-DirectoryAcl($Path){if(-not (Test-Path -LiteralPath $Path)){throw 'FIXTURE_ACL_DENIED'}}
function Assert-Volume {}
function Assert-OnlyWriter {if($script:Writer){throw 'FIXTURE_WRITER_DENIED'}}
function Get-SourceRecord {return $script:Source}
function Container($Name){
    if($Name -ceq 'fortis-gateway'){return $script:G}
    if($Name -ceq $script:R.Id){return $script:R}
    throw 'FIXTURE_CONTAINER_UNKNOWN'
}
function Read-SuccessorPublication($Source){return @{anchor=$script:Anchor}}
function Python-Code($Arguments,$Code,$InputText){
    $script:PeerCalls++
    $D=ConvertFrom-Json $InputText
    if($D.shellAdmission -ne $true -or $D.drain -ne $false -or $D.readback -ne $false -or
       $D.machineDigest -cne ('b'*64) -or $D.normalDigest -cne $script:Anchor.digest -or $D.shellOwner -cne 'portal-owner' -or $D.shellActor -cne 'owner-actor' -or
       $Arguments[-1] -cne $script:Source.runtime.image -or
       ('type=volume,source='+$script:Material+',target=/run/fortis-machine-powershell,readonly,volume-nocopy') -cnotin $Arguments -or
       'type=volume,source=fortis-release-handoff,target=/run/fortis-release-handoff,readonly,volume-nocopy' -cnotin $Arguments -or
       '--read-only' -cnotin $Arguments -or 'none' -cnotin $Arguments){throw 'FIXTURE_PEER_SCOPE_CHANGED'}
    if($script:PeerError){throw 'FIXTURE_PEER_UNKNOWN'}
    if($script:Race){$script:G.State.StartedAt=[Guid]::NewGuid().ToString()}
    return (ConvertTo-Json @{shellAllowed=$script:PeerResult} -Compress)
}
function Expect($Wanted,[string]$Label){
    # Both accepted E ingress modes call the same A callback.
    foreach($Path in @('owner','machine')){
        $Result=Read-OrdinaryShellAdmission $script:Controller
        if($Result -isnot [bool] -or $Result -ne $Wanted){throw "FIXTURE_ADMISSION $Path $Label expected=$Wanted actual=$Result"}
    }
}
$Root=Join-Path ([IO.Path]::GetTempPath()) ('fortis-shell-phase-'+[Guid]::NewGuid().ToString('N'))
$OldLocal=$env:LOCALAPPDATA
[void][IO.Directory]::CreateDirectory($Root)
try{
    $env:LOCALAPPDATA=$Root
    $HostRoot=Join-Path $Root 'Fortis/OwnerShell/release-handoff'
    [void][IO.Directory]::CreateDirectory($HostRoot)
    $ProfilePath=Join-Path $HostRoot 'profile.json'
    $script:Controller=Join-Path $Root 'Manage-Integrations.ps1'
    $ConfigPath=Join-Path $Root 'config.json';$ProbesPath=Join-Path $Root 'probes.json'
    foreach($Path in @($script:Controller,$ConfigPath,$ProbesPath)){[IO.File]::WriteAllText($Path,'synthetic')}
    $Profile=[ordered]@{schemaVersion=2;controller=$script:Controller;controllerSha256=(Hash $script:Controller)
        owner='portal-owner';actor='owner-actor';shellReceiptDb=(Join-Path $Root 'original.sqlite')
        legacyWritersQuiescent=$true;legacyQuiescenceEvidenceDigest=('e'*64);executorRoot=$Root
        ledgerPins=@{legacy=@{};release=@{}};shellMode='ordinary';phaseMode='portal';preparationMode='automatic'
        settings=@{config=$ConfigPath;configSha256=(Hash $ConfigPath);probes=$ProbesPath;probesSha256=(Hash $ProbesPath)
            vaultVolume='fixture';enableDynamicGitHubRepositories=$true;enableOwnerShell=$true
            enableActionCoreNetwork=$false;enableObservatoryNetwork=$false;ciControlRepositories=''
            preserveUncertainRequests='';preserveClaimedJobs=''}}
    Put $ProfilePath $Profile
    $script:TypedHandoff=$null;$script:TypedPreparation=$true
    if((Read-ExpectedOwnerShellOneShot $script:Controller) -ne $true){throw 'FIXTURE_ORDINARY_CAPABILITY'}
    $Fixture=Copy-Json $Profile;$Fixture.shellMode='fixture-status-only';Put $ProfilePath $Fixture
    if((Read-ExpectedOwnerShellOneShot $script:Controller) -ne $false){throw 'FIXTURE_STATUS_CAPABILITY'}
    $Fixture.PSObject.Properties.Remove('shellMode');Put $ProfilePath $Fixture
    if((Read-ExpectedOwnerShellOneShot $script:Controller) -ne $false){throw 'FIXTURE_DEFAULT_CAPABILITY'}
    Put $ProfilePath $Profile
    'PROTECTED_PROFILE_CAPABILITY_PASS'
    $Nonce='12345678-1234-4234-8234-123456789abc'
    $Later='87654321-1234-4234-8234-123456789abc'
    $script:Material='fortis-r7-machine-powershell-'+$Nonce.Replace('-','')
    $Runtime=Copy-Json ([ordered]@{runId=('1'*32);pilotId=('2'*64);image=('sha256:'+('3'*64))
        pilotName='fortis-gateway';originalPilotName=('fortis-github-pilot-'+('1'*32));restartPolicy='unless-stopped'
        owner='GitHub-login-distinct-from-portal';stateVolume=('fortis-github-pilot-state-'+('1'*32))
        ownerShell=$true;releaseHandoff=$true;machinePowerShellVolume=$script:Material;machinePowerShellDigest=('b'*64);machineMaterialNonce=$Nonce
        registryReleaseNonce=$Nonce;registryReaderVolume=('fortis-r7-registry-reader-'+$Nonce.Replace('-',''))
        registrySocketVolume=('fortis-registry-read-'+$Nonce.Replace('-',''));registryProfileDigest=('4'*64)
        registryDelivery=@{latestPin=$true};maintenanceGeneration=('5'*64)})
    $Receiver=@{id=('6'*64);image=('sha256:'+('7'*64));profileDigest=('8'*64);generation=$Runtime.maintenanceGeneration}
    $Release=Copy-Json @{schema='fortis-extension-release-v1';phase='Complete';activated=$true;probesPassed=$true
        runtime=$Runtime;bootstrapReceiver=$Receiver;bootstrapMaterials=@{registryProfileDigest=$Receiver.profileDigest}}
    $Pointer=Join-Path $Root 'current.json';$PrimaryPointer=Join-Path $Root 'primary.json'
    $SourcePath=Join-Path $Root 'release.json'
    function Set-Pair($Release,$Runtime){
        Put $SourcePath $Release
        $script:Source=@{path=$SourcePath;hash=(Hash $SourcePath);runtime=$Runtime}
        Put $Pointer @{record=$SourcePath}
        Put $PrimaryPointer @{schema='fortis-primary-v1';phase='Complete';sourceRecord=$SourcePath;sourceHash=$script:Source.hash;runtime=$Runtime}
    }
    Set-Pair $Release $Runtime
    $Mounts=@(
        @($script:Material,'/run/fortis-machine-powershell'),
        @('fortis-release-handoff','/run/fortis-release-handoff'),
        @($Runtime.registryReaderVolume,'/run/r7-registry-reader'),
        @($Runtime.registrySocketVolume,'/run/fortis-registry-read'),
        @('fortis-r7-maintenance-interlock-v3','/run/r7-maintenance'),
        @('fortis-r7-maintenance-anchor-v3','/run/r7-maintenance-anchor'))
    $Actual=@(foreach($M in $Mounts){@{Type='volume';Name=$M[0];Source='/var/lib/docker/volumes/'+$M[0]+'/_data';Destination=$M[1];RW=$false}})
    $HostMounts=@(foreach($M in $Mounts){@{Type='volume';Source=$M[0];Target=$M[1];ReadOnly=$true;VolumeOptions=@{NoCopy=$true}}})
    $script:G=Copy-Json @{Id=$Runtime.pilotId;Name='/fortis-gateway';Image=$Runtime.image;Config=@{User='10001:10001';Labels=@{'io.fortis.review-update'=$Runtime.runId}}
        State=@{Status='running';Health=@{Status='healthy'};StartedAt='initial'}
        HostConfig=@{RestartPolicy=@{Name='unless-stopped'};Mounts=$HostMounts};Mounts=$Actual}
    $script:R=Copy-Json @{Id=$Receiver.id;Name=('/fortis-registry-successor-'+$Nonce.Replace('-',''));Image=$Receiver.image
        State=@{Status='running';StartedAt='initial'};HostConfig=@{RestartPolicy=@{Name='unless-stopped'}}}
    $script:Anchor=Copy-Json @{state='Committed';record=@{phase='NORMAL';generation=$Runtime.maintenanceGeneration};registryDigest=$null;digest=('9'*64)}
    $script:PeerCalls=0;$script:PeerResult=$true;$script:PeerError=$false;$script:Writer=$false;$script:Race=$false
    $ConfirmWorkerQuiescent=$false
    Expect $true 'compatible-normal'
    if($script:PeerCalls -ne 2 -or $ConfirmWorkerQuiescent){throw 'FIXTURE_FULL_RELEASE_ADMISSION'}
    $GoodG=Copy-Json $script:G;$GoodR=Copy-Json $script:R;$GoodAnchor=Copy-Json $script:Anchor
    $Legacy=Copy-Json $Runtime;$Legacy.machinePowerShellVolume='fortis-r7-machine-powershell';$Legacy.PSObject.Properties.Remove('machineMaterialNonce')
    $OldRelease=Copy-Json $Release;$OldRelease.runtime=$Legacy
    Set-Pair $OldRelease $Legacy;Expect $false 'legacy-normal'
    $script:G.State.StartedAt='legacy-restart';Expect $false 'legacy-restart'
    $Absent=Copy-Json $Legacy;$Absent.machinePowerShellVolume='';$Absent.machinePowerShellDigest=''
    $AbsentRelease=Copy-Json $Release;$AbsentRelease.runtime=$Absent;Set-Pair $AbsentRelease $Absent;Expect $false 'absent'
    Set-Pair $Release $Runtime;$script:G=Copy-Json $GoodG
    $script:G.State.StartedAt='successor-restart';$script:R.State.StartedAt='successor-restart';Expect $true 'successor-restart'
    $script:G=Copy-Json $GoodG;$script:R=Copy-Json $GoodR
    foreach($Case in @('DRAINING','FROZEN_BEFORE_CHECK','CHECK_SEALED','APPLY_STOP','STAGED_TARGET_FROZEN','RECOVERY_HOLD')){
        $script:Anchor.record.phase=$Case;Expect $false $Case
    }
    $script:Anchor=Copy-Json $GoodAnchor;$script:Anchor.state='Pending';Expect $false 'pending-publication'
    $script:Anchor=Copy-Json $GoodAnchor
    $script:PeerResult=$false;Expect $false 'effective-holds';$script:PeerResult='true';Expect $false 'nonboolean'
    $script:PeerResult=$true;$script:PeerError=$true;Expect $false 'peer-unknown';$script:PeerError=$false
    $script:G.Image='sha256:'+('a'*64);Expect $false 'wrong-image';$script:G=Copy-Json $GoodG
    $script:G.State.Status='exited';Expect $false 'stopped';$script:G=Copy-Json $GoodG
    $script:G.Mounts[0].RW=$true;Expect $false 'rw-mount';$script:G=Copy-Json $GoodG
    $script:G.HostConfig.Mounts[0].VolumeOptions.NoCopy=$false;Expect $false 'copy-mount';$script:G=Copy-Json $GoodG
    $script:G.Mounts[0].Name='fortis-r7-machine-powershell';Expect $false 'wrong-volume';$script:G=Copy-Json $GoodG
    $script:Writer=$true;Expect $false 'foreign-writer';$script:Writer=$false
    $script:R.Image='sha256:'+('a'*64);Expect $false 'receiver-image';$script:R=Copy-Json $GoodR
    Put $Pointer @{record='wrong'};Expect $false 'current-pointer';Set-Pair $Release $Runtime
    $Primary=Read-Private $PrimaryPointer;$Primary.phase='Staged';Put $PrimaryPointer $Primary;Expect $false 'primary-staged';Set-Pair $Release $Runtime
    $Wrong=Copy-Json $Runtime;$Wrong.machineMaterialNonce=$Later
    $WrongRelease=Copy-Json $Release;$WrongRelease.runtime=$Wrong;Set-Pair $WrongRelease $Wrong;Expect $false 'wrong-material-nonce';Set-Pair $Release $Runtime
    $script:Race=$true;Expect $false 'restart-during-read';$script:Race=$false;$script:G=Copy-Json $GoodG
    $Inherited=Copy-Json $Runtime;$Inherited.registryReleaseNonce=$Later
    $Inherited.registryReaderVolume='fortis-r7-registry-reader-'+$Later.Replace('-','')
    $Inherited.registrySocketVolume='fortis-registry-read-'+$Later.Replace('-','')
    $NextRelease=Copy-Json $Release;$NextRelease.runtime=$Inherited
    $script:R.Name='/fortis-registry-successor-'+$Later.Replace('-','')
    $script:G.Mounts[2].Name=$Inherited.registryReaderVolume;$script:G.Mounts[2].Source='/var/lib/docker/volumes/'+$Inherited.registryReaderVolume+'/_data'
    $script:G.Mounts[3].Name=$Inherited.registrySocketVolume;$script:G.Mounts[3].Source='/var/lib/docker/volumes/'+$Inherited.registrySocketVolume+'/_data'
    Set-Pair $NextRelease $Inherited;Expect $true 'ordinary-inheritance'
    Set-Pair $OldRelease $Legacy;Expect $false 'return-original-denied'
    Set-Pair $Release $Runtime;$script:G=Copy-Json $GoodG;$script:R=Copy-Json $GoodR
    $BadProfile=Copy-Json $Profile;$BadProfile.controllerSha256='f'*64;Put $ProfilePath $BadProfile;Expect $false 'controller-hash'
    $BadProfile=Copy-Json $Profile;$BadProfile.shellMode='unknown';Put $ProfilePath $BadProfile;Expect $false 'mode-unknown'
    $BadProfile=Copy-Json $Profile;$BadProfile.shellMode='fixture-status-only';Put $ProfilePath $BadProfile;Expect $false 'fixture-mode'
    Put $ProfilePath $Profile;Expect $true 'final-compatible'
    if($ConfirmWorkerQuiescent){throw 'FIXTURE_FORGED_DRAIN'}
    'SHARED_SHELL_PHASE_RESTART_RETURN_INHERITANCE_PASS'
}finally{$env:LOCALAPPDATA=$OldLocal;[IO.Directory]::Delete($Root,$true)}
