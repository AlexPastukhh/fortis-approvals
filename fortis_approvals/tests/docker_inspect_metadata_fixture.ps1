# Real controller guard functions, inherited StrictMode; only host boundaries mocked.
# Run by the mandatory Windows PS5.1 fixture and locally by PS7.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../deploy/Run-GitHub-Pilot-E2E.ps1') -Mode Functions
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($n in @('Read-ExpandingPremergeInput','Read-ExpandingCompatibility','Invoke-OrdinaryPreparation','Read-OrdinarySuccessorCompatibility','Read-BootstrapCompatibility','Invoke-BootstrapFrozenPair','Assert-CorrectiveRegistryContainer')){
    $node=$ast.Find({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq $n},$false)
    if(-not $node){throw ('MISSING_FUNCTION '+$n)}
    . ([scriptblock]::Create($node.Extent.Text))
}
function Docker-Text {throw 'FIXTURE_UNEXPECTED_DOCKER'}
function Private-Process {throw 'FIXTURE_UNEXPECTED_PROCESS'}
function Assert-CorrectiveTargetHolders {}
function Assert-Volume {}
function Read-OrdinarySuccessorSource {@{receiver=@{profileDigest=$SuccessorRegistryProfileSha256}}}
function Read-SuccessorPublication {@{anchor=$Normal}}
function Read-PublisherActivationVolume {throw 'FIXTURE_PREVIEW_IMAGE_GUARDS_PASSED'}
function Get-FileHash {throw 'FIXTURE_CHECK_IMAGE_GUARDS_PASSED'}
function Image-RegistrySuccessor-Preflight {throw 'FIXTURE_ORDINARY_PREPARE_IMAGE_GUARDS_PASSED'}
function Read-PairedGatewayMaterial {throw 'FIXTURE_ORDINARY_CHECK_IMAGE_GUARDS_PASSED'}
function Same-Json {param($A,$B) (ConvertTo-Json -InputObject $A -Depth 12 -Compress) -ceq (ConvertTo-Json -InputObject $B -Depth 12 -Compress)}
function Read-BootstrapSeedSource {param($Source,[switch]$Live) if(-not $Live){throw 'FIXTURE_RECOVERY_IMAGE_GUARDS_PASSED'};@{}}
function Read-D291ReturnedBranch {throw 'FIXTURE_BOOTSTRAP_IMAGE_GUARDS_PASSED'}
function Read-BootstrapFrozenIntent {@{pair=@{registryImage=$SuccessorRegistryImage};attempt=@{runtime=@{registryReleaseNonce=$RegistryReleaseNonce}};check=@{binding=@{sourceSha=$SourceSha}}}}
$SourceSha='c'*40;$script:Image='sha256:'+('a'*64);$SuccessorRegistryImage='sha256:'+('b'*64)
$BootstrapRegistryImage=$SuccessorRegistryImage
$SuccessorRegistryProfileSha256='d'*64
$RegistryReleaseNonce='12345678-1234-4234-8234-123456789abc';$script:RegistryBoundReleaseNonce=$RegistryReleaseNonce
$EnrollmentPreviewRecord='fixture-preview.json';$ExpandingEnrollmentRecord='fixture-check.json'
$Source=@{runtime=@{image=('sha256:'+('e'*64));registryReleaseNonce='87654321-4321-4321-8321-123456789abc';maintenanceGeneration=11}}
$Normal=@{schema='fortis-successor-maintenance-publication-v2';state='Committed';digest=('f'*64);record=@{phase='NORMAL';generation=11}}
$script:Shape=''
function Docker-Json {
    param($Arguments)
    $id=$Arguments[-1]
    $rev=if($id -ceq $Source.runtime.image){'a15358777a5a240ebe570baab43e26e31d6f3a46'}else{$SourceSha}
    $uid=if($id -ceq $SuccessorRegistryImage){'20002:20002'}else{'10001:10001'}
    # Parse actual JSON DTO rather than a hashtable that supplies missing keys as null.
    ('{"Id":"'+$id+'","Os":"linux","Architecture":"amd64","Config":{"User":"'+$uid+'","Labels":{"org.opencontainers.image.revision":"'+$rev+'"}'+$script:Shape+'}}')|ConvertFrom-Json
}
function Expect-Guard {
    param([scriptblock]$Run,[string]$Expected)
    $caught=$false
    try { $null=& $Run } catch { if($_.Exception.Message -cne $Expected){throw};$caught=$true }
    if(-not $caught){throw ('FIXTURE_EXPECTED_'+$Expected)}
}
$routes=@(
    @{run={Read-ExpandingPremergeInput $Source};pass='FIXTURE_PREVIEW_IMAGE_GUARDS_PASSED';deny='RELEASE_EXPANDING_PREMERGE_IMAGE_CHANGED'},
    @{run={Read-ExpandingCompatibility $Source};pass='FIXTURE_CHECK_IMAGE_GUARDS_PASSED';deny='RELEASE_EXPANDING_CHECK_SOURCE_CHANGED'},
    @{run={Invoke-OrdinaryPreparation $Source};pass='FIXTURE_ORDINARY_PREPARE_IMAGE_GUARDS_PASSED';deny='RELEASE_ORDINARY_PREPARE_IMAGE_CHANGED'},
    @{run={Read-OrdinarySuccessorCompatibility $Source $Normal};pass='FIXTURE_ORDINARY_CHECK_IMAGE_GUARDS_PASSED';deny='RELEASE_SUCCESSOR_ORDINARY_IMAGE_CHANGED'},
    @{run={Read-BootstrapCompatibility $Source};pass='FIXTURE_BOOTSTRAP_IMAGE_GUARDS_PASSED';deny='RELEASE_SUCCESSOR_BOOTSTRAP_IMAGE_CHANGED'},
    @{run={Invoke-BootstrapFrozenPair $Source 'fixture' 'fixture'};pass='FIXTURE_RECOVERY_IMAGE_GUARDS_PASSED';deny='RELEASE_SUCCESSOR_BOOTSTRAP_IMAGE_CHANGED'}
)
foreach($shape in @('',',"Entrypoint":null',',"Entrypoint":[]',',"Entrypoint":["python"]',',"Entrypoint":[""]',',"Entrypoint":[null]',',"Entrypoint":""',',"Entrypoint":false',',"Entrypoint":{}',',"Entrypoint":0')){
    $script:Shape=$shape
    $accept=$shape -cin @('',',"Entrypoint":null',',"Entrypoint":[]')
    foreach($route in $routes){
        $expected=if($accept){$route.pass}else{$route.deny}
        Expect-Guard $route.run $expected
    }
    $row=('{"Id":"fixture","Name":"/fixture","Image":"fixture","Mounts":[],"NetworkSettings":{"Networks":{}},"State":{"Status":"created","Health":{"Status":"starting"}},"HostConfig":{},"Config":{"User":"10001:10001","WorkingDir":"/opt/fortis","Healthcheck":{},"Cmd":["python"],"Env":[]'+$shape+'}}')|ConvertFrom-Json
    if($accept){
        $public=Public-Inspect $row
        if($null -ne $public.Config.Entrypoint -and ($public.Config.Entrypoint -isnot [array] -or $public.Config.Entrypoint.Count -ne 0)){throw 'FIXTURE_PUBLIC_ENTRYPOINT'}
    }else{Expect-Guard {Public-Inspect $row} 'PILOT_ENTRYPOINT_INVALID'}
}
# Invalid parent object cannot be mistaken for an absent optional member.
foreach($invalid in @($null,$false,0,'',@('x'))){
    if(Test-InspectEmptyArrayField $invalid Entrypoint){throw 'FIXTURE_INVALID_CONFIG_ACCEPTED'}
}
# Dictionary fixtures and actual JSON objects agree.
foreach($config in @(@{},@{Entrypoint=$null},@{Entrypoint=@()})){
    if(-not (Test-InspectEmptyArrayField $config Entrypoint)){throw 'FIXTURE_DICTIONARY_SHAPE'}
}
$publicRow=ConvertFrom-Json '{"Id":"fixture","Name":"/fixture","Image":"fixture","Mounts":[],"NetworkSettings":{"Networks":{}},"State":{"Status":"created"},"HostConfig":{},"Config":{"User":"10001:10001","WorkingDir":"/opt/fortis","Healthcheck":{},"Cmd":["python"],"Env":[]}}'
if((Public-Inspect $publicRow).State.Health.Status -cne ''){throw 'FIXTURE_HEALTH_OMISSION'}
$publicRow.State|Add-Member -NotePropertyName Health -NotePropertyValue @{Status=$false}
Expect-Guard {Public-Inspect $publicRow} 'PILOT_HEALTH_INSPECT_INVALID'
$publicRow.State.PSObject.Properties.Remove('Health')
$publicRow.HostConfig|Add-Member -NotePropertyName CapAdd -NotePropertyValue @('')
Expect-Guard {Public-Inspect $publicRow} 'PILOT_CAP_ADD_INVALID'
# Container validator exercises created, running and exited (Apply/recovery).
$nonce=$RegistryReleaseNonce;$suffix=$nonce.Replace('-','');$profile='d'*64
$cmd=@('python','-m','fortis_approvals.registry.local_candidate_read_service','--owner-config','/run/fortis-registry-runtime/profile.json','--expected-profile-sha256',$profile)
$mounts=@(foreach($m in @(
    @(('fortis-registry-state-e13b-'+$suffix),'/run/fortis-registry-state',$true),
    @(('fortis-registry-config-e13b-'+$suffix),'/run/fortis-registry-runtime',$false),
    @(('fortis-registry-read-'+$suffix),'/run/fortis-registry-read',$true),
    @(('fortis-registry-source-evidence-'+$suffix),'/run/fortis-registry-source-evidence',$false),
    @(('fortis-registry-source-'+$suffix),'/run/fortis-registry-source',$false),
    @('fortis-r7-maintenance-interlock-v3','/run/r7-maintenance',$false),
    @('fortis-r7-maintenance-anchor-v3','/run/r7-maintenance-anchor',$false))){
    @{Type='volume';Name=$m[0];Source=('/var/lib/docker/volumes/'+$m[0]+'/_data');Destination=$m[1];RW=$m[2]}
})
foreach($status in @('created','running','exited')){
    $fixture=@{Id=('1'*64);Name=('/fortis-registry-successor-'+$suffix);Image=$SuccessorRegistryImage;Path='python';Args=@($cmd[1..($cmd.Count-1)]);Mounts=$mounts
        State=@{Status=$status;StartedAt='0001-01-01T00:00:00Z'}
        Config=@{User='20002:20002';Cmd=$cmd;Labels=@{'org.opencontainers.image.revision'=$SourceSha}}
        HostConfig=@{NetworkMode='none';RestartPolicy=@{Name='no';MaximumRetryCount=0};Init=$true;ReadonlyRootfs=$true;Privileged=$false;CapDrop=@('ALL');SecurityOpt=@('no-new-privileges:true');PidsLimit=64;Memory=536870912}}
    $row=ConvertFrom-Json (ConvertTo-Json -InputObject $fixture -Depth 12)
    Assert-CorrectiveRegistryContainer $row $nonce $SuccessorRegistryImage $profile writer $SourceSha -Status $status -LatestPin
    $row.Config|Add-Member -NotePropertyName Entrypoint -NotePropertyValue @('')
    Expect-Guard {Assert-CorrectiveRegistryContainer $row $nonce $SuccessorRegistryImage $profile writer $SourceSha -Status $status -LatestPin} 'RELEASE_CORRECTIVE_REGISTRY_CONTAINER_CHANGED'
    $row.Config.Entrypoint=@();$row.HostConfig|Add-Member -NotePropertyName CapAdd -NotePropertyValue @('')
    Expect-Guard {Assert-CorrectiveRegistryContainer $row $nonce $SuccessorRegistryImage $profile writer $SourceSha -Status $status -LatestPin} 'RELEASE_CORRECTIVE_REGISTRY_CONTAINER_CHANGED'
}
# Actual controller input branch: a legacy head vs. the final real merge
# of a manual delivery. Stop at the next external boundary, never execute Docker.
$script:Shape=''
$EnrollmentPreviewSha256='1'*64
$IncumbentAdmissionRecord='fixture-admission.json'
function Read-PublisherActivationVolume { $null }
function Read-MachinePowerShellVolume { $null }
function Image-Registry-Source-Digest {param($ImageId) '2'*64}
function Get-FileHash {param($LiteralPath,$Algorithm) @{Hash=$EnrollmentPreviewSha256}}
function Read-Private {
    param($Path)
    if($Path.EndsWith('fixture-admission.json')){throw 'FIXTURE_PREVIEW_INPUT_GUARDS_PASSED'}
    return $script:PreviewSpec
}
$OldBase='a15358777a5a240ebe570baab43e26e31d6f3a46'
$script:PreviewSpec=ConvertFrom-Json (ConvertTo-Json -Depth 8 @{
    schema='fortis-first-enrollment-preview-v1'
    proposal=@{baseSha=$OldBase;headSha=$SourceSha}
    enrollment=@{sourceDigest=('2'*64)}
})
Expect-Guard {Read-ExpandingPremergeInput $Source} 'FIXTURE_PREVIEW_INPUT_GUARDS_PASSED'
$script:PreviewSpec=ConvertFrom-Json (ConvertTo-Json -Depth 8 @{
    schema='fortis-first-enrollment-preview-v2'
    proposal=@{baseSha=('3'*40);headSha=('4'*40)}
    delivery=@{edges=@(
        @{proposal=@{baseSha=$OldBase};observation=@{mergeSha=('3'*40)}},
        @{proposal=@{baseSha=('3'*40)};observation=@{mergeSha=$SourceSha}}
    )}
    enrollment=@{sourceDigest=('2'*64)}
})
Expect-Guard {Read-ExpandingPremergeInput $Source} 'FIXTURE_PREVIEW_INPUT_GUARDS_PASSED'
$script:PreviewSpec.delivery.edges[1].observation.mergeSha='4'*40
Expect-Guard {Read-ExpandingPremergeInput $Source} 'RELEASE_EXPANDING_PREMERGE_INPUT_CHANGED'
$script:PreviewSpec.delivery.edges[1].observation.mergeSha=$SourceSha
$script:PreviewSpec.delivery.edges[0].proposal.baseSha='9'*40
Expect-Guard {Read-ExpandingPremergeInput $Source} 'RELEASE_EXPANDING_PREMERGE_INPUT_CHANGED'
$script:PreviewSpec.delivery.edges=@()
Expect-Guard {Read-ExpandingPremergeInput $Source} 'RELEASE_MANUAL_DELIVERY_CHAIN_CHANGED'
'FORTIS_MANUAL_DELIVERY_CONTROLLER_INPUT_FIXTURES_PASS'
# UC-GW-004: inventory is not Gateway admission; preserve all mounts/IDs.
. (Join-Path $PSScriptRoot '../deploy/Provider-Credentials.ps1')
$Ids=@(('a'*64),('b'*64),('c'*64))
$Rows=@(
    @{Id=$Ids[0];State=@{Status='running'};Config=@{Entrypoint=$null};HostConfig=@{CapAdd=$null};Mounts=@(
        @{Type='volume';Name='fortis-github-pilot-token-fixture';Source='/var/lib/docker/volumes/fortis-github-pilot-token-fixture/_data';Destination='/run/github-token';RW=$false})},
    @{Id=$Ids[1];State=@{Status='running'};Config=@{Entrypoint=@('proxy');Env=@('DO_NOT_EXPORT=fixture')};HostConfig=@{CapAdd=@('CAP_NET_BIND_SERVICE')};Mounts=@(
        @{Type='bind';Source='/srv/proxy';Destination='/etc/proxy';RW=$false},
        @{Type='tmpfs';Source='';Destination='/tmp';RW=$true})},
    @{Id=$Ids[2];State=@{Status='exited'};Config=@{Entrypoint=@('sleep')};HostConfig=@{CapAdd=$null};Mounts=@()}
)
$script:CredentialFixtureRows=$Rows
$script:CredentialFixtureIds=$Ids
function Docker-Text {
    param([string[]]$Arguments)
    if(($Arguments -join ' ') -ceq 'ps -aq --no-trunc'){return ($script:CredentialFixtureIds -join "`n")}
    if($Arguments.Count -ge 4 -and ($Arguments[0..2] -join ' ') -ceq 'inspect --type container'){
        $Requested=$Arguments[3..($Arguments.Count-1)]
        return (ConvertTo-Json -InputObject @($script:CredentialFixtureRows|Where-Object{$Requested -ccontains $_.Id}) -Depth 12 -Compress)
    }
    throw 'FIXTURE_UNEXPECTED_DOCKER'
}
$Inventory=@(Credential-Inventory)
if($Inventory.Count -ne 3 -or $Inventory[0].Id -cne $Ids[0] -or
   $Inventory[1].Id -cne $Ids[1] -or $Inventory[2].State.Status -cne 'exited' -or
   $Inventory[0].Mounts.Count -ne 1 -or $Inventory[1].Mounts.Count -ne 2 -or $Inventory[2].Mounts.Count -ne 0 -or
   $Inventory[1].Mounts[0].Source -cne '/srv/proxy' -or -not $Inventory[1].Mounts[1].RW -or
   (ConvertTo-Json -InputObject $Inventory -Depth 12 -Compress) -match 'Entrypoint|CapAdd|DO_NOT_EXPORT'){
    throw 'FIXTURE_CREDENTIAL_INVENTORY_SCOPE'
}
# The original strict target guard is untouched.
$row=ConvertFrom-Json (ConvertTo-Json -InputObject $Rows[1] -Depth 12)
Expect-Guard {Public-Inspect $row} 'PILOT_ENTRYPOINT_INVALID'
$row.Config.Entrypoint=$null
Expect-Guard {Public-Inspect $row} 'PILOT_CAP_ADD_INVALID'
# Retain a stopped writer and parent/subpath bind aliases, never filter them.
$Rows[2].Mounts=@(@{Type='bind';Source='/var/lib/docker/volumes';Destination='/retained';RW=$true})
$Inventory=@(Credential-Inventory)
if($Inventory[2].Mounts[0].Source -cne '/var/lib/docker/volumes' -or -not $Inventory[2].Mounts[0].RW){
    throw 'FIXTURE_CREDENTIAL_ALIAS_LOST'
}
$Rows[2].Mounts[0].RW='false'
Expect-Guard {Credential-Inventory} 'CREDENTIAL_CONTAINER_INVENTORY_INVALID'
$Rows[2].Mounts[0].RW=$true
$Rows[2].Mounts[0].Source=$null
Expect-Guard {Credential-Inventory} 'CREDENTIAL_CONTAINER_INVENTORY_INVALID'
$Rows[2].Mounts[0].Source='/var/lib/docker/volumes'
$Rows[2].Mounts[0].Type='volume'
Expect-Guard {Credential-Inventory} 'CREDENTIAL_CONTAINER_INVENTORY_INVALID'
$Rows[2].Mounts=@()
$Rows[2].State.Status='unknown'
Expect-Guard {Credential-Inventory} 'CREDENTIAL_CONTAINER_INVENTORY_INVALID'
$Rows[2].State.Status='exited'
$script:CredentialFixtureIds=@($Ids[0],$Ids[1],('d'*64))
Expect-Guard {Credential-Inventory} 'PILOT_CONTAINER_INVENTORY_INVALID'
$script:CredentialFixtureIds=@($Ids[0],$Ids[0])
Expect-Guard {Credential-Inventory} 'PILOT_CONTAINER_INVENTORY_INVALID'
$script:CredentialFixtureIds=@()
Expect-Guard {Credential-Inventory} 'CREDENTIAL_CONTAINER_INVENTORY_INVALID'
'FORTIS_CREDENTIAL_INVENTORY_SCOPE_FIXTURES_PASS'
'FORTIS_DOCKER_METADATA_STRICTMODE_FIXTURES_PASS'
