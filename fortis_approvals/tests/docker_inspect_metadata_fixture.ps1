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
# v3 continuation permits a new well-formed predecessor at this local input
# boundary. Actual predecessor/contiguous proof belongs to protected_transition.
$script:PreviewSpec.delivery.edges[0].proposal.baseSha='9'*40
Expect-Guard {Read-ExpandingPremergeInput $Source} 'FIXTURE_PREVIEW_INPUT_GUARDS_PASSED'
$script:PreviewSpec.delivery.edges[0].proposal.baseSha='9'*39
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
# UC-GW-004 recovery: execute actual orchestration, mock only external host
# boundaries. No Docker/DB/provider I/O, no actual owner credentials.
& {
    $Rotate=$true;$CredentialName='';$Config='';$Probes='';$AttemptRecord=''
    $Service='github';$Action='Credential';$SourceRoot='fixture-root'
    $ReleaseBase=Join-Path ([IO.Path]::GetTempPath()) ('credential-fixture-'+[Guid]::NewGuid().ToString('N'))
    $script:Image='sha256:'+('a'*64)
    $Volume='fortis-github-pilot-token-'+('b'*32)
    $Runtime=@{pilotId=('a'*64);pilotName='fortis-gateway';image=$script:Image;tokenVolume=$Volume;repository='fixture/repo'}
    function Get-Command {param($Name,$CommandType) @{Source='fixture-git.exe'}}
    function Private-Process {param($Arguments,$InputText,$Executable)
        if($Arguments[-1] -ceq '--show-current'){return 'main'}
        if($Arguments[-1] -ceq '--porcelain'){return ''}
        throw 'FIXTURE_UNEXPECTED_PROCESS'
    }
    function Get-SourceRecord {@{path='fixture-source';hash=('f'*64);runtime=$Runtime}}
    function Get-FileHash {param($LiteralPath,$Algorithm) @{Hash=('f'*64)}}
    function Protect-Directory {}
    function Write-Private {param($Path,$Value)
        if($Value -is [Collections.IDictionary] -and $Value.Contains('phase')){
            $script:RecoveryFixture.record=ConvertFrom-Json (ConvertTo-Json -InputObject $Value -Depth 15)
        }
    }
    function Read-Host {param($Prompt,[switch]$AsSecureString)
        if(-not $AsSecureString){throw 'FIXTURE_INSECURE_PROMPT'}
        ConvertTo-SecureString 'synthetic_fake_credential_for_fixture_only' -AsPlainText -Force
    }
    function Container {param($Identity)
        if($Identity -ceq 'fortis-approvals-gateway'){return $script:RecoveryFixture.legacy}
        if($Identity -cne $Runtime.pilotId){throw 'FIXTURE_UNKNOWN_TARGET'}
        $script:RecoveryFixture.primary
    }
    function Admit {param($C,$P,[switch]$AllowUnhealthy,[switch]$CredentialRecovery)
        if(-not $AllowUnhealthy -or -not $CredentialRecovery -or $C.Id -cne $P.pilotId){throw 'FIXTURE_RECOVERY_ADMISSION'}
        $script:RecoveryFixture.calls.Add('admit')
    }
    function Release-Production-Baseline { 'fixture-legacy-stopped' }
    function Credential-Identity {param($C) $C.signature}
    function Credential-Inventory { $script:RecoveryFixture.primary;$script:RecoveryFixture.legacy }
    function Assert-OnlyWriter {param($V)
        if($V -cne $Volume){throw 'FIXTURE_WRONG_VOLUME'}
        if($script:RecoveryFixture.mode -ceq 'writer' -and $script:RecoveryFixture.calls.Contains('stop')){throw 'FIXTURE_WRITER'}
        $script:RecoveryFixture.calls.Add('writers')
    }
    function Credential-Helper {param($Payload,$TokenVolume,[switch]$Writable)
        $F=$script:RecoveryFixture
        $F.calls.Add($Payload.action)
        switch -CaseSensitive ($Payload.action){
            'plan' {
                if($Payload.stopped -and $F.mode -ceq 'new-consumer'){throw 'FIXTURE_NEW_CONSUMER'}
                $StateVolume='fixture-state'
                if($Payload.stopped -and $F.mode -ceq 'target-changed'){$StateVolume='different-state'}
                return [pscustomobject]@{service='github';tokenVolume=$Volume;targets=@([pscustomobject]@{id=$Runtime.pilotId;role='review';stateVolume=$StateVolume})}
            }
            'status' {return @{generation=('e'*64)}}
            'replace' {
                if(-not $Writable -or $TokenVolume -cne $Volume -or $Payload.expectedGeneration -cne ('e'*64) -or
                   $F.primary.State.Status -cne 'exited'){throw 'FIXTURE_UNSAFE_REPLACE'}
                $F.replacements++
                return @{status='REPLACED';generation=('d'*64)}
            }
            default {throw 'FIXTURE_HISTORY_OR_UNEXPECTED_HELPER'}
        }
    }
    function Docker-Text {param($Arguments)
        $F=$script:RecoveryFixture
        if($Arguments[-1] -cne $Runtime.pilotId){throw 'FIXTURE_UNRELATED_CONTAINER'}
        if($Arguments[0] -ceq 'stop'){
            $F.calls.Add('stop')
            if($F.mode -ceq 'stop-fails'){throw 'FIXTURE_STOP_FAILED'}
            if($F.mode -cne 'not-stopped'){$F.primary.State.Status='exited'}
            if($F.mode -ceq 'signature-changed'){$F.primary.signature='changed'}
        }elseif($Arguments[0] -ceq 'start'){
            $F.calls.Add('start');$F.primary.State.Status='running'
        }else{throw 'FIXTURE_UNEXPECTED_DOCKER'}
    }
    function Wait-Healthy {param($Id)
        if($script:RecoveryFixture.replacements -ne 1 -or $Id -cne $Runtime.pilotId){throw 'FIXTURE_PRE_REPLACEMENT_HEALTH'}
        $script:RecoveryFixture.calls.Add('health')
    }
    function Repo-JSON {throw 'FIXTURE_PRE_REPLACEMENT_GATEWAY_API'}
    function Python-Code {param($Arguments,$Code,$InputText)
        $F=$script:RecoveryFixture
        if($F.replacements -ne 1 -or $F.primary.State.Status -cne 'running'){throw 'FIXTURE_PRE_REPLACEMENT_AUTH'}
        $F.calls.Add('auth')
        if($F.mode -ceq 'auth-fails'){return '{"authenticated":false}'}
        '{"authenticated":true}'
    }
    function Credential-Readback {param($Provider,$R)
        $F=$script:RecoveryFixture
        if($F.replacements -ne 1 -or -not $F.calls.Contains('auth')){throw 'FIXTURE_PRE_REPLACEMENT_READBACK'}
        $F.calls.Add('readback')
        if($F.mode -ceq 'readback-fails'){throw 'FIXTURE_READBACK_FAILED'}
        @{checks=@(@{role='review';read=$true})}
    }
    foreach($Case in @('running','exited','stop-fails','not-stopped','writer','new-consumer','target-changed','signature-changed','auth-fails','readback-fails','stopped-writer')){
        $Initial=if($Case -cin @('exited','stopped-writer')){'exited'}else{'running'}
        $Mode=if($Case -ceq 'stopped-writer'){'new-consumer'}else{$Case}
        $script:RecoveryFixture=@{mode=$Mode;replacements=0;record=$null;calls=[Collections.Generic.List[string]]::new()
            primary=[pscustomobject]@{Id=$Runtime.pilotId;State=@{Status=$Initial;Health=@{Status='unhealthy'}};signature='same'}
            legacy=[pscustomobject]@{Id=('c'*64);State=@{Status='exited'};signature='legacy'}}
        $Succeeded=$false
        try{$null=Put-ProviderCredential github;$Succeeded=$true}catch{
            if($_.Exception.Message -cnotmatch '^(FIXTURE_|CREDENTIAL_)'){throw}
        }
        $F=$script:RecoveryFixture
        $ExpectedSuccess=$Case -cin @('running','exited')
        $ExpectedWrite=$Case -cin @('running','exited','auth-fails','readback-fails')
        if($Succeeded -ne $ExpectedSuccess -or $F.replacements -ne [int]$ExpectedWrite -or
           $F.legacy.State.Status -cne 'exited' -or ($ExpectedSuccess -and
            ($F.record.phase -cne 'Complete' -or $F.primary.State.Status -cne 'running' -or
             -not $F.record.authenticationPostflight -or -not $F.calls.Contains('readback'))) -or
           (-not $ExpectedSuccess -and $null -ne $F.record -and $F.record.phase -ceq 'Complete')){
            throw ('FIXTURE_RECOVERY_OUTCOME_'+$Case)
        }
        if($Case -ceq 'running' -and $F.calls.IndexOf('stop') -gt $F.calls.IndexOf('replace')){throw 'FIXTURE_STOP_ORDER'}
        if($Case -ceq 'exited' -and $F.calls.Contains('stop')){throw 'FIXTURE_ALREADY_STOPPED'}
        if($Case -ceq 'stopped-writer' -and $F.calls.Contains('start')){throw 'FIXTURE_RESTART_ON_PREWRITE_FAILURE'}
        if($Case -cin @('auth-fails','readback-fails') -and $F.record.credentialChanged -ne $true){throw 'FIXTURE_WRITE_RECEIPT_LOST'}
    }
    'FORTIS_CREDENTIAL_RECOVERY_ORCHESTRATION_FIXTURES_PASS'
}
# Actual admission branch preserves the strict State-Helper container DTO
# while preventing credential recovery from becoming another release route.
& {
    foreach($FunctionName in @('Admit','Read-BootstrapMainFlag','Read-MachinePowerShellBinding',
        'Read-MachinePowerShellVolume','Read-MachinePowerShellDigest','Read-ReleaseHandoffFlag')){
        $Node=$ast.Find({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq $FunctionName},$false)
        if(-not $Node){throw ('MISSING_FUNCTION '+$FunctionName)}
        . ([scriptblock]::Create($Node.Extent.Text))
    }
    $Action='Credential';$Service='github';$Rotate=$true
    $RunId='a'*32;$Name='fortis-github-pilot-'+$RunId
    $P=[ordered]@{runId=$RunId;pilotId=('b'*64);pilotName='fortis-gateway';originalPilotName=$Name;restartPolicy='unless-stopped'
        image=('sha256:'+('c'*64));stateVolume='fixture-state';tokenVolume='fixture-token';owner='fixture';repository='fixture'
        filePrBranch='';ciReads=$false;nativeWorktree=$false;requiredWorkflows='';bootstrapTask='';vaultVolume=''
        extensionsConfig='';releaseNonce='fixture-nonce';registryDelivery=@{profileDigest='fixture-profile';generation='fixture-generation'}
        maintenanceGeneration='fixture-generation'}
    $C=[pscustomobject]@{Id=$P.pilotId;Name='/fortis-gateway';Image=$P.image;State=@{Status='exited'}
        Config=@{Labels=@{'io.fortis.review-update'=$RunId}};HostConfig=@{RestartPolicy=@{Name='unless-stopped';MaximumRetryCount=0}}}
    $script:RecoveryAdmission=@{phase='NORMAL';state='Committed';calls=0;materialCalls=0;badMaterial=$false;badStatic=$false}
    function Public-Inspect {param($C) [pscustomobject]@{Name=$C.Name;Config=@{Env=@('FORTIS_RELEASE_NONCE=fixture-nonce')};HostConfig=@{RestartPolicy=@{Name='unless-stopped';MaximumRetryCount=0}}}}
    function Read-DynamicRepositoriesFlag {$false}
    function Read-CiControlRepositories {''}
    function Read-CdReadRepositories {''}
    function Read-OwnerShellFlag {$false}
    function Read-PublisherActivationVolume {''}
    function Image-MachinePowerShell-Preflight {param($ImageId,$Name)
        if($ImageId -cne $P.image -or $Name -cne $P.machinePowerShellVolume){throw 'FIXTURE_WRONG_MATERIAL_READER'}
        $script:RecoveryAdmission.materialCalls++
        if($script:RecoveryAdmission.badMaterial){return ('e'*64)}
        return $P.machinePowerShellDigest
    }
    function Read-GatewayNetworks {$null}
    function Read-RegistryMountBinding {@{readerVolume='fixture-reader';socketVolume='fixture-socket';releaseNonce='fixture-nonce';profileDigest='fixture-profile'}}
    function Test-SuccessorLatestDelivery {$true}
    function Read-SuccessorRuntimePublication {@{state=$script:RecoveryAdmission.state;digest=('f'*64);record=@{phase=$script:RecoveryAdmission.phase}}}
    function Image-RegistrySuccessor-Preflight {throw 'FIXTURE_LIVE_REGISTRY_PRECHECK'}
    function State-Helper {param($Payload)
        if($Payload.action -cne 'admit' -or $Payload.expected.requireHealthy -ne $false -or
           $Payload.expected.id -cne $P.pilotId -or $Payload.expected.registryReaderVolume -cne 'fixture-reader' -or
           $Payload.expected.name -cne $Name -or $Payload.container.HostConfig.RestartPolicy.Name -cne 'no'){
            throw 'FIXTURE_STATIC_ADMISSION_NOT_PRESERVED'
        }
        $script:RecoveryAdmission.calls++
        if($P.Contains('machineMaterialNonce')){
            if($Payload.expected.machinePowerShellVolume -cne $P.machinePowerShellVolume -or
               $Payload.expected.machinePowerShellDigest -cne $P.machinePowerShellDigest -or
               $Payload.expected.machineMaterialNonce -cne $P.machineMaterialNonce -or
               $Payload.expected.releaseHandoff -ne $true){throw 'FIXTURE_SUCCESSOR_MATERIAL_ADMISSION_NOT_PRESERVED'}
        }
        if($script:RecoveryAdmission.badStatic){throw 'FIXTURE_STATIC_ADMISSION_DENIED'}
    }
    # Keep the existing no-machine incumbent fixture and test the adopted successor.
    Admit $C $P -AllowUnhealthy -CredentialRecovery
    $P.machineMaterialNonce='12345678-1234-4234-8234-123456789abc'
    $P.machinePowerShellVolume='fortis-r7-machine-powershell-'+$P.machineMaterialNonce.Replace('-','')
    $P.machinePowerShellDigest='d'*64;$P.releaseHandoff=$true
    Admit $C $P -AllowUnhealthy -CredentialRecovery
    $script:RecoveryAdmission.phase='DRAINING'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'CREDENTIAL_MAINTENANCE_ACTIVE'
    $script:RecoveryAdmission.phase='NORMAL';$script:RecoveryAdmission.state='Prepared'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'CREDENTIAL_MAINTENANCE_ACTIVE'
    $script:RecoveryAdmission.state='Committed';$script:RecoveryAdmission.badMaterial=$true
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'RELEASE_MACHINE_POWERSHELL_CONTENT_CHANGED'
    $script:RecoveryAdmission.badMaterial=$false;$script:RecoveryAdmission.badStatic=$true
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'FIXTURE_STATIC_ADMISSION_DENIED'
    $script:RecoveryAdmission.badStatic=$false
    $Action='Apply'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    $Action='Credential';$Service='other'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    $Service='github';$Rotate=$false
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    $Rotate=$true
    Expect-Guard {Admit $C $P -CredentialRecovery} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery -RegistryReturnSource} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery -AllowPendingIngress} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    Expect-Guard {Admit $C $P -AllowUnhealthy -CredentialRecovery -MountPreflightImageId $P.image} 'CREDENTIAL_RECOVERY_ADMISSION_SCOPE_INVALID'
    Expect-Guard {Admit $C $P -AllowUnhealthy} 'FIXTURE_LIVE_REGISTRY_PRECHECK'
    if($script:RecoveryAdmission.calls -ne 7 -or $script:RecoveryAdmission.materialCalls -ne 5){throw 'FIXTURE_STATIC_ADMISSION_COUNT'}
    'FORTIS_CREDENTIAL_RECOVERY_ADMISSION_FIXTURES_PASS'
}
'FORTIS_DOCKER_METADATA_STRICTMODE_FIXTURES_PASS'
