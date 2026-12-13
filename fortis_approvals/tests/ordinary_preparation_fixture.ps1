$ErrorActionPreference='Stop'
# Load the same owning metadata guard used by the controller, not a mock.
$metadataAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Run-GitHub-Pilot-E2E.ps1'),[ref]$null,[ref]$null)
$metadataNode=$metadataAst.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq 'Test-InspectEmptyArrayField'},$false)
if(-not $metadataNode){throw 'METADATA_GUARD_MISSING'}
. ([scriptblock]::Create($metadataNode.Extent.Text))

Set-StrictMode -Version Latest
$script:TypedPreparation=$false
$path=Join-Path $PWD 'fortis_approvals/deploy/Manage-Integrations.ps1'
$CorrectiveStock=$env:FORTIS_TEST_CORRECTIVE_STOCK
$script:CorrectiveRegistration=$null
if($CorrectiveStock){
    $path=$CorrectiveStock
    $script:CorrectiveRegistration=Get-Content -LiteralPath $env:FORTIS_TEST_CORRECTIVE_REGISTRATION -Raw|ConvertFrom-Json
    $script:CorrectiveControllerHash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if($script:CorrectiveControllerHash -cne '71113a43acebf66c5c142467e028d998af93bb3b6ee42cfd93c05e76f94ed54f'){
        throw 'FIXTURE_WRONG_INCUMBENT'
    }
}

$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
$node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-OrdinaryPreparation'},$true)
. ([scriptblock]::Create($node.Extent.Text))
# Host APIs are exclusively fixtures. No Docker, filesystem or provider effects.
function Docker-Text {throw 'UNEXPECTED_DOCKER'}
function Private-Process {throw 'UNEXPECTED_PROCESS'}
function Read-Private {throw 'UNEXPECTED_READ'}
function Write-Private {throw 'UNEXPECTED_WRITE'}

function Assert-Release-Production {}
function Assert-NativeRepoRead {}
function Assert-CorrectiveTargetHolders {}
function Assert-ReleaseVolumeHolders {}
function Assert-Volume {}
function Assert-SuccessorRuntimeDelivery {}
function ConvertTo-BoundedReleaseJson {param($Value) ConvertTo-Json $Value -Compress -Depth 30}
function Same-ExpandingJson {param($A,$B) (ConvertTo-Json $A -Compress -Depth 30) -ceq (ConvertTo-Json $B -Compress -Depth 30)}
$script:Image='sha256:'+('a'*64);$SuccessorRegistryImage='sha256:'+('b'*64)
$SourceSha='c'*40;$RegistryReleaseNonce='12345678-1234-4234-8234-123456789abc'
$OrdinaryPeerKeySha256='d'*64;$OrdinaryFrameKeySha256='e'*64;$OrdinaryReleaseId=''
$Source=@{hash=('f'*64);runtime=@{image=('sha256:'+('1'*64));registryReleaseNonce='87654321-1234-4234-8234-123456789abc';registryProfileDigest=('2'*64);registryDelivery=@{};stateVolume='incumbent-state';registryReaderVolume='incumbent-reader'}}
$script:Normal=@{schema='fortis-successor-maintenance-publication-v2';state='Committed';record=@{phase='NORMAL'};digest=('3'*64)}
$script:CP=@{sourceRevision=12;sourceCursor=$SourceSha;snapshotRevision=21;eventDigest=('4'*64);profileDigest=('5'*64)}
$script:GP='6'*64;$script:RP='7'*64
$script:Calls=[System.Collections.Generic.List[string]]::new()
$script:FailPrepareWrite=$false;$script:SavedPreparation=$null
$script:Roots=[ordered]@{preparedRegistry=@{device=1;inode=1};registry=@{device=1;inode=2};state=@{device=1;inode=3};backup=@{device=1;inode=4};validator=@{device=1;inode=5};socket=@{device=1;inode=6};evidence=@{device=1;inode=7};preparedGateway=@{device=1;inode=8};gateway=@{device=1;inode=9}}
function Docker-Json {param($Args2) $I=$Args2[2];@{Id=$I;Os='linux';Architecture='amd64';Config=@{User=$(if($I -ceq $SuccessorRegistryImage){'20002:20002'}else{'10001:10001'});Entrypoint=@();Labels=@{'org.opencontainers.image.revision'=$SourceSha}}}}
function Read-OrdinarySuccessorSource {@{receiver=@{profileDigest=('8'*64)}}}
function Read-SuccessorPublication {@{anchor=$script:Normal}}
function Image-RegistrySuccessor-Preflight {param($ImageId,$ReleaseNonce,$InterlockDigest,[switch]$LatestPin) @{registryCheckpoint=$script:CP}}
function Receipt {param($Volume,[switch]$Exact,[switch]$ExactClaimed,[switch]$ExactApproved) @{digest='receipt'}}
function Image-Registry-Source-Digest {param($ImageId) if($ImageId -ceq $script:Image){'9'*64}else{'0'*64}}
function Read-OrdinarySuccessorCompatibility {
    param($Source,$Publication,[string]$RegisteredReleaseId='',$PreparationAuthorization=$null,$PreparationIntentVersion=1)
    if($SuccessorRegistryProfileSha256 -cne $script:RP -or $script:RegistryBoundReleaseNonce -cne $RegistryReleaseNonce -or $script:RegistryGatewaySourceDigest -cne ('9'*64)){throw 'CONSUMER_DTO_CHANGED'}
    $Result=@{intent=@{compatibility=@{gateway=@{profileDigest=$script:GP};registry=@{checkpoint=$script:CP};roots=$script:Roots}}}
    if($script:CorrectiveRegistration -and ($RegisteredReleaseId -cne $script:CorrectiveRegistration.releaseId -or
       $PreparationIntentVersion -ne 2 -or -not $PreparationAuthorization.attemptId)){
        throw 'FIXTURE_PROTECTED_COMPATIBILITY_CHANGED'
    }
    if($RegisteredReleaseId){
        $Result.checkMaterial=@{gateway=@{fixtureRelease=$RegisteredReleaseId};executor=@{fixtureRelease=$RegisteredReleaseId}}
    }
    return $Result
}
function Python-Code {
    param($Arguments,$Code,$InputText)
    $D=ConvertFrom-Json $InputText
    $role=if($Code.Contains('prepare_ordinary_registry_material')){'registry'}else{'gateway'}
    $script:Calls.Add($role+':'+$D.mode)
    if($D.mode -ceq 'write' -and $role -ceq 'registry' -and $script:FailPrepareWrite){
        if(-not $script:SavedPreparation.plan){throw 'FIXTURE_PLAN_NOT_DURABLE'}
        $script:FailPrepareWrite=$false
        throw 'FIXTURE_PREPARE_WRITE_ACK_LOST'
    }
    $wanted=if($role -ceq 'registry'){$SuccessorRegistryImage}else{$script:Image}
    if($Arguments[-1] -cne $wanted -or 'none' -cnotin $Arguments -or '--read-only' -cnotin $Arguments){throw 'HELPER_IMAGE_SCOPE_CHANGED'}
    foreach($M in @($Arguments|Where-Object {$_ -like 'type=volume,*'})){
        $rw=$D.mode -ceq 'write' -and $M.Contains('target=/target,')
        if($rw -eq $M.Contains(',readonly')){throw 'HELPER_MOUNT_MODE_CHANGED'}
    }
    if($D.mode -ceq 'inspect'){
        if($role -ceq 'registry'){
            $R=[ordered]@{};foreach($K in @('preparedRegistry','registry','state','backup','validator','socket','evidence')){$R[$K]=$script:Roots[$K]}
            ConvertTo-Json @{profile=@{pin='incumbent'};roots=$R} -Compress -Depth 30
        }else{
            $G=@{companionDigest=('a'*64);roots=@{preparedGateway=$script:Roots.preparedGateway;gateway=$script:Roots.gateway}}
            if($D.PSObject.Properties['releaseId']){
                if($script:CorrectiveRegistration){
                    if($D.releaseId -cne $script:CorrectiveRegistration.releaseId -or
                       'type=volume,source=fortis-release-handoff,target=/run/fortis-release-handoff,readonly,volume-nocopy' -cnotin $Arguments -or
                       -not $Code.Contains('completed_parent_readback')){throw 'FIXTURE_ORIGINAL_PARENT_NOT_REQUESTED'}
                    $G.registration=$script:CorrectiveRegistration
                }else{$G.registration=@{releaseId=$D.releaseId;fixture='original'}}
            }
            # Synthetic producer receipt at the existing Docker seam; actual
            # Core prefix validation is exercised in the Python linked tests.
            if($D.PSObject.Properties['preparationReceipt']){
                $G.preparationHistory=@{requestRowid=1;eventSeq=2;authorityWitnessDigest=('b'*64);stableDigest=('c'*64)}
                if($D.PSObject.Properties['preparationHistory'] -and -not (Same-ExpandingJson $D.preparationHistory $G.preparationHistory)){throw 'FIXTURE_HISTORY_PIN_CHANGED'}
            }
            ConvertTo-Json $G -Compress -Depth 30
        }
    }else{
        if($script:CorrectiveRegistration){
            if(-not $D.PSObject.Properties['registration'] -or
               -not (Same-ExpandingJson $D.registration $script:CorrectiveRegistration) -or
               ($role -ceq 'registry' -and -not $Code.Contains("registration=p.get('registration')"))){
                throw 'FIXTURE_TRIPLE_REGISTRATION_NOT_FORWARDED'
            }
        }
        if($D.registryProfile.pin -cne 'incumbent' -or $D.companionDigest -cne ('a'*64) -or $D.nonce -cne $RegistryReleaseNonce -or $D.peer -cne $OrdinaryPeerKeySha256 -or $D.frame -cne $OrdinaryFrameKeySha256){throw 'PRODUCER_DTO_CHANGED'}
        if($role -ceq 'registry'){ConvertTo-Json @{profileDigest=$script:RP;checkpoint=$script:CP;deploymentAuthorized=$false} -Compress -Depth 30}
        else{ConvertTo-Json @{profileDigest=$script:GP;registryProfileDigest=$script:RP;deploymentAuthorized=$false} -Compress -Depth 30}
    }
}
# Roots in the consumer are PS objects as in actual JSON readback.
$Image=$script:Image
$ForwardParameters=@{Action='PrepareOrdinary';Image=$Image;SourceSha=$SourceSha
    RegistryReleaseNonce=$RegistryReleaseNonce;SuccessorRegistryImage=$SuccessorRegistryImage
    OrdinaryPeerKeySha256=$OrdinaryPeerKeySha256;OrdinaryFrameKeySha256=$OrdinaryFrameKeySha256
    ConfirmWorkerQuiescent=$true}
$node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-OrdinaryPreparationAdmission'},$true)
. ([scriptblock]::Create($node.Extent.Text))
if($CorrectiveStock){
    # Execute the exact incumbent top-level public PrepareOrdinary branch,
    # including real protected/prebuilt preparation and publication
    # orchestration. OS/ACL/lock/Docker/peer reads and writes are explicit
    # fixture seams. No legacy fallback is used by this test.
    foreach($Function in @('Test-Release-Json-Key','Get-Release-Json-ChildScope','ConvertTo-BoundedReleaseValue',
            'Get-BoundedReleaseTree','Sort-ExpandingTree','Same-ExpandingJson','Compare-BoundedReleaseTree','Sha256-Utf8',
            'Invoke-ProtectedOrdinaryPreparation','Publish-OrdinaryPreparedMaterial')){
        $nodes=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $Function})
        if($nodes.Count -ne 1){throw ('FIXTURE_FUNCTION_MISSING '+$Function)}
        . ([scriptblock]::Create($nodes[0].Extent.Text))
    }
    $branch=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.IfStatementAst] -and $_.Extent.Text.StartsWith('if($Action -ceq ''PrepareOrdinary''){')})
    if($branch.Count -ne 1){throw 'FIXTURE_PUBLIC_ENTRYPOINT_MISSING'}
    $Action='PrepareOrdinary';$ConfirmWorkerQuiescent=$true
    $OrdinaryReleaseId=$script:CorrectiveRegistration.releaseId
    $SourceSha=$env:FORTIS_TEST_CORRECTIVE_SOURCE
    $script:CP.sourceCursor=$SourceSha
    $ForwardParameters.OrdinaryReleaseId=$OrdinaryReleaseId
    $ForwardParameters.SourceSha=$SourceSha
    $env:LOCALAPPDATA=Split-Path -Parent $path
    $ReleaseBase=Join-Path $env:LOCALAPPDATA 'fixture-releases'
    $script:HostPath=Join-Path $env:LOCALAPPDATA 'Fortis\OwnerShell\release-handoff'
    $script:PreparationPath=Join-Path $ReleaseBase ('ordinary-preparation-'+$OrdinaryReleaseId+'.json')
    $script:Files=@{}
    $script:Files[(Join-Path $script:HostPath 'profile.json')]=@{controllerSha256=$script:CorrectiveControllerHash}
    $script:Files[(Join-Path $script:HostPath 'materials.json')]=@{fixture='before'}
    $script:Locked=$false;$script:Phases=[System.Collections.Generic.List[string]]::new()
    function Assert-DirectoryAcl {param($Path) if($Path -cne $ReleaseBase){throw 'FIXTURE_ACL_SCOPE'}}
    function Open-ReleaseControllerLock {
        if($script:Locked){throw 'FIXTURE_DUPLICATE_LOCK'}
        $script:Locked=$true
        $Lease=[pscustomobject]@{}
        $Lease|Add-Member -MemberType ScriptMethod -Name Dispose -Value {$script:Locked=$false}
        return $Lease
    }
    function Release-Production-Baseline {if(-not $script:Locked){throw 'FIXTURE_LOCK_MISSING'};return 'fixture'}
    function Get-SourceRecord {if(-not $script:Locked){throw 'FIXTURE_LOCK_MISSING'};return $Source}
    function Write-ReleaseTiming {param($Phase) if($Phase -cne 'ACTION_END'){throw 'FIXTURE_TIMING_SCOPE'}}
    function Test-Path {param($LiteralPath) return ($LiteralPath -ceq $script:HostPath -or $script:Files.ContainsKey($LiteralPath))}
    function Read-Private {
        param($Path)
        if(-not $script:Locked -or -not $script:Files.ContainsKey($Path)){throw 'FIXTURE_PRIVATE_READ_SCOPE'}
        return (ConvertTo-Json $script:Files[$Path] -Depth 40 -Compress|ConvertFrom-Json)
    }
    function Write-Private {
        param($Path,$Value,[switch]$FlushToDisk)
        if(-not $script:Locked -or -not $FlushToDisk -or
           $Path -cnotin @($script:PreparationPath,(Join-Path $script:HostPath 'materials.json'))){throw 'FIXTURE_PRIVATE_WRITE_SCOPE'}
        if($Path -ceq $script:PreparationPath){$script:Phases.Add($Value.phase)}
        $script:Files[$Path]=ConvertTo-Json $Value -Depth 40 -Compress|ConvertFrom-Json
    }
    # ScriptBlock AST execution has no original script file path. Map
    # only this fixture's controller identity observation to the exact
    # extracted Git blob, independently hashed above.
    function Get-FileHash {param($LiteralPath,$Algorithm)
        if($Algorithm -cne 'SHA256' -or -not $script:Locked){throw 'FIXTURE_HASH_SCOPE'}
        Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $CorrectiveStock -Algorithm SHA256
    }
    function Invoke-OrdinaryMaterialPublication {
        param($Request)
        if(-not $script:Locked){throw 'FIXTURE_PUBLICATION_UNLOCKED'}
        if($Request.mode -ceq 'preflight'){
            if($Request.releaseId -cne $OrdinaryReleaseId){throw 'FIXTURE_PUBLICATION_RELEASE_CHANGED'}
            return @{baseDigest=('f'*64)}
        }
        if($Request.material.gateway.fixtureRelease -cne $OrdinaryReleaseId -or
           $Request.material.executor.fixtureRelease -cne $OrdinaryReleaseId){throw 'FIXTURE_PUBLICATION_RELEASE_CHANGED'}
        if($Request.mode -ceq 'plan'){return @{windowsDone=$false;windows=@{fixture='after'}}}
        if($Request.mode -ceq 'publish' -and $Request.windows.fixture -ceq 'after'){return @{published=$true}}
        throw 'FIXTURE_PUBLICATION_SCOPE'
    }
    $entry=[scriptblock]::Create($branch[0].Extent.Text)
    $Out=(& $entry)|ConvertFrom-Json
    if($script:Locked -or $Out.deploymentAuthorized -ne $false -or
       $Out.checkMaterial.gateway.fixtureRelease -cne $OrdinaryReleaseId -or
       $Out.checkMaterial.executor.fixtureRelease -cne $OrdinaryReleaseId -or
       ($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write,gateway:write,registry:verify,gateway:verify' -or
       ($script:Phases -join ',') -cne 'PREPARING,PREPARING,PREPARED,PUBLISHED' -or
       $script:Files[$script:PreparationPath].pins.releaseId -cne $OrdinaryReleaseId){
        throw 'FIXTURE_PROTECTED_PREBUILT_BRANCH_CHANGED'
    }
    'INCUMBENT_PUBLIC_PREBUILT_TRIPLE_PROJECTION_PASS'
    return
}
$ConfirmWorkerQuiescent=$false
try{Assert-OrdinaryPreparationAdmission;throw 'FIXTURE_QUIESCENCE_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARE_ARGUMENT_INVALID'){throw}}
if($script:Calls.Count){throw 'FIXTURE_PREPARE_BEFORE_QUIESCENCE'}
$ConfirmWorkerQuiescent=$true # independently attested by synthetic owner fixture
Assert-OrdinaryPreparationAdmission
$R=Invoke-OrdinaryPreparation $Source
'ORDINARY_PREPARE_RECEIPT '+(ConvertTo-Json @{gatewayProfileDigest=$R.gatewayProfileDigest;registryProfileDigest=$R.registryProfileDigest;deploymentAuthorized=$R.deploymentAuthorized} -Compress)
if($R.deploymentAuthorized -ne $false -or $R.registryProfileDigest -cne $script:RP -or $R.gatewayProfileDigest -cne $script:GP -or ($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write,gateway:write,registry:verify,gateway:verify'){throw 'ORDINARY_PREPARE_SEQUENCE_CHANGED'}
'ORDINARY_PREPARE_DTO_MOUNTS_SEQUENCE_PASS'
$script:Calls.Clear()
$OrdinaryReleaseId='11111111-1111-4111-8111-111111111111'
$ForwardParameters.OrdinaryReleaseId=$OrdinaryReleaseId
Assert-OrdinaryPreparationAdmission
$Export=Invoke-OrdinaryPreparation $Source
if($Export.deploymentAuthorized -ne $false -or $Export.checkMaterial.gateway.fixtureRelease -cne $OrdinaryReleaseId -or
   $Export.checkMaterial.executor.fixtureRelease -cne $OrdinaryReleaseId){throw 'ORDINARY_PREPARE_PRODUCER_OUTPUT_LOST'}
'ORDINARY_PREPARE_PRODUCER_EXPORT_PASS'
# Protected PREPARING recovery runs the actual controller caller and
# exact persisted input/root/authorization checks. Only Docker and the
# protected record's filesystem are fixture seams.
foreach($Function in @('Test-Release-Json-Key','Get-Release-Json-ChildScope','ConvertTo-BoundedReleaseValue',
                       'Get-BoundedReleaseTree','Sort-ExpandingTree','Same-ExpandingJson','Compare-BoundedReleaseTree','Sha256-Utf8')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if($Path -cne 'fixture-preparing' -or -not $FlushToDisk){throw 'FIXTURE_PREPARATION_WRITE_SCOPE'}
    $script:SavedPreparation=ConvertTo-Json $Value -Compress -Depth 30|ConvertFrom-Json
}
$script:Calls.Clear()
$Record=[pscustomobject]@{phase='PREPARING';plan=$null}
$script:FailPrepareWrite=$true
try{$null=Invoke-OrdinaryPreparation $Source -PublishProtected -PreparationRecord $Record -PreparationPath 'fixture-preparing';throw 'FIXTURE_EXPECTED_LOST_WRITE'}
catch{if($_.Exception.Message -cne 'FIXTURE_PREPARE_WRITE_ACK_LOST'){throw}}
$Original=$script:SavedPreparation
$Attempt=$Original.plan.authorization.attemptId
if(-not $Attempt -or ($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write'){throw 'FIXTURE_PREPARATION_INTENT_ORDER'}
$script:Calls.Clear();$script:Roots.preparedGateway=@{device=1;inode=99}
try{$null=Invoke-OrdinaryPreparation $Source -PublishProtected -PreparationRecord $Original -PreparationPath 'fixture-preparing';throw 'FIXTURE_CHANGED_ROOT_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARATION_ORIGINAL_INPUT_CHANGED'){throw}}
if(($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect'){throw 'FIXTURE_CHANGED_ROOT_WRITE'}
$script:Roots.preparedGateway=@{device=1;inode=8};$script:Calls.Clear()
$Recovered=Invoke-OrdinaryPreparation $Source -PublishProtected -PreparationRecord $Original -PreparationPath 'fixture-preparing'
if($Recovered.deploymentAuthorized -ne $false -or $Original.plan.authorization.attemptId -cne $Attempt -or
   $Recovered.checkMaterial.gateway.fixtureRelease -cne $OrdinaryReleaseId -or
   ($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write,gateway:write,registry:verify,gateway:verify'){
    throw 'FIXTURE_PREPARATION_RESUME_CHANGED'
}
'ORDINARY_PREPARING_ORIGINAL_RESUME_PASS'
# The automatic original resume checks separate authority before each write.
$script:TypedPreparation=$true
$script:AuthorityCalls=0;$script:AllowPrepareWrites=1
$Original|Add-Member -NotePropertyName pins -NotePropertyValue @{releaseId=$OrdinaryReleaseId}
function Assert-OrdinaryPreparationAuthority {
    param($Pins,$BoundSource)
    if($Pins.releaseId -cne $OrdinaryReleaseId){throw 'FIXTURE_PREPARE_AUTHORITY_SCOPE'}
    $script:AuthorityCalls++
    if($script:AuthorityCalls -gt $script:AllowPrepareWrites){throw 'FIXTURE_PREPARE_AUTHORITY_REVOKED'}
}
$script:Calls.Clear()
try{$null=Invoke-OrdinaryPreparation $Source -PublishProtected -PreparationRecord $Original -PreparationPath 'fixture-preparing';throw 'FIXTURE_PREPARE_REVOKE_ACCEPTED'}
catch{if($_.Exception.Message -cne 'FIXTURE_PREPARE_AUTHORITY_REVOKED'){throw}}
if(($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write' -or
   $script:AuthorityCalls -ne 2){throw 'FIXTURE_PREPARE_AUTHORITY_AFTER_EFFECT'}
$script:TypedPreparation=$false
'ORDINARY_PREPARATION_AUTHORITY_EFFECT_ORDER_PASS'
$OrdinaryReleaseId='';$ForwardParameters.Remove('OrdinaryReleaseId')

$script:Calls.Clear();$script:Roots.gateway=$script:Roots.registry
try{ $null=Invoke-OrdinaryPreparation $Source; throw 'ALIAS_ACCEPTED' }catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARE_ROOT_ALIAS'){throw}}
if(($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect'){throw 'ALIAS_PREWRITE_FAILED'}
'ORDINARY_PREPARE_ROOT_ALIAS_PREWRITE_PASS'

# Exercise the actual protected RO controller function up to its Python-Code
# boundary. All owner/host observations and the response are synthetic.
foreach($Function in @('Parse-PreservedUncertainRequests','Read-PreservedUncertainRequests',
                       'Read-FreshEnrollmentReceipt','Read-EnrollmentAdmission')){
    $node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
$Source.runtime.preserveUncertainRequests='11111111-1111-4111-8111-111111111111'
$script:AdmissionReceiptCalls=0
function Receipt {
    param($Volume,[switch]$Exact,[switch]$ExactClaimed,[switch]$ExactApproved)
    $script:AdmissionReceiptCalls++
    if($Volume -cne $Source.runtime.stateVolume -or -not $ExactClaimed -or -not $ExactApproved){throw 'ADMISSION_RECEIPT_GUARDS_CHANGED'}
    if($script:AdmissionReceiptCalls -eq 1){
        if($Exact -or $script:PreserveUncertainRequests -cne $Source.runtime.preserveUncertainRequests){throw 'ADMISSION_RECEIPT_BOUND_CHANGED'}
    }elseif(-not $Exact -or $script:PreserveUncertainRequests -cne ''){throw 'ADMISSION_RECEIPT_EXACT_EMPTY_CHANGED'}
    @{digest='receipt';summary=@{uncertainRequestIds=@()}}
}
$Source.runtime.image='sha256:944cdd191e92b34828be81a68b92f2003056bd98e5f31503c36eb52aa56d8be4'
$Source.runtime.vaultVolume='fixture-vault'
$script:CP=@{sourceRevision=11;sourceCursor='a15358777a5a240ebe570baab43e26e31d6f3a46'}
$script:Authority='bbef4725a8dfe1be78cb2b1a5603af79d33c8d96d40af03dc50ffd8f5a44b53a'
function Read-OrdinarySuccessorSource { @{gateway=@{Config=@{Env=@('FORTIS_FIXTURE=synthetic','OTHER=ignored')}}} }
function Image-RegistrySuccessor-Preflight {param($ImageId,$ReleaseNonce,$InterlockDigest,[switch]$LatestPin) @{registryCheckpoint=$script:CP;sourceDelivery=@{policyAuthorityDigest=$script:Authority;device=7;inode=11;interlockDigest=$InterlockDigest}}}
function Read-PublisherActivationVolume {param($P) $script:Publisher}
function Read-MachinePowerShellVolume {param($P) $script:Machine}
function Python-Code {
    param($Arguments,$Code,$InputText)
    $D=ConvertFrom-Json $InputText
    if($Arguments[-1] -cne $Source.runtime.image -or -not $Code.Contains('server.main()') -or
        $D.nonce -cne $Source.runtime.registryReleaseNonce -or $D.profileDigest -cne $Source.runtime.registryProfileDigest -or
        $D.publisherMounted -ne [bool]$script:Publisher -or $D.machineMounted -ne [bool]$script:Machine -or
        $D.environment.FORTIS_FIXTURE -cne 'synthetic' -or $D.environment.PSObject.Properties['OTHER'] -or
        $D.sourceDelivery.device -ne 7 -or $D.sourceDelivery.inode -ne 11 -or
        $D.sourceDelivery.policyAuthorityDigest -cne $script:Authority -or
        @($Arguments|Where-Object{$_ -like '*target=/run/fortis-registry-source-evidence*'}).Count -ne 1 -or
        $Arguments -cnotcontains ('type=volume,source=fortis-registry-source-evidence-'+$Source.runtime.registryReleaseNonce.Replace('-','')+',target=/run/fortis-registry-source-evidence,readonly,volume-nocopy')){

        throw 'ADMISSION_HELPER_INPUT_CHANGED'
    }
    $script:AdmissionArgs=@($Arguments)
    ConvertTo-Json @{result='INCUMBENT_ADMISSION_READ_ONLY';deploymentAuthorized=$false
        authorityWitness=@{policy=@{authorityDigest=$script:Authority}};incumbentAdmission=@{};companionDigest=('a'*64)} -Compress -Depth 12
}
foreach($Publisher in @('','fortis-r7-publisher-activation')){
    foreach($Machine in @('','fortis-r7-machine-powershell')){
        $script:Publisher=$Publisher;$script:Machine=$Machine;$script:AdmissionArgs=@()
        $script:PreserveUncertainRequests=$Source.runtime.preserveUncertainRequests
        $script:PreserveUncertainExact=$false;$script:AdmissionReceiptCalls=0
        $R=Read-EnrollmentAdmission $Source
        if($R.deploymentAuthorized -ne $false -or -not $script:AdmissionArgs.Count){throw 'ADMISSION_HELPER_NOT_EXERCISED'}
        if($script:AdmissionReceiptCalls -ne 3 -or -not $script:PreserveUncertainExact -or $script:PreserveUncertainRequests -cne ''){
            throw 'ADMISSION_EXACT_EMPTY_RECEIPTS_NOT_BRACKETED'
        }
        'ADMISSION_MOUNT_ARGUMENTS '+(ConvertTo-Json @{publisher=[bool]$Publisher;machine=[bool]$Machine;arguments=$script:AdmissionArgs} -Compress -Depth 6)
    }
}

# Phase-local decisions exercise the owning function, with only host I/O mocked.
$node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Confirm-TypedDeliveryPhase'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$HandoffDeliveryId=''
$script:TypedDeliveryApproval=$null
$script:PhaseRead=@{phase='CHECK_SEALED';recordDigest=('a'*64);backupDigest='';attemptId='original'}
$script:PhaseResponse='cancel';$script:PhasePrompts=0;$script:PhaseDrift=$false
function Read-TypedDelivery {param($Handoff) $script:PhaseRead.Clone()}
function Same-Json {param($A,$B) (ConvertTo-Json $A -Compress -Depth 20) -ceq (ConvertTo-Json $B -Compress -Depth 20)}
function Read-Host {param($Prompt) $script:PhasePrompts++;if($script:PhaseDrift){$script:PhaseRead.recordDigest='b'*64};$script:PhaseResponse}
$Declined=Confirm-TypedDeliveryPhase @{} 'Apply'
if($Declined.state -cne 'DECLINED_BEFORE_EFFECT' -or $Declined.predecessor.attemptId -cne 'original' -or $script:TypedDeliveryApproval -or $script:PhasePrompts -ne 1){throw 'FIXTURE_DECLINE_INVALID'}
$script:PhaseResponse='APPLY SUCCESSOR '+('a'*64)
$null=Confirm-TypedDeliveryPhase @{} 'Apply'
if($script:TypedDeliveryApproval.pin -cne ('a'*64) -or $script:TypedDeliveryApproval.attemptId -cne 'original' -or $script:PhasePrompts -ne 2){throw 'FIXTURE_APPROVAL_INVALID'}
$script:TypedDeliveryApproval=$null;$script:PhaseDrift=$true
try{$null=Confirm-TypedDeliveryPhase @{} 'Apply';throw 'FIXTURE_PHASE_DRIFT_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_HANDOFF_DELIVERY_CHANGED'){throw}}
if($script:TypedDeliveryApproval){throw 'FIXTURE_PHASE_DRIFT_APPROVAL'}
'TYPED_PHASE_DECLINE_AND_DRIFT_PASS'


# Stock durable phase gate: the same private record is written before
# the owning effect can observe approval. All filesystem IO is a seam.
$HandoffDeliveryId='12345678-1234-4234-8234-123456789abc'
$env:LOCALAPPDATA='fixture-local'
$script:PhaseRead.recordDigest='a'*64;$script:PhaseDrift=$false
$Handoff=@{job=@{actionId='11111111-1111-4111-8111-111111111111'};contextBinding=@{intentDigest=('c'*64)}}
$GateDigest=(Sha256-Utf8 (ConvertTo-BoundedReleaseJson (Sort-ExpandingTree (Get-BoundedReleaseTree $Handoff.job)))).ToLowerInvariant()
$script:Gate=[pscustomobject]@{schemaVersion=1;gateId=$HandoffDeliveryId;jobDigest=$GateDigest;intentDigest=('c'*64);action='Apply';state='RESERVED';predecessor=$script:PhaseRead.Clone()}
$script:GateWrites=0
function Read-Private {param($Path) ConvertTo-Json $script:Gate -Compress -Depth 20|ConvertFrom-Json}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk -or $script:TypedDeliveryApproval){throw 'FIXTURE_GATE_WRITE_ORDER'}
    $script:Gate=ConvertTo-Json $Value -Compress -Depth 20|ConvertFrom-Json
    $script:GateWrites++
}
# Same-Json is the actual structural comparator, not property order.
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Same-Json'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$script:PhaseResponse='cancel'
$Declined=Confirm-TypedDeliveryPhase $Handoff 'Apply'
if($Declined.state -cne 'DECLINED_BEFORE_EFFECT' -or $script:Gate.state -cne 'DECLINED_BEFORE_EFFECT' -or $script:GateWrites -ne 1){throw 'FIXTURE_GATE_DECLINE'}
$script:Gate.state='RESERVED';$script:PhaseResponse='APPLY SUCCESSOR '+('a'*64)
$null=Confirm-TypedDeliveryPhase $Handoff 'Apply'
if($script:Gate.state -cne 'EFFECT_ADMITTED' -or -not $script:TypedDeliveryApproval -or $script:GateWrites -ne 2){throw 'FIXTURE_GATE_ADMITTED'}
$script:TypedDeliveryApproval=$null
try{$null=Confirm-TypedDeliveryPhase $Handoff 'Apply';throw 'FIXTURE_REPLAY_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_HANDOFF_DELIVERY_GATE_CHANGED'){throw}}
'STOCK_DURABLE_PHASE_GATE_PASS'
# New v2 preserves an authorized-but-not-admitted prefix. Only the owning
# marker transition after the original stock intent permits phase effects.
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Set-TypedDeliveryEffectAdmitted'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$script:TypedDeliveryGate=$null
$script:Gate.schemaVersion=2;$script:Gate.state='RESERVED'
$null=Confirm-TypedDeliveryPhase $Handoff 'Apply'
if($script:Gate.state -cne 'AUTHORIZED_BEFORE_EFFECT' -or -not $script:TypedDeliveryGate){throw 'FIXTURE_V2_PRE_EFFECT'}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk -or -not $script:TypedDeliveryApproval){throw 'FIXTURE_V2_GATE_ORDER'}
    $script:Gate=ConvertTo-Json $Value -Compress -Depth 20|ConvertFrom-Json
    $script:GateWrites++
}
try{Set-TypedDeliveryEffectAdmitted 'Backup';throw 'FIXTURE_V2_WRONG_PHASE_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_HANDOFF_DELIVERY_GATE_CHANGED'){throw}}
Set-TypedDeliveryEffectAdmitted 'Apply'
if($script:Gate.state -cne 'EFFECT_ADMITTED' -or $script:TypedDeliveryGate){throw 'FIXTURE_V2_GATE_ADMITTED'}
$script:TypedDeliveryApproval=$null
'STOCK_PHASE_AUTHORIZATION_BEFORE_ORIGINAL_RECORD_PASS'

# The offline controller path must neither create material nor read live
# Gateway registration. It can only finish the exact Windows-first record.
foreach($Function in @('Settle-OrdinaryPreparedMaterial','Publish-OrdinaryPreparedMaterial')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    . ([scriptblock]::Create($node.Extent.Text))
}
$ReleaseBase='fixture-releases'
$Release='11111111-1111-4111-8111-111111111111'
$Entry=@{job=@{releaseId=$Release;actionId=$Release};fixture='original'}
$Manifest=@{sourceRecordDigest=$Source.hash;normalDigest=$script:Normal.digest;sourceSha=$SourceSha
    artifacts=@{gateway=('a'*64);registry=('b'*64)};controllerSha256=('c'*64);targetNonce=$RegistryReleaseNonce}
$Ctx=@{attemptId=$Attempt}
$Handoff=@{job=$Entry.job;manifest=$Manifest;contextBinding=$Ctx;entry=$Entry}
$script:OfflineRecord=[pscustomobject]@{schema='fortis-ordinary-preparation-publication-v1';phase='PREPARED'
    pins=@{releaseId=$Release;sourceRecordDigest=$Source.hash;normalDigest=$script:Normal.digest;sourceSha=$SourceSha
           gatewayImage=('sha256:'+('a'*64));registryImage=('sha256:'+('b'*64));controllerSha256=('c'*64);targetNonce=$RegistryReleaseNonce}
    plan=@{authorization=$Ctx};baseDigest=('f'*64);prepared=@{deploymentAuthorized=$false;checkMaterial=@{executor=$Entry;gateway=@{fixture='original'}}}}
$script:OfflineModes=[Collections.Generic.List[string]]::new()
$script:OfflineWrites=0;$script:WindowsDone=$true
function Read-TypedHandoffSource {param($H) $Source}
function Get-SourceRecord {$Source}
function Read-Private {
    param($Path)
    if($Path.EndsWith('materials.json')){return @{fixture='committed-windows'}}
    if($Path.EndsWith('ordinary-preparation-'+$Release+'.json')){return $script:OfflineRecord}
    throw 'FIXTURE_UNEXPECTED_OFFLINE_READ'
}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk -or -not $Path.EndsWith('ordinary-preparation-'+$Release+'.json') -or $Value.phase -cne 'PUBLISHED'){throw 'FIXTURE_UNEXPECTED_OFFLINE_WRITE'}
    $script:OfflineWrites++
}
function Invoke-OrdinaryMaterialPublication {
    param($Request)
    if($Request.baseDigest -cne $script:OfflineRecord.baseDigest -or -not (Same-Json $Request.material $script:OfflineRecord.prepared.checkMaterial)){throw 'FIXTURE_OFFLINE_MATERIAL_CHANGED'}
    $script:OfflineModes.Add($Request.mode)
    if($Request.mode -ceq 'plan'){return @{windowsDone=$script:WindowsDone}}
    if($Request.mode -ceq 'publish' -and $script:WindowsDone){return @{published=$true}}
    throw 'FIXTURE_UNEXPECTED_OFFLINE_EFFECT'
}
$script:WindowsDone=$false
try{$null=Settle-OrdinaryPreparedMaterial $Handoff;throw 'FIXTURE_OFFLINE_FRESH_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARATION_ORIGINAL_READBACK_REQUIRED'){throw}}
if(($script:OfflineModes -join ',') -cne 'plan' -or $script:OfflineWrites){throw 'FIXTURE_OFFLINE_FRESH_EFFECT'}
$script:OfflineModes.Clear();$script:WindowsDone=$true
$settled=Settle-OrdinaryPreparedMaterial $Handoff
if($settled.state -cne 'PUBLISHED' -or $settled.deploymentAuthorized -ne $false -or
   ($script:OfflineModes -join ',') -cne 'plan,plan,publish' -or $script:OfflineWrites -ne 1){throw 'FIXTURE_OFFLINE_SETTLEMENT'}
'STOCK_OFFLINE_MATERIAL_SETTLEMENT_PASS'

# Run the stock ordinary Return self-test on the same extracted source.
# The self-test replaces all host IO, including container operations.
foreach($Function in @('Set-BootstrapContainerState','Restore-OrdinarySourcePair','Return-BootstrapPreparedPair','Assert-OrdinaryReturnSelfTest')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
$node=$metadataAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'ConvertFrom-BoundedPrivateJson'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$script:R=$null;$script:RecordPath=''
Assert-OrdinaryReturnSelfTest


# Exercise the exact live PREPARE authority call shape without Docker.
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-OrdinaryPreparationAuthority'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$script:LivePeerId='f'*64;$script:LivePeerChecks=[Collections.Generic.List[string]]::new()
function Assert-Volume {param($Volume) if($Volume -cnotin @('fortis-check-authority','fortis-check-peer')){throw 'FIXTURE_VOLUME_SCOPE'}}
function Assert-OnlyWriter {param($Volume,$AllowedId='')
    if(($Volume -ceq 'fortis-check-authority' -and $AllowedId) -or
       ($Volume -ceq 'fortis-check-peer' -and $AllowedId -cne $script:LivePeerId)){throw 'FIXTURE_LIVE_WRITER_SCOPE'}
    $script:LivePeerChecks.Add($Volume)
}
function Python-Code {param($CommandArgs,$Code,$InputJson)
    if($Code -notmatch 'authorize_preparation' -or
       $CommandArgs -cnotcontains 'type=volume,source=fortis-check-authority,target=/run/fortis-check-authority,readonly,volume-nocopy' -or
       $CommandArgs -cnotcontains 'type=volume,source=fortis-check-peer,target=/run/fortis-check-peer,readonly,volume-nocopy' -or
       $CommandArgs -cnotcontains 'none'){throw 'FIXTURE_AUTHORITY_HELPER_SCOPE'}
    'a'*64
}
$LiveSource=@{hash=('b'*64);runtime=@{pilotId=$script:LivePeerId}}
$LivePins=@{sourceRecordDigest=$LiveSource.hash}
Assert-OrdinaryPreparationAuthority $LivePins $LiveSource
if(($script:LivePeerChecks -join ',') -cne 'fortis-check-authority,fortis-check-peer'){throw 'FIXTURE_AUTHORITY_WRITER_CHECKS'}
try{Assert-OrdinaryPreparationAuthority @{sourceRecordDigest=('c'*64)} $LiveSource;throw 'FIXTURE_AUTHORITY_SOURCE_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARE_AUTHORITY_SOURCE_CHANGED'){throw}}
'ORDINARY_PREPARATION_LIVE_PEER_SCOPE_PASS'

foreach($Function in @('Get-OrdinaryResourceNames','Invoke-OrdinaryResourceStep','Get-OrdinaryCapacityBudget')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
$Names=Get-OrdinaryResourceNames '11111111-1111-4111-8111-111111111111'
if($Names.Count -ne 13 -or @($Names.Values|Sort-Object -Unique).Count -ne 13){throw 'FIXTURE_RESOURCE_NAMES'}
$script:ResourceLog=[Collections.Generic.List[string]]::new()
$script:SavedResource=$null;$script:SeenResource=$null
function Read-Private {param($Path) ConvertTo-Json $script:SavedResource -Compress -Depth 20|ConvertFrom-Json}
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk){throw 'FIXTURE_RESOURCE_NOT_DURABLE'}
    $script:SavedResource=ConvertTo-Json $Value -Compress -Depth 20|ConvertFrom-Json
    $script:ResourceLog.Add('save:'+ $Value.steps[-1].state)
}
function Same-ExpandingJson {param($A,$B) Same-Json $A $B}
function Invoke-OrdinaryResourceAuthority {param($Source,$Record,$Role) $script:ResourceLog.Add('authority')}
function Assert-Release-Production {}
$R=[pscustomobject]@{steps=@()}
try {
    $null=Invoke-OrdinaryResourceStep $R 'fixture' 'gateway-image' @{} {$script:SeenResource} {
        $script:ResourceLog.Add('effect');$script:SeenResource=@{image=('a'*64)};throw 'FIXTURE_LOST_ACK'
    }
    throw 'FIXTURE_LOST_ACK_ACCEPTED'
}catch{if($_.Exception.Message -cne 'FIXTURE_LOST_ACK'){throw}}
if(($script:ResourceLog -join ',') -cne 'authority,save:RESERVED,authority,save:DISPATCHED,authority,effect'){throw 'FIXTURE_RESOURCE_EFFECT_ORDER'}
$R=Read-Private 'fixture'
$null=Invoke-OrdinaryResourceStep $R 'fixture' 'gateway-image' @{} {$script:SeenResource} {throw 'FIXTURE_RESOURCE_REPEATED'}
if($R.steps[0].state -cne 'CONFIRMED' -or ($script:ResourceLog -join ',') -cne 'authority,save:RESERVED,authority,save:DISPATCHED,authority,effect,save:CONFIRMED'){throw 'FIXTURE_RESOURCE_READBACK'}
$R.steps[0].state='DISPATCHED';$script:SeenResource=$null
try{$null=Invoke-OrdinaryResourceStep $R 'fixture' 'gateway-image' @{} {$script:SeenResource} {throw 'FIXTURE_RESOURCE_REPEATED'};throw 'FIXTURE_UNKNOWN_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_RESOURCE_ORIGINAL_READBACK_REQUIRED'){throw}}
'STOCK_RESOURCE_ORIGINAL_READBACK_PASS'

$Budget=Get-OrdinaryCapacityBudget @(1MB,2MB,3MB,4MB,5MB) 10MB 4GB 100GB 100GB
if(-not $Budget.admissionAllowed -or $Budget.minimumWindowsFreeBytes -ne ($Budget.additionalBytes+10GB) -or $Budget.minimumGuestFreeBytes -ne ($Budget.additionalBytes+20GB)){throw 'FIXTURE_CAPACITY_BUDGET'}
$Short=Get-OrdinaryCapacityBudget @(1MB,2MB,3MB,4MB,5MB) 10MB 4GB ($Budget.minimumWindowsFreeBytes-1) 100GB
if($Short.admissionAllowed){throw 'FIXTURE_CAPACITY_SHORT_ACCEPTED'}
$Short=Get-OrdinaryCapacityBudget @(1MB,2MB,3MB,4MB,5MB) 10MB 4GB 100GB ($Budget.minimumGuestFreeBytes-1)
if($Short.admissionAllowed){throw 'FIXTURE_GUEST_CAPACITY_SHORT_ACCEPTED'}
$R=[pscustomobject]@{steps=@()};$script:SeenResource=$null
try{$null=Invoke-OrdinaryResourceStep $R 'fixture' 'gateway-image' @{} {$null} {throw 'FIXTURE_CAPACITY_EFFECT'} {throw 'FIXTURE_CAPACITY_STOP'};throw 'FIXTURE_CAPACITY_ACCEPTED'}
catch{if($_.Exception.Message -cne 'FIXTURE_CAPACITY_STOP'){throw}}
if((Read-Private 'fixture').steps[0].state -cne 'RESERVED'){throw 'FIXTURE_CAPACITY_RESERVATION'}
$R=Read-Private 'fixture'
$null=Invoke-OrdinaryResourceStep $R 'fixture' 'gateway-image' @{} {$script:SeenResource} {$script:SeenResource=@{image=('b'*64)}} {}
if($R.steps[0].state -cne 'CONFIRMED'){throw 'FIXTURE_RESERVED_RETRY'}
'STOCK_CAPACITY_AND_RESERVED_PASS'

# Actual controller prefix reconciliation: no prepared material is in scope.
foreach($Function in @('Confirm-OrdinaryResourcePrefix','Resolve-OrdinaryResourceCandidateChange')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Function},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
function Read-OrdinaryNamedResource {param($Record,$Role,$Name) $script:SeenResource}
$Old=[pscustomobject]@{releaseId='22222222-2222-4222-8222-222222222222';sourceRevision=3;sourceSha=('a'*40);sourceCursor=('a'*40);
    treeSha=('b'*40);catalogSha256=('c'*64);normalDigest=('d'*64);registrationDigest=('e'*64);proposalDigest=('f'*64);planDigest=('1'*64);buildBinding=@{fixture='original'}}
$Next=ConvertTo-Json $Old -Compress|ConvertFrom-Json
$Next.sourceCursor='b'*40;$Next.sourceRevision=4;$Next.planDigest='2'*64
$R=[pscustomobject]@{phase='RESOURCING';candidate=$Old;targetNonce='11111111-1111-4111-8111-111111111111';steps=@([pscustomobject]@{role='gateway-image';state='DISPATCHED';receipt=$null})}
$script:SeenResource=$null
try{$null=Resolve-OrdinaryResourceCandidateChange $R 'fixture' $Next @{};throw 'FIXTURE_UNKNOWN_REFRESH_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_RESOURCE_ORIGINAL_READBACK_REQUIRED'){throw}}
$script:SeenResource=@{image=('b'*64)}
if((Resolve-OrdinaryResourceCandidateChange $R 'fixture' $Next @{}) -cne 'REFRESHED' -or
   $R.steps[0].state -cne 'CONFIRMED' -or $R.candidateHistory.Count -ne 1 -or $R.candidate.sourceCursor -cne $Next.sourceCursor){throw 'FIXTURE_PREFIX_REFRESH'}
$ChangedBinding=ConvertTo-Json $Next -Compress|ConvertFrom-Json
$ChangedBinding.buildBinding.fixture='changed'
try{$null=Resolve-OrdinaryResourceCandidateChange $R 'fixture' $ChangedBinding @{};throw 'FIXTURE_CHANGED_BINDING_ACCEPTED'}
catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_RESOURCE_ORIGINAL_READBACK_REQUIRED'){throw}}
$New=ConvertTo-Json $Next -Compress|ConvertFrom-Json
$New.releaseId='33333333-3333-4333-8333-333333333333';$New.sourceRevision=5;$New.sourceSha='3'*40
if((Resolve-OrdinaryResourceCandidateChange $R 'fixture' $New @{}) -cne 'SUPERSEDED' -or
   $R.phase -cne 'CANCELLED' -or $R.supersededBy.releaseId -cne $New.releaseId){throw 'FIXTURE_PREFIX_SUPERSESSION'}
'STOCK_RESOURCE_PREFIX_REFRESH_SUPERSESSION_PASS'
