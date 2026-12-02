$ErrorActionPreference='Stop'
# Load the same owning metadata guard used by the controller, not a mock.
$metadataAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Run-GitHub-Pilot-E2E.ps1'),[ref]$null,[ref]$null)
$metadataNode=$metadataAst.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq 'Test-InspectEmptyArrayField'},$false)
if(-not $metadataNode){throw 'METADATA_GUARD_MISSING'}
. ([scriptblock]::Create($metadataNode.Extent.Text))

Set-StrictMode -Version Latest
$path=Join-Path $PWD 'fortis_approvals/deploy/Manage-Integrations.ps1'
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
$OrdinaryPeerKeySha256='d'*64;$OrdinaryFrameKeySha256='e'*64
$Source=@{hash=('f'*64);runtime=@{image=('sha256:'+('1'*64));registryReleaseNonce='87654321-1234-4234-8234-123456789abc';registryProfileDigest=('2'*64);registryDelivery=@{};stateVolume='incumbent-state';registryReaderVolume='incumbent-reader'}}
$script:Normal=@{schema='fortis-successor-maintenance-publication-v2';state='Committed';record=@{phase='NORMAL'};digest=('3'*64)}
$script:CP=@{sourceRevision=12;sourceCursor=$SourceSha;snapshotRevision=21;eventDigest=('4'*64);profileDigest=('5'*64)}
$script:GP='6'*64;$script:RP='7'*64
$script:Calls=[System.Collections.Generic.List[string]]::new()
$script:Roots=[ordered]@{preparedRegistry=@{device=1;inode=1};registry=@{device=1;inode=2};state=@{device=1;inode=3};backup=@{device=1;inode=4};validator=@{device=1;inode=5};socket=@{device=1;inode=6};evidence=@{device=1;inode=7};preparedGateway=@{device=1;inode=8};gateway=@{device=1;inode=9}}
function Docker-Json {param($Args2) $I=$Args2[2];@{Id=$I;Os='linux';Architecture='amd64';Config=@{User=$(if($I -ceq $SuccessorRegistryImage){'20002:20002'}else{'10001:10001'});Entrypoint=@();Labels=@{'org.opencontainers.image.revision'=$SourceSha}}}}
function Read-OrdinarySuccessorSource {@{receiver=@{profileDigest=('8'*64)}}}
function Read-SuccessorPublication {@{anchor=$script:Normal}}
function Image-RegistrySuccessor-Preflight {param($ImageId,$ReleaseNonce,$InterlockDigest,[switch]$LatestPin) @{registryCheckpoint=$script:CP}}
function Receipt {param($Volume,[switch]$Exact,[switch]$ExactClaimed,[switch]$ExactApproved) @{digest='receipt'}}
function Image-Registry-Source-Digest {param($ImageId) if($ImageId -ceq $script:Image){'9'*64}else{'0'*64}}
function Read-OrdinarySuccessorCompatibility {
    param($Source,$Publication)
    if($SuccessorRegistryProfileSha256 -cne $script:RP -or $script:RegistryBoundReleaseNonce -cne $RegistryReleaseNonce -or $script:RegistryGatewaySourceDigest -cne ('9'*64)){throw 'CONSUMER_DTO_CHANGED'}
    @{intent=@{compatibility=@{gateway=@{profileDigest=$script:GP};registry=@{checkpoint=$script:CP};roots=$script:Roots}}}
}
function Python-Code {
    param($Arguments,$Code,$InputText)
    $D=ConvertFrom-Json $InputText
    $role=if($Code.Contains('prepare_ordinary_registry_material')){'registry'}else{'gateway'}
    $script:Calls.Add($role+':'+$D.mode)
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
        }else{ConvertTo-Json @{companionDigest=('a'*64);roots=@{preparedGateway=$script:Roots.preparedGateway;gateway=$script:Roots.gateway}} -Compress -Depth 30}
    }else{
        if($D.registryProfile.pin -cne 'incumbent' -or $D.companionDigest -cne ('a'*64) -or $D.nonce -cne $RegistryReleaseNonce -or $D.peer -cne $OrdinaryPeerKeySha256 -or $D.frame -cne $OrdinaryFrameKeySha256){throw 'PRODUCER_DTO_CHANGED'}
        if($role -ceq 'registry'){ConvertTo-Json @{profileDigest=$script:RP;checkpoint=$script:CP;deploymentAuthorized=$false} -Compress -Depth 30}
        else{ConvertTo-Json @{profileDigest=$script:GP;registryProfileDigest=$script:RP;deploymentAuthorized=$false} -Compress -Depth 30}
    }
}
# Roots in the consumer are PS objects as in actual JSON readback.
$R=Invoke-OrdinaryPreparation $Source
if($R.deploymentAuthorized -ne $false -or $R.registryProfileDigest -cne $script:RP -or $R.gatewayProfileDigest -cne $script:GP -or ($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect,registry:write,gateway:write,registry:verify,gateway:verify'){throw 'ORDINARY_PREPARE_SEQUENCE_CHANGED'}
'ORDINARY_PREPARE_DTO_MOUNTS_SEQUENCE_PASS'
$script:Calls.Clear();$script:Roots.gateway=$script:Roots.registry
try{ $null=Invoke-OrdinaryPreparation $Source; throw 'ALIAS_ACCEPTED' }catch{if($_.Exception.Message -cne 'RELEASE_ORDINARY_PREPARE_ROOT_ALIAS'){throw}}
if(($script:Calls -join ',') -cne 'registry:inspect,gateway:inspect'){throw 'ALIAS_PREWRITE_FAILED'}
'ORDINARY_PREPARE_ROOT_ALIAS_PREWRITE_PASS'

# Exercise the actual protected RO controller function up to its Python-Code
# boundary. All owner/host observations and the response are synthetic.
$node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-EnrollmentAdmission'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$Source.runtime.image='sha256:944cdd191e92b34828be81a68b92f2003056bd98e5f31503c36eb52aa56d8be4'
$Source.runtime.vaultVolume='fixture-vault'
$script:CP=@{sourceRevision=11;sourceCursor='a15358777a5a240ebe570baab43e26e31d6f3a46'}
$script:Authority='bbef4725a8dfe1be78cb2b1a5603af79d33c8d96d40af03dc50ffd8f5a44b53a'
function Read-OrdinarySuccessorSource { @{gateway=@{Config=@{Env=@('FORTIS_FIXTURE=synthetic','OTHER=ignored')}}} }
function Image-RegistrySuccessor-Preflight {param($ImageId,$ReleaseNonce,$InterlockDigest,[switch]$LatestPin) @{registryCheckpoint=$script:CP;sourceDelivery=@{policyAuthorityDigest=$script:Authority}}}
function Read-PublisherActivationVolume {param($P) $script:Publisher}
function Read-MachinePowerShellVolume {param($P) $script:Machine}
function Python-Code {
    param($Arguments,$Code,$InputText)
    $D=ConvertFrom-Json $InputText
    if($Arguments[-1] -cne $Source.runtime.image -or -not $Code.Contains('server.main()') -or
        $D.nonce -cne $Source.runtime.registryReleaseNonce -or $D.profileDigest -cne $Source.runtime.registryProfileDigest -or
        $D.publisherMounted -ne [bool]$script:Publisher -or $D.machineMounted -ne [bool]$script:Machine -or
        $D.environment.FORTIS_FIXTURE -cne 'synthetic' -or $D.environment.PSObject.Properties['OTHER']){
        throw 'ADMISSION_HELPER_INPUT_CHANGED'
    }
    $script:AdmissionArgs=@($Arguments)
    ConvertTo-Json @{result='INCUMBENT_ADMISSION_READ_ONLY';deploymentAuthorized=$false
        authorityWitness=@{policy=@{authorityDigest=$script:Authority}};incumbentAdmission=@{};companionDigest=('a'*64)} -Compress -Depth 12
}
foreach($Publisher in @('','fortis-r7-publisher-activation')){
    foreach($Machine in @('','fortis-r7-machine-powershell')){
        $script:Publisher=$Publisher;$script:Machine=$Machine;$script:AdmissionArgs=@()
        $R=Read-EnrollmentAdmission $Source
        if($R.deploymentAuthorized -ne $false -or -not $script:AdmissionArgs.Count){throw 'ADMISSION_HELPER_NOT_EXERCISED'}
        'ADMISSION_MOUNT_ARGUMENTS '+(ConvertTo-Json @{publisher=[bool]$Publisher;machine=[bool]$Machine;arguments=$script:AdmissionArgs} -Compress -Depth 6)
    }
}
