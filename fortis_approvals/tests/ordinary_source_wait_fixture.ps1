# Local-only source observation/producer fixture. The owner-local Mirror
# result and Windows Git observations are external fixture inputs. No Git
# write, Mirror invocation, controller dispatcher, Docker or actual grants.
param([Parameter(Mandatory=$true)][string]$Area,
      [Parameter(Mandatory=$true)][string]$ReleaseId,
      [Parameter(Mandatory=$true)][string]$ActionId)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($Name in @('Read-OrdinaryResourceSourceStatus','Assert-OrdinaryResourceSource',
    'Invoke-RegisteredOrdinaryPreparation','Get-OrdinaryResourceNames','Invoke-OrdinaryResourceStep',
    'Test-Release-Json-Key','Get-Release-Json-ChildScope','ConvertTo-BoundedReleaseValue',
    'Get-BoundedReleaseTree','Sort-ExpandingTree','Same-ExpandingJson','Compare-BoundedReleaseTree',
    'Sha256-Utf8')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$true)
    if(-not $node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($node.Extent.Text))
}
$ReleaseBase=Join-Path $Area 'GatewayReleases'
$HostRoot=Join-Path $Area 'host'
$SourceRoot=Join-Path $Area 'source'
foreach($Folder in @($ReleaseBase,$HostRoot,$SourceRoot,(Join-Path $SourceRoot '.git'),(Join-Path $SourceRoot 'release'))){
    $null=New-Item -ItemType Directory -Path $Folder
}
$Catalog=Join-Path $SourceRoot 'release/targets.yaml'
[IO.File]::WriteAllText($Catalog,'fixture catalog')
$CatalogDigest=(Get-FileHash -LiteralPath $Catalog -Algorithm SHA256).Hash.ToLowerInvariant()
$Source=@{hash=('e'*64);runtime=@{image=('sha256:'+'1'*64)}}
$Normal=@{state='Committed';record=@{phase='NORMAL'};digest=('d'*64)}
$Candidate=[pscustomobject]@{releaseId=$ReleaseId;sourceRevision=3;sourceSha=('a'*40);sourceCursor=('b'*40);
    treeSha=('c'*40);catalogSha256=$CatalogDigest;normalDigest=$Normal.digest;registrationDigest=('e'*64);
    proposalDigest=('f'*64);planDigest=('1'*64)}
function Read-Private {param($Path) Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
# AST-extracted functions have no PSCommandPath. Bind only that missing
# fixture path to the exact owning source; all file hashes are still real.
$script:ControllerPath=(Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1')
function Get-FileHash {param([AllowEmptyString()][string]$LiteralPath,[string]$Algorithm)
    if(-not $LiteralPath){$LiteralPath=$script:ControllerPath}
    Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm $Algorithm
}
$script:Writes=0;$script:Effects=[Collections.Generic.List[string]]::new()
function Write-Private {
    param($Path,$Value,[switch]$FlushToDisk)
    if(-not $FlushToDisk){throw 'FIXTURE_WRITE_NOT_DURABLE'}
    [IO.File]::WriteAllText($Path,(ConvertTo-Json -InputObject $Value -Compress -Depth 40))
    $script:Writes++
}
Write-Private (Join-Path $HostRoot 'profile.json') @{controllerSha256=(Get-FileHash -LiteralPath $script:ControllerPath -Algorithm SHA256).Hash.ToLowerInvariant()} -FlushToDisk
Write-Private (Join-Path $HostRoot 'materials.json') @{schemaVersion=1;actions=@();current=@{}} -FlushToDisk
$script:Writes=0
$script:Seen=@{};$script:Published=$false
$script:Observation=@{head=('0'*40);origin='https://github.com/AlexPastukhh/fortis-approvals.git';branch='main';dirty='';tree=$Candidate.treeSha;ancestry=$true;available=$true}
function Get-Command {param($Name,$CommandType)
    if($Name -cne 'git.exe' -or $CommandType -cne 'Application'){throw 'FIXTURE_NON_GIT_OBSERVER'}
    return @{Source='fixture-git.exe'}
}
function Private-Process {param($Args2,$InputText,$Executable)
    if($Executable -cne 'fixture-git.exe' -or $InputText -cne '' -or $Args2[0] -cne '--no-optional-locks' -or
       $Args2[1] -cne '-C' -or $Args2[2] -cne $SourceRoot){throw 'FIXTURE_GIT_SCOPE'}
    if(-not $script:Observation.available){throw 'FIXTURE_OBSERVATION_UNAVAILABLE'}
    $Command=($Args2[3..($Args2.Count-1)] -join ' ')
    switch -CaseSensitive ($Command){
        'rev-parse HEAD' {return $script:Observation.head}
        'remote get-url origin' {return $script:Observation.origin}
        'status --porcelain=v1 --untracked-files=all' {return $script:Observation.dirty}
        'branch --show-current' {return $script:Observation.branch}
        ('merge-base --is-ancestor '+$Candidate.sourceSha+' '+$Candidate.sourceCursor) {
            if(-not $script:Observation.ancestry){throw 'FIXTURE_ANCESTRY_MISMATCH'}
            return ''
        }
        ('rev-parse '+$Candidate.sourceSha+'^{tree}') {return $script:Observation.tree}
        default {throw 'FIXTURE_NON_OBSERVATIONAL_GIT'}
    }
}
function Invoke-OrdinaryPreparationRetirement {param($Source,$HostRoot)
    # No prior material or ledger action in this source-only fixture.
}
function Invoke-OrdinaryResourceAuthority {param($Source,$Record,$Role)
    if(-not $Record){if(-not $script:Published){return $Candidate};return}
    if($Record.candidate.releaseId -cne $ReleaseId){throw 'FIXTURE_CANDIDATE_CHANGED'}
}
function Read-SuccessorPublication {param($Source) return @{anchor=$Normal}}
function Read-OrdinarySuccessorSource {param($Source)}
function Invoke-OrdinaryMaterialPublication {param($Request)
    if($Request.mode -cne 'preflight' -or $Request.releaseId -cne $ReleaseId){throw 'FIXTURE_MATERIAL_SCOPE'}
    return @{baseDigest=('f'*64)}
}
function Assert-Release-Production {}
function Assert-OrdinaryBuildBinding {param($Candidate,$ControllerSha) if($ControllerSha -cne (Get-FileHash -LiteralPath $script:ControllerPath -Algorithm SHA256).Hash.ToLowerInvariant()){throw 'FIXTURE_CONTROLLER_CHANGED'}}
function New-OrdinaryBuildContext {param($Record) # Explicit Docker/context fixture seam.
}
function Assert-OrdinaryResourceCapacity {param($Source,$Candidate,$BuildPeak) return $true}
function Read-OrdinaryNamedResource {param($Record,$Role,$Name) return $script:Seen[$Role]}
function New-OrdinaryNamedResource {param($Record,$Role,$Name)
    if($script:Seen.ContainsKey($Role)){throw 'FIXTURE_RESOURCE_REPEATED'}
    $script:Effects.Add($Role)
    $script:Seen[$Role]=if($Role.EndsWith('-image')){@{image=('sha256:'+'1'*64)}}else{@{name=$Name}}
}
function Invoke-OrdinaryResourceRoots {param($Record,$Source,$Names,$Image,[switch]$Initialize)
    if($Initialize){
        if($script:Seen.ContainsKey('initialize-roots')){throw 'FIXTURE_INITIALIZE_REPEATED'}
        $script:Effects.Add('initialize-roots')
        $script:Seen['initialize-roots']=@{peerKeyDigest=('a'*64);frameKeyDigest=('b'*64)}
    }
    return $script:Seen['initialize-roots']
}
function Assert-OrdinaryPreparationAdmission {}
function Invoke-ProtectedOrdinaryPreparation {param($Source,$HostRoot,[switch]$FromResources)
    if(-not $FromResources -or $OrdinaryReleaseId -cne $ReleaseId -or $SourceSha -cne $Candidate.sourceSha -or
       $script:Effects.Count -ne 14 -or $script:Published){throw 'FIXTURE_PREPARE_SCOPE'}
    # Publication is deliberately a separate fixture seam; this test is
    # not proof of stale/replacement material publication.
    $script:Published=$true
    return @{checkMaterial=@{executor=@{job=@{actionId=$ActionId}}}}
}
function Emit-Wait($Expected){
    $Result=Invoke-RegisteredOrdinaryPreparation $Source $HostRoot
    if($Result.state -cne 'WAIT_SOURCE' -or $Result.releaseId -cne $ReleaseId -or
       $Result.sourceWait.requiredSha -cne $Candidate.sourceCursor -or $Result.sourceWait.condition -cne $Expected -or
       $Result.deploymentAuthorized -ne $false -or $script:Writes -ne 0 -or $script:Effects.Count -ne 0){
        throw 'FIXTURE_SOURCE_WAIT_EFFECT_OR_PIN_CHANGED'
    }
    [Console]::WriteLine((ConvertTo-Json -InputObject $Result -Compress -Depth 12))
}
# The owner-local original Pull UUID is not exposed to the producer.
# Model lost ACK while source remains stale; read back the SAME receipt.
$PullId='11111111-1111-4111-8111-111111111111'
$Pull=@{requestId=$PullId;state='UNCERTAIN';head=$null}
Emit-Wait 'STALE'
$script:Observation.available=$false;Emit-Wait 'UNKNOWN';$script:Observation.available=$true
$script:Observation.head=$Candidate.sourceCursor
$script:Observation.dirty='?? fixture';Emit-Wait 'DIRTY';$script:Observation.dirty=''
$script:Observation.branch='other';Emit-Wait 'OFF_MAIN';$script:Observation.branch='main'
$script:Observation.origin='https://example.invalid/fixture.git';Emit-Wait 'ORIGIN_CHANGED'
$script:Observation.origin='https://github.com/AlexPastukhh/fortis-approvals.git'
$script:Observation.tree='9'*40;Emit-Wait 'PIN_CHANGED';$script:Observation.tree=$Candidate.treeSha
$script:Observation.ancestry=$false;Emit-Wait 'UNKNOWN';$script:Observation.ancestry=$true
# Exact stock observation remains independent of the owner-local receipt.
$Pull=@{requestId=$PullId;state='EXECUTED';head=$Candidate.sourceCursor}
if($Pull.requestId -cne $PullId -or $Pull.state -cne 'EXECUTED' -or $Pull.head -cne $Candidate.sourceCursor){throw 'FIXTURE_ORIGINAL_PULL_RESULT'}
$Result=Invoke-RegisteredOrdinaryPreparation $Source $HostRoot
if($Result.state -cne 'PUBLISHED' -or $Result.releaseId -cne $ReleaseId -or $Result.actionId -cne $ActionId -or
   $Result.deploymentAuthorized -ne $false -or $script:Effects.Count -ne 14){throw 'FIXTURE_SOURCE_RESUME'}
$Saved=Read-Private (Join-Path $ReleaseBase ('ordinary-resources-'+$ReleaseId+'.json'))
if($Saved.phase -cne 'PUBLISHED' -or $Saved.candidate.releaseId -cne $ReleaseId -or
   $Saved.candidate.sourceCursor -cne $Candidate.sourceCursor -or @($Saved.steps|Where-Object {$_.state -cne 'CONFIRMED'}).Count){throw 'FIXTURE_ORIGINAL_RESOURCE_PREFIX'}
[Console]::WriteLine((ConvertTo-Json -InputObject $Result -Compress -Depth 12))
$Result=Invoke-RegisteredOrdinaryPreparation $Source $HostRoot
if($Result.state -cne 'NONE' -or $script:Effects.Count -ne 14){throw 'FIXTURE_SOURCE_RESUME_REPEATED'}
[Console]::WriteLine((ConvertTo-Json -InputObject $Result -Compress -Depth 12))
[Console]::WriteLine('STOCK_WAIT_SOURCE_EXACT_RESUME_PASS')
