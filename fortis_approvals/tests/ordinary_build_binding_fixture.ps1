# Real stock functions, actual Git ZIP supplied by Python fixture.
# Native Docker, Windows ACL and source observation are explicit seams.
param([Parameter(Mandatory=$true)][string]$InputFile)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Archive -ErrorAction Stop
$Data=Get-Content -LiteralPath $InputFile -Raw|ConvertFrom-Json
$script:ControllerPath=Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'
$Errors=$null;$Tokens=$null
$Ast=[Management.Automation.Language.Parser]::ParseFile($script:ControllerPath,[ref]$Tokens,[ref]$Errors)
if($Errors){throw 'FIXTURE_PARSE'}
foreach($Name in @('New-OrdinaryBuildManifest','Assert-OrdinaryBuildEntryPath',
    'Get-OrdinaryBuildStreamHash','Add-OrdinaryBuildManifestEntry','Complete-OrdinaryBuildManifest',
    'Get-OrdinaryBuildArchiveDigest','Get-OrdinaryBuildContextDigest','Get-OrdinaryBuildArguments',
    'Assert-OrdinaryBuildBinding','Assert-OrdinaryBuildContext','New-OrdinaryBuildContext',
    'New-OrdinaryNamedResource','Sha256-Utf8')){
    $Node=$Ast.Find({param($N) $N -is [Management.Automation.Language.FunctionDefinitionAst] -and $N.Name -ceq $Name},$true)
    if(-not $Node){throw 'FIXTURE_FUNCTION_MISSING'}
    . ([scriptblock]::Create($Node.Extent.Text))
}
function Same-ExpandingJson {
    param($A,$B)
    return ((ConvertTo-Json -InputObject $A -Compress -Depth 40) -ceq (ConvertTo-Json -InputObject $B -Compress -Depth 40))
}
function Assert-OrdinaryResourceSource {}
function Protect-Directory {param($Path) $null=New-Item -ItemType Directory -Path $Path}
function Get-Command {param($Name,$CommandType)
    if($Name -ceq 'git.exe'){return @{Source='fixture-git.exe'}}
    Microsoft.PowerShell.Core\Get-Command $Name -CommandType $CommandType
}
function Get-FileHash {param([AllowEmptyString()][string]$LiteralPath,[string]$Algorithm)
    if(-not $LiteralPath -or $LiteralPath -ceq $PSCommandPath -or
       $LiteralPath.EndsWith('ordinary_build_binding_fixture.ps1')){$LiteralPath=$script:ControllerPath}
    Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm $Algorithm
}
$script:Builds=@();$script:Archives=0;$script:Archive=$Data.archive
$SourceRoot=$Data.sourceRoot
$env:TEMP=$Data.area
function Private-Process {
    param($Arguments,$InputText,$Executable,[int]$WaitTimeoutMs=120000)
    if($Executable -ceq 'fixture-git.exe'){
        if($Arguments[0] -cne '--no-replace-objects' -or $Arguments[-1] -cne $Data.record.candidate.sourceSha){
            throw 'FIXTURE_GIT_SCOPE'
        }
        $Output=@($Arguments|Where-Object {$_.StartsWith('--output=')})
        if($Output.Count -ne 1){throw 'FIXTURE_GIT_OUTPUT'}
        Copy-Item -LiteralPath $script:Archive -Destination $Output[0].Substring(9)
        $script:Archives++
        return
    }
    if($Arguments[0] -cne 'build' -or $WaitTimeoutMs -ne 1800000){throw 'FIXTURE_DOCKER_SCOPE'}
    $script:Builds+=,@($Arguments)
}
$Record=$Data.record;$I=$Record.candidate.buildBinding.inputs
if((Get-OrdinaryBuildArchiveDigest $Data.archive) -cne $I.archiveDigest){throw 'FIXTURE_ARCHIVE_DIGEST'}
Assert-OrdinaryBuildBinding $Record.candidate $Record.controllerSha256
foreach($Role in @('gateway-image','registry-image')){
    $Prepared=New-OrdinaryBuildContext $Record
    try{
        if((Get-OrdinaryBuildContextDigest $Prepared.context) -cne $I.archiveDigest){throw 'FIXTURE_CONTEXT_DIGEST'}
        New-OrdinaryNamedResource $Record $Role ('fixture-'+$Role) $Prepared
        $Argv=$script:Builds[-1]
        $Expected=@('build','--label',('org.opencontainers.image.revision='+$Record.candidate.sourceSha),
            '--label',('io.fortis.ordinary.release='+$Record.candidate.releaseId),
            '--label',('io.fortis.ordinary.nonce='+$Record.targetNonce),
            '--label',('io.fortis.ordinary.role='+$Role))
        if($Role -ceq 'registry-image'){$Expected+=@('--build-arg','REGISTRY_UID=20002','--build-arg','REGISTRY_GID=20002')}
        $Recipe=@($I.roles|Where-Object {$_.role -ceq $Role})[0].recipePath
        $Expected+=@('-f',(Join-Path $Prepared.context $Recipe),'-t',('fixture-'+$Role),$Prepared.context)
        if(-not (Same-ExpandingJson $Argv $Expected)){throw 'FIXTURE_ACTUAL_ARGV_CHANGED'}
        [IO.File]::WriteAllText((Join-Path $Prepared.context '.dockerignore'),'changed')
        try{New-OrdinaryNamedResource $Record $Role 'must-not-run' $Prepared;throw 'FIXTURE_TAMPER_ACCEPTED'}
        catch{if($_.Exception.Message -cne 'ORDINARY_BUILD_ARCHIVE_SOURCE_CHANGED'){throw}}
    }finally{Remove-Item -LiteralPath $Prepared.directory -Recurse -Force}
}
if($script:Builds.Count -ne 2 -or $script:Archives -ne 2){throw 'FIXTURE_EFFECT_COUNT'}
'STOCK_BUILD_BINDING_ARCHIVE_AND_ARGV_PASS'
