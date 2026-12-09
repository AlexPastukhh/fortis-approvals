# Synthetic host I/O only; execute actual extracted owning functions.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../deploy/Manage-Integrations.ps1'),[ref]$null,[ref]$null)
foreach($Name in @('Read-MachinePowerShellBinding','Read-MachinePowerShellVolume','Read-MachinePowerShellDigest','Assert-MachinePowerShellBindingEqual','Assert-ReviewedMachineMaterialInput','Assert-ExpandingMachineMaterialBinding','Read-MachineMaterialAdoption')){
    $Node=$ast.Find({param($N) $N -is [Management.Automation.Language.FunctionDefinitionAst] -and $N.Name -ceq $Name},$false)
    if(-not $Node){throw "MISSING_FUNCTION $Name"}
    . ([scriptblock]::Create($Node.Extent.Text))
}
function Same-Json($A,$B){(ConvertTo-Json $A -Depth 20 -Compress) -ceq (ConvertTo-Json $B -Depth 20 -Compress)}
function Same-ExpandingJson($A,$B){Same-Json $A $B}
function Expect-Denied($Action,[string]$Code){
    $Rejected=$false
    try{& $Action | Out-Null}
    catch{if($_.Exception.Message -cne $Code){throw};$Rejected=$true}
    if(-not $Rejected){throw "FIXTURE_EXPECTED_DENIAL $Code"}
}
$Nonce='12345678-1234-4234-8234-123456789abc'
$Later='87654321-1234-4234-8234-123456789abc'
$Legacy='fortis-r7-machine-powershell'
$Next=$Legacy+'-'+$Nonce.Replace('-','')
$OldBinding=[ordered]@{machinePowerShellVolume=$Legacy;machinePowerShellDigest=('a'*64)}
$NewBinding=[ordered]@{machinePowerShellVolume=$Next;machinePowerShellDigest=('b'*64);machineMaterialNonce=$Nonce;registryReleaseNonce=$Nonce}
if((Read-MachinePowerShellBinding @{}).volume -or (Read-MachinePowerShellBinding $OldBinding).nonce -or
   (Read-MachinePowerShellBinding $NewBinding).nonce -cne $Nonce){throw 'FIXTURE_BINDING_INVALID'}
$Inherited=[ordered]@{}+ $NewBinding
$Inherited.registryReleaseNonce=$Later
Assert-MachinePowerShellBindingEqual $NewBinding $Inherited
Expect-Denied {Assert-MachinePowerShellBindingEqual $OldBinding $NewBinding} 'RELEASE_MACHINE_POWERSHELL_BINDING_CHANGED'
foreach($Bad in @(
    @{machinePowerShellVolume=$Next;machinePowerShellDigest=('b'*64)},
    @{machinePowerShellVolume=$Legacy;machinePowerShellDigest=('b'*64);machineMaterialNonce=$Nonce},
    @{machinePowerShellVolume=$Next;machinePowerShellDigest=('b'*64);machineMaterialNonce=$Later},
    @{machineMaterialNonce=$Nonce},
    @{machinePowerShellVolume=$null}
)){
    Expect-Denied {Read-MachinePowerShellBinding $Bad} 'RELEASE_MACHINE_POWERSHELL_RECORD_INVALID'
}
Expect-Denied {Read-MachinePowerShellBinding @{machinePowerShellVolume=$Legacy}} 'RELEASE_MACHINE_POWERSHELL_DIGEST_MISSING'
Expect-Denied {Read-MachinePowerShellBinding @{machinePowerShellDigest=('a'*64)}} 'RELEASE_MACHINE_POWERSHELL_DIGEST_INVALID'
'BINDING_INHERITANCE_AND_ROLLBACK_PASS'
$Root=Join-Path ([IO.Path]::GetTempPath()) ('fortis-machine-adoption-fixture-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($Root)
try{
    $SourcePath=Join-Path $Root 'source.json'
    [IO.File]::WriteAllText($SourcePath,'synthetic original')
    $OldImage='sha256:'+('1'*64)
    $HeadImage='sha256:'+('2'*64)
    $script:Image='sha256:'+('3'*64)
    $SourceSha='c'*40
    $Proposal=@{headSha=('d'*40);baseSha=('e'*40)}
    $Source=@{path=$SourcePath;hash=(Get-FileHash $SourcePath -Algorithm SHA256).Hash;runtime=@{image=$OldImage;machinePowerShellVolume=$Legacy;machinePowerShellDigest=('a'*64)}}
    $MachineMaterialAdoptionRecord=Join-Path $Root 'material.json'
    $Spec=[ordered]@{schema='fortis-machine-material-adoption-v1';sourceRecordDigest=$Source.hash.ToLowerInvariant()
        predecessorImage=$OldImage;predecessorVolume=$Legacy;predecessorDigest=('a'*64)
        predecessorExecutorSha='3a455fd34c9b442e3480729b377680a895c5399c'
        successorVolume=$Next;successorDigest=('b'*64)
        successorExecutorSha='1a8feb42d72cfc75070b9e204df0fc8bef9a42c5'
        machineMaterialNonce=$Nonce;proposalHeadSha=$Proposal.headSha;proposalBaseSha=$Proposal.baseSha
        reviewedSourceSha=$Proposal.headSha;reviewedImage=$HeadImage}
    $script:Calls=[Collections.Generic.List[string]]::new()
    $script:FailHolder=$false;$script:FailDigest=$false;$script:FailImage=$false;$script:FailCompare=$false
    function Read-Private($Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
    function Docker-Json($Args2){
        $Id=$Args2[2]
        $Label=if($Id -ceq $HeadImage){$Proposal.headSha}elseif($Id -ceq $script:Image){$SourceSha}else{throw 'FIXTURE_WRONG_IMAGE'}
        if($script:FailImage){$Label='f'*40}
        @{Id=$Id;Config=@{Labels=@{'org.opencontainers.image.revision'=$Label}}}
    }
    function Assert-Volume($Name){if($Name -cne $Next){throw 'FIXTURE_WRONG_VOLUME'}}
    function Assert-ReleaseVolumeHolders($Volumes,$Allowed,$Code){
        if(@($Volumes).Count -ne 1 -or $Volumes[0] -cne $Next -or @($Allowed).Count){throw 'FIXTURE_WRONG_HOLDERS'}
        if($script:FailHolder){throw $Code}
    }
    function Image-MachinePowerShell-Preflight($ImageId,$Name){
        $script:Calls.Add($ImageId+'|'+$Name)
        if($script:FailDigest){return ('0'*64)}
        if($ImageId -ceq $OldImage -and $Name -ceq $Legacy){return ('a'*64)}
        if($ImageId -cin @($HeadImage,$script:Image) -and $Name -ceq $Next){return ('b'*64)}
        throw 'FIXTURE_CROSS_PAIR'
    }
    function Code64($Code){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))}
    function Private-Process($Arguments,$InputText){
        if('none' -cnotin $Arguments -or '--read-only' -cnotin $Arguments -or
           ('type=volume,source='+$Legacy+',target=/predecessor-machine,readonly,volume-nocopy') -cnotin $Arguments -or
           ('type=volume,source='+$Next+',target=/run/fortis-machine-powershell,readonly,volume-nocopy') -cnotin $Arguments){throw 'FIXTURE_MOUNT_MODE_CHANGED'}
        $D=ConvertFrom-Json $InputText
        if($D.oldDigest -cne ('a'*64) -or $D.newDigest -cne ('b'*64)){throw 'FIXTURE_DIGEST_CHANGED'}
        if($script:FailCompare){return 'DENIED'}
        return ('FORTIS_MACHINE_MATERIAL_SUCCESSOR_SHA256='+('b'*64))
    }
    function Save-Spec {
        [IO.File]::WriteAllText($MachineMaterialAdoptionRecord,(ConvertTo-Json $Spec -Compress -Depth 8))
        return (Get-FileHash $MachineMaterialAdoptionRecord -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $MachineMaterialAdoptionSha256=Save-Spec
    $R=Read-MachineMaterialAdoption $Source $Proposal $Nonce
    if($R.successor.nonce -cne $Nonce -or $R.predecessor.volume -cne $Legacy -or $R.candidateImage -cne $script:Image -or
       $R.record -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($MachineMaterialAdoptionRecord)) -or
       ($script:Calls -join ',') -cne (($OldImage+'|'+$Legacy),($HeadImage+'|'+$Next),($script:Image+'|'+$Next) -join ',')){
        throw 'FIXTURE_PAIR_PROOF_CHANGED'
    }
    # The same immutable boundary used by the frozen stock reader on Apply,
    # Return and resume. Roundtrip to the durable record representation.
    $FrozenCheck=@{binding=@{sourceSha=$SourceSha;image=$script:Image;
        machinePowerShellVolume=$Next;machinePowerShellDigest=('b'*64);machineMaterialNonce=$Nonce;
        expandingCheck=@{authorization=@{targetNonce=$Nonce};review=@{schemaVersion=3;machineMaterialAdoptionDigest=$R.inputHash};machineMaterialAdoption=$R}}}
    $FrozenCheck=ConvertFrom-Json (ConvertTo-Json $FrozenCheck -Depth 20 -Compress)
    $FrozenAttempt=@{runtime=@{image=$script:Image;machinePowerShellVolume=$Next;
        machinePowerShellDigest=('b'*64);machineMaterialNonce=$Nonce}}
    Assert-ExpandingMachineMaterialBinding $Source $FrozenAttempt $FrozenCheck
    $FrozenAttempt.runtime.machinePowerShellDigest='f'*64
    Expect-Denied {Assert-ExpandingMachineMaterialBinding $Source $FrozenAttempt $FrozenCheck} 'RELEASE_MACHINE_POWERSHELL_BINDING_CHANGED'
    $FrozenAttempt.runtime.machinePowerShellDigest='b'*64
    $FrozenCheck.binding.expandingCheck.authorization.targetNonce=$Later
    Expect-Denied {Assert-ExpandingMachineMaterialBinding $Source $FrozenAttempt $FrozenCheck} 'RELEASE_MACHINE_MATERIAL_ADOPTION_CHANGED'
    $FrozenCheck.binding.expandingCheck.authorization.targetNonce=$Nonce
    $OriginalReviewDigest=$FrozenCheck.binding.expandingCheck.review.machineMaterialAdoptionDigest
    $FrozenCheck.binding.expandingCheck.review.machineMaterialAdoptionDigest='f'*64
    Expect-Denied {Assert-ExpandingMachineMaterialBinding $Source $FrozenAttempt $FrozenCheck} 'RELEASE_MACHINE_MATERIAL_REVIEW_CHANGED'
    $FrozenCheck.binding.expandingCheck.review.machineMaterialAdoptionDigest=$OriginalReviewDigest
    $FrozenCheck.binding.expandingCheck.PSObject.Properties.Remove('machineMaterialAdoption')
    Expect-Denied {Assert-ExpandingMachineMaterialBinding $Source $FrozenAttempt $FrozenCheck} 'RELEASE_MACHINE_MATERIAL_REVIEW_CHANGED'
    'FROZEN_CHECK_APPLY_BINDING_PASS'
    $Good=$MachineMaterialAdoptionSha256;$MachineMaterialAdoptionSha256='0'*64
    Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_ADOPTION_INPUT_INVALID'
    $MachineMaterialAdoptionSha256=$Good
    foreach($Case in @(@{key='proposalHeadSha';value=('f'*40)},@{key='successorExecutorSha';value=('f'*40)},
                      @{key='sourceRecordDigest';value=('f'*64)},@{key='predecessorDigest';value=('f'*64)})){
        $Saved=$Spec[$Case.key];$Spec[$Case.key]=$Case.value;$MachineMaterialAdoptionSha256=Save-Spec
        Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_ADOPTION_LINEAGE_CHANGED'
        $Spec[$Case.key]=$Saved
    }
    $MachineMaterialAdoptionSha256=Save-Spec
    $script:FailHolder=$true
    Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_SUCCESSOR_HOLDER_CHANGED'
    $script:FailHolder=$false;$script:FailImage=$true
    Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_ADOPTION_IMAGE_CHANGED'
    $script:FailImage=$false;$script:FailDigest=$true
    Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_ADOPTION_DIGEST_CHANGED'
    $script:FailDigest=$false;$script:FailCompare=$true
    Expect-Denied {Read-MachineMaterialAdoption $Source $Proposal $Nonce} 'RELEASE_MACHINE_MATERIAL_ADOPTION_CHANGED'
    'EXACT_ADOPTION_LINEAGE_AND_PAIR_NEGATIVES_PASS'
}finally{[IO.Directory]::Delete($Root,$true)}
