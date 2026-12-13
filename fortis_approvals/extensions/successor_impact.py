"""Successor impact verifier, exact reviewed validator and independent Git data.

No fetch, checkout, PR code execution, merge, or policy admission. The
server-composed object stores and validator commit must already be reviewed.
"""
from copy import copy
import hashlib
import io
import re
import stat
import zipfile
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from ..core import Denied
from ..workflow.common import Git, file_path
from ..integrations.github.publisher_source import (private_path, materialize, MAX_FILES,
    MAX_FILE_BYTES, MAX_VIEW_BYTES)
from ..integrations.github.gateway.retained_impact import _records, _SHIM
from ..integrations.github.post_merge_proof_bindings import _impact_yaml, EvidenceEnvelopeError
from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts import source_lineage_contract as lc
from ..integrations.registry_contracts.release_profile import from_resolved_catalog, resolve_components

# Reuse bounded graph and versioned validation. Return the exact catalog
# so the approved component and maintenance bindings can be verified.
assert _SHIM.count('dependencyGraph=graph)))')==1
_SUCCESSOR_SHIM=_SHIM.replace('dependencyGraph=graph)))',
    'dependencyGraph=graph,catalog=catalog)))')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


# A versioned description of the two stock ordinary image invocations.
# Not part of the historical profile; not a provider grant or artifact proof.
_ORDINARY_IMAGES = (
    ('gateway-image', 'fortis-gateway', 'production', 'primary-gateway-image',
     'fortis_approvals/deploy/Dockerfile-Gateway-Modularized-Candidate', ()),
    ('registry-image', 'fortis-registry-pilot', 'non-production', 'registry-candidate-reader-image',
     'fortis_approvals/deploy/Dockerfile-Registry-Read-Candidate',
     ('--build-arg', 'REGISTRY_UID=20002', '--build-arg', 'REGISTRY_GID=20002')),
)
_ORDINARY_CONTEXT = ('schemaVersion', 'repository', 'sourceSha', 'treeSha',
    'catalogSha256', 'profileDigest', 'controllerSha256', 'archiveDigest')


def ordinary_image_specs():
    # Fresh data: a consumer cannot change the finite supported role set.
    return [{'role':role, 'targetId':target, 'environment':env,
             'buildUnitId':unit, 'recipePath':recipe, 'buildArgs':list(args)}
            for role,target,env,unit,recipe,args in _ORDINARY_IMAGES]


def ordinary_build_binding(context, recipe_digests):
    """Canonical source-input descriptor, not evidence of installed controller.

    The owning caller must independently prove the registered source and the
    actual controller must compare its own bytes and the extracted context.
    A DTO/digest alone does not authorize a plan, a build or a deployment.
    The exact release receipt and current checkpoint are bound separately.
    """
    from ..integrations.registry_contracts.transition_contract import REPOSITORY
    sc.fields(context,_ORDINARY_CONTEXT)
    sc.need(type(context['schemaVersion']) is int and context['schemaVersion']==1
            and context['repository']==REPOSITORY,'ORDINARY_BUILD_BINDING_INVALID')
    for k in ('sourceSha','treeSha'):
        sc.hex_id(context[k],40)
    for k in ('catalogSha256','profileDigest','controllerSha256','archiveDigest'):
        sc.hex_id(context[k],64)
    specs=ordinary_image_specs()
    sc.fields(recipe_digests,[s['role'] for s in specs])
    roles=[]
    for spec in specs:
        role=spec['role']
        recipe=recipe_digests[role]
        sc.hex_id(recipe,64)
        subject={'repository':context['repository'],'targetId':spec['targetId'],
                 'environment':spec['environment']}
        # Semantic argv placeholders are values, not executable command text.
        # Temporary paths, generated resource name and nonce are bound by the
        # original resource record, not silently substituted into source identity.
        argv=['build','--label','org.opencontainers.image.revision={sourceSha}',
              '--label','io.fortis.ordinary.release={releaseId}',
              '--label','io.fortis.ordinary.nonce={targetNonce}',
              '--label','io.fortis.ordinary.role='+role,*spec['buildArgs'],
              '-f','{context}/'+spec['recipePath'],'-t','{name}','{context}']
        row={'role':role,'subject':subject,'buildUnitId':spec['buildUnitId'],
             'recipePath':spec['recipePath'],'recipeDigest':recipe,'argvTemplate':argv}
        roles.append({**row,'configDigest':sc.digest({
            'context':context,'archiveFormat':'git-archive-zip-windows-v1','role':row})})
    return {**context,'roles':roles}


def validate_ordinary_build_binding(value):
    """Check the closed DTO and recompute every role digest; not authority."""
    sc.fields(value,_ORDINARY_CONTEXT+('roles',))
    rows=value['roles']
    sc.need(type(rows) is list and len(rows)==len(_ORDINARY_IMAGES)
            and all(type(r) is dict for r in rows),'ORDINARY_BUILD_BINDING_INVALID')
    for row in rows:
        sc.fields(row,('role','subject','buildUnitId','recipePath','recipeDigest',
                       'argvTemplate','configDigest'))
    sc.need(value==ordinary_build_binding({k:value[k] for k in _ORDINARY_CONTEXT},
             {r['role']:r['recipeDigest'] for r in rows}),'ORDINARY_BUILD_BINDING_INVALID')
    return sc.loads_strict(sc.canonical(value))


def registered_ordinary_build_binding(request, receipt, inputs):
    """Bind derived inputs to the original accepted source journal row."""
    p=lc.proposal(request['proposal'])
    obs=lc.observation(request['observation'],p)
    value=validate_ordinary_build_binding(inputs)
    sc.need(request['kind']=='MERGE' and request['transition'] is None
            and receipt['kind']=='MERGE' and receipt['deploymentAuthorized'] is False
            and receipt['operationId']==request['operationId']
            and receipt['requestDigest']==sc.digest(request)
            and receipt['sourceRevision']==p['expectedSourceRevision']+1
            and receipt['sourceCursor']==obs['mergeSha']==value['sourceSha']
            and all(value[k]==p[k] for k in ('repository','treeSha','catalogSha256','profileDigest'))
            and p['targets']==[{'subject':r['subject'],'actions':['image-rebuild']} for r in value['roles']],
            'ORDINARY_BUILD_REGISTRATION_CHANGED')
    expansion=lc.merge_expansion(request['parentRequestId'],p)
    sc.need(request['operationId']==expansion['steps'][1]['stepId'],
            'ORDINARY_BUILD_REGISTRATION_CHANGED')
    return validate_registered_build_binding({
        'schemaVersion':1,'instanceId':receipt['instanceId'],
        'releaseId':request['parentRequestId'],'sourceRevision':receipt['sourceRevision'],
        'sourceEventDigest':receipt['eventDigest'],'registrationDigest':sc.digest(receipt),
        'proposalDigest':sc.digest(p),'inputs':value})


def validate_registered_build_binding(value):
    sc.fields(value,('schemaVersion','instanceId','releaseId','sourceRevision',
                    'sourceEventDigest','registrationDigest','proposalDigest','inputs'))
    sc.need(type(value['schemaVersion']) is int and value['schemaVersion']==1,
            'ORDINARY_BUILD_REGISTRATION_CHANGED')
    for k in ('instanceId','releaseId'):sc.uuid_id(value[k])
    sc.revision(value['sourceRevision'])
    sc.need(value['sourceRevision']>0,'ORDINARY_BUILD_REGISTRATION_CHANGED')
    for k in ('sourceEventDigest','registrationDigest','proposalDigest'):sc.hex_id(value[k],64)
    validate_ordinary_build_binding(value['inputs'])
    return sc.loads_strict(sc.canonical(value))


def ordinary_archive_inputs(raw):
    """Hash normalized ZIP entry paths and uncompressed bytes, not ZIP metadata.

    The verified Git archive and the Windows extracted context must agree.
    Reject ambiguous Windows paths, duplicate/case-aliased entries, links
    and unsupported sizes. No archive member is extracted or executed here.
    """
    sc.need(type(raw) is bytes and 0<len(raw)<=64*1024*1024,
            'ORDINARY_BUILD_ARCHIVE_INVALID')
    files={};directories=set();folded=set();total=0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            rows=archive.infolist()
            sc.need(0<len(rows)<=MAX_FILES*2,'ORDINARY_BUILD_ARCHIVE_INVALID')
            for item in rows:
                name=file_path(item.filename[:-1] if item.is_dir() else item.filename)
                sc.need(item.orig_filename==item.filename
                        and re.fullmatch(r'[A-Za-z0-9._/@+() -]+',name) is not None
                        and name.casefold() not in folded and not item.flag_bits&1,
                        'ORDINARY_BUILD_ARCHIVE_INVALID')
                folded.add(name.casefold())
                mode=item.external_attr>>16
                if item.is_dir():
                    sc.need(item.file_size==0 and (
                            (item.create_system==0 and item.external_attr==0x10)
                            or (item.create_system==3 and stat.S_IFMT(mode)==stat.S_IFDIR)),
                            'ORDINARY_BUILD_ARCHIVE_INVALID')
                    directories.add(name)
                    continue
                # Git ZIP encodes ordinary non-executable files as DOS
                # attribute 0, and executable regular files as Unix 100755.
                sc.need(((item.create_system==0 and item.external_attr==0)
                         or (item.create_system==3 and mode in (0o100644,0o100755)))
                         and 0<=item.file_size<=MAX_FILE_BYTES,'ORDINARY_BUILD_ARCHIVE_INVALID')
                total+=item.file_size
                sc.need(total<=MAX_VIEW_BYTES and len(files)<MAX_FILES,
                        'ORDINARY_BUILD_ARCHIVE_INVALID')
                data=archive.read(item)
                sc.need(len(data)==item.file_size,'ORDINARY_BUILD_ARCHIVE_INVALID')
                files[name]=_sha(data)
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,NotImplementedError) as exc:
        if isinstance(exc,Denied):raise
        raise Denied('ORDINARY_BUILD_ARCHIVE_INVALID') from None
    sc.need(bool(files),'ORDINARY_BUILD_ARCHIVE_INVALID')
    # Parent entries are required, rather than relying on platform-dependent
    # directory creation from malformed ZIP members.
    for name in set(files)|directories:
        parts=name.split('/')
        sc.need(all('/'.join(parts[:i]) in directories for i in range(1,len(parts))),
                'ORDINARY_BUILD_ARCHIVE_INVALID')
    manifest={**{name:'D '+name+'\n' for name in directories},
              **{name:'F '+digest+' '+name+'\n' for name,digest in files.items()}}
    return {'archiveDigest':_sha(''.join(manifest[k] for k in sorted(manifest)).encode('ascii')),
            'files':files,'directories':sorted(directories)}


def ordinary_build_inputs_from_git(git, repository, proposal, observed):
    """Derive input bytes from the already independently verified merge.

    This is a source-input check only. It deliberately does not grant source
    registration, invent a receipt, verify live controller identity, or
    run the planner. The owning caller must enforce all those prerequisites.
    """
    import yaml
    from ..integrations.registry_contracts.transition_contract import REPOSITORY
    p=lc.proposal(proposal);obs=lc.observation(observed,p)
    specs=ordinary_image_specs()
    expected=[{'subject':{'repository':REPOSITORY,'targetId':s['targetId'],
                           'environment':s['environment']},'actions':['image-rebuild']}
              for s in specs]
    sc.need(p['repository']==REPOSITORY and p['classification']=='deployment'
            and p['targets']==expected,'ORDINARY_BUILD_PAIR_REQUIRED')
    merge=obs['mergeSha']
    sc.need(git.text(['--no-replace-objects','rev-list','--parents','-n','1',merge],
                     cwd=repository).split()==[merge,p['baseSha'],p['headSha']]
            and git.text(['--no-replace-objects','rev-parse',merge+'^{tree}'],
                         cwd=repository)==p['treeSha'],'ORDINARY_BUILD_SOURCE_CHANGED')
    def blob(path):
        value=git.run(['--no-replace-objects','cat-file','blob',merge+':'+path],
                      cwd=repository)[1]
        sc.need(0<len(value)<=MAX_FILE_BYTES,'ORDINARY_BUILD_SOURCE_CHANGED')
        return value
    catalog_raw=blob('release/targets.yaml')
    sc.need(_sha(catalog_raw)==p['catalogSha256'],'ORDINARY_BUILD_SOURCE_CHANGED')
    # The owning Impact validator already checks schema/duplicates/graph.
    # Here check the finite mapping used by the actual stock image producer.
    try:
        catalog=yaml.safe_load(catalog_raw)
        units={r['id']:r for r in catalog['buildUnits']}
        targets={r['id']:r for r in catalog['targets']}
        sc.need(len(units)==len(catalog['buildUnits']) and len(targets)==len(catalog['targets'])
                and all(units[s['buildUnitId']]['recipe']==s['recipePath']
                        and targets[s['targetId']]['buildUnit']==s['buildUnitId']
                        for s in specs),'ORDINARY_BUILD_CATALOG_CHANGED')
    except (KeyError,TypeError,ValueError,yaml.YAMLError):
        raise Denied('ORDINARY_BUILD_CATALOG_CHANGED') from None
    controller='fortis_approvals/deploy/Manage-Integrations.ps1'
    paths=['release/targets.yaml','.dockerignore','.gitattributes',controller,
           *(s['recipePath'] for s in specs)]
    pins={path:_sha(blob(path)) for path in paths}
    archive=ordinary_archive_inputs(git.run(['--no-replace-objects','archive',
                            '--format=zip',merge],cwd=repository)[1])
    sc.need(all(archive['files'].get(path)==digest for path,digest in pins.items()),
            'ORDINARY_BUILD_ARCHIVE_SOURCE_CHANGED')
    return ordinary_build_binding({'schemaVersion':1,'repository':REPOSITORY,
        'sourceSha':merge,'treeSha':p['treeSha'],'catalogSha256':p['catalogSha256'],
        'profileDigest':p['profileDigest'],'controllerSha256':pins[controller],
        'archiveDigest':archive['archiveDigest']},
        {s['role']:pins[s['recipePath']] for s in specs})


class SuccessorImpact:
    def __init__(self, *, validator_repository, validator_revision, source_repository,
                 state_root, repository, binding, build_pins, profile_digest):
        self.code=private_path(validator_repository)
        self.source=private_path(source_repository)
        self.state=private_path(state_root)
        sc.hex_id(validator_revision,40);sc.hex_id(profile_digest,64)
        sc.repository(repository)
        sc.need(self.state.is_dir() and self.state.stat().st_uid==os.geteuid()
                and self.state.stat().st_mode & 0o777==0o700,'SUCCESSOR_IMPACT_CONFIG')
        self.revision,self.repository,self.profile_digest=validator_revision,repository,profile_digest
        self.binding=sc.canonical(binding)
        self.build_pins=sc.canonical(build_pins)

    def with_source(self, repository):
        selected = copy(self)
        selected.source = private_path(repository)
        return selected

    def verify_workflows(self,head,workflows):
        """Independent raw Git workflow bytes, not only REST content."""
        sc.hex_id(head,40)
        with tempfile.TemporaryDirectory(dir=self.state,prefix='successor-ci-git-') as tmp:
            git=Git(Path(tmp)/'git',protocols='file')
            for workflow in workflows:
                raw=git.run(['--no-replace-objects','cat-file','blob',head+':'+workflow.path],
                            cwd=self.source)[1]
                sc.need(0<len(raw)<=65536 and _sha(raw)==workflow.sha256,
                        'SUCCESSOR_CI_GIT_WORKFLOW_CHANGED')

    def verify_registered_merge(self, request, *, read_merged_body):
        """Re-derive the accepted impact from independent pinned Git and PR bytes."""
        sc.need(request['kind'] in ('MERGE','EXTERNAL_MERGE'),'SUCCESSOR_MERGE_SOURCE_REQUIRED')
        p=lc.proposal(request['proposal'])
        observed=lc.observation(request['observation'],p)
        self.merged_impact(p,observed['mergeSha'],read_merged_body(p,observed))
        return True

    def merged_impact(self,p,merge_sha,body):
        sc.hex_id(merge_sha,40)
        with tempfile.TemporaryDirectory(dir=self.state,prefix='registry-merge-') as tmp:
            git=Git(Path(tmp)/'git',protocols='file')
            parents=git.text(['--no-replace-objects','rev-list','--parents','-n','1',merge_sha],
                             cwd=self.source).split()
            sc.need(parents==[merge_sha,p['baseSha'],p['headSha']],
                    'SUCCESSOR_MERGE_GIT_OBJECT_CHANGED')
            sc.need(git.text(['--no-replace-objects','rev-parse',merge_sha+'^{tree}'],
                             cwd=self.source)==p['treeSha'],'SUCCESSOR_MERGE_GIT_OBJECT_CHANGED')
            raw=git.run(['--no-replace-objects','cat-file','blob',merge_sha+':release/targets.yaml'],
                        cwd=self.source)[1]
            paths=_records(git,self.source,p['baseSha'],p['headSha'],p['baseSha'])
        impact=self.verify({**p,'body':body,'catalog':raw.decode('utf-8'),
            'catalogBlobSha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
            'paths':paths})
        sc.need(all(impact[field]==p[field] for field in
                    ('profileDigest','classification','targets','dependencies')),
                'SUCCESSOR_REGISTRY_IMPACT_CHANGED')
        return impact

    def verify(self, observed):
        sc.need(observed['repository']==self.repository)
        base,head=observed['baseSha'],observed['headSha']
        for v in (base,head,observed['treeSha']):sc.hex_id(v,40)
        body=observed['body'];catalog=observed['catalog'];paths=observed['paths']
        sc.need(type(body) is str and 0<len(body.encode())<=20000 and
                type(catalog) is str and 0<len(catalog.encode())<=120000 and
                type(paths) is list and 0<len(paths)<=299)
        try:
            impact=_impact_yaml(body)
        except EvidenceEnvelopeError:
            raise Denied('SUCCESSOR_IMPACT_BODY_INVALID') from None
        sc.need(_sha(body.encode())==observed['bodyDigest'] and
                _sha(impact.encode())==observed['impactDigest'] and
                _sha(catalog.encode())==observed['catalogSha256'] and
                sc.digest(paths)==observed['pathsDigest'],'SUCCESSOR_IMPACT_BYTES_CHANGED')
        with tempfile.TemporaryDirectory(dir=self.state,prefix='successor-impact-') as tmp:
            work=Path(tmp);git=Git(work/'git',protocols='file')
            for repo,rev in ((self.code,self.revision),(self.source,base),(self.source,head)):
                sc.need(git.text(['--no-replace-objects','rev-parse','--verify',rev+'^{commit}'],
                                 cwd=repo)==rev,'SUCCESSOR_IMPACT_COMMIT_CHANGED')
            sc.need(git.text(['--no-replace-objects','rev-parse',head+'^{tree}'],cwd=self.source)
                    ==observed['treeSha'],'SUCCESSOR_IMPACT_TREE_CHANGED')
            sc.need(_records(git,self.source,base,head,base)==paths,'SUCCESSOR_IMPACT_PATHS_CHANGED')
            code,data=work/'code',work/'data'
            materialize(git,self.code,self.revision,code)
            materialize(git,self.source,head,data)
            raw=(data/'release/targets.yaml').read_bytes()
            sc.need(raw==catalog.encode() and hashlib.sha1(b'blob '+str(len(raw)).encode()+
                    b'\0'+raw).hexdigest()==observed['catalogBlobSha'],'SUCCESSOR_IMPACT_CATALOG_CHANGED')
            inputs={'repository':self.repository.split('/')[1],'number':observed['number'],
                    'body':body,'catalog':catalog,'paths':sorted({x for r in paths for x in
                    (r['path'],r['previousPath']) if x is not None})}
            encoded=sc.canonical(inputs).encode()
            sc.need(len(encoded)<=240000)
            env=dict(PATH=os.defpath,HOME=str(git.home),LANG='C.UTF-8',LC_ALL='C.UTF-8')
            with tempfile.TemporaryFile(dir=work) as out,tempfile.TemporaryFile(dir=work) as err:
                p=subprocess.Popen([sys.executable,'-I','-B','-X','pycache_prefix='+str(work/'cache'),
                    '-c',_SUCCESSOR_SHIM,str(code),str(data)],cwd=work,env=env,
                    stdin=subprocess.PIPE,stdout=out,stderr=err,start_new_session=True)
                try:p.communicate(encoded,timeout=40)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL);p.wait()
                    raise Denied('SUCCESSOR_IMPACT_TIMEOUT') from None
                sc.need(p.returncode==0 and 0<out.tell()<=262144,'SUCCESSOR_IMPACT_VALIDATION_FAILED')
                out.seek(0);result=sc.loads_strict(out.read())
        checked_catalog=result.pop('catalog')
        profile=from_resolved_catalog(checked_catalog,resolve_components(sc.loads_strict(self.binding),checked_catalog),
            repository=self.repository,catalog_sha256=observed['catalogSha256'],
            build_pins=sc.loads_strict(self.build_pins))
        sc.need(sc.digest(profile)==self.profile_digest,'SUCCESSOR_IMPACT_PROFILE_CHANGED')
        graph=result['dependencyGraph']
        # V1 has no pinned external/PR compatibility evidence resolver.
        # Do not silently drop such requirements.
        sc.need(not graph['unresolvedExternalTargets'] and not graph['unresolvedPullRequests'],
                'SUCCESSOR_IMPACT_DEPENDENCY_UNVERIFIED')
        rows={r['subject']['targetId']:r for r in profile['subjects']}
        targets=[]
        for t in result['declaredTargets']:
            row=rows[t['id']]
            sc.need(row['deployable'] and set(t['actions'])<=lc.ACTIONS)
            targets.append({'subject':row['subject'],'actions':sorted(t['actions'])})
        deps=[{'repository':self.repository,'targetId':n} for n in graph['localDependencyTargets']]
        return {'validatorRevision':self.revision,'profileDigest':self.profile_digest,
                'classification':result['classification'],'targets':sorted(targets,key=lambda r:sc.subject_key(r['subject'])),
                'dependencies':sorted(deps,key=sc.canonical),'validatedImpact':result}
