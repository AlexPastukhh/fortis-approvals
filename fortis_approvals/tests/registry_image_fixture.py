"""Run owning Registry entrypoints from the exact Dockerfile COPY layer.

The parent linked fixture owns synthetic inputs, provider/Git observations and
host mount/UID/interlock observations. The child executes the actual Registry
entrypoint, SQLite replay, enrollment relation, seal and material operations.
No full-checkout fortis_approvals module may be imported by the child.
"""
from contextlib import ExitStack, nullcontext
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch


# Existing synthetic history fixture overrides. Transfer their exact values,
# not a replay bypass or a new interpretation of source events.
HISTORY_PINS = {
    'source_event_journal': (
        '_DELIVERY_287','_DELIVERY_288','_DELIVERY_288_EVENT',
        '_BOOTSTRAP_BASE','_BOOTSTRAP_EVENT','_RECOVERY_291',
        '_RECOVERY_291_HEAD','_RECOVERY_291_TREE','_ENROLLMENT_BASE',
    ),
    'source_lineage_contract': (
        'BASE_292','HEAD_292','TREE_292','MERGE_292','REVIEW_292',
        'EVIDENCE_292','PROOF_292','ORIGINAL_WITNESS','AFTER_SYNC_WITNESS',
        'ORIGINAL_SYNC_DETAILS','MERGE_293','HEAD_293','TREE_293',
        'REVIEW_293','EVIDENCE_293','PROOF_293','DELIVERY_293','WITNESS_293',
        'REVIEWED_293_AT','MERGED_293_AT','SYNC_293','CURRENT_AUTHORITY',
        'AUTHORITY_PROVENANCE',
    ),
    'transition_contract': ('ENROLLMENT_BASE',),
}


def _history_modules():
    from fortis_approvals.registry import source_event_journal
    from fortis_approvals.integrations.registry_contracts import source_lineage_contract, transition_contract
    return dict(source_event_journal=source_event_journal,
                source_lineage_contract=source_lineage_contract,
                transition_contract=transition_contract)


OPERATIONS = {
    'preview_expanding_registry', 'prepare_expanding_registry_material',
    'frozen_pair_backup', 'seal_bootstrap_registry_material', 'read_ordinary_return',
}


def _copy_layer(source, destination):
    recipe = (source/'fortis_approvals/deploy/Dockerfile-Registry-Read-Candidate').read_text()
    files = []
    for line in recipe.replace('\\\n', ' ').splitlines():
        if not line.startswith('COPY '):
            continue
        parts = line.split()
        assert parts[-1].startswith('/opt/fortis/')
        for name in parts[1:-1]:
            if not name.endswith('.py'):
                continue
            target = destination/parts[-1].removeprefix('/opt/fortis/')/Path(name).name
            assert target.relative_to(destination).as_posix() == name
            assert not target.exists()
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source/name, target)
            files.append(name)
    assert files and len(files) == len(set(files))
    return sorted(files)


def run(operation, profile, *, config, state, phase, kwargs, writable=(),
        provider_impact=None, transition_fixture=False, enrollment_base=None,
        controller_begin=None, deny=None):
    """Call a real package-only entrypoint; only declared fixture seams."""
    assert operation in OPERATIONS
    source = Path(__file__).resolve().parents[2]
    # The isolated interpreter ignores PYTHONPATH. Local offline dependency
    # directories may be explicit; never pass any full Fortis source path.
    deps = []
    for name in sys.path:
        if not name:
            continue
        p = Path(name).resolve()
        if (p.is_dir() and p != source and source not in p.parents
                and not (p/'fortis_approvals').exists()):
            deps.append(str(p))
    with tempfile.TemporaryDirectory(prefix='registry-copy-entrypoint-') as tmp:
        layer = Path(tmp)/'layer'
        files = _copy_layer(source, layer)
        payload = dict(operation=operation, profile=profile, config=config, state=state,
            phase=phase, kwargs=kwargs, writable=list(writable), providerImpact=provider_impact,
            transitionFixture=transition_fixture, enrollmentBase=enrollment_base,
            controllerBegin=controller_begin, deps=deps, files=files, deny=deny,
            historyPins={name:{k:getattr(module,k) for k in HISTORY_PINS[name]}
                         for name,module in _history_modules().items()})
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), str(layer)],
            input=json.dumps(payload, default=str), capture_output=True, text=True,
            cwd=layer, timeout=120, env={**os.environ, 'PYTHONDONTWRITEBYTECODE':'1'})
        if result.returncode:
            raise AssertionError('package-only '+operation+' failed:\n'+result.stderr)
        value = json.loads(result.stdout)
        assert value['entrypoint'] == operation
        assert value['fileCount'] == len(files)
        assert value['originsVerified'] is True
        print('REGISTRY_COPY_ENTRYPOINT_PASS', operation, 'DENY '+deny if deny else 'ACTUAL', file=sys.__stdout__, flush=True)
        return value['result']


def _child(layer, p):
    # -I removes script/working-directory and PYTHONPATH from the search
    # path. The only Fortis package admitted is the explicit COPY layer.
    assert sys.flags.isolated and not any(k.startswith('fortis_approvals') for k in sys.modules)
    assert all(not (Path(q)/'fortis_approvals').exists() for q in p['deps'])
    sys.path[:0] = [str(layer), *p['deps']]
    from fortis_approvals.core import Denied
    from fortis_approvals.registry import owner_functional_v1_bootstrap as boot, protected_transition as pt
    from fortis_approvals import r7_registry_reader_mount as mount
    from fortis_approvals.extensions import maintenance_interlock_reader as ir
    from fortis_approvals.integrations.registry_contracts import semantic_contract as sc, transition_contract as tr
    from fortis_approvals.integrations.registry_contracts import maintenance_contract as mc
    from fortis_approvals.registry.release_domain import ReleaseDomain
    config, root, pins = p['config']
    state = Path(p['state'])
    root = Path(root)
    record, projection = p['phase']
    # Preserve the linked fixture's exact profile, generation and phase
    # observations, not synthetic success from the entrypoint under test.
    def phase(**scope):
        assert scope['instance_id'] == config['instanceId']
        assert scope['scope_digest'] == sc.digest(config['scope'])
        assert scope['generation'] in (record['generation'], pins['generation'])
        return record, projection
    def begin(*, expected_digest):
        assert p['controllerBegin'] is not None
        assert sc.digest(p['controllerBegin']['intent']) == expected_digest
        return p['controllerBegin']
    writable = {Path(q) for q in p['writable']}
    def flags(path):
        return SimpleNamespace(f_flag=0 if Path(path) in writable else os.ST_RDONLY)
    retained = pt._retained_source_evidence
    def fixture_retained(root, name, request):
        # Identical narrowly synthetic historic transition CI seam in the
        # linked fixture. All other retained material is verified by owner.
        if name != 'transition-evidence.json':
            return retained(root, name, request)
        raw = (root/name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == request['evidenceDigest']
        evidence = sc.loads_strict(raw)
        assert evidence['proposal'] == request['proposal']
        assert evidence['observation'] == request['observation']
        return evidence
    kw = dict(p['kwargs'])
    for k in ('target','state_target','evidence_root','key_root'):
        if k in kw:
            kw[k] = Path(kw[k])
    assert p['operation'] in OPERATIONS
    actual = getattr(boot, p['operation'])
    with ExitStack() as stack:
        assert set(p['historyPins']) == set(HISTORY_PINS)
        for name,module in _history_modules().items():
            pins_fixture=p['historyPins'][name]
            assert set(pins_fixture)==set(HISTORY_PINS[name])
            stack.enter_context(patch.multiple(module,**pins_fixture))
        stack.enter_context(patch.object(boot, '_successor_inputs', return_value=(config,root,pins)))
        stack.enter_context(patch.object(boot, 'STATE_PATH', state))
        stack.enter_context(patch.object(mount, '_check_owner_readonly_mount'))
        stack.enter_context(patch.object(pt, '_check_owner_readonly_mount'))
        stack.enter_context(patch.object(mount, '_exact_mountinfo', return_value=True))
        stack.enter_context(patch.object(os, 'statvfs', side_effect=flags))
        stack.enter_context(patch.object(ir, 'read_latest_interlock', side_effect=phase))
        stack.enter_context(patch.object(ir.InterlockReservations, 'exclusive', return_value=nullcontext(True)))
        if p['controllerBegin'] is not None:
            stack.enter_context(patch.object(ir, 'read_controller_begin', side_effect=begin))
        if p['transitionFixture']:
            stack.enter_context(patch.object(pt, '_retained_source_evidence', side_effect=fixture_retained))
        if p['providerImpact'] is not None:
            stack.enter_context(patch.object(pt, '_verify_git', return_value=p['providerImpact']))
            stack.enter_context(patch.object(pt, '_verify_imported_git', return_value=p['providerImpact']))
        if p['enrollmentBase'] is not None:
            stack.enter_context(patch.object(tr,'ENROLLMENT_BASE',p['enrollmentBase']))
        # Material/return must never issue a new pair begin on the source.
        if p['operation'] in ('seal_bootstrap_registry_material','read_ordinary_return'):
            stack.enter_context(patch.object(ReleaseDomain,'protected_begin_pair',
                side_effect=AssertionError('package-only seal/Return attempted begin')))
        if p['deny'] is None:
            value = actual(p['profile'], **kw)
        else:
            try:
                actual(p['profile'], **kw)
            except Denied as exc:
                assert str(exc) == p['deny'], (str(exc),p['deny'])
                value = None
            else:
                raise AssertionError('tampered package-only input accepted')
    # No module origin fallback, including dynamically imported modules.
    files = set(p['files'])
    origins = []
    for name, module in list(sys.modules.items()):
        if name == 'fortis_approvals' or name.startswith('fortis_approvals.'):
            origin = Path(module.__file__).resolve().relative_to(layer).as_posix()
            assert origin in files, (name,origin)
            origins.append(origin)
    assert origins and actual.__module__ == boot.__name__
    assert 'fortis_approvals.extensions.composite_authority' not in sys.modules
    assert 'fortis_approvals.extensions.owner_policy_engine_v2' not in sys.modules
    assert 'fortis_approvals.extensions.composite_executor' not in sys.modules
    assert 'fortis_approvals.extensions.ordinary_handoff_readback' not in sys.modules
    return dict(entrypoint=p['operation'],fileCount=len(files),originsVerified=True,result=value)


if __name__ == '__main__':
    print(json.dumps(_child(Path(sys.argv[1]).resolve(), json.load(sys.stdin)), ensure_ascii=True))
