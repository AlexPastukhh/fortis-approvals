"""Source/operator tooling. Provision reads confidential stdin, never argv/env.

No machine route invokes this CLI. Host Docker commands remain owner-run.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

from ..core import Denied, canonical, loads_strict
from .vault import CredentialVault, name
from .model import RESERVED, check, discover, ident
from .runtime import ExtensionConfig, ExtensionRuntime

DEFAULT_ACTOR = 'repo-sonar-read-proposal-actor'


def stdin_json(limit=65536):
    raw = sys.stdin.buffer.read(limit + 1)
    check(0 < len(raw) <= limit, 'INTEGRATION_INPUT_LIMIT')
    return loads_strict(raw)


def _checked_config_runtime(value, vault=None):
    config = ExtensionConfig(value)
    providers = discover(tuple(config.value['providers']))
    actors = {DEFAULT_ACTOR}  # The supported R7 launcher provisions this one machine actor.
    runtime = ExtensionRuntime(config, providers=providers, actors=tuple(actors), default_actor=DEFAULT_ACTOR, vault=vault)
    reports = [runtime.catalog_for(actor) for actor in sorted(actors)]
    missing = set()
    for service, settings in config.value['providers'].items():
        for rule_name, rule in settings['operations'].items():
            if rule['policy'] == 'DENY': continue
            op = runtime.operations[(service, rule_name)]
            if op.credential:
                alias = settings['credentials'][op.credential]
                if not runtime.vault.readiness(alias)['ready']: missing.add(alias)
    result = {'status': 'READY' if not missing else 'CREDENTIALS_REQUIRED',
        'configurationDigest': runtime.digest, 'missingCredentials': sorted(missing),
        'operations': [row for report in reports for row in report['operations']]}
    return result,runtime


def check_config(value, vault=None, *, handoff_authority=None,
                 handoff_machine_digest='', handoff_publisher_digest='', handoff_owner_principal=None):
    result,runtime=_checked_config_runtime(value,vault)
    if handoff_authority is not None and result['status']=='READY':
        from .release_handoff_owner_mount import preflight_credentials
        result['releaseHandoffStaticDigest'] = preflight_credentials(
            runtime,handoff_authority,owner_principal=handoff_owner_principal,machine_digest=handoff_machine_digest,
            publisher_digest=handoff_publisher_digest)
    return result


def frozen_probe_set(probes):
    # The retained owner input is authoritative. Do not silently drop,
    # add, or broaden an upstream probe to make State Freeze pass.
    expected={'service':'mirror','operation':'get_repository',
              'target':'fortis-approvals','params':{}}
    check(type(probes) is list and probes in ([],[expected]),'RELEASE_FROZEN_PROBE_UNREVIEWED')
    return probes


def check_frozen_probes(value):
    check(type(value) is dict and set(value)=={'retained','requested'}
          and all(type(v) is str for v in value.values()),'RELEASE_FROZEN_PROBE_INPUT_INVALID')
    retained=frozen_probe_set(loads_strict(value['retained']))
    requested=frozen_probe_set(loads_strict(value['requested']))
    check(requested==retained,'RELEASE_FROZEN_PROBE_SET_CHANGED')
    return {'status':'FROZEN_PROBE_SET_MATCH_ONLY','count':len(requested)}


def _probe_failure_code(exc):
    """Classify only the suppressed cause of the reviewed GET; no raw text."""
    import http.client
    import socket
    import ssl
    from urllib import error
    cause=exc.__context__
    if isinstance(cause,error.HTTPError):
        return ('HTTP_'+str(cause.code) if type(cause.code) is int and
                100<=cause.code<=599 else 'HTTP_UNKNOWN')
    if isinstance(cause,error.URLError):
        cause=cause.reason
    if isinstance(cause,ssl.SSLError):return 'TLS'
    if isinstance(cause,socket.gaierror):return 'DNS'
    if isinstance(cause,TimeoutError):return 'TIMEOUT'
    if isinstance(cause,(ConnectionError,http.client.IncompleteRead)):return 'CONNECTION'
    if isinstance(cause,(ValueError,UnicodeError)):return 'RESPONSE_INVALID'
    return 'UNCLASSIFIED'


def frozen_probe(value, client):
    """Owner-local staged technical probe, never a public Core call."""
    return _paired_probe(value,client)


def prestop_probe(value, client, *, expanding_normal=None):
    """Verify the exact incumbent and target GET before the first stop.

    Only the protected owner controller invokes this in the target image
    with the admitted running source's network and read-only mounts.
    Neither an owner nor a machine ingress route exposes this function.
    """
    check(type(value) is dict and set(value)=={'probe','source'},
          'RELEASE_PRESTOP_PROBE_INPUT_INVALID')
    source=value['source']
    check(type(source) is dict and set(source)=={
        'nonce','sourceDigest','profileDigest','configurationDigest','configuration'} and
        type(source['configuration']) is str and 0<len(source['configuration'].encode())<=65536 and
        all(type(source[k]) is str and re.fullmatch('[a-f0-9]{64}',source[k])
            for k in ('sourceDigest','profileDigest','configurationDigest')),
          'RELEASE_PRESTOP_PROBE_INPUT_INVALID')
    return _paired_probe(value['probe'],client,source=source,expanding_normal=expanding_normal)


def expanding_prestop_probe(value, client):
    """First enrollment only: the intact original must still be NORMAL.

    Use the existing RO GET and before/after delivery witness, never the
    ordinary held-source exception, and never admit an inactive source.
    """
    check(type(value) is dict and set(value)=={'probe','source','normalDigest'}
          and type(value['normalDigest']) is str
          and re.fullmatch('[a-f0-9]{64}',value['normalDigest'])
          and type(value['probe']) is dict
          and value['probe'].get('interlockDigest')==value['normalDigest'],
          'RELEASE_PRESTOP_PROBE_INPUT_INVALID')
    return prestop_probe({'probe':value['probe'],'source':value['source']},client,
                         expanding_normal=value['normalDigest'])


def _paired_probe(value, client, *, source=None, expanding_normal=None):
    """Shared exact read-only route with independent before/after witnesses."""
    import uuid
    from .runtime import Context, validate_with
    from .staging import ReleaseGate
    from .maintenance_interlock_reader import InterlockReservations
    from ..r7_registry_reader_mount import (
        load_owner_registry_reader, reviewed_successor_delivery)
    from ..r7_unified_server import _installed_policy_source_digest
    from ..integrations.mirror.extension import read_repository
    from ..integrations.mirror.tls import MirrorPinnedAPI

    check(os.geteuid()==10001 and type(value) is dict and set(value)=={
        'configurationDigest','interlockDigest','profileDigest','probes'},
        'RELEASE_FROZEN_PROBE_INPUT_INVALID')
    # Only the existing reviewed repository inventory GET. No generic
    # extension dispatch or new public bypass for arbitrary READ handlers.
    probes=frozen_probe_set(value['probes'])
    config=ExtensionConfig.from_environment(os.environ)
    check(config is not None,'INTEGRATION_CONFIG_INVALID')
    runtime=ExtensionRuntime(config,providers=discover(tuple(config.value['providers'])),
        actors=(DEFAULT_ACTOR,),default_actor=DEFAULT_ACTOR)
    check(runtime.digest==value['configurationDigest'],'RELEASE_FROZEN_PROBE_CONFIG_CHANGED')
    nonce=source['nonce'] if source is not None else os.environ.get('FORTIS_RELEASE_NONCE')
    catalog_digest=source['configurationDigest'] if source is not None else runtime.digest
    profile_digest=source['profileDigest'] if source is not None else value['profileDigest']
    check(source is None or value['profileDigest']==profile_digest,
          'RELEASE_PRESTOP_PROBE_PROFILE_CHANGED')
    marker=ReleaseGate(nonce,catalog_digest)
    pins={'expected_release_nonce':nonce,'expected_source_digest':
          source['sourceDigest'] if source is not None else _installed_policy_source_digest()}
    with InterlockReservations().reserve():
        reader=load_owner_registry_reader(**pins)
        check(reader is not None and reader._successor_config is not None,
              'RELEASE_FROZEN_PROBE_PROFILE_CHANGED')
        successor=reader._successor_config
        sealed=loads_strict(successor._raw)
        check(sealed.get('latestPin') is True,'RELEASE_FROZEN_PROBE_PROFILE_CHANGED')
        gate=successor._maintenance_gate(reader,sealed)
        def witness():
            active=source is not None
            check(marker.record_status()=={'active':active,'markerPresent':active},
                  'RELEASE_PRESTOP_PROBE_SOURCE_INACTIVE' if active else 'RELEASE_FROZEN_PROBE_NOT_STAGED')
            if active and expanding_normal is not None:
                record,holds,projection=gate.verify_startup(sealed['frozenHandoff'],release_active=True)
                allowed=('NORMAL',)
                check(not holds['holds'] and projection['interlockDigest']==expanding_normal,
                      'RELEASE_EXPANDING_PRESTOP_ORIGINAL_CHANGED')
            elif active:
                record,holds,projection=gate.verify_running_source_delivery()
                allowed=('CHECK_SEALED','APPLY_STOP')
            else:
                record,holds,projection=gate.verify_startup(sealed['frozenHandoff'],release_active=False)
                allowed=('STAGED_TARGET_FROZEN',)
            check(record['phase'] in allowed and
                  projection['interlockDigest']==value['interlockDigest'] and
                  not any(op=={'service':'mirror','operation':'get_repository'}
                          for hold in holds['holds'] for op in hold['blockedOperations']),
                  'RELEASE_FROZEN_PROBE_RESTRICTED')
            delivery=reviewed_successor_delivery(**pins,
                expected_interlock_digest=value['interlockDigest'],running_source=active and expanding_normal is None)
            check(delivery['profileDigest']==profile_digest and
                  delivery['maintenancePhase']==record['phase'],
                  'RELEASE_FROZEN_PROBE_PROFILE_CHANGED')
            return delivery
        before=witness()
        catalog=client.catalog()
        check(catalog['configurationDigest']==catalog_digest,'RELEASE_FROZEN_PROBE_CONFIG_CHANGED')
        if probes:
            expected=probes[0]
            provider=runtime.providers.get('mirror')
            op=runtime.operations.get(('mirror','get_repository'))
            rows=[r for r in catalog['operations'] if all(r[k]==expected[k]
                  for k in ('service','operation','target'))]
            check((DEFAULT_ACTOR,'mirror','get_repository','fortis-approvals') in runtime.rules
                  and op is not None and op.kind=='read' and op.execute is read_repository
                  and op.signing_credential is None and op.routes==('get_repo',)
                  and type(provider.api) is MirrorPinnedAPI
                  and provider.api.routes['get_repo'].readonly
                  and provider.api.routes['get_repo'].method=='GET'
                  and len(rows)==1 and rows[0]['kind']=='read'
                  and rows[0]['policy']=='ALLOW' and rows[0]['ready'],
                  'INTEGRATION_UNSAFE_PROBE')
            # If configuration changed, require the same exact GET to be
            # explicitly allowed and credential-ready in target configuration.
            # The staged effective catalog remains independently mandatory.
            if source is not None and config.value!=ExtensionConfig(loads_strict(source['configuration'])).value:
                target_rows=[r for r in runtime.catalog_for(DEFAULT_ACTOR)['operations']
                    if all(r[k]==expected[k] for k in ('service','operation','target'))]
                check(len(target_rows)==1 and target_rows[0]['policy']=='ALLOW'
                      and target_rows[0]['ready'],'RELEASE_PRESTOP_PROBE_TARGET_POLICY')
            validate_with(op.params,expected['params'],limit=32768)
            ctx=Context(runtime,provider,op,{**expected,'requestId':str(uuid.uuid4())},
                'execute',authenticated_actor=DEFAULT_ACTOR)
            try:
                ctx.safe(validate_with(op.result,op.execute(ctx)))
            except Denied as exc:
                if str(exc)=='INTEGRATION_UPSTREAM_FAILED':
                    raise Denied('MIRROR_READ_UPSTREAM_'+_probe_failure_code(exc)) from None
                raise
        check(client.catalog()==catalog and witness()==before,'RELEASE_FROZEN_PROBE_WITNESS_CHANGED')
    return {'status':'PRESTOP_READ_PROBES_PASS' if source is not None else 'READ_PROBES_PASS',
            'count':len(probes),'mutationEffectsVerified':False}


def scaffold(root, service):
    """One provider package, no registry/CI/Docker edit; stub cannot be enabled."""
    ident(service); check(service not in RESERVED, "INTEGRATION_PROVIDER_RESERVED")
    root = Path(root).resolve()
    directory = root / 'fortis_approvals' / 'integrations' / service
    check((root / 'fortis_approvals/extensions/model.py').is_file(), 'INTEGRATION_SOURCE_ROOT_INVALID')
    check(not directory.exists() and not directory.is_symlink(), 'INTEGRATION_PROVIDER_EXISTS')
    directory.mkdir(mode=0o755)
    (directory / '__init__.py').write_text('"""' + service + ' provider integration."""\n')
    code = '''"""Replace the fixed API/routes/schema and handler; then set ready=True.

No tokens, environment IO or network calls at module import.
"""
from fortis_approvals.extensions.model import Operation, Provider
from fortis_approvals.extensions.http import JSONAPI, Route
from fortis_approvals.integrations.review_schema import object_schema, text


def read_item(ctx):
    # ctx.call('get_item', path={'id': ctx.target}) performs Gateway-only auth.
    raise NotImplementedError('Implement and test the provider response projection')


PROVIDER = Provider('SERVICE_ID', (
    Operation('read_item', 'Read one permitted item', 'read',
              object_schema({}), object_schema({'value': text}), read_item,
              credential='api', routes=('get_item',), ready=False),
), api=JSONAPI('https://api.example.invalid', (
    Route('get_item', 'GET', '/items/{id}', readonly=True),
)))
'''.replace('SERVICE_ID', service)
    (directory / 'extension.py').write_text(code)
    (directory / 'README.md').write_text('# ' + service + '\n\nSource stub, disabled. Implement/test extension.py; define exact scopes/ALLOW or ASK in trusted config.\nCredential values go only to the Gateway credential volume through owner tooling.\n')
    tests = directory / 'tests'; tests.mkdir()
    (tests / 'test_definition.py').write_text('''"""Replace with provider schema/route/effect regression checks before enabling."""
import unittest
from fortis_approvals.integrations.SERVICE_ID.extension import PROVIDER

class DefinitionTests(unittest.TestCase):
    def test_unfinished_definition_stays_disabled(self):
        self.assertFalse(PROVIDER.operations[0].ready)
'''.replace('SERVICE_ID', service))
    return {'status': 'SCAFFOLDED_DISABLED', 'provider': service, 'path': str(directory)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('check', 'check-handoff', 'credential', 'scaffold', 'catalog', 'probe', 'probe-frozen', 'check-frozen-probes', 'activate', 'credential-status', 'gate-status', 'gate-record-status'))
    parser.add_argument('--root', default='/run/fortis-secrets')
    parser.add_argument('--source-root')
    parser.add_argument('--name')
    args = parser.parse_args()
    try:
        if args.command == 'scaffold':
            check(args.source_root and args.name, 'INTEGRATION_SCAFFOLD_INPUT_REQUIRED')
            result = scaffold(args.source_root, args.name)
        elif args.command == 'credential':
            value = stdin_json()
            check(type(value) is dict and {'name', 'value'} <= set(value) <= {'name', 'value', 'expectedGeneration'}, 'CREDENTIAL_INPUT_INVALID')
            vault = CredentialVault(args.root); vault.initialize()
            result = vault.provision(value['name'], value['value'], expected_generation=value.get('expectedGeneration'))
        elif args.command == 'credential-status':
            check(args.name, 'CREDENTIAL_NAME_REQUIRED')
            vault = CredentialVault(args.root); status = vault.readiness(args.name)
            result = {'name': args.name, **status}
            if status['ready']: result['generation'] = vault.get(args.name).generation
        elif args.command == 'gate-record-status':
            from .staging import ReleaseGate
            value = stdin_json()
            check(type(value) is dict and set(value) == {'nonce', 'configurationDigest'}, 'RELEASE_GATE_INPUT_INVALID')
            result = ReleaseGate(value['nonce'], value['configurationDigest']).record_status()
        elif args.command == 'gate-status':
            from .staging import ReleaseGate
            config = ExtensionConfig(loads_strict(os.environ.get('FORTIS_EXTENSIONS_CONFIG', '')))
            runtime = ExtensionRuntime(config, providers=discover(tuple(config.value['providers'])),
                actors=(DEFAULT_ACTOR,), default_actor=DEFAULT_ACTOR)
            result = {'active': ReleaseGate(os.environ.get('FORTIS_RELEASE_NONCE'), runtime.digest).ready(),
                'configurationDigest': runtime.digest}
        elif args.command == 'check':
            result = check_config(stdin_json(), CredentialVault(args.root))
        elif args.command == 'check-handoff':
            value=stdin_json(262144)
            check(type(value) is dict and set(value)=={'config','authorityDigest','machineDigest','publisherDigest','ownerBinding'}
                  and type(value['config']) is str and len(value['config'].encode())<=65536
                  and type(value['authorityDigest']) is str
                  and re.fullmatch('[a-f0-9]{64}',value['authorityDigest'])
                  and all(type(value[k]) is str and (value[k]=='' or
                          re.fullmatch('[a-f0-9]{64}',value[k]))
                          for k in ('machineDigest','publisherDigest')),
                  'RELEASE_HANDOFF_PREFLIGHT_INPUT_INVALID')
            binding=value['ownerBinding']
            check(type(binding) is dict,'RELEASE_HANDOFF_PREFLIGHT_INPUT_INVALID')
            from .release_handoff_owner_mount import reviewed_ordinary_principal
            if set(binding)=={'reviewedPrincipal'}:
                principal=binding['reviewedPrincipal']
                check(type(principal) is str and 0<len(principal)<=128,
                      'RELEASE_HANDOFF_PREFLIGHT_INPUT_INVALID')
            else:
                check(set(binding)=={'readerProfileDigest','nonce'},
                      'RELEASE_HANDOFF_PREFLIGHT_INPUT_INVALID')
                principal=reviewed_ordinary_principal(binding['readerProfileDigest'],binding['nonce'],
                                                       value['authorityDigest'])
            result=check_config(loads_strict(value['config']),CredentialVault(args.root),
                                handoff_authority=value['authorityDigest'],handoff_owner_principal=principal,
                                handoff_machine_digest=value['machineDigest'],
                                handoff_publisher_digest=value['publisherDigest'])
        elif args.command == 'check-frozen-probes':
            result = check_frozen_probes(stdin_json())
        elif args.command == 'activate':
            from .staging import ReleaseGate
            value = loads_strict(os.environ.get('FORTIS_EXTENSIONS_CONFIG', ''))
            config = ExtensionConfig(value)
            runtime = ExtensionRuntime(config, providers=discover(tuple(config.value['providers'])),
                actors=(DEFAULT_ACTOR,), default_actor=DEFAULT_ACTOR)
            nonce = os.environ.get('FORTIS_RELEASE_NONCE')
            ReleaseGate(nonce, runtime.digest).activate()
            result = {'status': 'ACTIVATED', 'configurationDigest': runtime.digest}
        else:
            from .client import IntegrationClient, IntegrationTransport
            host = os.environ.get('FORTIS_MACHINE_HOST')
            check(host == 'host.docker.internal:19204', 'INTEGRATION_OWNER_REVIEW_ENDPOINT_REQUIRED')
            client = IntegrationClient(gateway=IntegrationTransport(endpoint='https://' + host,
                grant_path='/run/r7-grant/grant', certificate_path='/run/r7-identity/server.crt', allow_test_endpoint=True,
                max_response_bytes=262144))
            if args.command == 'catalog': result = client.catalog()
            elif args.command == 'probe-frozen': result = frozen_probe(stdin_json(),client)
            else:
                probes = stdin_json(); check(type(probes) is list and len(probes) <= 20, 'INTEGRATION_PROBES_INVALID')
                catalog = client.catalog(); count = 0
                for probe in probes:
                    check(type(probe) is dict and set(probe) == {'service', 'operation', 'target', 'params'}, 'INTEGRATION_PROBE_INVALID')
                    rows = [r for r in catalog['operations'] if all(r[k] == probe[k] for k in ('service', 'operation', 'target'))]
                    check(len(rows) == 1 and rows[0]['kind'] == 'read' and rows[0]['policy'] == 'ALLOW' and rows[0]['ready'], 'INTEGRATION_UNSAFE_PROBE')
                    row = client.call(**probe, reason='Owner-reviewed integration read-only release probe')
                    check(row['state'] == 'EXECUTED', 'INTEGRATION_PROBE_NOT_EXECUTED')
                    check(client.result(row['requestId'])['state'] == 'EXECUTED', 'INTEGRATION_PROBE_RESULT_UNAVAILABLE')
                    count += 1
                result = {'status': 'READ_PROBES_PASS', 'count': count, 'mutationEffectsVerified': False}
        print(canonical(result))
    except Exception as exc:
        # Never include exception text: parsers, provider SDKs or filesystem paths
        # can contain secrets. Only fixed public codes leave this owner pipe.
        code = str(exc) if isinstance(exc, Denied) and re.fullmatch('[A-Z][A-Z0-9_]{1,100}', str(exc)) else 'INTEGRATION_TOOL_FAILED'
        print(canonical({'error': code}), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__': main()
