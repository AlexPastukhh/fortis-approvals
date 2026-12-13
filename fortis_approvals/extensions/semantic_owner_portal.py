"""Thin owner-session semantic route on existing owner origin, opt-in only."""
from ..core import ApprovalError, Denied, Conflict, Stale
from ..integrations.registry_contracts import semantic_contract as sc
from ..owner_portal import OwnerPortal
from .native_merge_discovery import DiscoveryObservationFailure
from .discovery_attempts import DiscoveryAttempts
from .semantic_access import PassiveReadApprovalRequired

PREFIX='/v1/owner/registry/semantic'


class SemanticOwnerPortal:
    def __init__(self,base,access,*,repository,target,discovery=None):
        sc.need(base.core is access.core)
        sc.repository(repository)
        self.base,self.access=base,access
        self.repository,self.target,self.discovery=repository,target,discovery
        self.core,self.auth=base.core,base.auth
        # The existing WebAuthn begin/finish path owns the strong decision.
        from .semantic_access import WRITE
        base.strong_operations |= WRITE

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        routes={PREFIX+'/capabilities',PREFIX+'/read',PREFIX+'/read-passive',PREFIX+'/read-original',PREFIX+'/submit',
                PREFIX+'/discover',PREFIX+'/discover-prepare',PREFIX+'/discover-status',
                PREFIX+'/discover-cancel',PREFIX+'/discover-ack',PREFIX+'/repropose',
                PREFIX+'/register-confirmed/begin',PREFIX+'/register-confirmed/finish',
                PREFIX+'/register-external/begin',PREFIX+'/register-external/finish'}
        status_path=PREFIX+'/discover-status'
        if path not in routes and not (type(path) is str and path.startswith(status_path+'/')):return self.base(env,start)
        reply=OwnerPortal._reply
        def rejection(exc,code,status):
            data={'error':code}
            ident=getattr(exc,'semantic_pre_effect_id',None)
            if path==PREFIX+'/submit' and ident is not None:
                data.update(requestId=ident,preEffect=True)
            return reply(start,status,data)
        try:
            sc.need(env.get('HTTP_HOST')==self.base.host and not env.get('QUERY_STRING') and
                not any(env.get(k) for k in ('HTTP_X_FORWARDED_HOST','HTTP_FORWARDED',
                    'HTTP_AUTHORIZATION','HTTP_PROXY_AUTHORIZATION','HTTP_X_HTTP_METHOD_OVERRIDE')),
                'HOST_DENIED')
            token=self.base._cookie(env)
            if path==PREFIX+'/capabilities':
                sc.need(env.get('REQUEST_METHOD')=='GET' and env.get('CONTENT_LENGTH') in (None,'','0'))
                actor=self.access.owner(self.auth.session(token))
                sc.need(self.access.grant(actor,'registry','list_components',self.target,
                        {'repository':self.repository}) is True,'POLICY_DENIED')
                return reply(start,200,{'configured':True,'repository':self.repository,
                      'target':self.target,'ownerActor':actor,'discoveryConfigured':self.discovery is not None})
            if path==status_path or path.startswith(status_path+'/'):
                sc.need(env.get('REQUEST_METHOD')=='GET' and env.get('CONTENT_LENGTH') in (None,'','0'))
                actor=self.access.owner(self.auth.session(token))
                sc.need(callable(self.discovery),'DISCOVERY_UNAVAILABLE')
                ident=None if path==status_path else path[len(status_path)+1:]
                return reply(start,200,DiscoveryAttempts(self.access,self.repository,self.target,self.discovery).status(actor,ident))
            sc.need(env.get('REQUEST_METHOD')=='POST' and env.get('HTTP_ORIGIN')==self.base.origin,
                    'ORIGIN_DENIED')
            csrf=env.get('HTTP_X_FORTIS_CSRF')
            sc.need(bool(csrf),'CSRF_REQUIRED')
            actor=self.access.owner(self.auth.session(token,csrf))
            body=self.base._json(env)
            sc.need(not self.base.read_only_banner,'OWNER_OPERATION_WRITE_NOT_ENABLED')
            if path in (PREFIX+'/discover-prepare',PREFIX+'/discover',PREFIX+'/discover-cancel',PREFIX+'/discover-ack'):
                sc.need(callable(self.discovery),'DISCOVERY_UNAVAILABLE')
                attempts=DiscoveryAttempts(self.access,self.repository,self.target,self.discovery)
                operation={PREFIX+'/discover-prepare':attempts.prepare,
                    PREFIX+'/discover':attempts.execute,PREFIX+'/discover-cancel':attempts.cancel,
                    PREFIX+'/discover-ack':attempts.acknowledge}[path]
                result=operation(actor,body)
            elif path.startswith((PREFIX+'/register-confirmed/',PREFIX+'/register-external/')):
                from .maintenance_gate import Coordinate
                from .merge_register import MergeRegisterAdapter
                owner=self.auth.session(token,csrf)['owner']
                fields=('requestId',) if path.endswith('/begin') else (
                    'requestId','fingerprint','ceremonyId','response')
                sc.fields(body,fields)
                ident=body['requestId']
                sc.uuid_id(ident)
                row=self.core._read(ident)
                request=row['request']
                adapter=self.core.adapters.get('release')
                sc.need(type(adapter) is MergeRegisterAdapter and adapter.is_group(request)
                        and request['target']==self.target and request['params']['repository']==self.repository
                        and row['actor']==actor,'MERGE_REGISTRATION_NOT_AVAILABLE')
                self.access.authorize(actor,request,read=False)
                with self.access.gate.reserve(Coordinate('registry','register_merge')):
                    if path.startswith(PREFIX+'/register-external/'):
                        if path.endswith('/begin'):
                            result=adapter.external_context(ident,actor,owner)
                            if 'state' not in result:
                                fingerprint=result['fingerprint']
                                result={**self.auth.begin_decision(token,ident,fingerprint,'approve'),
                                        'fingerprint':fingerprint,
                                        'mergeSha':result['observation']['mergeSha']}
                        else:
                            result=adapter.register_external(ident,actor,owner,body['fingerprint'],
                                {'session':token,'ceremonyId':body['ceremonyId'],'response':body['response']})
                    elif path.endswith('/begin'):
                        _,req,fingerprint=adapter.registration_context(ident,owner)
                        result={**self.auth.begin_decision(token,ident,fingerprint,'approve'),
                                'fingerprint':fingerprint,'mergeSha':req['observation']['mergeSha']}
                    else:
                        updated=adapter.register_confirmed(ident,owner,body['fingerprint'],
                            {'session':token,'ceremonyId':body['ceremonyId'],'response':body['response']})
                        result=self.access.public(updated)
            elif path==PREFIX+'/read-original':
                sc.fields(body,('requestId',))
                owner=self.auth.session(token,csrf)['owner']
                result=self.access.resume_owner_read(actor,owner,body['requestId'],
                    repository=self.repository,target=self.target)
            elif path.endswith('/repropose'):
                sc.fields(body,('requestId',))
                result=self.access.repropose(actor,request_id=body['requestId'],
                    repository=self.repository,target=self.target,reader=self.discovery)
            else:
                sc.need(body.get('target')==self.target,'POLICY_DENIED')
                result=(self.access.read(actor,body,allow_only=path==PREFIX+'/read-passive')
                        if path in (PREFIX+'/read',PREFIX+'/read-passive') else
                        self.access.submit(actor,body))
            return reply(start,200,result)
        except (Conflict,Stale) as exc:
            return rejection(exc,'REQUEST_CHANGED',409)
        except PassiveReadApprovalRequired as exc:
            return rejection(exc,'READ_APPROVAL_REQUIRED',403)
        except Denied as exc:
            code=str(exc)
            return rejection(exc,code if code in ('POLICY_DENIED','PROVIDER_UNAVAILABLE',
                'RELEASE_MAINTENANCE','MAINTENANCE_STATE_UNKNOWN','OWNER_SESSION_REQUIRED',
                'READ_APPROVAL_UNAVAILABLE','OWNER_READ_ORIGINAL_NOT_AVAILABLE',
                'OWNER_READ_APPROVAL_ALREADY_USED','CSRF_REQUIRED','ORIGIN_DENIED',
                'MERGE_REPROPOSAL_NOT_AVAILABLE','MERGE_REGISTRATION_NOT_AVAILABLE',
                'MERGE_EXTERNAL_NOT_AVAILABLE','SEMANTIC_EXTERNAL_SOURCE_SCOPE_DENIED') else 'REGISTRY_DENIED',403)
        except (ApprovalError,ValueError,TypeError,KeyError,UnicodeError):
            return reply(start,400,{'error':'REQUEST_INVALID'})
        except DiscoveryObservationFailure as exc:
            # This typed signal is emitted only during native read observation,
            # before this scan starts submitting proposals. No retry or approval.
            if path==PREFIX+'/discover':
                return reply(start,500,{'error':'OUTCOME_UNCONFIRMED',
                                       'diagnostic':exc.diagnostic})
            return reply(start,500,{'error':'OUTCOME_UNCONFIRMED'})
        except Exception:
            return reply(start,500,{'error':'OUTCOME_UNCONFIRMED'})
