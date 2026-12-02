"""Local synchronization wrapper for the reviewed Registry transport interface.

Not registered in R7. Real admission and transport must authenticate the
actor, enforce the effect-time guard, and ensure every hold write crosses
this same boundary. Never mount the Registry DB in Gateway.
"""
from ..integrations.registry_contracts import semantic_contract as sc
from .maintenance_gate import Coordinate, MaintenanceGate


class MaintenanceRegistryTransport:
    def __init__(self,transport,gate,*,preflight):
        sc.need(type(gate) is MaintenanceGate and callable(preflight))
        self.transport,self.gate,self.preflight=transport,gate,preflight

    def read(self,actor,operation,params):
        sc.need(operation in sc.READ_METHODS)
        return self.transport.read(actor,operation,params)

    def owner_write(self,actor,operation,params,*,operation_id,assertion_source,parent_id=None,group=None):
        sc.need(operation in ('begin_release','report_release_result'))
        params=sc.validate_params(operation,params)
        sc.uuid_id(operation_id)
        if group is not None:
            from .composite_contract import expand_group
            sc.need(operation=='report_release_result' and parent_id is not None)
            sc.fields(group,('params','ordinal'))
            steps=expand_group('registry','report_release_results',parent_id,group['params'])['steps']
            n=group['ordinal']
            sc.need(type(n) is int and 0<=n<len(steps) and steps[n]['stepId']==operation_id
                    and steps[n]['params']==params,'REGISTRY_GROUP_CONTEXT_CHANGED')
            allowed=self.preflight(actor,'report_release_results',group['params'])
        else:
            allowed=self.preflight(actor,operation,params)
        sc.need(allowed is True,'POLICY_DENIED')
        from contextlib import nullcontext
        parent_reservation=(self.gate.reserve(Coordinate('registry','report_release_results'))
                            if group is not None else nullcontext())
        with parent_reservation,self.gate.reserve(Coordinate('registry',operation)) as reservation:
            def write():
                return self.transport.owner_write(actor,operation,params,operation_id=operation_id,
                    assertion_source=assertion_source,parent_id=parent_id,
                    **({'group':group} if group is not None else {}))
            if operation=='begin_release':
                return self.gate.register_hold(reservation,write,operation_ids=(operation_id,))
            # An ordinary report may settle its own optional window only;
            # mandatory protected closure is never a route here.
            with self.gate.effect(reservation):
                return write()

    def begin_group(self,actor,params,*,operation_ids,parent_id,assertion_source):
        params=sc.validate_params('begin_release_group',params)
        sc.need(type(operation_ids) is list and len(operation_ids)==len(params['items']))
        sc.need(self.preflight(actor,'begin_release_group',params) is True,'POLICY_DENIED')
        with self.gate.reserve(Coordinate('registry','begin_release_group')) as reservation:
            return self.gate.register_hold(reservation,
                lambda:self.transport.begin_group(actor,params,operation_ids=operation_ids,
                      parent_id=parent_id,assertion_source=assertion_source),
                operation_ids=tuple(operation_ids))
