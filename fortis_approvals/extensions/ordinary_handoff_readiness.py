"""Read-only assessment of the exact registered CHECK material.

The protected resolver must supply observations from existing Registry,
controller/material and authorization readers. This evaluates the contract;
it neither creates a Core request nor invokes PrepareOrdinary or CHECK.
No production host observations are invented or installed here.
"""
from ..integrations.registry_contracts import semantic_contract as sc
from .ordinary_handoff_readback import MANIFEST_FIELDS,resolve_launch_context


class OrdinaryReadiness:
    def __init__(self,resolve,observe=None):
        sc.need(callable(resolve) and (observe is None or callable(observe)))
        self.resolve,self.observe=resolve,observe

    def __call__(self,owner,actor,release_id):
        from .owner_release_handoff import job_checked
        material=self.resolve(owner,actor,release_id)
        local=('job','manifest','intent','registered','authority','phase','holds','checkpoint')
        host=('artifacts','rootsReady','upstreamsReady','quiescence','prepared','ownerGateAvailable')
        sc.fields(material,local+host if self.observe is None else local)
        job=job_checked(material['job'])
        m=material['manifest'];sc.fields(m,MANIFEST_FIELDS)
        sc.need(job['releaseId']==release_id and sc.digest(m)==job['manifestDigest']
                and m['sourceSha']==job['sourceSha'] and m['controllerSha256']==job['controllerSha256'],
                'RELEASE_HANDOFF_MANIFEST_CHANGED')
        def stop(reason):return {'releaseId':release_id,'state':'STOP','reason':reason,'job':None}
        if material['checkpoint']!=m['checkpoint']:return stop('REGISTRY_CHECKPOINT_CHANGED')
        if material['registered'] is not True:return stop('DESIRED_NOT_REGISTERED')
        if material['authority'] is not True:return stop('AUTHORITY_NOT_CONFIRMED')
        if material['phase']!='NORMAL' or material['holds']!=[]:return stop('MAINTENANCE_OR_HOLDS')
        if self.observe is not None:
            observations=self.observe(owner,actor,release_id,material)
            if observations=={'releasedWait':True}:return stop('RELEASE_ACTION_WAIT')
            if set(observations)=={'shellConflict'}:
                return {**stop('WORKER_QUIESCENCE_NOT_CONFIRMED'),'shellConflict':observations['shellConflict']}
            sc.fields(observations,host)
            material={**material,**observations}
        if material['artifacts']!=m['artifacts']:return stop('ARTIFACT_PINS_CHANGED')
        if material['rootsReady'] is not True:return stop('TARGET_ROOTS_NOT_READY')
        if material['upstreamsReady'] is not True:return stop('UPSTREAM_NOT_READY')
        if material['quiescence'] is not True:return stop('WORKER_QUIESCENCE_NOT_CONFIRMED')
        if material['ownerGateAvailable'] is not True:return stop('OWNER_GATE_UNAVAILABLE')
        prepared=material['prepared']
        if prepared is None:
            return {'releaseId':release_id,'state':'READY_FOR_PREPARE','reason':None,'job':None}
        expected={'gatewayProfileDigest':m['gatewayProfileDigest'],
                  'registryProfileDigest':m['registryProfileDigest'],'deploymentAuthorized':False}
        if prepared!=expected:return stop('PREPARED_PROFILES_CHANGED')
        try:resolve_launch_context(job,m,material['intent'])
        except Exception:return stop('LAUNCH_PINS_CHANGED')
        return {'releaseId':release_id,'state':'READY_FOR_CHECK','reason':None,'job':job}
