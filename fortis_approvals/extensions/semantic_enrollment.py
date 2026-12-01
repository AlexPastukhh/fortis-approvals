"""Gateway owner principal and shared finite enrollment relation."""
from ..integrations.registry_contracts import semantic_contract as sc
from ..integrations.registry_contracts.semantic_wire import SemanticEnrollment, registry_enrollment


class OwnerPrincipalAuth:
    """Trusted in-process composition; owner principal cannot use bearer API.

    Owner session authentication is still exclusively the existing Portal.
    active_owner is an independent current owner-credential readiness check.
    """
    def __init__(self,machine,*,owners,active_owner):
        sc.need(type(owners) is dict and bool(owners) and callable(active_owner)
                and all(type(k) is str and bool(k) and type(v) is str and bool(v)
                        for k,v in owners.items()) and len(set(owners.values()))==len(owners))
        sc.need(not any(machine.active(a) for a in owners.values()),'OWNER_PRINCIPAL_COLLISION')
        self.machine=machine
        self._owners=dict(owners)
        self._active_owner=active_owner

    def authenticate(self,credential):
        actor=self.machine.authenticate(credential)
        sc.need(actor not in self._owners.values(),'CLIENT_UNAUTHORIZED')
        return actor

    def active(self,actor):
        owner=next((k for k,v in self._owners.items() if v==actor),None)
        return self._active_owner(owner) is True if owner is not None else self.machine.active(actor)

    def revoke(self,credential):
        return self.machine.revoke(credential)

    def owner_actor(self,name):
        actor=self._owners.get(name)
        return actor if actor and self.active(actor) else None
