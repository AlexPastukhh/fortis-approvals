"""Fixed release transport; no environment-based or generic shell fallback."""
import re
from ..owner_shell import OwnerShellClient
from ..core import Denied
from .owner_release_handoff import job_checked, UUID

PREFIX='/release-handoff/v1'


class OwnerReleaseClient(OwnerShellClient):
    """Use the existing pinned host/mTLS transport with separate release bearer.
    Protected host wiring must explicitly supply the release credential.
    """
    @classmethod
    def from_environment(cls,env=None):
        raise Denied('RELEASE_HANDOFF_EXPLICIT_CONFIG_REQUIRED')

    def _allowed_path(self,path):
        return re.fullmatch(PREFIX+r'/(?:accept|release|recover|(?:status|by-release|readiness|evidence|preparation)/[0-9a-f-]{36})',path) is not None

    def accept(self,job,proof):
        job=job_checked(job)
        return self._send(PREFIX+'/accept',body={'job':job,'proof':proof},request_id=job['actionId'])

    def release(self,job,proof):
        job=job_checked(job)
        return self._send(PREFIX+'/release',body={'job':job,'proof':proof},request_id=job['actionId'])

    def recover(self,job,proof):
        job=job_checked(job)
        return self._send(PREFIX+'/recover',body={'job':job,'proof':proof},request_id=job['actionId'])

    def status(self,request_id):
        if type(request_id) is not str or UUID.fullmatch(request_id) is None:
            raise Denied('RELEASE_HANDOFF_ACTION_INVALID')
        return self._send(PREFIX+'/status/'+request_id)

    def status_release(self,release_id):
        if type(release_id) is not str or UUID.fullmatch(release_id) is None:
            raise Denied('RELEASE_HANDOFF_RELEASE_INVALID')
        return self._send(PREFIX+'/by-release/'+release_id)

    def readiness(self,action_id):
        if type(action_id) is not str or UUID.fullmatch(action_id) is None:
            raise Denied('RELEASE_HANDOFF_ACTION_INVALID')
        return self._send(PREFIX+'/readiness/'+action_id)

    def evidence(self,action_id):
        if type(action_id) is not str or UUID.fullmatch(action_id) is None:
            raise Denied('RELEASE_HANDOFF_ACTION_INVALID')
        return self._send(PREFIX+'/evidence/'+action_id)


    def preparation_status(self,release_id):
        if type(release_id) is not str or UUID.fullmatch(release_id) is None:
            raise Denied('RELEASE_HANDOFF_RELEASE_INVALID')
        return self._send(PREFIX+'/preparation/'+release_id)
