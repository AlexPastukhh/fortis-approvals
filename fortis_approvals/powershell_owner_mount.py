"""Explicit owner-private mount for ASK-only Windows machine PowerShell.

Absent fixed mount means disabled. No caller-provided path, token, or toggle.
Importing this module never enables a route or reads credentials.
"""
import base64
import hashlib
import os
from pathlib import Path
import re
import stat

from .core import Denied, loads_strict
from .powershell_machine import (
    ACCEPTED_EXECUTOR_GIT_SHA, EXECUTOR_IDENTITY,
    MachinePowerShellAdapter, MachineShellTransport,
)

PREVIOUS_EXECUTOR_GIT_SHA = "3a455fd34c9b442e3480729b377680a895c5399c"
MOUNT = Path("/run/fortis-machine-powershell")
FILES = frozenset({
    "profile.json", "server-ca.pem", "client-cert.pem",
    "client-key.pem", "bearer", "proof-key",
})
_KEYS = frozenset({
    "version", "enabled", "actor", "target",
    "executorGitSha", "executorIdentity", "mode",
})
_ACTOR = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")


def _private_file(root, name, limit):
    path = root / name
    if path.is_symlink():
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError):
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INCOMPLETE") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or
                info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_nlink != 1 or not 1 <= info.st_size <= limit):
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
        result = stream.read(limit + 1)
        if len(result) != info.st_size:
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_CHANGED")
    return result


def load_machine_shell_mount(*, expected_actor, root=MOUNT):
    """Owner-only: return adapter or None. No machine trigger or activation API.

    The root override is for offline fixtures and trusted composition tests.
    In production the fixed source path is the only authorized mount.
    """
    directory = Path(root)
    if not directory.is_absolute():
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_PATH_INVALID")
    if not directory.exists() and not directory.is_symlink():
        return None
    if directory.is_symlink() or not directory.is_dir():
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
    info = directory.stat()
    if (info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o700 or
            not stat.S_ISDIR(info.st_mode)):
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
    if {entry.name for entry in directory.iterdir()} != FILES:
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INCOMPLETE")
    try:
        content = _private_file(directory, "profile.json", 2048)
        profile = loads_strict(content)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise RuntimeError("MACHINE_POWERSHELL_PROFILE_INVALID") from None
    if (type(profile) is not dict or set(profile) != _KEYS or
            type(profile["version"]) is not int or profile["version"] != 1 or
            profile["enabled"] is not True or profile["mode"] != "ASK_ONLY" or
            type(profile["actor"]) is not str or
            profile["actor"] != expected_actor or
            _ACTOR.fullmatch(profile["actor"]) is None or
            type(profile["target"]) is not str or
            _ACTOR.fullmatch(profile["target"]) is None or
            profile["target"] != "windows-owner" or
            type(profile["executorGitSha"]) is not str or
            profile["executorGitSha"] != ACCEPTED_EXECUTOR_GIT_SHA or
            type(profile["executorIdentity"]) is not str or
            profile["executorIdentity"] != EXECUTOR_IDENTITY):
        raise RuntimeError("MACHINE_POWERSHELL_PROFILE_DENIED")
    for name in FILES - {"profile.json"}:
        _private_file(directory, name, 8192)
    try:
        transport = MachineShellTransport(
            ca=str(directory / "server-ca.pem"),
            client_cert=str(directory / "client-cert.pem"),
            client_key=str(directory / "client-key.pem"),
            bearer_file=str(directory / "bearer"),
            proof_file=str(directory / "proof-key"))
        return MachinePowerShellAdapter(
            transport=transport, target=profile["target"],
            actor=profile["actor"], executor_git_sha=profile["executorGitSha"],
            executor_identity=profile["executorIdentity"])
    except (OSError, ValueError):
        raise RuntimeError("MACHINE_POWERSHELL_TRANSPORT_INVALID") from None


def reviewed_machine_mount_digest(*, expected_actor, root=MOUNT):
    """SHA256 of all *validated* owner-sealed bytes for protected release records.

    Must be called only in a network-disabled uid-10001 read-only image
    preflight. Never return the profile, TLS keys, bearer or HMAC key.
    """

    directory = Path(root)
    if load_machine_shell_mount(expected_actor=expected_actor, root=directory) is None:
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_ABSENT")
    names = tuple(sorted(FILES))
    lengths = {"profile.json": 2048}
    initial = {name: _private_file(directory, name, lengths.get(name, 8192))
               for name in names}
    if load_machine_shell_mount(expected_actor=expected_actor, root=directory) is None:
        raise RuntimeError("MACHINE_POWERSHELL_MOUNT_CHANGED")
    for name in names:
        if _private_file(directory, name, lengths.get(name, 8192)) != initial[name]:
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_CHANGED")
    digest = hashlib.sha256(b"fortis-machine-powershell-mount-v1\x00")
    for name in names:
        key = name.encode("ascii")
        data = initial[name]
        digest.update(len(key).to_bytes(2, "big"))
        digest.update(key)
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)
    return digest.hexdigest()

def verify_machine_material_successor(*, expected_actor, predecessor_root,
                                      predecessor_sha, predecessor_digest,
                                      successor_digest, root=MOUNT):
    """Offline private comparison after each image independently validates its pair.

    Caller mounts two exact owner volumes RO in the successor image. The
    predecessor digest must already be witnessed by the original image;
    this helper never constructs an adapter accepting the predecessor pin.
    """

    def snapshot(directory):
        directory = Path(directory)
        if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
        info = directory.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INSECURE")
        if {entry.name for entry in directory.iterdir()} != FILES:
            raise RuntimeError("MACHINE_POWERSHELL_MOUNT_INCOMPLETE")
        return {name: _private_file(directory, name, 2048 if name == "profile.json" else 8192)
                for name in sorted(FILES)}

    def digest(rows):
        value = hashlib.sha256(b"fortis-machine-powershell-mount-v1\x00")
        for name, content in rows.items():
            key = name.encode("ascii")
            value.update(len(key).to_bytes(2, "big")); value.update(key)
            value.update(len(content).to_bytes(4, "big")); value.update(content)
        return value.hexdigest()

    before = Path(predecessor_root)
    after = Path(root)
    if before == after or before.samefile(after):
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_ALIAS")
    if (predecessor_sha != PREVIOUS_EXECUTOR_GIT_SHA or
            predecessor_sha == ACCEPTED_EXECUTOR_GIT_SHA or
            any(type(x) is not str or re.fullmatch(r"[0-9a-f]{64}", x) is None
                for x in (predecessor_digest, successor_digest)) or
            predecessor_digest == successor_digest):
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_PIN_INVALID")
    if reviewed_machine_mount_digest(expected_actor=expected_actor, root=after) != successor_digest:
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_DIGEST_CHANGED")
    prior = snapshot(before)
    next_ = snapshot(after)
    if digest(prior) != predecessor_digest or digest(next_) != successor_digest:
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_DIGEST_CHANGED")
    try:
        p = loads_strict(prior["profile.json"])
        n = loads_strict(next_["profile.json"])
        valid = (type(p) is dict and type(n) is dict and set(p) == set(n) == _KEYS
                 and p["executorGitSha"] == predecessor_sha
                 and n["executorGitSha"] == ACCEPTED_EXECUTOR_GIT_SHA
                 and {**p, "executorGitSha": ACCEPTED_EXECUTOR_GIT_SHA} == n
                 and all(type(p[k]) is type(n[k]) for k in _KEYS)
                 and all(prior[k] == next_[k] for k in FILES - {"profile.json"}))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        valid = False
    if not valid:
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_MATERIAL_CHANGED")
    if snapshot(before) != prior or snapshot(after) != next_:
        raise RuntimeError("MACHINE_POWERSHELL_SUCCESSOR_DIGEST_CHANGED")
    return successor_digest


class ReviewedMachineMaterialAdoption:
    """The owner-reviewed bytes for the one supported Executor transition."""

    def __init__(self, encoded, *, expected_digest):
        from .integrations.registry_contracts.semantic_contract import fields, hex_id, need

        code = 'MACHINE_POWERSHELL_AUTHORITY_ADOPTION_CHANGED'
        hex_id(expected_digest, 64)
        need(type(encoded) is str and 0 < len(encoded) <= 10924, code)
        try:
            raw = base64.b64decode(encoded, validate=True)
            need(len(raw) <= 8192 and hashlib.sha256(raw).hexdigest() == expected_digest, code)
            spec = loads_strict(raw)
        except (ValueError, TypeError) as exc:
            if isinstance(exc, Denied):
                raise
            raise Denied(code) from exc
        fields(spec, ('schema', 'sourceRecordDigest', 'predecessorImage', 'predecessorVolume',
                      'predecessorDigest', 'predecessorExecutorSha', 'successorVolume',
                      'successorDigest', 'successorExecutorSha', 'machineMaterialNonce',
                      'proposalHeadSha', 'proposalBaseSha', 'reviewedSourceSha', 'reviewedImage'))
        need(spec['schema'] == 'fortis-machine-material-adoption-v1'
             and spec['predecessorExecutorSha'] == PREVIOUS_EXECUTOR_GIT_SHA
             and spec['successorExecutorSha'] == ACCEPTED_EXECUTOR_GIT_SHA
             and spec['predecessorDigest'] != spec['successorDigest'], code)
        hex_id(spec['predecessorDigest'], 64)
        hex_id(spec['successorDigest'], 64)
        self.successor_material_digest = spec['successorDigest']

    @staticmethod
    def _replace_executor(scope, *, before, after):
        if (type(scope) is not dict or type(scope.get('machineShell')) is not dict
                or scope['machineShell'].get('executorGitSha') != before):
            raise Denied('MACHINE_POWERSHELL_AUTHORITY_SCOPE_CHANGED')
        return {**scope, 'machineShell': {**scope['machineShell'], 'executorGitSha': after}}

    def predecessor_scope(self, successor):
        return self._replace_executor(successor, before=ACCEPTED_EXECUTOR_GIT_SHA,
                                      after=PREVIOUS_EXECUTOR_GIT_SHA)

    def successor_scope(self, predecessor):
        return self._replace_executor(predecessor, before=PREVIOUS_EXECUTOR_GIT_SHA,
                                      after=ACCEPTED_EXECUTOR_GIT_SHA)
