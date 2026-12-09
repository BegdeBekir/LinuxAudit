"""Run read-only commands on a host over SSH, for credentialed audits.

* password / keyboard-interactive authentication through the pure-Python transport of ``_ssh`` (no dependencies)
* key authentication through the system ``ssh`` client (BatchMode, a throw-away known_hosts file: the user's own
  known_hosts is never written)

The host key is recorded (fingerprint) but not verified: the audit trusts the network path, as any scanner does."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from . import _ssh as ssh

MSG_GLOBAL_REQUEST, MSG_REQUEST_FAILURE = 80, 82
MSG_CHANNEL_OPEN, MSG_CHANNEL_OPEN_CONFIRMATION, MSG_CHANNEL_OPEN_FAILURE = 90, 91, 92
MSG_CHANNEL_WINDOW_ADJUST, MSG_CHANNEL_DATA, MSG_CHANNEL_EXTENDED_DATA = 93, 94, 95
MSG_CHANNEL_EOF, MSG_CHANNEL_CLOSE, MSG_CHANNEL_REQUEST, MSG_CHANNEL_SUCCESS, MSG_CHANNEL_FAILURE = 96, 97, 98, 99, 100
MSG_USERAUTH_INFO_REQUEST, MSG_USERAUTH_INFO_RESPONSE = 60, 61
WINDOW = 4 * 1024 * 1024


class AuthError(ssh.SSHError):
    pass


def _u32(n: int) -> bytes:
    return n.to_bytes(4, "big")


def _boolean(b: bool) -> bytes:
    return b"\x01" if b else b"\x00"


def connect(host: str, port: int, timeout: float) -> ssh.Transport:
    t = ssh.Transport(host, port, timeout)
    try:
        banner = t.identify()
        if not banner.startswith(("SSH-2.0-", "SSH-1.99-")):
            raise ssh.SSHError("not SSH-2: %s" % banner)
        srv = t.read_kexinit()
        kex = ssh.choose_kex(srv.get("kex", []))
        if not kex:
            raise ssh.SSHError("no common key exchange")
        if "aes128-ctr" not in srv.get("enc_sc", []) or not any(m in srv.get("mac_sc", []) for m in ssh.MACS):
            raise ssh.SSHError("server offers neither aes128-ctr nor hmac-sha2-256 / hmac-sha1")
        t.hostkey = t.kex(kex, list(srv.get("hostkey", []))[:6], encrypt=True)
        return t
    except Exception:
        t.close()
        raise


def authenticate(t: ssh.Transport, user: str, password: str) -> str:
    """Password, then keyboard-interactive. Returns the method that worked; raises AuthError."""
    t.send(bytes([ssh.MSG_SERVICE_REQUEST]) + ssh.string("ssh-userauth"))
    while True:
        p = t.recv()
        if p[0] == ssh.MSG_SERVICE_ACCEPT:
            break
        if p[0] != ssh.MSG_EXT_INFO:
            raise ssh.SSHError("service request refused (%d)" % p[0])
    t.send(bytes([ssh.MSG_USERAUTH_REQUEST]) + ssh.string(user) + ssh.string("ssh-connection") + ssh.string("password")
           + _boolean(False) + ssh.string(password))
    methods = []
    while True:
        p = t.recv()
        if p[0] == ssh.MSG_USERAUTH_SUCCESS:
            return "password"
        if p[0] == ssh.MSG_USERAUTH_FAILURE:
            methods = ssh.Reader(p, 1).namelist()
            break
        if p[0] not in (ssh.MSG_USERAUTH_BANNER, ssh.MSG_EXT_INFO):
            raise ssh.SSHError("unexpected message %d" % p[0])
    if "keyboard-interactive" not in methods:
        raise AuthError("authentication failed (server allows: %s)" % ",".join(methods))
    t.send(bytes([ssh.MSG_USERAUTH_REQUEST]) + ssh.string(user) + ssh.string("ssh-connection") + ssh.string("keyboard-interactive")
           + ssh.string("") + ssh.string(""))
    for _ in range(5):
        p = t.recv()
        if p[0] == ssh.MSG_USERAUTH_SUCCESS:
            return "keyboard-interactive"
        if p[0] == ssh.MSG_USERAUTH_FAILURE:
            raise AuthError("authentication failed")
        if p[0] == MSG_USERAUTH_INFO_REQUEST:
            r = ssh.Reader(p, 1)
            r.string()
            r.string()
            r.string()
            n = r.uint32()
            prompts = []
            for _ in range(n):
                prompts.append(r.string().decode("utf-8", "replace"))
                r.byte()
            answers = [password if "pass" in pr.lower() or n == 1 else "" for pr in prompts]
            t.send(bytes([MSG_USERAUTH_INFO_RESPONSE]) + _u32(len(answers)) + b"".join(ssh.string(a) for a in answers))
    raise AuthError("authentication did not finish")


def exec_command(t: ssh.Transport, command: str, limit: int = 2 * 1024 * 1024) -> tuple[int, bytes, bytes]:
    """One 'exec' channel: -> (exit status or -1, stdout, stderr)."""
    t.send(bytes([MSG_CHANNEL_OPEN]) + ssh.string("session") + _u32(0) + _u32(WINDOW) + _u32(32768))
    remote = None
    while remote is None:
        p = t.recv()
        if p[0] == MSG_CHANNEL_OPEN_CONFIRMATION:
            r = ssh.Reader(p, 1)
            r.uint32()
            remote = r.uint32()
        elif p[0] == MSG_CHANNEL_OPEN_FAILURE:
            raise ssh.SSHError("channel refused")
        elif p[0] == MSG_GLOBAL_REQUEST:
            _global(t, p)
    t.send(bytes([MSG_CHANNEL_REQUEST]) + _u32(remote) + ssh.string("exec") + _boolean(True) + ssh.string(command))
    out, err, status, window = b"", b"", -1, WINDOW
    while True:
        p = t.recv()
        kind = p[0]
        if kind == MSG_CHANNEL_DATA:
            r = ssh.Reader(p, 1)
            r.uint32()
            d = r.string()
            if len(out) < limit:
                out += d
            window -= len(d)
        elif kind == MSG_CHANNEL_EXTENDED_DATA:
            r = ssh.Reader(p, 1)
            r.uint32()
            r.uint32()
            d = r.string()
            if len(err) < 65536:
                err += d
            window -= len(d)
        elif kind == MSG_CHANNEL_REQUEST:
            r = ssh.Reader(p, 1)
            r.uint32()
            name = r.string()
            want = r.byte()
            if name == b"exit-status":
                status = r.uint32()
            if want:
                t.send(bytes([MSG_CHANNEL_FAILURE]) + _u32(remote))
        elif kind == MSG_CHANNEL_FAILURE:
            raise ssh.SSHError("exec refused")
        elif kind == MSG_CHANNEL_CLOSE:
            t.send(bytes([MSG_CHANNEL_CLOSE]) + _u32(remote))
            return status, out, err
        elif kind == MSG_GLOBAL_REQUEST:
            _global(t, p)
        if window < WINDOW // 2:
            t.send(bytes([MSG_CHANNEL_WINDOW_ADJUST]) + _u32(remote) + _u32(WINDOW - window))
            window = WINDOW


def _global(t: ssh.Transport, p: bytes) -> None:
    r = ssh.Reader(p, 1)
    r.string()
    if r.byte():
        t.send(bytes([MSG_REQUEST_FAILURE]))


def run_password(host: str, port: int, user: str, password: str, script: str, timeout: float) -> tuple[bytes, dict]:
    """-> (stdout of the script, info {method, hostkey})."""
    t = connect(host, port, timeout)
    try:
        method = authenticate(t, user, password)
        t.sock.settimeout(max(timeout, 300))
        _, out, _ = exec_command(t, script)
        hk = getattr(t, "hostkey", None)
        return out, {"method": method, "hostkey": "%s %s" % (hk.type, hk.fingerprint) if hk else ""}
    finally:
        t.close()


def run_key(host: str, port: int, user: str, key: str, script: str, timeout: float) -> tuple[bytes, dict]:
    """Through the system ssh client with a private key file (BatchMode: never prompts)."""
    exe = shutil.which("ssh")
    if not exe:
        raise ssh.SSHError("no ssh client installed for key authentication")
    with tempfile.TemporaryDirectory() as d:
        kh = os.path.join(d, "known_hosts")
        cmd = [exe, "-p", str(port), "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + kh,
               "-o", "ConnectTimeout=%d" % max(1, int(timeout)), "-o", "IdentitiesOnly=yes", "-o", "LogLevel=ERROR",
               "%s@%s" % (user, host), "sh -s"]
        p = subprocess.run(cmd, input=script.encode(), capture_output=True, timeout=max(timeout, 300) + 30)
        if p.returncode == 255:
            raise AuthError(p.stderr.decode("utf-8", "replace").strip()[:200] or "ssh failed")
        return p.stdout, {"method": "publickey", "hostkey": ""}
