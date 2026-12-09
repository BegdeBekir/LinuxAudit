"""SSH-2 transport client without third-party packages: identification exchange, KEXINIT, a real key exchange
(curve25519-sha256 or MODP diffie-hellman groups 14 / 16 / 1, all in pure Python), host-key parsing, and the encrypted
transport (aes128-ctr + hmac-sha2-256 / hmac-sha1) far enough to ask the user-auth service which methods it allows.
No password or key is ever sent."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import select
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

from . import _aes as aes

CLIENT_ID = b"SSH-2.0-OpenSSH_9.6"  # an ordinary client identification: some servers drop unknown clients
MSG_DISCONNECT, MSG_IGNORE, MSG_DEBUG = 1, 2, 4
MSG_SERVICE_REQUEST, MSG_SERVICE_ACCEPT, MSG_EXT_INFO = 5, 6, 7
MSG_KEXINIT, MSG_NEWKEYS, MSG_KEX_REPLY, MSG_KEX_INIT_DH = 20, 21, 31, 30
MSG_USERAUTH_REQUEST, MSG_USERAUTH_FAILURE, MSG_USERAUTH_SUCCESS, MSG_USERAUTH_BANNER = 50, 51, 52, 53
KEXINIT_FIELDS = ("kex", "hostkey", "enc_cs", "enc_sc", "mac_cs", "mac_sc", "comp_cs", "comp_sc", "lang_cs", "lang_sc")


class SSHError(Exception):
    pass


# --- primitives ---------------------------------------------------------------------------------------------------------

def string(b) -> bytes:
    if isinstance(b, str):
        b = b.encode()
    return struct.pack(">I", len(b)) + b


def mpint(n: int) -> bytes:
    if n == 0:
        return string(b"")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return string(b"\x00" + b if b[0] & 0x80 else b)  # positive numbers keep the sign bit clear


class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def byte(self) -> int:
        self.pos += 1
        return self.data[self.pos - 1]

    def uint32(self) -> int:
        self.pos += 4
        return struct.unpack(">I", self.data[self.pos - 4:self.pos])[0]

    def string(self) -> bytes:
        n = self.uint32()
        if n > len(self.data) - self.pos:
            raise SSHError("truncated string")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def namelist(self) -> list:
        s = self.string().decode("ascii", "replace")
        return s.split(",") if s else []

    def mpint(self) -> int:
        return int.from_bytes(self.string(), "big")


def _pi_fixed(bits: int) -> int:
    """floor(pi * 2^bits) with Machin's formula in integer arithmetic."""
    guard = bits + 32
    one = 1 << guard

    def arctan_inv(x: int) -> int:
        total, term, n, sign = 0, one // x, 1, 1
        x2 = x * x
        while term:
            total += sign * (term // n)
            term //= x2
            n += 2
            sign = -sign
        return total

    return (16 * arctan_inv(5) - 4 * arctan_inv(239)) >> 32


def modp(n: int, k: int) -> int:
    """RFC 2409 / 3526 MODP prime: 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + k)."""
    return (1 << n) - (1 << (n - 64)) - 1 + (1 << 64) * (_pi_fixed(n - 130) + k)


_PRIMES: dict = {}


def prime(group: str) -> int:
    if group not in _PRIMES:
        _PRIMES[group] = {"group1": lambda: modp(1024, 129093), "group14": lambda: modp(2048, 124476),
                          "group16": lambda: modp(4096, 240904)}[group]()
    return _PRIMES[group]


def x25519(k: bytes, u: bytes = (9).to_bytes(32, "little")) -> bytes:
    """RFC 7748 X25519 (Montgomery ladder)."""
    p = 2 ** 255 - 19
    kk = bytearray(k)
    kk[0] &= 248
    kk[31] = (kk[31] & 127) | 64
    n = int.from_bytes(kk, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a % p, b * b % p
        e = aa - bb
        c, d = x3 + z3, x3 - z3
        da, cb = d * a % p, c * b % p
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


# --- KEX methods we can run ---------------------------------------------------------------------------------------------

KEX_METHODS = {  # name: (kind, group, hash)
    "curve25519-sha256": ("x25519", "", hashlib.sha256), "curve25519-sha256@libssh.org": ("x25519", "", hashlib.sha256),
    "diffie-hellman-group14-sha256": ("dh", "group14", hashlib.sha256), "diffie-hellman-group16-sha512": ("dh", "group16", hashlib.sha512),
    "diffie-hellman-group14-sha1": ("dh", "group14", hashlib.sha1), "diffie-hellman-group1-sha1": ("dh", "group1", hashlib.sha1),
}
KEX_PREFERENCE = list(KEX_METHODS)
MACS = {"hmac-sha2-256": (hashlib.sha256, 32), "hmac-sha1": (hashlib.sha1, 20)}
HOSTKEY_FAMILIES = {  # what to offer to get each key type
    "ed25519": ["ssh-ed25519"], "ecdsa": ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
    "rsa": ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"], "dss": ["ssh-dss"],
}


@dataclass
class HostKey:
    type: str
    bits: int
    fingerprint: str  # SHA256:base64 as OpenSSH prints it
    blob: bytes = b""


def parse_host_key(blob: bytes) -> HostKey:
    r = Reader(blob)
    kt = r.string().decode("ascii", "replace")
    bits = 0
    try:
        if kt == "ssh-rsa":
            r.mpint()
            bits = r.mpint().bit_length()
        elif kt == "ssh-dss":
            bits = r.mpint().bit_length()
        elif kt.startswith("ecdsa-sha2-"):
            bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(r.string().decode(), 0)
        elif kt == "ssh-ed25519":
            bits = 256
        elif kt == "ssh-ed448":
            bits = 456
    except (SSHError, IndexError, struct.error):
        pass
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return HostKey(kt, bits, fp, blob)


@dataclass
class ServerInfo:
    banner: str = ""
    pre_banner: list = field(default_factory=list)
    kexinit: dict = field(default_factory=dict)


# --- transport ----------------------------------------------------------------------------------------------------------

class Transport:
    def __init__(self, host: str, port: int, timeout: float = 5.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.seq_out = self.seq_in = 0
        self.enc_out = self.enc_in = None  # (cipher key, counter iv, mac key, mac hash, mac len)
        self.info = ServerInfo()
        self.client_kexinit = self.server_kexinit = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _recv(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SSHError("connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _line(self) -> bytes:
        line = b""
        while not line.endswith(b"\n"):
            line += self._recv(1)
            if len(line) > 1024:
                break
        return line

    def identify(self, send_id: bool = True) -> str:
        """Reads the server identification (skipping pre-banner lines) and sends ours."""
        # Servers speak first; reading before sending keeps the banner of devices that hang up on an unexpected
        # client version (an SSH-1 box would otherwise reset the connection and the banner would be lost).
        sent = not send_id
        r, _, _ = select.select([self.sock], [], [], min(2.0, self.sock.gettimeout() or 2.0))
        if not r and not sent:
            self.sock.sendall(CLIENT_ID + b"\r\n")
            sent = True
        for _ in range(50):
            line = self._line()
            if line.startswith(b"SSH-"):
                self.info.banner = line.rstrip(b"\r\n").decode("utf-8", "replace")
                if not sent and self.info.banner.startswith(("SSH-2.0-", "SSH-1.99-")):
                    self.sock.sendall(CLIENT_ID + b"\r\n")
                return self.info.banner
            self.info.pre_banner.append(line.rstrip(b"\r\n").decode("utf-8", "replace"))
        raise SSHError("no SSH identification")

    # -- packets --
    @staticmethod
    def _ctr(state: list, data: bytes) -> bytes:
        key, ctr = state[0], state[1]
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = aes.encrypt_block(key, ctr.to_bytes(16, "big"))
            ctr = (ctr + 1) & ((1 << 128) - 1)
            out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        state[1] = ctr
        return bytes(out)

    def send(self, payload: bytes) -> None:
        block = 16 if self.enc_out else 8
        pad = block - (len(payload) + 5) % block
        if pad < 4:
            pad += block
        pkt = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)
        if self.enc_out:
            st = self.enc_out
            mac = hmac.new(st[2], struct.pack(">I", self.seq_out) + pkt, st[3]).digest()
            pkt = self._ctr(st, pkt) + mac
        self.sock.sendall(pkt)
        self.seq_out = (self.seq_out + 1) & 0xFFFFFFFF

    def recv(self) -> bytes:
        while True:
            if self.enc_in:
                st = self.enc_in
                first = self._ctr(st, self._recv(16))
                n = struct.unpack(">I", first[:4])[0]
                if n > 256 * 1024 or (n + 4) % 16:
                    raise SSHError("bad encrypted packet length")
                rest = self._ctr(st, self._recv(n + 4 - 16))
                pkt = first + rest
                mac = self._recv(st[4])
                if not hmac.compare_digest(mac, hmac.new(st[2], struct.pack(">I", self.seq_in) + pkt, st[3]).digest()):
                    raise SSHError("MAC mismatch")
            else:
                hdr = self._recv(5)
                n = struct.unpack(">I", hdr[:4])[0]
                if n > 256 * 1024 or n < 5:
                    raise SSHError("bad packet length %d" % n)
                pkt = hdr + self._recv(n - 1)
            self.seq_in = (self.seq_in + 1) & 0xFFFFFFFF
            pad = pkt[4]
            payload = pkt[5:4 + struct.unpack(">I", pkt[:4])[0] - pad]
            if not payload:
                continue
            if payload[0] in (MSG_IGNORE, MSG_DEBUG):
                continue
            if payload[0] == MSG_DISCONNECT:
                r = Reader(payload, 1)
                code = r.uint32()
                raise SSHError("disconnect %d: %s" % (code, r.string().decode("utf-8", "replace")))
            return payload

    # -- key exchange --
    def read_kexinit(self) -> dict:
        p = self.recv()
        if p[0] != MSG_KEXINIT:
            raise SSHError("expected KEXINIT, got %d" % p[0])
        self.server_kexinit = p
        self.info.kexinit = parse_kexinit(p)
        return self.info.kexinit

    def kex(self, kex_alg: str, hostkey_algs: list, encrypt: bool = False) -> HostKey:
        """Runs one key exchange. encrypt=True also switches on aes128-ctr so that services can be requested."""
        srv = self.info.kexinit
        if encrypt:
            enc, macs = ["aes128-ctr"], [m for m in MACS if m in srv.get("mac_sc", [])][:1] or ["hmac-sha2-256"]
        else:
            enc = srv.get("enc_cs") or ["aes128-ctr"]
            macs = srv.get("mac_cs") or ["hmac-sha2-256"]
        self.client_kexinit = build_kexinit([kex_alg], hostkey_algs, enc, macs)
        self.send(self.client_kexinit)
        kind, group, hfn = KEX_METHODS[kex_alg]
        if kind == "x25519":
            priv = os.urandom(32)
            q_c = x25519(priv)
            self.send(bytes([MSG_KEX_INIT_DH]) + string(q_c))
        else:
            p = prime(group)
            priv = int.from_bytes(os.urandom(64), "big") | 1
            e = pow(2, priv, p)
            self.send(bytes([MSG_KEX_INIT_DH]) + mpint(e))
        reply = self.recv()
        if reply[0] != MSG_KEX_REPLY:
            raise SSHError("unexpected message %d during key exchange" % reply[0])
        r = Reader(reply, 1)
        k_s = r.string()
        hk = parse_host_key(k_s)
        if not encrypt:
            return hk
        if kind == "x25519":
            q_s = r.string()
            secret = x25519(priv, q_s)
            if secret == bytes(32):
                raise SSHError("all-zero shared secret")
            k = int.from_bytes(secret, "big")
            mid = string(q_c) + string(q_s)
        else:
            f = r.mpint()
            k = pow(f, priv, prime(group))
            mid = mpint(e) + mpint(f)
        h = hfn(string(CLIENT_ID) + string(self.info.banner.encode()) + string(self.client_kexinit) + string(self.server_kexinit)
                + string(k_s) + mid + mpint(k)).digest()
        self.send(bytes([MSG_NEWKEYS]))
        nk = self.recv()
        if nk[0] != MSG_NEWKEYS:
            raise SSHError("expected NEWKEYS")
        kb = mpint(k)

        def derive(letter: bytes, n: int) -> bytes:
            out = hfn(kb + h + letter + h).digest()
            while len(out) < n:
                out += hfn(kb + h + out).digest()
            return out[:n]

        mac = macs[0]
        mh, ml = MACS[mac]
        self.enc_out = [derive(b"C", 16), int.from_bytes(derive(b"A", 16), "big"), derive(b"E", ml), mh, ml]
        self.enc_in = [derive(b"D", 16), int.from_bytes(derive(b"B", 16), "big"), derive(b"F", ml), mh, ml]
        return hk

    # -- user auth --
    def auth_methods(self, user: str) -> tuple:
        """Asks for 'none' authentication: returns (methods, banner text, none_accepted)."""
        self.send(bytes([MSG_SERVICE_REQUEST]) + string("ssh-userauth"))
        while True:
            p = self.recv()
            if p[0] == MSG_SERVICE_ACCEPT:
                break
            if p[0] != MSG_EXT_INFO:
                raise SSHError("service request refused (%d)" % p[0])
        self.send(bytes([MSG_USERAUTH_REQUEST]) + string(user) + string("ssh-connection") + string("none"))
        banner = ""
        while True:
            p = self.recv()
            if p[0] == MSG_USERAUTH_BANNER:
                banner += Reader(p, 1).string().decode("utf-8", "replace")
            elif p[0] == MSG_USERAUTH_FAILURE:
                return Reader(p, 1).namelist(), banner, False
            elif p[0] == MSG_USERAUTH_SUCCESS:
                return [], banner, True
            elif p[0] != MSG_EXT_INFO:
                raise SSHError("unexpected message %d" % p[0])


def build_kexinit(kex: list, hostkey: list, enc: list, mac: list) -> bytes:
    lists = [kex, hostkey, enc, enc, mac, mac, ["none"], ["none"], [], []]
    return bytes([MSG_KEXINIT]) + os.urandom(16) + b"".join(string(",".join(x)) for x in lists) + b"\x00" + bytes(4)


def parse_kexinit(payload: bytes) -> dict:
    r = Reader(payload, 17)
    out = {f: r.namelist() for f in KEXINIT_FIELDS}
    out["first_kex_follows"] = bool(r.byte()) if r.pos < len(payload) else False
    return out


def choose_kex(server_kex: list) -> Optional[str]:
    return next((k for k in KEX_PREFERENCE if k in server_kex), None)


def scan(host: str, port: int, timeout: float = 5.0, host_keys: bool = True, auth_user: Optional[str] = None) -> dict:
    """Banner + KEXINIT, then one key exchange per host-key family (each on a new connection), then 'none' auth.
    Returns {banner, kexinit, host_keys: [HostKey], auth: {...} | None, errors: [...]}."""
    out = {"banner": "", "pre_banner": [], "kexinit": {}, "host_keys": [], "auth": None, "errors": []}
    t = Transport(host, port, timeout)
    try:
        out["banner"] = t.identify()
        out["pre_banner"] = t.info.pre_banner
        if not out["banner"].startswith(("SSH-2.0-", "SSH-1.99-")):
            return out
        out["kexinit"] = t.read_kexinit()
    finally:
        t.close()
    srv = out["kexinit"]
    kex_alg = choose_kex(srv.get("kex", []))
    if not kex_alg:
        out["errors"].append("no common key exchange method")
        return out
    if host_keys:
        for fam, algs in HOSTKEY_FAMILIES.items():
            offered = [a for a in algs if a in srv.get("hostkey", [])]
            if not offered:
                continue
            t = Transport(host, port, timeout)
            try:
                t.identify()
                t.read_kexinit()
                out["host_keys"].append(t.kex(kex_alg, offered))
            except (OSError, SSHError) as e:
                out["errors"].append("%s host key: %s" % (fam, e))
            finally:
                t.close()
    if auth_user is not None:
        if "aes128-ctr" not in srv.get("enc_sc", []) or not any(m in srv.get("mac_sc", []) for m in MACS):
            out["errors"].append("auth methods: server offers neither aes128-ctr nor hmac-sha2-256 / hmac-sha1")
            return out
        t = Transport(host, port, timeout)
        try:
            t.identify()
            t.read_kexinit()
            t.kex(kex_alg, [a for a in srv.get("hostkey", [])][:4], encrypt=True)
            methods, banner, ok = t.auth_methods(auth_user)
            out["auth"] = {"methods": methods, "banner": banner, "none_accepted": ok, "user": auth_user}
        except (OSError, SSHError) as e:
            out["errors"].append("auth methods: %s" % e)
        finally:
            t.close()
    return out
