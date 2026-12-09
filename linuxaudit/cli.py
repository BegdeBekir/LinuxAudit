"""LinuxAudit — credentialed, read-only review of Linux / Unix hosts over SSH.

With an account on the hosts (password, or a key through the system ssh client) it runs one read-only shell script
and judges the answers — what a local privilege-escalation review looks for:

* sudo rules: NOPASSWD ALL, NOPASSWD on binaries that spawn shells (GTFOBins)
* SUID binaries and file capabilities that give root (find, vim, python, bash, cap_setuid ...)
* root-equivalent groups: docker, lxd, disk; a world-writable docker socket
* sensitive files: /etc/shadow readable, /etc/passwd writable, extra UID 0 accounts, accounts without a password
* writable cron files, NFS exports with no_root_squash
* SSH server: root login, empty passwords, password authentication
* end-of-life distribution and pending (security) updates

Nothing is changed on the host: the script only reads files and runs listing commands (``sudo -n -l`` never prompts,
``apt-get -s`` only simulates). Password hashes are never collected — only the names of accounts with an empty one."""
from __future__ import annotations

import asyncio
import os
import re
from datetime import date

from . import __version__
from . import _core as core
from . import _ssh as ssh
from . import _sshexec as sx

COLUMNS = [("host", "HOST"), ("os", "OS"), ("kernel", "KERNEL"), ("user", "USER"), ("updates", "UPDATES"), ("issues", "ISSUES"),
           ("detail", "DETAIL")]
GTFO = {"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "find", "vi", "vim", "vim.basic", "vim.tiny", "nano", "less", "more",
        "man", "awk", "gawk", "mawk", "nawk", "perl", "python", "python2", "python3", "ruby", "lua", "php", "node", "tar", "zip",
        "unzip", "cp", "mv", "rsync", "nmap", "env", "nice", "timeout", "strace", "gdb", "tee", "dd", "sed", "ed", "git", "ftp",
        "scp", "ssh", "socat", "nc", "netcat", "wget", "curl", "openssl", "docker", "systemctl", "journalctl", "apt", "apt-get",
        "yum", "dnf", "rpm", "pip", "pip3", "make", "busybox", "xargs", "flock", "run-parts", "taskset", "chroot", "install",
        "base64", "xxd", "head", "tail", "cat", "watch", "screen", "tmux", "expect", "jjs", "pkexec"}
STANDARD_SUID = {"su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount", "ping", "ping6", "pkexec",
                 "fusermount", "fusermount3", "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "unix_chkpwd",
                 "Xorg.wrap", "at", "crontab", "newuidmap", "newgidmap", "chage", "expiry", "pppd", "snap-confine", "ntfs-3g",
                 "mount.nfs", "mount.cifs", "traceroute6.iputils", "staprun", "sg", "vmware-user-suid-wrapper", "chrome-sandbox",
                 "doas", "exim4", "lockdev", "userhelper", "pam_timestamp_check", "usernetctl", "mount.ecryptfs_private"}
ROOT_GROUPS = {"docker": "docker (start a privileged container)", "lxd": "lxd (privileged container)", "lxc": "lxc",
               "disk": "disk (raw read of every disk)", "shadow": "shadow (reads password hashes)", "adm": None, "sudo": None,
               "wheel": None, "admin": None}
# distribution -> {version: end of standard support}
EOL = {
    "ubuntu": {"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31", "22.04": "2027-06-30",
               "24.04": "2029-05-31", "23.04": "2024-01-25", "23.10": "2024-07-11", "24.10": "2025-07-10", "25.04": "2026-01-15"},
    "debian": {"8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
    "centos": {"6": "2020-11-30", "7": "2024-06-30", "8": "2021-12-31"},
    "rhel": {"6": "2020-11-30", "7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31"},
    "rocky": {"8": "2029-05-31", "9": "2032-05-31"}, "almalinux": {"8": "2029-03-01", "9": "2032-05-31"},
    "ol": {"6": "2021-03-01", "7": "2024-12-01", "8": "2029-07-01", "9": "2032-06-01"},
    "sles": {"11": "2019-03-31", "12": "2024-10-31", "15": "2031-07-31"},
    "fedora": {}, "alpine": {"3.15": "2023-11-01", "3.16": "2024-05-23", "3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01"},
}
SCRIPT = r"""
M=@@MARK@@
T=""; command -v timeout >/dev/null 2>&1 && T="timeout 90"
echo "$M os"; cat /etc/os-release 2>/dev/null
echo "$M kernel"; uname -srm
echo "$M id"; id
echo "$M sudo"; sudo -n -l 2>&1 | head -60
echo "$M suid"; $T find / -xdev -perm -4000 -type f 2>/dev/null | head -300
echo "$M caps"; command -v getcap >/dev/null 2>&1 && $T getcap -r /usr /bin /sbin /opt 2>/dev/null | head -100
echo "$M files"; for f in /etc/shadow /etc/gshadow /etc/passwd /etc/sudoers; do
  r=no; w=no; [ -r "$f" ] && r=yes; [ -w "$f" ] && w=yes; echo "$f r=$r w=$w"; done
echo "$M uid0"; awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null
echo "$M emptypw"; [ -r /etc/shadow ] && awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
echo "$M sshd"; (sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null) | grep -iE '^[[:space:]]*(permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication)[[:space:]]'
echo "$M docker"; ls -l /var/run/docker.sock 2>/dev/null
echo "$M cron"; for f in /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.daily/* /etc/cron.hourly/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [ -e "$f" ] && [ -w "$f" ] && echo "$f"; done 2>/dev/null
echo "$M exports"; grep -v '^#' /etc/exports 2>/dev/null
echo "$M updates"; if command -v apt-get >/dev/null 2>&1; then
  a=$(LANG=C apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst'); echo "apt $(printf '%s\n' "$a" | grep -c .) $(printf '%s\n' "$a" | grep -ci security)";
elif command -v dnf >/dev/null 2>&1; then echo "dnf $($T dnf -q --cacheonly check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]') $($T dnf -q --cacheonly updateinfo list --security 2>/dev/null | grep -c .)";
elif command -v yum >/dev/null 2>&1; then echo "yum $($T yum -q -C check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]') -"; fi
echo "$M end"
"""


def script() -> tuple[str, str]:
    mark = "@@LA" + os.urandom(6).hex() + "@@"
    return SCRIPT.replace("@@MARK@@", mark), mark


def sections(out: str, mark: str) -> dict:
    sec, cur = {}, None
    for ln in out.splitlines():
        if ln.startswith(mark + " "):
            cur = ln[len(mark) + 1:].strip()
            sec[cur] = []
        elif cur:
            sec[cur].append(ln)
    return {k: "\n".join(v).strip() for k, v in sec.items()}


def os_info(text: str) -> dict:
    out = {}
    for ln in text.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def eol(osr: dict, today: date) -> tuple[str, str]:
    """-> (end of support date, version key) when the distribution is out of support, else ("", "")."""
    dist = osr.get("ID", "").lower()
    ver = osr.get("VERSION_ID", "")
    table = EOL.get(dist)
    if table is None:
        return "", ""
    key = ver if ver in table else ver.split(".")[0] if ver.split(".")[0] in table else ".".join(ver.split(".")[:2])
    end = table.get(key)
    if end and date.fromisoformat(end) < today:
        return end, key
    return "", ""


def judge(host: str, sec: dict, info: dict, today: date = None) -> tuple[dict, list]:
    today = today or date.today()
    out = []

    def add(check, title, sev, detail, ev, fix):
        out.append(core.Finding(host, 22, check, title, sev, detail, ev, fix))

    osr = os_info(sec.get("os", ""))
    ident = sec.get("id", "")
    m = re.search(r"uid=\d+\(([^)]+)\)", ident)
    user = m.group(1) if m else ""
    is_root = "uid=0(" in ident
    groups = set(re.findall(r"\d+\(([^)]+)\)", ident.split("groups=")[-1])) if "groups=" in ident else set()

    end, ver = eol(osr, today)
    if end:
        add("linux-os-eol", "%s is out of support since %s" % (osr.get("PRETTY_NAME", osr.get("ID")), end), "high",
            "The distribution no longer receives security updates (standard support ended %s%s)." % (
                end, "; Ubuntu Pro / ESM may still cover it" if osr.get("ID") == "ubuntu" else ""),
            {"id": osr.get("ID"), "version": ver, "end": end}, "Upgrade to a supported release.")

    sudo = sec.get("sudo", "")
    nopw_all = [ln.strip() for ln in sudo.splitlines() if re.search(r"NOPASSWD:\s*ALL\b", ln)]
    if nopw_all:
        add("linux-sudo-nopasswd-all", "%s may run any command as root without a password" % user, "high",
            "sudo -l: %s. Anyone with this account (stolen SSH key, web shell running as it) is root." % "; ".join(nopw_all[:3]),
            {"rules": nopw_all[:10]}, "Require the password, or restrict the rule to the commands needed.")
    gtfo = []
    for ln in sudo.splitlines():
        if "NOPASSWD" not in ln or re.search(r"NOPASSWD:\s*ALL\b", ln):
            continue
        for cmd in re.split(r",\s*", ln.split("NOPASSWD:", 1)[1]):
            binary = os.path.basename(cmd.strip().split(" ")[0]) if cmd.strip() else ""
            if binary in GTFO:
                gtfo.append(cmd.strip())
    if gtfo:
        add("linux-sudo-gtfobins", "sudo NOPASSWD on programs that spawn a root shell: %s" % ", ".join(sorted({os.path.basename(c.split()[0]) for c in gtfo})),
            "high", "These sudo rules (%s) give a root shell through the program's own features (GTFOBins)." % "; ".join(gtfo[:5]),
            {"rules": gtfo[:20]}, "Remove the rules or replace them with wrapper scripts that take no arguments.")

    suid = [p for p in sec.get("suid", "").splitlines() if p.startswith("/")]
    bad_suid = [p for p in suid if os.path.basename(p) in GTFO]
    if bad_suid:
        add("linux-suid-gtfobins", "SUID root on %s" % ", ".join(sorted({os.path.basename(p) for p in bad_suid})), "high",
            "%s run as their owner (root) for every user and can spawn a shell or read / write any file." % ", ".join(bad_suid[:6]),
            {"files": bad_suid}, "chmod u-s on them.")
    odd = [p for p in suid if os.path.basename(p) not in GTFO and os.path.basename(p) not in STANDARD_SUID]
    caps = [ln for ln in sec.get("caps", "").splitlines() if re.search(r"cap_(setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|chown|fowner)", ln)]
    if caps:
        add("linux-capabilities", "Dangerous file capabilities: %s" % ", ".join(c.split()[0] for c in caps[:4]), "high",
            "%s. cap_setuid / cap_dac_override / cap_sys_admin on a program is root for whoever runs it." % "; ".join(caps[:4]),
            {"capabilities": caps[:20]}, "setcap -r on these files.")

    for g in sorted(groups & set(ROOT_GROUPS)):
        if ROOT_GROUPS[g] and not is_root:
            add("linux-root-group", "%s is in the %s group" % (user, g), "high",
                "Membership of %s is equivalent to root." % ROOT_GROUPS[g], {"group": g}, "Remove the account from the group.")
    sock = sec.get("docker", "")
    if sock.startswith("s") and len(sock) > 9 and sock[8] == "w":
        add("linux-docker-socket", "The Docker socket is world-writable", "critical",
            "%s: every local user controls Docker and therefore root." % sock.split()[0], {"ls": sock}, "chmod 660 /var/run/docker.sock")

    files = {m.group(1): (m.group(2) == "yes", m.group(3) == "yes") for m in re.finditer(r"(\S+) r=(yes|no) w=(yes|no)", sec.get("files", ""))}
    if not is_root:
        if files.get("/etc/shadow", (False, False))[0]:
            add("linux-shadow-readable", "/etc/shadow is readable by %s" % user, "critical",
                "The password hashes of every account can be copied and cracked.", {}, "chmod 640 /etc/shadow (owner root, group shadow).")
        for f in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"):
            if files.get(f, (False, False))[1]:
                add("linux-sensitive-writable", "%s is writable by %s" % (f, user), "critical",
                    "Writing %s gives root immediately." % f, {"file": f}, "Fix the owner and mode.")
    uid0 = [u for u in sec.get("uid0", "").split() if u != "root"]
    if uid0:
        add("linux-extra-uid0", "Accounts other than root with UID 0: %s" % ", ".join(uid0), "high",
            "These accounts are root under another name (a classic backdoor).", {"accounts": uid0}, "Remove them or give them a normal UID.")
    empty = sec.get("emptypw", "").split()
    if empty:
        add("linux-empty-password", "Accounts without a password: %s" % ", ".join(empty), "high",
            "These accounts have an empty password field in /etc/shadow.", {"accounts": empty}, "Lock them (passwd -l) or set a password.")
    writable_cron = [p for p in sec.get("cron", "").splitlines() if p.startswith("/")]
    if writable_cron and not is_root:
        add("linux-cron-writable", "Cron files writable by %s" % user, "high",
            "%s are run by root's cron; whoever can write them runs commands as root." % ", ".join(writable_cron[:5]),
            {"files": writable_cron}, "Make them root-owned and not writable by others.")
    nrs = [ln for ln in sec.get("exports", "").splitlines() if "no_root_squash" in ln]
    if nrs:
        add("linux-nfs-no-root-squash", "NFS export with no_root_squash", "high",
            "%s: a client's root user is root on the exported files (SUID planting)." % "; ".join(nrs[:3]), {"exports": nrs},
            "Use root_squash (the default).")

    sshd = {}
    for ln in sec.get("sshd", "").splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0].lower() not in sshd:
            sshd[parts[0].lower()] = parts[1].lower()
    if sshd.get("permitrootlogin") == "yes":
        add("linux-ssh-root-login", "SSH allows root login with a password", "medium", "PermitRootLogin yes.", {"PermitRootLogin": "yes"},
            "PermitRootLogin no (or prohibit-password).")
    if sshd.get("permitemptypasswords") == "yes":
        add("linux-ssh-empty-passwords", "SSH accepts empty passwords", "high", "PermitEmptyPasswords yes.", {}, "PermitEmptyPasswords no")
    if sshd.get("passwordauthentication") == "yes" and info.get("method") != "publickey":
        add("linux-ssh-password-auth", "SSH password authentication enabled", "low",
            "Passwords can be guessed or reused against SSH; keys (or certificates) are not required.", {}, "PasswordAuthentication no, keys only.")

    upd = sec.get("updates", "").split()
    updates = ""
    if len(upd) >= 2 and upd[1].isdigit():
        total = int(upd[1])
        secu = int(upd[2]) if len(upd) > 2 and upd[2].isdigit() else None
        updates = "%d%s" % (total, " (%d security)" % secu if secu is not None else "")
        if secu:
            add("linux-security-updates", "%d security update(s) pending" % secu, "medium",
                "%s reports %d pending updates, %d of them security fixes." % (upd[0], total, secu), {"pending": total, "security": secu},
                "Apply the updates (unattended-upgrades / dnf-automatic).")
        elif total > 20:
            add("linux-pending-updates", "%d update(s) pending" % total, "low", "Many updates are not installed.", {"pending": total},
                "Patch regularly.")
    row = {"host": host, "os": osr.get("PRETTY_NAME", ""), "kernel": sec.get("kernel", "").split(" ")[1] if " " in sec.get("kernel", "") else sec.get("kernel", ""),
           "user": user + (" (root)" if is_root else ""), "updates": updates, "issues": len(out),
           "detail": ("non-standard SUID: " + ", ".join(odd[:5])) if odd else ""}
    return row, out


def audit_host(target, args) -> tuple[dict, list]:
    scr, mark = script()
    port = target.port or args.port
    try:
        if args.key:
            raw, info = sx.run_key(target.host, port, args.user, args.key, scr, args.timeout)
        else:
            raw, info = sx.run_password(target.host, port, args.user, args.password or "", scr, args.timeout)
    except (OSError, ssh.SSHError, ValueError) as e:
        return {"host": target.host, "os": "", "kernel": "", "user": args.user, "updates": "", "issues": 0, "detail": str(e)[:120]}, []
    sec = sections(raw.decode("utf-8", "replace"), mark)
    if "end" not in sec:
        return {"host": target.host, "os": "", "kernel": "", "user": args.user, "updates": "", "issues": 0,
                "detail": "the audit script did not finish (restricted shell?)"}, []
    return judge(target.host, sec, info)


async def run(args) -> int:
    if not args.user or not (args.password is not None or args.key):
        raise core.TargetError("LinuxAudit needs an account: -u USER with -p PASSWORD or --key FILE")
    report = core.Report("linuxaudit", __version__)
    targets = core.build_targets(args, services=("ssh",), ports=(args.port,))
    report.targets = len(targets)
    sem = asyncio.Semaphore(min(args.concurrency, 16))

    async def one(t):
        async with sem:
            return await asyncio.to_thread(audit_host, t, args)

    for coro in asyncio.as_completed([one(t) for t in targets]):
        row, findings = await coro
        report.results.append(row)
        report.findings += findings
    report.results.sort(key=lambda r: r["host"])
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("linuxaudit", "Credentialed, read-only Linux / Unix review over SSH: sudo rules, SUID and capabilities, "
                         "root-equivalent groups, sensitive file permissions, cron, NFS, SSH server settings, end-of-life "
                         "distribution and pending updates.", __version__,
                         epilog="examples:\n  linuxaudit --from scan.json -u auditor -p '...'\n"
                                "  linuxaudit 10.0.0.0/24 -u auditor --key ~/.ssh/audit_ed25519 -o linux.json")
    a = p.add_argument_group("account")
    a.add_argument("-u", "--user", help="SSH user")
    a.add_argument("-p", "--password", help="password (password or keyboard-interactive authentication)")
    a.add_argument("--key", metavar="FILE", help="private key: authenticate through the system ssh client instead")
    a.add_argument("--port", type=int, default=22, help="SSH port for direct targets (default 22)")
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
