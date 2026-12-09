import json
from datetime import date

import pytest

from linuxaudit import cli
from linuxaudit import _sshexec as sx

TODAY = date(2026, 12, 9)

CLEAN = {
    "os": 'PRETTY_NAME="Ubuntu 24.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu',
    "kernel": "Linux 6.8.0-50-generic x86_64",
    "id": "uid=1001(auditor) gid=1001(auditor) groups=1001(auditor)",
    "sudo": "Sorry, user auditor may not run sudo on web01.",
    "suid": "/usr/bin/passwd\n/usr/bin/sudo\n/usr/bin/su\n/usr/lib/openssh/ssh-keysign",
    "caps": "/usr/bin/ping cap_net_raw=ep",
    "files": "/etc/shadow r=no w=no\n/etc/gshadow r=no w=no\n/etc/passwd r=yes w=no\n/etc/sudoers r=no w=no",
    "uid0": "root", "emptypw": "", "sshd": "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no",
    "docker": "srw-rw---- 1 root docker 0 Dec  9 10:00 /var/run/docker.sock",
    "cron": "", "exports": "", "updates": "apt 3 0", "end": "",
}


def judge(**changes):
    sec = dict(CLEAN)
    sec.update(changes)
    row, findings = cli.judge("10.0.0.7", sec, {"method": "password"}, TODAY)
    return row, {f.check: f for f in findings}


def test_clean_host():
    row, f = judge()
    assert f == {}
    assert row["os"] == "Ubuntu 24.04.5 LTS" and row["kernel"] == "6.8.0-50-generic" and row["user"] == "auditor"
    assert row["updates"] == "3 (0 security)"


def test_sections_roundtrip():
    scr, mark = cli.script()
    assert mark in scr and "@@MARK@@" not in scr
    out = "%s os\nID=debian\n%s id\nuid=0(root) gid=0(root)\n%s end\n" % (mark, mark, mark)
    sec = cli.sections(out, mark)
    assert sec == {"os": "ID=debian", "id": "uid=0(root) gid=0(root)", "end": ""}


def test_script_is_read_only():
    import re
    scr, _ = cli.script()
    words = set(re.findall(r"(?:^|[;&|(]|\bthen|\bdo)\s*([a-z][\w.-]*)", scr, re.M))
    assert not words & {"rm", "chmod", "chown", "useradd", "usermod", "passwd", "tee", "mv", "cp", "dd", "kill", "reboot"}
    for bad in ("apt-get install", "upgrade -y", "> /etc", "sudo -S", ">>"):
        assert bad not in scr
    assert "sudo -n -l" in scr and "apt-get -s" in scr


@pytest.mark.parametrize("osr,eol", [
    ('ID=ubuntu\nVERSION_ID="20.04"', "2025-05-31"), ('ID=ubuntu\nVERSION_ID="22.04"', ""), ('ID=debian\nVERSION_ID="11"', "2026-08-31"),
    ('ID=debian\nVERSION_ID="12"', ""), ('ID="centos"\nVERSION_ID="7"', "2024-06-30"), ('ID="rhel"\nVERSION_ID="8.10"', ""),
    ('ID="rhel"\nVERSION_ID="7.9"', "2024-06-30"), ('ID=alpine\nVERSION_ID=3.17.2', "2024-11-22"), ('ID=arch', ""),
])
def test_eol(osr, eol):
    assert cli.eol(cli.os_info(osr), TODAY)[0] == eol


def test_eol_finding():
    _, f = judge(os='PRETTY_NAME="CentOS Linux 7 (Core)"\nID="centos"\nVERSION_ID="7"')
    assert f["linux-os-eol"].severity == "high" and "2024-06-30" in f["linux-os-eol"].title


def test_sudo_rules():
    _, f = judge(sudo="User auditor may run the following commands on web01:\n    (ALL) NOPASSWD: ALL")
    assert f["linux-sudo-nopasswd-all"].severity == "high"
    _, f = judge(sudo="User auditor may run the following commands:\n    (root) NOPASSWD: /usr/bin/find, /usr/bin/systemctl restart nginx\n"
                      "    (root) NOPASSWD: /opt/scripts/backup.sh")
    g = f["linux-sudo-gtfobins"]
    assert "find" in g.title and "systemctl" in g.title and "backup" not in g.title
    assert "linux-sudo-nopasswd-all" not in f
    _, f = judge(sudo="    (ALL : ALL) ALL")
    assert f == {}


def test_suid_and_caps():
    row, f = judge(suid=CLEAN["suid"] + "\n/usr/local/bin/find\n/opt/vendor/bin/helper",
                   caps="/usr/bin/python3.12 cap_setuid=ep\n/usr/bin/ping cap_net_raw=ep")
    assert f["linux-suid-gtfobins"].evidence["files"] == ["/usr/local/bin/find"]
    assert f["linux-capabilities"].severity == "high" and "python3.12" in f["linux-capabilities"].title
    assert "helper" in row["detail"]


def test_groups_and_docker_socket():
    _, f = judge(id="uid=1001(auditor) gid=1001(auditor) groups=1001(auditor),27(sudo),998(docker),110(lxd)",
                 docker="srw-rw-rw- 1 root docker 0 Dec  9 10:00 /var/run/docker.sock")
    titles = {x.title for x in f.values()} | {x.title for x in cli.judge("h", {**CLEAN, "id": "uid=1001(auditor) groups=998(docker),110(lxd)"}, {}, TODAY)[1]}
    assert "auditor is in the docker group" in titles and "auditor is in the lxd group" in titles
    assert f["linux-docker-socket"].severity == "critical"


def test_files_and_accounts():
    _, f = judge(files="/etc/shadow r=yes w=no\n/etc/passwd r=yes w=yes\n/etc/sudoers r=no w=no", uid0="root\ntoor", emptypw="guest kiosk")
    assert f["linux-shadow-readable"].severity == "critical"
    assert f["linux-sensitive-writable"].severity == "critical" and "/etc/passwd" in f["linux-sensitive-writable"].title
    assert f["linux-extra-uid0"].evidence["accounts"] == ["toor"]
    assert f["linux-empty-password"].evidence["accounts"] == ["guest", "kiosk"]


def test_root_account_is_not_flagged_for_its_own_access():
    _, f = judge(id="uid=0(root) gid=0(root) groups=0(root)", files="/etc/shadow r=yes w=yes\n/etc/passwd r=yes w=yes",
                 cron="/etc/crontab")
    assert "linux-shadow-readable" not in f and "linux-sensitive-writable" not in f and "linux-cron-writable" not in f


def test_cron_nfs_sshd_updates():
    _, f = judge(cron="/etc/cron.d/backup", exports="/srv/share *(rw,no_root_squash)\n/srv/ro *(ro)",
                 sshd="PermitRootLogin yes\npermitemptypasswords yes\npasswordauthentication yes", updates="apt 42 7")
    assert f["linux-cron-writable"].severity == "high"
    assert f["linux-nfs-no-root-squash"].evidence["exports"] == ["/srv/share *(rw,no_root_squash)"]
    assert f["linux-ssh-root-login"].severity == "medium" and f["linux-ssh-empty-passwords"].severity == "high"
    assert f["linux-ssh-password-auth"].severity == "low"
    assert f["linux-security-updates"].severity == "medium" and "7" in f["linux-security-updates"].title


def test_first_sshd_value_wins():
    _, f = judge(sshd="permitrootlogin no\npermitrootlogin yes")
    assert "linux-ssh-root-login" not in f


def test_unreachable_host_row(monkeypatch):
    def boom(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(sx, "run_password", boom)
    a = cli.parser().parse_args(["10.0.0.9", "-u", "x", "-p", "y"])
    t = type("T", (), {"host": "10.0.0.9", "port": 22})()
    row, f = cli.audit_host(t, a)
    assert f == [] and "refused" in row["detail"]


def test_unfinished_script(monkeypatch):
    monkeypatch.setattr(sx, "run_password", lambda *a, **k: (b"rbash: restricted\n", {"method": "password"}))
    a = cli.parser().parse_args(["10.0.0.9", "-u", "x", "-p", "y"])
    row, f = cli.audit_host(type("T", (), {"host": "10.0.0.9", "port": 22})(), a)
    assert "did not finish" in row["detail"]


def test_end_to_end_with_fake_ssh(monkeypatch, tmp_path):
    def fake(host, port, user, password, script, timeout):
        mark = script.split("M=", 1)[1].split("\n", 1)[0]
        body = "".join("%s %s\n%s\n" % (mark, k, v) for k, v in CLEAN.items() if k != "end")
        body += "%s sudo\n    (ALL) NOPASSWD: ALL\n%s end\n" % (mark, mark)
        return body.encode(), {"method": "password"}
    monkeypatch.setattr(sx, "run_password", fake)
    out = tmp_path / "l.json"
    assert cli.main(["10.0.0.7", "-u", "auditor", "-p", "x", "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    assert r["summary"]["high"] == 1 and r["results"][0]["user"] == "auditor"


def test_needs_account():
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.1", "-q"])
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.1", "-u", "x", "-q"])


def test_password_auth_messages():
    """The authenticate() exchange against a scripted transport."""
    class T:
        def __init__(self, replies):
            self.replies, self.sent = list(replies), []

        def send(self, p):
            self.sent.append(p)

        def recv(self):
            return self.replies.pop(0)
    ok = T([bytes([6]) + b"\x00\x00\x00\x0cssh-userauth", bytes([52])])
    assert sx.authenticate(ok, "auditor", "pw") == "password"
    assert ok.sent[1].endswith(b"\x00\x00\x00\x02pw") and b"password" in ok.sent[1]
    fail = T([bytes([6]), bytes([51]) + b"\x00\x00\x00\x09publickey\x00"])
    with pytest.raises(sx.AuthError):
        sx.authenticate(fail, "auditor", "pw")
