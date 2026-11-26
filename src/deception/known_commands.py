"""Commands that exist on the emulated Ubuntu 24.04 server.

Purpose: a mistyped or nonexistent command (for example `ngnix`) must get a plain
`bash: ngnix: command not found`, not an invented program output from the LLM.

Design rule: when in doubt, return "known" so the existing behaviour (deterministic
table, then LLM) is unchanged. Only a plain word that is clearly not a command is
reported as unknown. Keep this list generous so the LLM still handles the long tail
of real tools; it exists to catch typos and invented names, not to limit engagement.
"""
from __future__ import annotations

import re
import shlex

KNOWN = set("""
ls ll la cd pwd cat echo printf grep egrep fgrep awk sed find head tail wc sort uniq cut tr tee xargs
touch mkdir rmdir rm cp mv ln chmod chown chgrp stat file du df free top htop ps pstree kill killall
pkill pgrep nice renice nohup sleep watch timeout
uname uptime whoami id groups hostname hostnamectl date cal w who last lastlog lscpu lsblk lsmod lspci
lsusb lshw lsof dmesg
ip ifconfig netstat ss route arp ping ping6 traceroute tracepath nslookup dig host curl wget ssh scp
sftp rsync nc ncat telnet nmap tcpdump iptables ufw
python python3 pip pip3 perl ruby php node npm java gcc cc make git docker docker-compose
bash sh dash zsh env export unset set alias unalias history source . exec eval type which whereis
command builtin test true false read
sudo su passwd useradd adduser userdel usermod groupadd groupdel chpasswd chage visudo
apt apt-get apt-cache dpkg snap systemctl journalctl service crontab at mount umount fdisk mkfs fsck
tar gzip gunzip bzip2 xz zip unzip zcat base64 md5sum sha1sum sha256sum openssl gpg
vi vim nano less more man clear reset tty stty screen tmux disown jobs fg bg
lsattr chattr getent locale timedatectl sysctl modprobe insmod nproc numfmt iostat vmstat mpstat sar
nginx exit logout
""".split())

_SEP = re.compile(r"[;&|\n<>]")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WORD = re.compile(r"^[A-Za-z0-9_.+-]+$")
_WRAPPERS = {"sudo", "nohup", "time", "exec", "command", "builtin"}
_SHELL_WORDS = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done",
                "case", "esac", "function", "select", "!", "{", "}", "[", "[[", "(", ")"}


def classify(command: str):
    """Return (known, prog). `known` is False only for a plain word that is not a command."""
    head = _SEP.split(command or "", 1)[0].strip()
    try:
        parts = shlex.split(head)
    except ValueError:
        return True, ""
    i = 0
    while i < len(parts):
        tok = parts[i]
        if _ASSIGN.match(tok):          # FOO=bar cmd
            i += 1
            continue
        if tok in _WRAPPERS:
            if i + 1 < len(parts) and parts[i + 1].startswith("-"):
                return True, tok        # options follow (sudo -u x ...): cannot tell
            i += 1
            continue
        break
    if i >= len(parts):
        return True, ""
    prog = parts[i]
    if prog in KNOWN or prog in _SHELL_WORDS:
        return True, prog
    if not _WORD.match(prog):           # paths, expansions, quotes: leave to existing behaviour
        return True, prog
    return False, prog


def not_found(prog: str, exec_mode: bool = False) -> str:
    """bash's own message. Non-interactive (ssh host "cmd") shells include `line 1:`."""
    if exec_mode:
        return f"bash: line 1: {prog}: command not found"
    return f"bash: {prog}: command not found"
