# GenShells operations runbook

Capture period: 30 November 2026 05:14:23 UTC to 31 January 2027 05:14 UTC. This file says what to do when
something looks wrong. Every command below was used in this project. Commands marked "portal" go into
Azure portal, Virtual machines, `Genshell`, Operations, Run command, RunShellScript (it works even when
SSH does not).

## Rules that never change
1. Never change, print or paste the salt in `/opt/genshells/config.yaml`. Changing it splits the IP tokens.
2. Never stop, deallocate, resize or delete the VM, its disk or its public IP during the capture.
3. After the freeze, do not change what attackers see (responses, arm assignment, timing). Only crash or safety
   fixes are allowed, and each one is written in the operations log first.
4. Every restart, reboot, deploy or outage goes into `docs/OPS_LOG.md` with UTC times from the journal.
5. Never paste raw session lines into a chat or an AI tool: they are written by attackers.
6. Safety outranks continuity. If the outbound block fails, stop the honeypot until it is fixed.

## Where things are
| Item | Value |
|---|---|
| VM | `Genshell`, resource group `Genshell_group_79510112`, India South Central, Ubuntu 24.04, no GPU |
| Admin login | `ssh -i ~/Downloads/genshell-key.pem -p 62222 azureuser@<VM_IP>` (key only; the IP can change) |
| Honeypot | `/opt/genshells`, systemd service `genshells`, user `genshell`, port 22 |
| Model server | systemd service `ollama`, localhost:11434, model `qwen2.5:3b` |
| Outbound block | service `genshells-egress`, script `/usr/local/sbin/genshells-egress.sh` |
| Session log | `/opt/genshells/logs/sessions.jsonl` (hashed IPs, hashed passwords) |
| Progress script | `~/capture_progress.py` on the VM (counts only) |
| Daily check on the Mac | `gscheck` (see below) |

The Mac helper, added once to `~/.zshrc`:
```
gscheck() {
  { date -u +"== %Y-%m-%dT%H:%M:%SZ =="; ssh -i ~/Downloads/genshell-key.pem -p 62222 azureuser@<VM_IP> "uptime -p; systemctl is-active ssh genshells genshells-egress ollama; df -h / | tail -n 1; sudo python3 ~/capture_progress.py /opt/genshells/logs/sessions.jsonl"; } | tee -a ~/Documents/capture_progress_log.txt
}
```
Replace `<VM_IP>` with the current public IP from the portal (keep the real address out of the repository).

## Daily check (2 minutes)
1. Run `gscheck`. Expect: an `up N days` line, four lines saying `active`, the disk line, the progress table, and
   `KEEP RUNNING`.
2. Every 2 to 3 days download a backup (hashed data only) and keep it out of git:
   `scp -i ~/Downloads/genshell-key.pem -P 62222 azureuser@<VM_IP>:/opt/genshells/logs/sessions.jsonl ~/Documents/sessions_$(date +%F).jsonl`
3. Check the file: `ls -l ~/Documents/sessions_$(date +%F).jsonl` shows megabytes, not bytes.

## If something is wrong

### 1. gscheck cannot connect (refused, reset or timeout)
1. Portal: the VM must say Running. If it says Stopped (deallocated), click Start, then copy the new public IP.
2. Portal, run:
   ```
   systemctl is-active ssh; ls -ld /run/sshd; ss -tlnp | grep -E ':22 |:62222 '
   ```
3. If `/run/sshd` is missing: `mkdir -p /run/sshd && chmod 755 /run/sshd`, then
   `systemctl reset-failed ssh; systemctl start ssh`.
4. If the log says "Address already in use", an old sshd holds the port. Check that it is sshd, kill it, restart:
   ```
   PID=$(ss -tlnp | grep ':62222 ' | grep -o 'pid=[0-9]*' | head -n1 | cut -d= -f2)
   [ "$(ps -p "$PID" -o comm=)" = "sshd" ] && kill "$PID"
   systemctl reset-failed ssh; systemctl start ssh; sleep 3; systemctl is-active ssh
   ```
5. Check that `ss` shows sshd on 62222 and python on 22. The honeypot is a separate service and should not have
   stopped.
6. Boot-time protection already in place: `/etc/tmpfiles.d/sshd-runtime.conf` recreates `/run/sshd`, and `ssh` is
   enabled at boot while `ssh.socket` is disabled (the socket would take port 22).

### 2. The honeypot is not on port 22 (`genshells` inactive)
```
systemctl status genshells --no-pager | head -n 15
journalctl -u genshells -n 40 --no-pager
systemctl is-active ollama genshells-egress
```
Start prerequisites first (`systemctl start ollama`, `systemctl start genshells-egress`), then
`systemctl restart genshells`, then `ss -tlnp | grep ':22 '`. Warm the model with `ollama run qwen2.5:3b "say hi"`
(type /bye). Downtime for the log:
`journalctl -u genshells --no-pager | grep -E "Stopped|Started" | tail -n 4`.

### 3. Commands that need the model answer slowly or print `command not found`
- `ollama ps` shows whether the model is loaded; `curl -s localhost:11434/api/tags` shows whether the server
  answers.
- Memory: `free -m`; out-of-memory kills: `dmesg -T | grep -i -E "out of memory|killed process" | tail -n 5`.
- Ollama unloads the model after 5 idle minutes, so the first command after a quiet spell is slow. That is
  normal.
- Do not resize the VM (it changes the IP and leaves a gap). If memory is the real problem, decide with your
  advisor and log it.

### 4. Outbound block check (after any reboot or firewall change, and once a month)
```
sudo -u genshell /opt/genshells/venv/bin/python -c "import socket; socket.create_connection(('8.8.8.8',53),4); print('INTERNET REACHABLE')"
```
It must time out. If it prints `INTERNET REACHABLE`: `sudo systemctl restart genshells-egress` and test again. If
it is still reachable, `sudo systemctl stop genshells` until it is fixed, and log the gap.

### 5. Disk above 80%
`df -h /` and `ls -lh /opt/genshells/logs`. Do not delete the log. Download a backup first and decide with your
advisor.

### 6. Real sessions stop arriving for more than 24 hours
Check the honeypot is on port 22 (section 2). In the portal, Networking, confirm an inbound rule allows TCP 22
from any source, and that the public IP has not changed. Test from the Mac:
`ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null veeratest@<VM_IP>` (log in as `veeratest`, so
your own session is excluded from analysis).

### 7. Credit or budget alert
Portal, Cost Management, Cost analysis. Work out whether the credit lasts until 31 January. If not, tell your
advisor now. Do not move the honeypot to another host: a new host or IP changes what attackers see.

### 8. The VM rebooted by itself
`uptime -s` gives the boot time. All four services should be active (`gscheck`). Repeat the outbound check
(section 4). Log the outage.

### 9. Failed logins on the admin port
Normal: scanners hit port 62222 too, and it accepts keys only. Act only if a login from an unknown address
succeeded: `last -n 10` and `journalctl -u ssh --since "1 day ago" --no-pager | grep Accepted`.

### 10. A suspension or abuse notice from Azure
Download a backup immediately, read the notice, tell your advisor, answer the provider, and log it.

### 11. The honeypot restarts by itself at about 06:xx UTC
Seen on 26 November, 8 December and 10 December, each under one second. Cause: the daily automatic security
update (`unattended-upgrade`) upgraded shared libraries (for example libc6) and Ubuntu's `needrestart` helper then
restarted services; the honeypot was stopped and started within seconds of the upgrade. The VM did not reboot.
This is not a fault, and it does not change what attackers see. A session is written to the log when it ends, so a
session open at that moment is lost; that affects all three arms alike.
- Confirm a restart: `sudo journalctl -u genshells --no-pager | grep -E "Stopped|Started" | tail -n 4`.
- Find the cause: `sudo grep -E "^Start-Date|^Upgrade:" /var/log/apt/history.log | tail -n 12` (a restart within
  seconds of an upgrade of libc, openssl, libexpat or similar packages has this cause).
- Add a row to `docs/OPS_LOG.md` for each one. Do not change the update settings: keeping the VM patched matters
  more than avoiding a one-second restart.

### 12. The login banner says "System restart required"
It appears after kernel or core-library updates. Do not reboot during the capture unless safety requires it. If you
must, choose a quiet time, run the outbound check (section 4) afterwards, and log the gap. Plan one reboot after the
capture ends, once the data are backed up in two places.

## After any action: the log row
Add one row to `docs/OPS_LOG.md`, with UTC times taken from the journal, then commit and push:
```
| YYYY-MM-DD | HH:MM:SS to HH:MM:SS | what happened and what was done | effect on the capture |
```

## Weekly (Mondays, 10 minutes)
- `gscheck`, and compare `days since the switch` with the calendar.
- Disk, credit, `journalctl --disk-usage`, and `apt list --upgradable 2>/dev/null | wc -l` (do not reboot to apply updates).
- Any restart of `genshells` since last week (section 11) is in the ops log.
- Make sure the last three backups exist and open. Copy the newest to a second private place (an external drive).
- Commit anything that changed in the repo.

## End of the capture (31 January 2027, 05:14 UTC)
1. Run `capture_progress.py`; it should say `END DATE REACHED` and list the non-pilot IPs per arm.
2. Download a final backup, and copy it to two places. Check that it opens and that the line count matches the VM
   (`wc -l`).
3. Only then stop the honeypot (`sudo systemctl stop genshells`) and write the ops-log row.
4. Keep the VM until your advisor confirms there is no extension and the analysis data are safe.
5. Deallocate the VM in the portal only after step 4, to stop charges.
