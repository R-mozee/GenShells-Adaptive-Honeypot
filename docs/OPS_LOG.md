# GenShells operations log (all times UTC)

Every restart, deploy, outage or config change during the experiment is recorded here, so that
gaps in the capture can be explained in the paper.

| Date | Time | Event | Effect on capture |
|---|---|---|---|
| 2026-11-22 | about 09:58 | Honeypot service started on port 22, arm B pilot | Capture begins |
| 2026-11-22 | 11:49:25 | Log archived and salt rotated; test sessions removed from the dataset | None |
| 2026-11-24 | by 01:58 | Admin sshd failed (missing /run/sshd); honeypot on port 22 kept running | None |
| 2026-11-24 | about 11:21 | Admin sshd restored under systemd; /run/sshd made persistent at boot | None |
| 2026-11-24 | 11:22:52 to 11:23:09 | Honeypot service restarted; cause not identified; it falls a few minutes before the package-upgrade reboot, so it may have come from the upgrade | Honeypot service down 17 s |
| 2026-11-24 | 11:28:06 to 11:28:27 | VM rebooted after package updates | Honeypot service down 21 s |
| 2026-11-26 | 05:33:09 to 05:38:49 | Deployed password hashing, command allowlist and prompt stripping; old logs converted | Honeypot service down 5 min 40 s | 
| 2026-11-26 | 06:20:21 | Honeypot service restarted 2 s after the automatic security-update job started (unattended-upgrade at 06:20:19 UTC); consistent with the update helper restarting services after a library upgrade | Honeypot service down under 1 s |
| 2026-11-30 | 05:14:23 | arm_mode switched from B to auto; main capture starts (epoch 1796015663); prereg-freeze 20548e4 | Honeypot restart of a few seconds |
| 2026-12-04 | 06:11 | Pre-registration amendment 1 (sample-size stopping rule; superseded the same day), tag prereg-amendment-1 1fa1902 | None |
| 2026-12-04 | 15:23 | Pre-registration amendment: fixed capture end 2027-01-31 05:14 UTC, supersedes amendment 1, tag prereg-amendment-fixed-end c2a9ce7 | None |
| 2026-12-08 | 06:58:45 | Honeypot service restarted during the automatic security-update job (unattended-upgrade 06:58:20 to 06:58:47 UTC, shared libraries upgraded); the VM did not reboot | Service down under 1 s; sessions open at that instant were not logged |
| 2026-12-10 | 06:40:19 | Honeypot service restarted during the automatic security-update job (unattended-upgrade 06:40:00 to 06:40:29 UTC, libc6 and other packages upgraded); the VM did not reboot | Service down under 1 s; sessions open at that instant were not logged |
