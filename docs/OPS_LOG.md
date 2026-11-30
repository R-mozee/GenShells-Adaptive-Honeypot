# GenShells operations log (all times UTC)

Every restart, deploy, outage or config change during the experiment is recorded here, so that
gaps in the capture can be explained in the paper.

| Date | Time | Event | Effect on capture |
|---|---|---|---|
| 2026-11-22 | about 09:58 | Honeypot service started on port 22, arm B pilot | Capture begins |
| 2026-11-22 | about 12:00 | Log archived and salt rotated; test sessions removed from the dataset | None |
| 2026-11-24 | by 01:58 | Admin sshd failed (missing /run/sshd); honeypot on port 22 kept running | None |
| 2026-11-24 | about 11:21 | Admin sshd restored under systemd; /run/sshd made persistent at boot | None |
| 2026-11-24 | HH:MM to HH:MM | VM rebooted after package updates | Honeypot unreachable for a few minutes |
| 2026-11-26 | HH:MM to HH:MM | Deployed password hashing, command allowlist and prompt stripping; old logs converted | Honeypot down about 1 to 2 minutes | 
| 2026-11-30 | 2026-11-30 05:14:23 | arm_mode switched from B to auto; main capture starts (epoch 1796015663); prereg-freeze 20548e4 | Honeypot restart of a few seconds |
