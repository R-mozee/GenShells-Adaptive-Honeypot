# Labeling Guide v1: attacker intent (MITRE ATT&CK tactics)

Used to (a) check the weak labels from `ml/labeling.py` and (b) build the gold test set. Two annotators
label the same sample independently, and we report Cohen's kappa. Target: kappa of at least 0.7 before
trusting the weak labels. This is v1, used for round 1. It is frozen before labeling starts; changes
go into a v2 for round 2.

## Safety (read first)
- Everything in the sheet was typed by attackers. **Never run, decode-and-run, or click anything from it.**
  URLs are defanged (`hxxp://`). If you decode a base64 string to read it, never pipe the result into a
  shell.
- Open the CSV in a plain text editor or import it into a spreadsheet as text. A leading apostrophe on a
  cell was added on purpose; ignore it.
- Commands can contain credentials, URLs and offensive text. Do not share the sheet with anyone else, do
  not paste rows into chats or AI tools, and delete your copy when the study ends.

## What you label
One row is one **distinct command sequence**. Sessions with identical commands are grouped, and your label
applies to every session in the group. Columns: `n_sessions`, `n_ips` (how many sessions and IPs used this
sequence), `n_commands`, and `commands` (` ⏎ ` separates commands; long cells are cut at 800 characters).
Write your answer in `labels_A` or `labels_B`, and any comment in `notes_A` or `notes_B`.

## Labels
Use these exact names, separated by `;` (for example `Discovery; Execution`). Assign every tactic that
clearly applies.

| Label | Assign when the sequence... | Example commands |
|---|---|---|
| **Discovery** | enumerates host, users, network or files | `uname -a`, `whoami`, `id`, `cat /etc/passwd`, `ps aux`, `ip a` |
| **Execution** | tries to run or fetch-and-run code | `wget ... \| sh`, `chmod +x x`, `./x`, `python -c`, `curl ...` |
| **Persistence** | tries to survive a reboot or re-enter later | `>> authorized_keys`, `crontab`, `useradd`, `systemctl enable` |
| **Defense Evasion** | hides tracks or disables logging | `history -c`, `unset HISTFILE`, `rm /var/log/*`, `chattr` |
| **Impact** | destroys data or denies service | `rm -rf /`, `mkfs`, fork bomb, `shutdown` |
| **Harmless/Other** | is benign, administrative or reveals nothing | `ls`, `exit`, `echo test`, `true` |

`Harmless/Other` is never combined with another label.

## Rules
1. **Intent, not success.** A failed `wget` is still Execution intent.
2. **Zero-command sessions** (login only) are labeled `Harmless/Other` automatically. They are not in
   your sheet.
3. **Recon before a payload:** label both Discovery and Execution if both appear.
4. **Judge the sequence, not one token.** `ls` alone is `Harmless/Other`; `ls` inside an enumeration burst
   is Discovery.
5. **Probes.** A command that returns host information (`uname`, `id`, `whoami`, `hostname`) is
   Discovery. A probe that returns nothing about the host (`echo test`, `true`) is `Harmless/Other`.
6. **Obfuscation.** Decode-and-run (`echo ... | base64 -d | sh`) is Execution. Encoding alone is not
   Defense Evasion; use that label only when the purpose is hiding tracks (for example clearing history or logs).
7. **Credentials.** Reading credential files (`/etc/shadow`, `~/.ssh/id_*`, shell history) is Discovery.
   Write `credential` in the notes.
8. **Does not fit.** If a sequence fits none of the six (mining, scanning other hosts, DDoS tools), use
   the closest label and write `other: <what it is>` in the notes. We count these after round 1 to decide
   whether a seventh class is needed.
9. **Truncated cells.** Label what you can see and write `truncated` in the notes.
10. **Automated.** If a row is an identical block of commands or contains random-looking tokens, label it
    by content and write `automated` in the notes (this feeds the bot versus human subgroup).
11. **Work alone.** Do not discuss rows with the other annotator until both of you have finished.

## Agreement and adjudication
- Compute Cohen's kappa **per tactic** (present or absent across all rows) and report the average over
  tactics, plus the share of rows with an identical label set.
- A third person who sees both labels decides every disagreement, and the final label is recorded.
- Because rare tactics will have few positive rows in round 1, treat their kappa values as rough.

## Rounds
1. **Round 1:** 100 distinct sequences, drawn by `analysis/make_labeling_sample.py` (seed 42). This
   round tests the guide.
2. If kappa is below 0.7, revise the rules (v2) and label a fresh sample. Round 2 draws extra rows from
   the weak labels so that the rare tactics are over-sampled.
3. Freeze the guide. The adjudicated rows (at least 300 distinct sequences in total) become the gold
   test set, and each label is applied to every session in its group.
