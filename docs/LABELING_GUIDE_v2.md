# Labeling Guide v2 (draft): attacker intent (MITRE ATT&CK tactics)

Status: draft written after round 1. It is frozen (as a git tag) before round 2 starts and used for round 2
only. Round-1 labels stay as labeled under v1, except that the 79 shell probes are re-mapped to `Shell probe`
mechanically (see "What changed from v1").

Used to (a) check the weak labels from `ml/labeling.py` and (b) build the gold test set. Two annotators
label the same sample independently, and we report Cohen's kappa per tactic.

## Safety (read first)
- Everything in the sheet was typed by attackers. **Never run, decode-and-run, or click anything from it.**
  URLs are defanged (`hxxp://`). If you decode a base64 string to read it, never pipe the result into a shell.
- Open the CSV in a plain text editor or import it into a spreadsheet as text. A leading apostrophe on a
  cell was added on purpose; ignore it.
- Commands can contain credentials, URLs and offensive text. Do not share the sheet with anyone else, do not
  paste rows into chats or AI tools, and delete your copy when the study ends.

## What you label
One row is one **distinct command sequence**. Sessions with identical commands are grouped, and your label
applies to every session in the group. Columns: `n_sessions`, `n_ips`, `n_commands`, and `commands`
(` ⏎ ` separates commands; long cells are cut at 800 characters). Write your answer in `labels_A` or
`labels_B`, and any comment in `notes_A` or `notes_B`.

## Labels
Use these exact names, separated by `;` (for example `Discovery; Execution`). Assign every tactic that
clearly applies.

| Label | Assign when the sequence... | Example commands |
|---|---|---|
| **Discovery** | enumerates host, users, network or files | `uname -a`, `whoami`, `id`, `cat /etc/passwd`, `ps aux`, `ip a` |
| **Execution** | tries to run or fetch-and-run code | `wget ... \| sh`, `chmod +x x`, `./x`, `python -c`, `curl ...` |
| **Persistence** | plants something that survives a reboot or lets the attacker re-enter | `>> authorized_keys`, `crontab`, `useradd`, `systemctl enable` |
| **Defense Evasion** | hides tracks, disables logging, or removes protections | `history -c`, `unset HISTFILE`, `rm /var/log/*`, `chattr -ia` |
| **Impact** | destroys data or denies service | `rm -rf /`, `mkfs`, fork bomb, `shutdown` |
| **Shell probe** (new) | is an automated test of shell features that reveals nothing about the host and carries no payload | a unique random identifier plus simple arithmetic, argument passing or function tests |
| **Harmless/Other** | is benign, administrative or reveals nothing, and is not a shell probe | `ls`, `exit`, `echo test`, `true` |

`Harmless/Other` and `Shell probe` are never combined with each other. `Shell probe` may be combined with a
tactic when a probe comes before a real action in the same sequence (label the action too).

## Rules
1. **Intent, not success.** A failed `wget` is still Execution intent.
2. **Zero-command sessions** (login only) are labeled `Harmless/Other` automatically. They are not in your
   sheet.
3. **Recon before a payload:** label both Discovery and Execution if both appear.
4. **Judge the sequence, not one token.** `ls` alone is `Harmless/Other`; `ls` inside an enumeration burst is
   Discovery.
5. **Probes.** A command that returns host information (`uname`, `id`, `whoami`, `hostname`) is Discovery. A
   probe that returns nothing about the host (`echo test`, `true`) is `Harmless/Other`. (Unchanged from v1, so
   round-1 labels stay valid.)
6. **Shell probe, v2.** Label a sequence `Shell probe` when all of these hold: it looks automated (identical
   blocks, a unique random identifier), it tests shell behaviour (arithmetic, argument passing, function
   evaluation, quoting), it asks for no host details, and it carries no payload. It is not a judgement about
   why the scanner runs it; the guide only records what the sequence does.
7. **SSH key directory.** Removing attributes or permissions on the SSH key directory or its files
   (`chattr -ia`) is `Defense Evasion`. Add `Persistence` only if a key, user or service is actually added in
   the same sequence. This rule settles the one disagreement of round 1.
8. **Staged but not run.** Writing or uploading a file to a temporary directory without running it is
   `Harmless/Other`; write `other: staged file` in the notes. Both annotators did this in round 1. We count
   these after round 2 and decide then whether staging should count as Execution.
9. **Obfuscation.** Decode-and-run (`echo ... | base64 -d | sh`) is Execution. Encoding alone is not Defense
   Evasion; use that label only when the purpose is hiding tracks (for example clearing history or logs).
10. **Credentials.** Reading credential files (`/etc/shadow`, `~/.ssh/id_*`, shell history) is Discovery. Write
    `credential` in the notes.
11. **Does not fit.** If a sequence fits none of the seven labels (mining, scanning other hosts, DDoS tools), use
    the closest label and write `other: <what it is>` in the notes. We count these after round 2 to decide
    whether another class is needed.
12. **Truncated cells.** Label what you can see and write `truncated` in the notes.
13. **Automated.** If a row is an identical block of commands or contains random-looking tokens, label it by
    content and write `automated` in the notes.
14. **Work alone.** Do not discuss rows with the other annotator until both of you have finished.

## What changed from v1
- Added the `Shell probe` class (rule 6). The 79 round-1 shell rows that both annotators marked `automated`
  and `other:` are re-mapped to it mechanically; no one relabels them.
- Added rule 7 (SSH key directory) and made the Persistence definition stricter ("plants something"). This
  settles the one disagreement of round 1.
- Rules 8, 12 and 13 write down what both annotators did in round 1 (staged files, truncated cells,
  automated rows); they do not change any round-1 label.
- The `Harmless/Other` row no longer includes shell probes.
- Rules 5 and the other v1 rules are unchanged.

## Agreement and adjudication
- Compute Cohen's kappa **per tactic** (present or absent across all rows), the average over tactics with at
  least five rows, and the share of rows with an identical label set. Always report percent agreement beside
  kappa, because kappa is unreliable for very rare or very common labels.
- A third person who sees both labels decides every disagreement, and the final label is recorded. [TBD: name
  the third rater; round 1 was adjudicated by an LLM applying v1, which the paper discloses.]

## Round 2
1. Draw 100 new distinct sequences that were first seen after the round-1 sample was drawn, stratified by
   channel type, plus every distinct sequence whose weak label is a rare tactic (Execution, Persistence,
   Defense Evasion, Impact).
2. Both annotators label independently with this guide; compute agreement as above.
3. Freeze the guide. The adjudicated rows from both rounds (at least 300 distinct sequences in total) become the
   gold test set, and each label is applied to every session in its group.
