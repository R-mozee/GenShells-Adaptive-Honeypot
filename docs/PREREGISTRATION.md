# Pre-registration: GenShells field experiment (v2)

**Frozen on:** Friday 27 November 2026 (UTC date of the freeze commit).
**Freeze commit:** the git tag `prereg-freeze`; its hash is recorded in `docs/OPS_LOG.md`
(a hash cannot be written inside the file it identifies).
**Pilot:** 22 Nov 2026 to the arm switch, arm B only.
**Main capture:** 21 days (504 hours) starting at the arm switch. The switch time (UTC and epoch
seconds) is recorded in `docs/OPS_LOG.md`. Planned end: Friday 18 December 2026.

After this file is committed and tagged, the hypotheses, primary metrics and analysis rules below are not
edited. Anything that changes later is added to the "Deviations" section at the end, with its date.

## What was already known at the freeze (disclosure)
The pilot ran in arm B only, so no between-arm outcome has been seen. Descriptive facts seen before the
freeze, from 5.5 days of pilot data (own sessions excluded): about 1,880 sessions from 191 unique IP
tokens; about 62% `exec` and 38% `shell` sessions (shell sessions had a median of 2 commands); the 5 most
active IP tokens produced 59% of sessions; 149 of 191 IP tokens appeared in only one session; about 91% of
sessions came from one client family (`SSH-2.0-Go`).

## Research questions and hypotheses
- **RQ1 (fidelity/cost):** Small local models (Phi-3-class, up to 4B parameters, quantised) on an M2 reach
  shell fidelity within X% of a larger reference model at Y times lower latency.
  - H1: median character-break rate of Phi-3 is at most 10% on the command battery.
  - *Status: RQ1 was a lab benchmark completed before this freeze and is not part of the field
    experiment. H1 as written was not supported (Phi-3 18.7%, 95% CI 11.5-28.9). Qwen2.5-3B (0%, CI 0-4.9)
    is the production model. RQ1 is reported descriptively, not as a confirmatory test.*
- **RQ2 (early intent):** Session tactic is predictable from the first command and pre-auth features.
  - H2: macro-F1(early) is at least 0.60, and macro-F1(full) is greater than macro-F1(early).
  - H2b (leakage): the behaviour-only ablation retains at least 80% of full macro-F1.
- **RQ3 (adaptation effect):** Intent-conditioned deception (arm C) increases engagement versus generative
  (B) and static (A).
  - H3a: commands per session C > B > A (Kruskal-Wallis p < 0.05).
  - H3b: second-stage payload-retrieval rate C > A (two-proportion test, p < 0.05).
  - H3c: 7-day return rate C is at least A.

## Design
- Three arms, assigned per source IP: `HMAC(salt, IP) mod 3` (see `src/arms.py`), so a returning IP always
  sees the same arm. The salt is fixed for the whole experiment and is never changed.
- **Arm A (static):** the deterministic command table only. A command outside the table returns
  `<command>: command not found`. **Arm B (generative):** deterministic table, then the local LLM
  (Qwen2.5-3B) with no intent hint. **Arm C (adaptive):** like B, with the intent predicted so far in the
  session passed to the model. In every arm, a command that does not exist on the emulated host returns
  bash's own `command not found` and never reaches the LLM.
- **Unit of analysis is the IP token.** Traffic is highly concentrated, so sessions from one IP are not
  independent. Primary tests use one value per IP token (defined per metric below). Session-level analyses
  are secondary and use a cluster bootstrap by IP token.
- **Pilot-exposed IPs:** an IP token with any session before the arm switch has seen arm B and may land in
  A or C afterwards. These IPs are excluded from the primary arm comparison and analysed as a sensitivity
  analysis. A session belongs to the main capture if its start time is at or after the switch time.
- **Duration:** 21 days continuous after the switch. Stop only for safety, never because of a result.
- **No attacker-visible change after the freeze:** responses, arm assignment, salt, and timing do not
  change. Only fixes for crashes or safety problems are allowed, and each is logged in `docs/OPS_LOG.md`.

## Expected sample and what happens if it is small
Pilot arrivals were roughly 20 to 90 new IP tokens per day (3, 13, 10, 21, 94, then 50 on a part day). At
that rate 21 days would give about 400 to 1,900 unique IPs, or about 140 to 630 per arm. If any arm has
fewer than 100 unique IP tokens at day 21, the RQ3 results are reported as exploratory and underpowered.
The capture is not extended to chase significance.

## Primary metrics (locked)
| Metric | Per-IP value | Test |
|---|---|---|
| commands/session | mean commands per session for that IP | Kruskal-Wallis + pairwise Mann-Whitney U, rank-biserial effect size |
| follow-up rate | IP had at least one session with a command after the first stage (yes/no) | chi-square + two-proportion z, 95% CI |
| 2nd-stage URL rate | IP logged at least one new payload URL (never fetched) | chi-square |
| 7-day return rate | IP seen again at least 24 h and at most 7 days after its first session; only IPs first seen in days 1-14 of the capture | chi-square |
| char-break rate | share of LLM outputs filtered, per arm | descriptive |
| response latency | per-response ms | median + IQR, per arm |

## Analysis rules
- Non-parametric tests for counts. Report effect sizes and 95% CIs, not just p-values. Bonferroni-correct the
  pairwise arm comparisons.
- Exclude the researcher's own sessions: username `veeratest` and the tokens in `exclude_tokens.txt`
  (applied with `analysis/filter_own_sessions.py`).
- Pre-declared subgroup: exec (non-interactive) versus shell sessions.
- Pre-declared sensitivity analyses: (a) drop the 5 most active IP tokens in each arm; (b) include
  pilot-exposed IPs.
- Primary comparisons use the main-capture sessions of IPs not seen in the pilot.

## What would falsify the thesis
If arm C shows no improvement over B on any primary metric, that is a publishable negative result
("intent-conditioning does not change bot behaviour"). It is written up as such rather than hunting for
significance.

## Data handling
Source IPs are stored as a keyed hash. Attempted passwords are stored only as a keyed hash and a length
(plaintext passwords were removed from the pilot log on 26 Nov 2026). Raw commands are stored as sent and
are scrubbed before any dataset release. The honeypot never executes or downloads anything an attacker
sends, and its outbound network access is blocked.

## Deviations from the original template (v1)
- Duration 28 days changed to 21 (deadline for the paper, 31 Dec 2026).
- Pilot 7 days changed to about 5.5 days (22 Nov to the switch).
- Unit of analysis changed from session to IP token (concentration of traffic seen in the pilot; the
  pilot showed no arm differences because only arm B ran).
- H1 evaluated before the freeze and not supported; production model Qwen2.5-3B instead of Phi-3.
- Pilot-exposed IPs excluded from the primary comparison.
- 7-day return rate restricted to IPs first seen in days 1-14, to leave 7 days of follow-up.
- Code changed during the pilot, before the freeze: on 26 Nov the unknown-command check, the prompt-line
  filter, and password hashing were deployed (see `docs/OPS_LOG.md`).
- 2026-11-30: the arm switch (capture start) happened at 05:14:23 UTC on 30 Nov 2026, not on 27 Nov. The 21-day capture ends Monday 21 Dec 2026, 05:14 UTC. The planned end date of 18 Dec in this file no longer applies.
- 2026-11-30 (clarification): the freeze commit (tag prereg-freeze, 20548e4) was made at 10:42:53 +05:30 on 30 Nov 2026 (05:12:53 UTC), 90 seconds before the arm switch at 05:14:23 UTC. The "Frozen on" date of 27 Nov at the top of this file is wrong; the commit time governs. The pilot lasted from 22 Nov to the switch (about 8 days, not 5.5); the descriptive facts in the disclosure section come from the first 5.5 days. Arm B was the only arm throughout the pilot, so no between-arm outcome had been seen at the freeze.
- 2026-12-04 (amendment 1, made before any between-arm outcome was examined): the 21-day limit is replaced by a sample-size rule. The capture ends at the first 05:14 UTC on which at least 28 days have elapsed since the switch AND every arm has at least 300 unique IP tokens that had no session before the switch. If that is not met by day 56 (25 Jan 2027, 05:14 UTC) the capture ends then, and RQ3 is reported as exploratory and underpowered. The rule uses only counts of IP tokens, never an outcome. What had been examined at this point: counts of sessions and IPs by arm (assignment checks), descriptive statistics of the pilot (arm B only), and the round-1 labels. No primary metric had been compared between arms.
- 2026-12-04 (amendment, made before any outcome statistic was computed): the capture runs for 62 days and ends on Sunday 31 January 2027 at 05:14 UTC. The 21-day end date in this file no longer applies. The end date is fixed and does not depend on any data. If any arm has fewer than 100 unique IP tokens without a pre-switch session at the end, RQ3 is reported as exploratory and underpowered. Examined before this amendment: counts of sessions and unique IP tokens by arm at day 4 (A 794 sessions, 113 IPs; B 847, 121; C 1004, 96; arm C had more sessions per IP), descriptive statistics of the pilot (arm B only), and the round-1 labels. No test statistic or primary metric had been computed or compared between arms.
- 2026-12-04 (clarification): the fixed-end amendment above (tag prereg-amendment-fixed-end) supersedes amendment 1. The sample-size stopping rule, the 28-day minimum, the 300-IP threshold and the day-56 cap no longer apply. Both amendments were written on the same day, amendment 1 first, and neither was preceded by any outcome statistic. The fixed end date of 31 January 2027 at 05:14 UTC governs.
- 2026-12-06 (analysis plan, written after a first run on the external dataset at k=1 and 2): RQ2 is evaluated on the public SSH-Shell-Attacks dataset (train on 2019 sessions, test once on 2020 sessions, no tuning on the test set), with a transfer check on this project round-1 gold labels. Its labels are machine-generated, so scores measure agreement with those labels. k=1 (first command) is the setting H2 was written for; k=2, 3, 5 and full are exploratory. A macro-F1 over the rare classes was added after the first run, because Discovery and Persistence are in about 99% of 2020 sessions. First external result at k=1: macro-F1 0.489, below the 0.60 in H2. No classifier had been run on this project field data.
