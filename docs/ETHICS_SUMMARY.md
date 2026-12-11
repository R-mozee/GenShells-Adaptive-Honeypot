# GenShells: summary for an ethics determination (draft)

Researcher: Veeraragavan N, VIT Bhopal University. Supervisor: [TBD]. Date of this draft: [TBD].
Purpose of this document: to ask whether the university requires an ethics (IRB) review for the study below, and
to give the reviewer what they need to decide. Items marked [TBD] are open and are not guesses.

## 1. The study in one paragraph
GenShells is an SSH honeypot: a decoy server that accepts any login and records what automated and manual
attackers do. A small language model running on the same server writes fake shell output. The study measures
(a) how well small local models imitate a shell, (b) whether the first commands of a session reveal what the
attacker is trying to do, and (c) in a pre-registered experiment with three honeypot variants, whether
adapting the fake responses changes what attackers do next. The honeypot has been exposed to the internet since
22 November 2026, and the main experiment runs from 30 November 2026 to 31 January 2027.

## 2. Who is observed
Unknown internet hosts that connect to the decoy server. In the data so far, about 91% of sessions come from one
automated scanner family, and five source addresses produced 59% of sessions. No participant is recruited,
contacted or deceived beyond the fake server itself. Some sessions may be typed by a person, and the decoy
cannot tell. [TBD: does the committee treat this as human-subjects research?]

## 3. What is collected, and how it is stored
| Item | Stored as |
|---|---|
| Source IP address | a keyed hash (HMAC with a secret salt), shortened to 16 characters; the raw address is not stored |
| Password tried | a keyed hash and its length. For the first four days of the pilot (22 to 26 November 2026) the plaintext password was stored; the log was converted on 26 November |
| Username, client banner, timestamps | as received |
| Commands typed | as typed (they can contain credentials or URLs of third parties) |
| Our responses and their latency | stored |
| Files an attacker tries to send or download | never fetched or stored; only the URL or its hash is recorded |

The log lives on one cloud VM (Azure, India South Central) and in backups on the researcher's laptop. The salt is
held only on the VM and in a password manager.

## 4. Risks and what limits them
| Risk | Mitigation |
|---|---|
| The decoy is used to attack someone else | nothing an attacker sends is executed; the honeypot's service account has all outbound connections blocked by a firewall rule except to the local model server; the rule was tested and survived a reboot |
| Collecting other people's credentials (stolen passwords tried by scanners) | passwords are stored only as keyed hashes and lengths; commands are scrubbed before any release |
| Identifying individuals through IP addresses | raw addresses are not stored; a keyed hash cannot be reversed without the salt |
| The researcher's own systems | the honeypot runs on a separate cloud VM, with key-only administration on a different port, and nothing from the honeypot reaches the laptop except downloaded log files, which are read by scripts |
| Provider terms | the cloud provider's acceptable-use policy does not mention honeypots; it prohibits collecting private information such as passwords, which is why plaintext storage was removed |

## 5. The plaintext period (disclosed)
During the first four days of the pilot, attempted passwords were stored in plaintext. They were converted to
hashes on 26 November 2026 with the same salt, and the stored log holds hashes only. [TBD: confirm that earlier
laptop backups taken in that period were deleted, and say so here.]

## 6. Release and retention
- Planned release: code, pre-registration, labeling guides, aggregate results, and a scrubbed dataset. The dataset
  would hold hashed IP tokens, hashed passwords, defanged URLs, and commands with credentials and long random
  strings removed. [TBD: whether the committee requires further restrictions or a data-access agreement.]
- Retention: raw logs are kept until [TBD: date] and then deleted; the released dataset is kept indefinitely.

## 7. Legal and institutional points that are not settled
- Whether recording unsolicited connections to a server the researcher controls raises any legal question in
  India or at the university: [TBD: advisor or university legal office].
- Whether the university needs a data-management plan or a registration of the dataset: [TBD].

## 8. Questions for the committee or advisor
1. Is an ethics or IRB determination required for this study? If yes, which form, who reviews it, and how long does it take?
2. If no review is required, can that be confirmed in writing (an email is enough) for the journal submission?
3. Do you require any change to the data handling in sections 3 to 6 before the main experiment ends?
