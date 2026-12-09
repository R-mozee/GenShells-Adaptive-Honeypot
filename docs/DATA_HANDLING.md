# Data handling

- Source IP addresses are stored only as keyed hashes (HMAC with a secret salt).
- Attempted passwords are stored only as a keyed hash and a length. During the first four days of the pilot (22 to 26 November 2026) they were stored in plaintext, and the stored log was converted on 26 November.
- Raw commands are stored as typed and can contain credentials. They are scrubbed, and URLs are defanged, before any dataset release.
- The honeypot executes nothing sent by attackers, and all outbound traffic from its process is blocked except to the local model server.
- The researcher's own sessions (username `veeratest` and listed tokens) are excluded from analysis.
