# Labeling round 2: record

- Guide: v2 (git tag `labeling-guide-v2`), frozen before the draw.
- Sampler: `analysis/make_labeling_sample_v2.py` at commit b1cf1d7, options `--by-template` and `--exclude-key` (the round-1 key), seed 42.
- Why template grouping: after round 1, new shell sequences differed only in random tokens and numbers. With those masked, 2,339 new sequences collapsed into 25 templates. A sample by exact sequence would have covered about 3% of sessions.
- Draw (from the backup of 2026-12-12): 50 templates in total; 24 were already labeled in round 1 and are excluded; 26 remain (23 exec, 3 shell), covering 189 sessions. All 26 are labeled, so this is a census of the unlabeled templates, not a sample.
- Candidate filter: the first version matched 99% of new shell sequences (it counted the words sh and bash) and was tightened before this draw. It is not used here (`--candidates` not set).
- A label applies to every session in its template. Sessions in the 24 templates labeled in round 1 are planned to inherit the round-1 label as a propagated label, reported separately from hand labels and spot-checked.
- Annotators label independently; a third rater adjudicates disagreements [TBD]. Round-1 adjudication was done by an LLM applying guide v1.
- Annotator A for round 2 was an LLM (Claude) applying guide v2 to the 26 templates, blind to annotator B. Annotator B is a human, so round 2 measures LLM-human agreement. Disagreements are adjudicated by the first author.
