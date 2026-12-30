# TraceLens viva and placement preparation

## Opening in 30 seconds

I built TraceLens to investigate a login that looks routine in one file but becomes suspicious when compared with another. It reconstructs a UTC timeline, keeps the original files encrypted and explains why each event was flagged. I compared six rules with Isolation Forest on synthetic data. The model increased review work in my labeled experiment, so the interface lets investigators inspect model-only findings separately.

## Questions to practise

**1. What is the engineering problem?**

An analyst may have separate authentication, web and account logs with different clocks. TraceLens correlates them and preserves the original source reference for every normalized record.

**2. Where is the engineering contribution?**

The application connects cross-file detections to preserved evidence, local anomaly ranking and documented analyst review. Its contribution is the workflow and comparative evaluation. It does not claim to invent Isolation Forest.

**3. Why use a sliding window?**

A fixed clock bucket can split closely spaced events across a boundary. Each dequeue removes expired records relative to the current timestamp. Sorting first handles out-of-order files.

**4. How do you prevent false correlations?**

The success rule requires both account and IP to match. Shared networks, shared accounts and clock drift remain limitations. Verify with independent identity or device records.

**5. Which case should I demonstrate?**

Search 192.0.2.222 and sort oldest first. At 14:58:00, 14:58:10 and 14:58:20 UTC, auth.log records three failures for lina. At 14:58:31, identity.json records a success. F02:26 links to all three earlier records.

**6. How does Isolation Forest work?**

Random trees partition feature values. Points that become isolated after relatively few splits look unusual. TraceLens negates the library score so higher values indicate stronger anomalies.

**7. Why keep the model off below 64 records?**

That is a project guardrail for small batches, not a statistical guarantee. A production threshold would need validation on independent traffic.

**8. Is the score a probability?**

No. It is a bounded review priority. R2 alone scores 90. A model match can add 10. A verified input can still produce a false alarm.

**9. What is the difference between precision and recall?**

Precision asks what fraction of alerts were labeled positive. Recall asks what fraction of all labeled positives triggered an alert. F1 is their harmonic mean.

**10. Did machine learning improve detection?**

On five generated batches, rules found 180 of 330 labeled positive events. The combined queue found the same 180 and added 87 false positives. An unusual event can be legitimate. The study does not establish performance on production logs.

**11. Why count early failed attempts as missed positives?**

The generator labels every record in the incident sequence. A threshold rule first fires later in the sequence. Report incident-level recall separately in future work.

**12. Does the summary use a chatbot?**

No. TF-IDF compares candidates, a diversity penalty discourages repeated leads and a template writes a short statement with a record ID. It needs no external API and cannot infer motive.

**13. How do you verify evidence?**

Compute SHA-256 over the exact bytes at import. At verification, authenticate and decrypt the stored blob and compute the digest again. A match supports integrity since collection. The original source could still be misleading.

**14. Why use encryption and hashing?**

Encryption protects stored contents. Authenticated encryption also checks integrity under a key. The SHA-256 manifest gives reviewers an independent reference for a file they possess.

**15. Can someone edit the custody chain?**

The application provides no edit or deletion operation. It checks encrypted entries and previous digests. A privileged attacker could restore a complete earlier database. Anchor signed checkpoints externally to address that risk.

**16. Why SQLite?**

It makes a one-machine demo easy to deploy and supports atomic case creation. The encrypted snapshot limits server-side filtering. A multi-team version needs per-case access controls and a different storage design.

**17. What do you do when a timestamp is missing?**

Reject that record and retain the original bytes if other records in the file are valid. The software never fills the missing clock with the current time.

**18. How do you test the software?**

Use deterministic inputs, boundary tests, wrong credentials, role checks, modified ciphertext and browser workflows. Distinguish browser-to-ASGI tests from live network transport tests.

**19. How fast is it?**

On this Windows run, median analysis time was 2.7659 seconds for 50,000 synthetic events. It includes parsing, detection and summarization. It excludes database I/O and browser work.

**20. What would you improve first?**

I would collect independently labeled authorized data, compare historical and per-case baselines, then measure review time per incident and false alarms per day. I would also add independent evidence checkpoints and recovery procedures.

## Interview reminder

Speak slowly. Show the four-record timeline before discussing the architecture. Be prepared to explain the additional false positives and demonstrate that the original file still verifies after review.
