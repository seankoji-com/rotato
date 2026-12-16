---
name: rotato
description: Prepare a private, resumable checklist for user-led password changes from a Rotato Watchtower priority report. Use for vulnerable, reused logins awaiting an MFA or passkey check.
---

# Rotato

Work from the repository root. Use the owner's existing private HTML report from `rotato watchtower --vulnerable-only`. A links-only export or a dashboard count cannot identify this batch. Check the snapshot date with the owner if its scope is uncertain. Keep the desktop app closed and avoid printing the report.

Run the bundled helper with the agreed batch size in place of N. Choose a fresh, Git-ignored output path for a new batch. To resume, reopen the existing checklist in the same browser profile at the same path.

```sh
python3 .agents/skills/rotato/scripts/checklist.py build/watchtower-priority.html build/rotation.html --expect N
```

Share the local path and aggregate counts. The helper selects reused items that require a protection check and puts larger reuse groups first. Group sizes include logins outside this batch. If the count differs, reconcile the snapshot before changing scope.

The owner handles each account in their own browser and records the outcome. Keep credentials, recovery codes and account identifiers out of chat. Never infer missing MFA from an empty vault field. An ambiguous account, lockout or uncertain save needs review. Count a change only when the owner confirms a fresh sign-in with the new saved password. Report Watchtower clearance separately after a fresh audit.
