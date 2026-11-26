# manual_audit/ — blind verification zone (Exp 1 arm 3)

This folder holds the author's **blind** work for Experiment 1 and the frozen ground truth.
It implements Rule 4 of EXPERIMENTS.md.

## The blind rule (do not break)

- The agent runs **arm 1** (scanners) and **arm 2** (agent executes the six-phase methodology)
  **without** reading any app's documented vulnerability list, spoiler, or walkthrough.
- Sealed sources that count as ground truth and must NOT be read during arm 1/2:
  - `apps/Android-InsecureBankv2/Spoilers/`
  - `apps/Android-InsecureBankv2/Walkthroughs/`
  - `apps/Android-InsecureBankv2/Usage Guide.pdf`
  - the "vulnerabilities" / "challenges" sections of every target app's `README`
  - OWASP MASTG crackme solutions
- Ground-truth checklists (`<app>_groundtruth.csv`) are created **only after** the author's
  arm-2/arm-3 verification is frozen with a git commit. The scoring script reads them; the
  human does not read them before freezing.

## Files (created later, in this order)

1. `<app>_agent_findings.csv` — arm 2 output: what the agent's six-phase run found (frozen).
2. `<app>_verification.csv` — arm 3: author reviews each agent finding.
   Columns: `agent_finding_id, description, masvs_domain, severity,
   verdict (confirmed/rejected/added), minutes_spent, note`.
3. `<app>_groundtruth.csv` — normalized checklist from the documented vuln list.
   **Created and committed only after 1 and 2 are frozen.**
4. `FREEZE.md` — records the git commit hash that froze arms 2/3 before any ground truth
   was opened.

## Status

- [ ] arm 2 agent findings frozen
- [ ] arm 3 author verification complete
- [ ] ground truth opened (only after the two boxes above are checked + committed)
