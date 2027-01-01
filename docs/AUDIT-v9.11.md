# Skipped/error audit (v9.11, 2027-01-01)

Full sweep ordered by Ky after the interrupted "Create 8 fraud case
cards" error was caught. Findings and disposition:

## Fixed this round
- **8 fraud case cards interrupted, never finished.** Finished as
  `FRAUD_CASE_CARDS` in `prototype/satsentinel/basics.py`:
  Duck-card-inspired SIMULATED, non-sendable training cards, bodies
  invented here (not verbatim Duck.ai output), excluded from the
  strict tally. Cards: casino bonus, group-add pig-butchering,
  seed-phrase NFT, flagged lookalike token, fake support, QR trap,
  address poisoning, FUD panic headline.
- **Forbes-style FUD headline template missing.** Added scrubbed
  invented recreation `template-fud-headline-panic` (ORACLE):
  panic headline + move-coins-to-vault steering freezes; headline
  pattern only, no copied article/video, excluded from tally.
  Plain criticism/opinion remains opinion-not-attack.
- **"Fix dead link" confirmation card (2027-01-01 13:13).** Repo
  link sweep: all scenario/template destinations are `.example`
  by design (non-resolving, safe). No real dead links in README/
  docs besides intentional `.example` destinations.
- **Version drift in code comments.** `twostage.py` v9.10 patches
  were commented "v10.0"; VERSION stayed 9.10. Historical comment
  labels left as-is and noted here; v9.11 bumps VERSION properly.

## Named, not silently skipped
- **Full test suite not claimed in one run** (v9.9/v9.10: parallel
  chunks timed out on shared CPU). v9.11 runs targeted classes +
  scenario regression and says so plainly.
- **Stale judge assets:** HackerEarth synopsis draft and explainer
  video still carry old numbers (335/335 era). Not updated this
  round: no submit/video without Ky approving the exact cut/text.
- **Brief docs** (`docs/brief.md`, `docs/Ky-SHIELD-brief.md`) carry
  historical 335/335 sections; README/EVALUATION carry current
  numbers. Brief refresh queued with submission packaging.
- **Parked services:** DeepInfra critic route captcha-rejected
  (named, no substitute counted); Gemini API quota 429 during
  v9.11 dev generation (23/24 slices completed, telecom attack
  slice missing, dev scored 275/600); DeepSeek API 402 balance.
- **No consented real-traffic corpus yet.** All holdouts synthetic;
  shadow/supervised only. This remains the top proof gap.
- **Wi-Fi guard:** separate-app idea, scope frozen (Ky decision).
- **First Meko key deletion unconfirmed** (compromised, Dec 26):
  still Ky's check in Meko; treat as compromised.

## Honesty rules reaffirmed
Strict tally 2277/2277 non-simulated synthetic unchanged; simulated
cards/templates excluded; same-set reruns are remediation only;
cold gate failures stand as reported.
