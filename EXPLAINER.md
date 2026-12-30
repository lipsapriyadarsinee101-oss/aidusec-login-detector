# Understand and defend the project

## Explain it in four steps

1. **Read and validate.** Python reads the CSV, checks required fields and sorts logins by time. An event keeps its ID and original row so an analyst can trace it back.
2. **Remember the past.** For each user, remember devices, countries and browsers from earlier successful logins. Also remember failures in the last ten minutes. Do not look ahead.
3. **Score evidence.** One unusual thing is often harmless. Several things together deserve attention. A new device adds 20; a new country adds 20; the combination adds another 15. A familiar user's new device and new country therefore score at least 55. Scores stop at 100.
4. **Give the analyst a queue.** Export alerts at score 40 or higher, highest first. Each has a short reason and detailed supporting signals. A person investigates; the program does not declare someone guilty.

## A two-minute interview answer

“I built an explainable, time-aware baseline for suspicious logins using Python's standard library. It validates the data, sorts events chronologically and compares each login only with earlier evidence. I combine unfamiliar device and country activity with account failure bursts and IPs failing across several accounts. Every event gets a score; events above the configured threshold enter a ranked CSV with a one-line reason.

“The dataset contains 49,834 events and no labels, so I cannot honestly claim detection accuracy. My default policy produces 551 alerts, including 49 successes. I checked the implementation using controlled scenarios, tested that future events cannot change past scores, compared alert volumes across thresholds, and prepared an analyst review sample that includes non-alerts.

“I found 30 malformed IP addresses. I retained and flagged those events but disabled their IP matching. My main limitations are cold-start users, VPN and automation false positives, repeated alerts in one burst, and score saturation. Next I would review a representative sample, group incidents and calibrate the policy using a chronological holdout.”

Use this in your own words after running and studying the code. State openly that AI assisted implementation and documentation.

## Questions you should be ready for

**Why no machine learning model?** No verified targets exist. Explainable rules give a defensible starting point; a future anomaly model should be compared against it using reviewed labels.

**What is data leakage?** Using information that would not have existed at decision time. Building a user's baseline from the entire month would let future devices make earlier logins appear familiar. This implementation scores before updating history.

**Why ten previous successes?** It is a conservative heuristic that avoids treating every first login as strange. It costs early detection. Tune it using review feedback; do not describe ten as statistically proven.

**Why count distinct accounts for an IP?** Repeated failures for one account suggest a concentrated attempt. Failures for several accounts can suggest a broad attempt. A shared corporate IP can also produce this pattern, so context matters.

**Why are most alerts failures?** Repeated suspicious attempts are themselves useful evidence, and several events in the same burst are reported separately. It also exposes a queue-volume weakness. Successes win score ties because they may indicate access was obtained.

**Does 100 mean certain attack?** No. It is a capped, heuristic review priority. Several correlated signals can reach the cap. Probability calibration would require labels and validation.

**What would you change first?** Group related events into incidents, inspect reviewed false positives, and handle trusted baselines and retention. Avoid adding complexity before measuring whether it helps.

## Practice a live change

Change `threshold` from 40 to 80 in `config.json`, run the pipeline and see alerts decrease from 551 to 449 on this file. Explain the potential tradeoff: less analyst workload, potentially more missed suspicious activity; actual quality change remains unknown.

Change `window_minutes` from 10 to 5 to make the failure evidence more recent. Rerun tests and outputs; tests that assert ten-minute assumptions may need additional five-minute boundary fixtures. Restore defaults before comparing against the checked-in report.

Find these places in code: `load()` validates; `score_events()` computes evidence and updates state; `main()` ranks and writes; `evaluate.py` creates the review sample.

## Tiny glossary

- Baseline: a user's previously observed behavior.
- Cold start: too little history to know what is familiar.
- False positive: harmless activity flagged as suspicious.
- False negative: suspicious activity missed by the detector.
- Precision: among alerts with resolved labels, the fraction truly suspicious.
- Recall: among all truly suspicious events, the fraction detected.
- Threshold: the score at which an event becomes an alert.
- GRC / ISMS: governance, risk and compliance / information security management system; this task itself concerns login detection.
