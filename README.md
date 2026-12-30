# Finding suspicious logins

A small, reproducible pipeline for the AIDUSEC practical task. Reads the supplied synthetic authentication CSV, scores every event, and exports a ranked analyst queue with a one-line reason and structured evidence.

## Run

Python 3.10+; no packages, API keys, internet, or model downloads required.

```bash
python detector.py --input data/auth_logs.csv --output outputs
python evaluate.py
python -m unittest discover -s tests -v
```

Run these commands from this repository's root. The supplied synthetic dataset is included for reproducibility. `evaluate.py` reads and writes `outputs/`.

## Outputs

| File | Purpose |
| --- | --- |
| `outputs/alerts.csv` | Events scoring at least 40, sorted by descending score; successful events first on a tie, then timestamp and ID |
| `outputs/scored_logins.csv` | All input events, scores, top-three evidence reason, full structured signals, history size and data-quality flag |
| `outputs/summary.json` | Counts, score distribution, threshold sensitivity, config and input SHA-256 |
| `outputs/review_sample.csv` | Reproducible, unlabeled sample for analyst review |
| `outputs/weekly_volume.json` | Event and alert counts by consecutive seven-day blocks |

An alert means **investigate**, not confirmed compromise. A score of 100 is a priority score, not a 100% probability.

## Design

1. Validate columns, required values, unique IDs, timezone-aware timestamps, outcomes and authentication methods. Reject invalid required data with a row number. Preserve malformed IP rows with `valid_source_ip=False`; disable IP-correlation rules for those rows rather than inventing corrections.
2. Sort by event time. At each timestamp, score all events before updating state. Events at the exact same time cannot influence one another. Window endpoints are inclusive: a failure exactly ten minutes ago still counts.
3. Maintain each user's previously successful devices, countries and user agents. Require ten previous successes before using novelty. Failed attempts never teach the user baseline.
4. Maintain rolling ten-minute account failures and distinct failed accounts per source IP. These rules also work during cold start. Evict expired failure evidence globally.
5. Add interpretable rule contributions, cap the score at 100, and rank the alerts. The short reason contains the three largest contributions; `signals` retains every contribution for auditing.

No country is inherently treated as malicious; no meaning is inferred from ID prefixes. New IP alone is not suspicious: this dataset has 37,980 distinct IP values. No country coordinates exist, so rapid country changes are weak contextual evidence, **not an impossible-travel claim**. MFA and SSO are not proof of safety and do not cancel other signals.

## Scoring

| Evidence available before the current event | Points |
| --- | ---: |
| Device absent from user's prior successful history, after ten successes | 20 |
| Country absent from that history | 20 |
| User agent absent from that history | 10 |
| New device and country together | 15 extra |
| At least five prior failures for the account in ten minutes | 30 |
| Current event succeeds after that failure burst | 20 extra |
| IP has prior failures against at least five distinct accounts in ten minutes | 40 |
| Current success changes country within 30 minutes of the previous success | 20 |
| Scripted HTTP client (`python-requests`, `curl/`, `wget/`) | 10 |
| Current success uses password only and has another signal | 10 extra |

Weights are heuristic and correlated; the joint-novelty bonus is intentional. They are not learned coefficients. `config.json` controls alert threshold, warm-up, window sizes and burst cutoffs. The weights live in `score_events()` so changes are easy to inspect. Default threshold 40 makes a new device alone insufficient and lets a sufficiently broad IP failure burst trigger an alert. This is a starting policy, not an empirically optimal cutoff.

Why rules instead of a complex model? There are no labels and the task needs auditable one-line reasons. A supervised model cannot be trained honestly without targets. An unsupervised model is a possible challenger later, but anomaly scores alone would not demonstrate attack detection. A transparent baseline is easier to inspect and change live.

## Observed results and evaluation

See [RESULTS.md](RESULTS.md) for measured output and limits, [EXPLAINER.md](EXPLAINER.md) for interview preparation, and [AI_NOTES.md](AI_NOTES.md) for AI assistance disclosure.

## Limits and next steps

- Successful compromises can contaminate history; the baseline is successful activity, not verified benign activity. Add analyst-confirmed trust and time-decayed profiles in production.
- Ten-success warm-up can miss early novelty. Burst rules remain active, and `history_successes` exposes confidence in the baseline.
- Learned sets do not forget old devices or countries. Shared IPs, VPNs and legitimate automation can cause false positives; distributed, slow attacks can evade short windows.
- Many attempts in one burst become separate alerts. Group incidents by account/IP and time window before deployment, while retaining event-level evidence.
- 446 events saturate at 100, limiting ordering within that group. Successful events win ties; future work should calibrate weights using reviewed examples and consider an uncapped secondary rank.
- Inputs are batch-loaded and sorted in memory. Runtime includes sorting O(N log N); distinct-user IP checks scan the active failure queue. Suitable for this file, not yet a high-throughput streaming implementation. Use per-IP rolling counters and persistent, bounded state for larger workloads.
- No blocking, external IP reputation lookup, geolocation lookup, or automated account action is performed.
- This pipeline is designed to replay one complete file. There is no state checkpoint/resume across separate runs. Same-time successful history updates use ID order for the next timestamp's last-country reference; real telemetry should supply a sequence or higher-resolution time.
