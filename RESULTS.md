# Results and verification

## Supplied data

49,834 events; 400 users; 1–30 November 2026 UTC. 47,306 successes and 2,528 failures. No missing required values or duplicate login IDs were found by the validation run. Thirty events have malformed IP strings (for example, five dotted components). They are retained, flagged, and excluded from IP-level matching. The input digest is recorded in `outputs/summary.json`.

## Default policy results

551 alerts (1.1057% of all events): 49 successes and 502 failures. These are counts of selected events, not true positives. 4,127 events occur before the user has ten previous successful logins.

| Threshold | Selected events |
| --- | ---: |
| 30 | 575 |
| 40 (default) | 551 |
| 50 | 551 |
| 60 | 547 |
| 70 | 540 |
| 80 | 449 |

Thresholds 40 and 50 select the same events because no observed score lies in that interval. Increasing the threshold cannot be assumed to increase precision without labels.

| November dates | Events | Alerts |
| --- | ---: | ---: |
| 1–7 | 11,555 | 128 |
| 8–14 | 11,749 | 149 |
| 15–21 | 11,969 | 185 |
| 22–28 | 11,770 | 89 |
| 29–30 | 2,791 | 0 |

The last interval has no alerts under these rules; that does not establish that it is attack-free.

Example: `L004819` scores 100. It is a successful password-only login after 36 prior account failures in ten minutes, with a new device, country and user agent and a scripted client. This is a compelling review candidate, but it is not a verified attack label. `L008531` is another successful login scoring 100, including evidence of prior IP failures against seven distinct accounts.

## What was actually verified

Eleven automated tests pass. They check normal familiar activity, a single new device staying below threshold, joint novelty, failure-then-success, multiple accounts targeted by one IP, window expiry, equal-time permutation invariance (excluding original row location), future-data independence, malformed-IP handling, rejected duplicates/bad timestamps, cold-start country changes, and score clipping.

These tests use separate, explicit scenario fixtures and expected behavior. They verify implementation and selected scenarios; they do not estimate real-world precision, recall or ROC-AUC. The provided file was not assigned invented attack labels. A low alert rate is an operational observation, not proof of quality.

## Evaluation without supplied ground truth

`evaluate.py` selects 20 highest-ranked alerts, 20 randomly sampled remaining alerts and 40 random non-alerts (seed 42). `analyst_label` and `analyst_notes` are intentionally blank. Review with supporting historical events and label suspicious / benign / uncertain. Triage successes and failures separately. An analyst needs additional context such as approved VPNs, known automation and user confirmation to resolve ambiguity.

After review, report precision@20 for the top group and separate rates for each random stratum, retaining uncertain labels explicitly. To estimate queue-wide precision, weight the reviewed top-20 and remaining-alert strata by their population sizes; do not pool this deliberately unbalanced sample naively. Reviewing non-alerts helps find blind spots but 40 examples cannot establish reliable recall for rare attacks. A larger, adjudicated, probability-weighted sample or independently labeled dataset is needed for an overall recall estimate.

For tuning, use November 1–21 review decisions for development and freeze the policy before reviewing November 22–30 as a chronological holdout. This split is a proposed future evaluation, not a completed experiment: current rules were developed after examining descriptive statistics for the complete file. Expand controlled scenarios to include benign VPN travel, shared corporate IPs, distributed low-rate attempts, and attacks during warm-up. Measure attack-scenario detection separately from benign-scenario alert rates; synthetic scenario success does not imply real-world performance.
