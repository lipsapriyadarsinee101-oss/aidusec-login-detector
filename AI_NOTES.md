# AI assistance and development notes

This project was prepared with a ChatGPT coding assistant on 30 December 2026. AI assisted data inspection, implementation, tests, results analysis and documentation. No claim is made that the candidate independently wrote all code. The candidate should review, run and understand the project before submission.

## User prompt record

The candidate supplied the AIDUSEC “Finding suspicious logins” assignment, attached `auth_logs.csv`, and requested: “make it for me and explain me” (later repeated with a trailing “4”). The assignment explicitly permits AI assistance and asks for notes and prompts. This file records the user request and a public summary of development decisions; the conversation retains the full assignment text. No additional candidate prompts are invented here. Keep this conversation as an accompanying record if requested.

## Work notes

- Inspected schema, event counts, time span and categorical frequencies.
- Chose an interpretable rule baseline with chronological replay and past-only successful history.
- Initial validation stopped on a malformed IP. Inspection led to retaining such rows with a quality flag and disabling their IP matching. No data correction was guessed.
- Added equal-time batching to avoid same-timestamp evidence leakage.
- Added original row reference, all signal contributions and input digest for auditing.
- Tests initially exposed that permutation changes original input row numbers; corrected the invariant to compare scores and evidence while preserving accurate row provenance.
- Corrected a syntax error in the review-sample script and reran verification.
- Added successful-event tie priority and concise top-three reasons, retaining all evidence in structured output.
- Reported actual selection volumes and test outcomes without inventing precision, recall or hidden attack labels.
- Added review sampling, threshold sensitivity, limitations and live-change exercises.

## Candidate work still required

Run the commands, inspect the top alerts and some non-alerts, practice explaining the functions, and record any subsequent prompts or modifications here. Confirm the deadline with the recruiter: the email says Saturday, 25 December at 08:00 CET, but 25 December 2026 was Friday and is already past at preparation time. The intended year/start/deadline is ambiguous.
