"""Deterministic, past-only login triage. Python 3.10+; standard library only."""
import argparse
import csv
import hashlib
import ipaddress
import json
from collections import Counter, defaultdict, deque
from datetime import datetime
from itertools import groupby
from pathlib import Path

REQUIRED = ('login_id', 'timestamp', 'user_id', 'source_ip', 'country',
            'device_id', 'user_agent', 'result', 'auth_method')
DEFAULT = dict(threshold=40, min_history=10, window_minutes=10,
               failure_count=5, spray_users=5, country_minutes=30)


def load(path):
    """Reject invalid data explicitly; retain original row numbers for auditability."""
    with open(path, newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if not set(REQUIRED).issubset(reader.fieldnames or []):
            raise ValueError('Missing required CSV columns')
        rows = list(reader)
    ids = set()
    for number, row in enumerate(rows, 2):
        if any(not row.get(k, '').strip() for k in REQUIRED):
            raise ValueError(f'Row {number}: missing value')
        if row['login_id'] in ids:
            raise ValueError(f'Row {number}: duplicate login_id')
        ids.add(row['login_id'])
        if row['result'] not in {'success', 'fail'}:
            raise ValueError(f'Row {number}: unknown result')
        if row['auth_method'] not in {'password', 'password+mfa', 'sso'}:
            raise ValueError(f'Row {number}: unknown auth_method')
        try:
            dt = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
            if dt.tzinfo is None:
                raise ValueError('Timestamp requires timezone')
            row['_time'] = dt.timestamp()
        except ValueError as exc:
            raise ValueError(f'Row {number}: {exc}') from exc
        try:
            ipaddress.ip_address(row['source_ip'])
            row['_valid_ip'] = True
        except ValueError:
            row['_valid_ip'] = False
        row['input_row'] = number
    return sorted(rows, key=lambda x: (x['_time'], x['login_id']))


def score_events(rows, config=None):
    c = DEFAULT | (config or {})
    history = defaultdict(lambda: dict(n=0, countries=set(), devices=set(), agents=set(), last=None))
    user_fail = defaultdict(deque)
    ip_fail = defaultdict(deque)
    # Global eviction avoids retaining stale queues for IPs that never reappear.
    expiry = deque()
    scored = []
    for timestamp, events in groupby(rows, key=lambda x: x['_time']):
        batch = list(events)
        cutoff = timestamp - c['window_minutes'] * 60
        while expiry and expiry[0][0] < cutoff:
            _, user, ip = expiry.popleft()
            user_fail[user].popleft()
            ip_fail[ip].popleft()
            if not user_fail[user]:
                del user_fail[user]
            if not ip_fail[ip]:
                del ip_fail[ip]
        # Equal-time events cannot influence one another, regardless of CSV order.
        for row in batch:
            user, ip = row['user_id'], row['source_ip']
            h = history[user]
            mature = h['n'] >= c['min_history']
            new_device = mature and row['device_id'] not in h['devices']
            new_country = mature and row['country'] not in h['countries']
            new_agent = mature and row['user_agent'] not in h['agents']
            failures = len(user_fail.get(user, ()))
            targets = len({u for _, u in ip_fail.get(ip, ())}) if row['_valid_ip'] else 0
            signals = []
            def add(name, points, reason):
                signals.append(dict(signal=name, points=points, reason=reason))
            if new_device:
                add('new_device', 20, 'device unseen in prior successful logins')
            if new_country:
                add('new_country', 20, 'country unseen in prior successful logins')
            if new_agent:
                add('new_agent', 10, 'user agent unseen in prior successful logins')
            if new_device and new_country:
                add('combined_novelty', 15, 'new device and country together')
            if failures >= c['failure_count']:
                add('recent_failures', 30, f'{failures} prior account failures in {c["window_minutes"]}m')
                if row['result'] == 'success':
                    add('success_after_failures', 20, 'successful login after failure burst')
            if targets >= c['spray_users']:
                add('ip_many_accounts', 40, f'IP failed against {targets} accounts in {c["window_minutes"]}m')
            last = h['last']
            if (row['result'] == 'success' and last and row['country'] != last[1]
                    and timestamp - last[0] <= c['country_minutes'] * 60):
                add('rapid_country_change', 20, f'country changed within {c["country_minutes"]}m (VPN/travel possible)')
            if row['user_agent'].lower().startswith(('python-requests', 'curl/', 'wget/')):
                add('scripted_client', 10, 'scripted HTTP client')
            if row['result'] == 'success' and row['auth_method'] == 'password' and signals:
                add('password_only_context', 10, 'successful password-only login with other risk signals')
            score = min(100, sum(s['points'] for s in signals))
            scored.append({**{k: row[k] for k in REQUIRED}, 'input_row': row['input_row'],
                           'valid_source_ip': row['_valid_ip'], 'score': score, 'alert': score >= c['threshold'],
                           'history_successes': h['n'], 'prior_account_failures': failures,
                           'prior_ip_failed_accounts': targets,
                           'reason': '; '.join(s['reason'] for s in sorted(signals, key=lambda s: -s['points'])[:3]) or 'No configured risk signals',
                           'signals': json.dumps(signals, separators=(',', ':'))})
        for row in batch:
            user, ip = row['user_id'], row['source_ip']
            if row['result'] == 'fail':
                user_fail[user].append(timestamp)
                ip_fail[ip].append((timestamp, user))
                expiry.append((timestamp, user, ip))
            else:
                h = history[user]
                h['n'] += 1
                h['countries'].add(row['country'])
                h['devices'].add(row['device_id'])
                h['agents'].add(row['user_agent'])
                h['last'] = (timestamp, row['country'])
    return scored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=Path('outputs'))
    parser.add_argument('--config', type=Path, default=Path(__file__).with_name('config.json'))
    args = parser.parse_args()
    config = DEFAULT | json.loads(args.config.read_text())
    for key in DEFAULT:
        if type(config[key]) is not int or config[key] < 1:
            parser.error(f'{key} must be a positive integer')
    if config['threshold'] > 100:
        parser.error('threshold must be <= 100')
    rows = load(args.input)
    scored = score_events(rows, config)
    ranked = sorted(scored, key=lambda r: (-r['score'], r['result'] != 'success', r['timestamp'], r['login_id']))
    alerts = [r for r in ranked if r['alert']]
    args.output.mkdir(parents=True, exist_ok=True)
    fields = list(scored[0]) if scored else list(REQUIRED) + ['score','alert','reason']
    for name, records in [('scored_logins.csv', scored), ('alerts.csv', alerts)]:
        with (args.output / name).open('w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(records)
    summary = dict(events=len(rows), users=len({r['user_id'] for r in rows}),
                   start=rows[0]['timestamp'] if rows else None,
                   end=rows[-1]['timestamp'] if rows else None,
                   invalid_ip_events=sum(not r['valid_source_ip'] for r in scored),
                   alerts=len(alerts), alert_rate=round(len(alerts)/len(rows),6) if rows else 0,
                   alert_results=dict(Counter(r['result'] for r in alerts)),
                   score_distribution=dict(sorted(Counter(r['score'] for r in scored).items())),
                   threshold_sensitivity={str(t): sum(r['score'] >= t for r in scored) for t in (30,40,50,60,70,80)},
                   alert_signals=dict(Counter(s['signal'] for r in alerts for s in json.loads(r['signals']))),
                   cold_start_events=sum(r['history_successes'] < config['min_history'] for r in scored),
                   config=config, input_sha256=hashlib.sha256(args.input.read_bytes()).hexdigest())
    (args.output / 'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(json.dumps(summary, indent=2))

if __name__ == '__main__':
    main()
