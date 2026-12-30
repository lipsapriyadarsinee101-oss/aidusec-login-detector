import csv
import tempfile
import unittest
from pathlib import Path
from detector import REQUIRED, load, score_events


def event(t, user='alice', result='success', **changes):
    row = dict(login_id=f'L{t}-{user}', timestamp=f'2026-11-01T00:{t//60:02}:{t%60:02}Z',
               user_id=user, source_ip='192.0.2.1', country='DE', device_id='laptop',
               user_agent='Chrome/Win', result=result, auth_method='password+mfa')
    return row | changes


def run(rows):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)/'data.csv'
        with p.open('w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=REQUIRED)
            w.writeheader()
            w.writerows(rows)
        return score_events(load(p))


class DetectorTests(unittest.TestCase):
    def baseline(self):
        return [event(t) for t in range(10)]

    def test_familiar_and_single_new_device(self):
        out = run(self.baseline()+[event(10), event(11, device_id='new')])
        self.assertEqual(out[-2]['score'], 0)
        self.assertEqual(out[-1]['score'], 20)
        self.assertFalse(out[-1]['alert'])

    def test_combined_novelty(self):
        out = run(self.baseline()+[event(10, country='FR', device_id='new')])
        self.assertTrue(out[-1]['alert'])
        self.assertIn('combined_novelty', out[-1]['signals'])

    def test_failures_then_success(self):
        out = run([event(t, result='fail') for t in range(5)]+[event(5)])
        self.assertEqual(out[-1]['score'], 50)
        self.assertIn('success_after_failures', out[-1]['signals'])

    def test_spray(self):
        out = run([event(t, user=f'u{t}', result='fail') for t in range(5)]+[event(5, result='fail')])
        self.assertEqual(out[-1]['score'], 40)
        self.assertEqual(out[-1]['prior_ip_failed_accounts'], 5)

    def test_expired_failures(self):
        out = run([event(t, result='fail') for t in range(5)]+[event(605)])
        self.assertEqual(out[-1]['score'], 0)

    def test_equal_timestamps_and_permutation(self):
        rows = [event(0, login_id=f'f{i}', result='fail') for i in range(5)]+[event(0)]
        a, b = run(rows), run(list(reversed(rows)))
        self.assertTrue(all(r['score'] == 0 for r in a))
        self.assertEqual([{k:v for k,v in r.items() if k != 'input_row'} for r in a],
                         [{k:v for k,v in r.items() if k != 'input_row'} for r in b])

    def test_future_cannot_change_past(self):
        prefix = self.baseline()+[event(10, device_id='new', country='FR')]
        self.assertEqual(run(prefix), run(prefix+[event(20)])[:len(prefix)])

    def test_invalid_ip_keeps_event_but_disables_ip_rule(self):
        rows = [event(t, user=f'u{t}', result='fail', source_ip='1.2.3.4.5') for t in range(6)]
        out = run(rows)
        self.assertEqual(len(out),6)
        self.assertFalse(out[-1]['valid_source_ip'])
        self.assertEqual(out[-1]['score'],0)

    def test_duplicate_and_bad_timestamp_fail(self):
        for rows in ([event(0),event(0)], [event(0,timestamp='bad')]):
            with self.assertRaises(ValueError):
                run(rows)

    def test_country_change_and_cold_start(self):
        out = run([event(0),event(1,country='FR')])
        self.assertEqual(out[-1]['score'],20)
        self.assertFalse(out[-1]['alert'])

    def test_score_cap(self):
        rows = self.baseline()+[event(t,result='fail') for t in range(10,15)]
        rows += [event(15,country='FR',device_id='new',user_agent='python-requests',auth_method='password')]
        self.assertEqual(run(rows)[-1]['score'],100)


if __name__ == '__main__':
    unittest.main()
