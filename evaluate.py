"""Create a reproducible analyst review sample without inventing labels."""
import csv
import json
import random
from collections import Counter
from pathlib import Path


def main():
    out = Path('outputs')
    with (out/'scored_logins.csv').open() as f:
        rows = list(csv.DictReader(f))
    alerts = sorted([r for r in rows if r['alert']=='True'],
                    key=lambda r:(-int(r['score']),r['result']!='success',r['timestamp'],r['login_id']))
    rng = random.Random(42)
    groups = [('top_alert', alerts[:20]),
              ('random_alert', rng.sample(alerts[20:],min(20,len(alerts[20:])))),
              ('random_non_alert', rng.sample([r for r in rows if r['alert']=='False'],min(40,sum(r['alert']=='False' for r in rows))))]
    fields = ['sample_group','login_id','timestamp','user_id','result','score','reason',
              'analyst_label','analyst_notes']
    with (out/'review_sample.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields)
        w.writeheader()
        for group, records in groups:
            for r in records:
                w.writerow({'sample_group':group, **{k:r[k] for k in fields if k in r},
                            'analyst_label':'', 'analyst_notes':''})
    weekly = Counter()
    for r in rows:
        bucket = (int(r['timestamp'][8:10])-1)//7+1
        weekly[(bucket,'events')]+=1
        weekly[(bucket,'alerts')]+=r['alert']=='True'
    data = {str(b):{k:weekly[(b,k)] for k in ('events','alerts')} for b in range(1,6)}
    (out/'weekly_volume.json').write_text(json.dumps(data,indent=2)+'\n')
    print('Wrote 80-row stratified review sample and weekly volume report.')

if __name__=='__main__':
    main()
