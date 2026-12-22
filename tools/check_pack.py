import csv, json, re, sqlite3, tomllib
from pathlib import Path
root=Path(__file__).resolve().parents[1]
def read(name):
    return (root/name).read_text(encoding='utf-8')
def check(ok,msg):
    if not ok:
        raise ValueError(msg)
for f in root.rglob('*.md'):
    if f.relative_to(root).parts[0] in {"logs","dist","data",".git"}: continue
    for path in re.findall(r'\]\(([^)]+)\)',f.read_text(encoding='utf-8')):
        if '://' not in path and not path.startswith('#'):
            path=path.split('#',1)[0]
            check((f.parent/path).is_file(),path)
for name in ['lite','medium','heavy']:
    cfg=tomllib.loads(read('profiles/'+name+'.toml'))
    check(cfg['profile']==name and not cfg['delivery']['enabled'] and not cfg['recording']['enabled'],name)
for path in (root/'contracts').glob('*.json'):
    json.loads(path.read_text())
db=sqlite3.connect(':memory:')
db.executescript(read('contracts/m1.sql'))
check(db.execute('pragma user_version').fetchone()==(1,),'migration')
db.executescript(read('contracts/m2.sql'))
check(db.execute('pragma user_version').fetchone()==(2,),'capture migration')
for version in range(3,7):
    db.executescript(read(f'contracts/m{version}.sql'))
    check(db.execute('pragma user_version').fetchone()==(version,),f'migration {version}')
check(db.execute('pragma integrity_check').fetchone()==('ok',),'integrity')
tickets=set()
requirements=set()
for r in csv.DictReader(read('backlog.csv').splitlines()):
    check(set(r['Requires'].split())-{'—'}<=tickets,r['Ticket'])
    check(r['Ticket'] not in tickets,r['Ticket'])
    expected_row = '| ' + ' | '.join(r.values()) + ' |'
    check(expected_row in read('docs/08-backlog.md').splitlines(), r['Ticket']+' tracker mismatch')
    tickets.add(r['Ticket'])
    requirements.update(r['Requirements'].split())
check(tickets=={f"WH-{i:02}" for i in range(1,98)} and requirements=={f'R{i:02}' for i in range(1,13)},'backlog coverage')
events=[json.loads(s) for s in read('contracts/flow.ndjson').splitlines()]
expected=json.loads(read('contracts/expected.json'))
seen=set()
totals={'up':0,'down':0}
for run in range(2):
    for i,r in enumerate(events):
        key=tuple(r[k] for k in ['dataset_id','source_id','epoch','observation_id'])
        if key not in seen and r['counter_kind']!='provisional':
            g=r['generation']
            totals[g]=int(r['bytes'])+(totals[g] if r['counter_kind']=='delta' else 0)
        seen.add(key)
        if not run:
            for g,d in [('up','upload'),('down','download')]:
                check(totals[g]==expected[d+'_bytes_after_each_row'][i],str(i))
    check(sum(totals.values())==expected['after_full_replay_bytes'],'fixture')
print(f'Pack inputs OK. {len(tickets)} tickets, 12 requirements, 3 profiles. Fixture replay = 5500 bytes.')
