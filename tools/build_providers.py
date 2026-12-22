"""Compact IPtoASN ranges. Never bridge an unassigned gap or guess a service."""
import gzip, ipaddress, collections, sys, struct, pathlib
src=pathlib.Path(sys.argv[1])
def rows():
    with gzip.open(src,'rt') as f:
        for line in f:
            a,b,n,c,label=line.rstrip('\n').split('\t',4)
            if n!='0':
                yield a,b,int(n),label+(" · AS registered "+c if len(c)==2 and c.isalpha() else "")
# Prefer frequently announced providers plus common home Internet destinations.
counts=collections.Counter(n for a,b,n,label in rows())
wanted={n for n,k in counts.most_common(600)} | {13335,16509,15169,8075,32934,6185,714,2906,20940,54113,46489,14061,396982,14618,36459,13414,32590,22822,132203,20473,63949,24940,16276}
ranges={4:[],6:[]}
names={}
for a,b,n,label in rows():
    if n not in wanted:continue
    a,b=ipaddress.ip_address(a),ipaddress.ip_address(b)
    names[n]=label.partition(' - ')[-1][:96].replace('\t',' ')
    ranges[a.version].append((a.packed,b.packed,n))
out=pathlib.Path('internal/appdb')
for v,limit in [(4,155000),(6,42000)]:
    r=ranges[v]
    if len(r)>limit:
        r=sorted(r,key=lambda x: (x[2] in {13335,16509,15169,8075,32934,714,2906,20940,54113,32590},int.from_bytes(x[1],'big')-int.from_bytes(x[0],'big')),reverse=True)[:limit]
    last=b''
    with (out/f'as{v}.dat').open('wb') as f:
        for a,b,n in sorted(r):
            assert a>last and b>=a
            last=b
            f.write(a+b+struct.pack('>I',n))
    print(v,len(r))
(out/'owners.tsv').write_text(''.join(f'{n}\t{name}'.rstrip()+'\n' for n,name in sorted(names.items())))
