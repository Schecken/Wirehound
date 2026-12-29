// On-demand snapshots. Nothing here runs on the dashboard refresh timer.
(()=>{
'use strict';
const el=(tag,text,cls)=>{
  const n=document.createElement(tag);
  if(text!=null)n.textContent=text;
  if(cls)n.className=cls;
  return n;
};
const box=cls=>el('div',null,cls),note=t=>el('p',t,'note');
function button(label,action,pressed){
  const b=el('button',label);
  b.type='button';b.onclick=action;
  if(pressed!=null)b.setAttribute('aria-pressed',pressed);
  return b;
}
function picker(name,choices,selected,change){
  const s=el('select');s.setAttribute('aria-label',name);
  for(const [key,label] of choices)s.add(new Option(label,key));
  s.value=selected;s.onchange=()=>change(s.value);return s;
}
function save(name,data){
  const a=el('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
  a.download='wirehound-'+name+'.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),5000);
}
window.whExport=items=>save('flows',{format:1,flows:items});
async function get(path,signal){
  const r=await fetch('/api/v1/'+path,{cache:'no-store',signal,headers:path==='endpoint-rules'?{'X-Wirehound-CSRF':document.getElementById('local').dataset.token}:{}});
  if(!r.ok)throw Error();
  return [await r.json(),r.headers.get('ETag')];
}
const callout=text=>el('p',text,'action-callout');
function row(name,detail,value,action){
  const r=action?button('',action):box(),left=box();
  r.className='pulse-row';left.append(el('b',name));
  if(detail)left.append(el('small',detail));
  r.append(left,el('strong',value));return r;
}
const dialog=el('dialog'),title=el('h2','Daily report'),head=box('section-title'),body=box('report-scroll');
dialog.id='pulse';title.id='pulse-title';dialog.setAttribute('aria-labelledby',title.id);
head.append(title,button('×',()=>dialog.close()));head.lastChild.setAttribute('aria-label','Close');
dialog.append(head,body);document.body.append(dialog);
let tab,day,id,snapshot,layout,request,sample,cpu;
const insights=window.whPrivacyViews({el,box,button,note,label,adDirection});
dialog.onclose=()=>{request?.abort();insights.stop();incidentJob?.abort();};
// The range selector and live refresh both replace the overview content.
document.addEventListener('click',e=>{
  const b=e.target.closest('[data-report]');
  if(!b)return;
  tab=b.dataset.report;day='Today';id='';dialog.showModal();refresh(b.dataset);
});
async function refresh(address){
  request?.abort();insights.stop();incidentJob?.abort();
  const job=request=new AbortController();
  body.replaceChildren(note('Reading local activity…'));
  try{
    if(tab==='Transfer'){transfer();return;}
    const [[data],[space]]=await Promise.all([get(tab==='Health'?'pulse?history=1':'pulse',job.signal),tab==='Health'?[{}]:get('workspace',job.signal).catch(()=>[{}])]);
    if(job.signal.aborted)return;
    snapshot=data;layout=space;
    let message='';
    if(tab==='Privacy'&&address?.reportKey){
      if(data.Today?.Day===Number(address.reportDay)&&data.Today.Devices?.[address.reportKey])id=address.reportKey;
      else message='This comparison has expired. Showing the current report.';
    }else if(tab==='Privacy'&&address?.scope&&address.ip){
      const found=Object.entries(data.Today?.Devices||{}).filter(([,d])=>d.IP===address.ip&&d.Scope===address.scope);
      if(found.length===1)id=found[0][0];
      else message=found.length?'Several devices used this address today. Choose a device to narrow this report.':'No daily sample for this address today. Showing all devices.';
    }
    const now=performance.now(),delta=now-sample?.at;
    cpu=sample?.pid===data.Process&&data.Process&&delta>1000&&data.CPUSeconds>=sample.value?
      ((data.CPUSeconds-sample.value)*100000/delta).toFixed(1)+'% of one core':'Refresh in a few seconds';
    sample={pid:data.Process,at:now,value:data.CPUSeconds};render();
    if(message)body.prepend(note(message));
  }catch(e){
    if(!job.signal.aborted)body.replaceChildren(note('Activity unavailable. Try again shortly.'),button('Retry',refresh));
  }
}
function label(d){
  // Workspace names describe the current holder of an address. Do not apply
  // them to a previous day or to two records for different occupants.
  const today=snapshot?.Today?.Devices,items=Object.values(today||{});
  const current=items.includes(d);
  const list=current?items:Object.values(snapshot?.Yesterday?.Devices||{});
  const same=list.filter(v=>v.Scope===d.Scope&&v.IP===d.IP);
  if(same.length>1)return (d.Name||d.IP)+' · Record '+(same.indexOf(d)+1);
  return (current&&layout.devices?.[d.AddressKey]?.name)||d.Name||d.IP;
}
const size=d=>d.Up+d.Down;
function ranked(items){
  return Object.entries(items||{}).sort((a,b)=>size(b[1])-size(a[1]));
}
function metric(items,key){
  const out=new Map();
  for(const d of items)for(const [name,v] of Object.entries(d[key]||{}))out.set(name,(out.get(name)||0)+v);
  return [...out].sort((a,b)=>b[1]-a[1]);
}
function adLabel(key){
  const i=key.lastIndexOf(' · ');
  return i<0?[key,'Unspecified']:[key.slice(0,i),key.slice(i+3)];
}
function privacyBaseline(list,partial,previousDevice){
  const providers=d=>new Set(Object.keys(d.Ads||{}).map(k=>adLabel(k)[0]));
  const changes=[];
  let best=0;
  for(const d of list){
    if(partial||d.Limited||!d.Identity||!hasSiteNames(d))continue;
    const counts=(d.ProviderHistory||[]).filter(n=>n>=0).sort((a,b)=>a-b);
    best=Math.max(best,counts.length);
    if(counts.length<3)continue;
    const normal=counts[Math.floor(counts.length/2)],seen=providers(d);
    const unusual=seen.size>=normal+3 && seen.size>=2*normal;
    if(!id&&!unusual)continue;
    const suffix=unusual?'Above usual':'So far';
    const line=row(label(d),suffix+' · typically '+normal+' providers across '+counts.length+' recorded days',String(seen.size));
    line.classList.add('provider-compare');
    if(unusual)line.classList.add('elevated');
    const prev=previousDevice(d);
    if(d.ProviderHistory[0]>=0&&prev&&hasSiteNames(prev)&&!prev.Limited&&!snapshot.Yesterday.Partial){
      const yesterday=providers(prev);
      const fresh=[...seen].filter(n=>!yesterday.has(n));
      if(fresh.length)line.firstChild.append(el('small','Not seen yesterday · '+fresh.slice(0,4).join(', ')+(fresh.length>4?' +'+(fresh.length-4):'')));
    }
    changes.push(line);
  }
  body.append(el('h3','Ad providers per device'));
  if(changes.length)body.append(...changes);
  else if(best>=3)body.append(note('No unusual increase among devices with enough history.'));
  else body.append(note('Comparisons need three previous days of named traffic for the same device. Short retention or gaps may prevent a comparison.'));
}
function privacyProviders(list){
  const providers=new Map();
  function add(bucket,n,sent){
    bucket.total+=n;
    // A missing split in even one category makes the aggregate unknown.
    if(bucket.sent!=null&&Number.isSafeInteger(sent)&&sent>=0&&sent<=n)bucket.sent+=sent;
    else bucket.sent=null;
  }
  for(const d of list){
    for(const [key,n] of Object.entries(d.Ads||{})){
      const [name,category]=adLabel(key);
      if(!providers.has(name))providers.set(name,{name,total:0,sent:0,roles:new Map(),devices:new Map()});
      const p=providers.get(name),sent=d.AdUploads?.[key];
      if(!p.roles.has(category))p.roles.set(category,{total:0,sent:0});
      if(!p.devices.has(d))p.devices.set(d,{total:0,sent:0});
      add(p,n,sent);
      add(p.roles.get(category),n,sent);
      add(p.devices.get(d),n,sent);
    }
  }
  for(const p of providers.values()){
    // A network-wide sum of periods could make several one-offs look recurrent.
    p.devices=[...p.devices].map(([d,value])=>({d,...value,periods:d.AdProviderPeriods?.[p.name]}))
      .sort((a,b)=>(b.periods||0)-(a.periods||0)||b.total-a.total);
    p.recurring=p.devices[0].periods>=6;
    p.destinations=[];
    for(const {d} of p.devices)for(const v of d.AdDestinations||[]){
      if(v.Provider===p.name)p.destinations.push({d,v});
    }
    p.fields=[...new Set(p.destinations.flatMap(({v})=>v.Fields||[]))];
  }
  return [...providers.values()].sort((a,b)=>b.total-a.total||a.name.localeCompare(b.name));
}
function adDirection({total,sent}){
  return sent==null?'Direction unavailable':'↑ '+bytes(sent)+' sent · ↓ '+bytes(total-sent)+' received';
}
const adMethods={
  'HTTP Host':'HTTP host in a readable request',
  'QUIC SNI':'QUIC handshake',
  'TLS SNI':'TLS handshake',
  'DNS':'Probable · DNS association',
  'Pi-hole DNS':'Probable · Pi-hole DNS',
  'EVE hostname':'Reported by a local sensor',
  'Recorded':'Recorded name · source unspecified'
};
const adRoles={
  'Ads':'Ad delivery or auction services',
  'Ad measurement':'Ad view, click, or install measurement',
  'Analytics':'App usage or performance measurement'
};
// Keep observed names separate from DNS links. Each row represents a single
// device, host and evidence source, never a count of ad impressions.
function serviceIntelligence(parent,providers,selectDevice){
  const matches=providers.flatMap(p=>p.destinations.map(({d,v})=>({p,d,v})));
  if(!matches.length)return;
  const direct=v=>['HTTP Host','TLS SNI','QUIC SNI'].includes(v.Method);
  const confidence=v=>direct(v)?'Observed host':v.Method==='DNS'||v.Method==='Pi-hole DNS'?'Probable host':'Reported host';
  const panel=box('service-intelligence');
  panel.append(el('h3','Services contacted'));
  const controls=box('switches'),rows=box();
  const filter=picker('Service evidence',[['all','All evidence'],['direct','Observed hosts'],['fields','Readable fields'],['other','DNS & other sources']],'all',show);
  const search=el('input');
  search.type='search';search.placeholder='Find service, host, or provider';search.setAttribute('aria-label',search.placeholder);
  search.oninput=show;
  controls.append(search,filter);
  panel.append(controls,rows);
  matches.sort((a,b)=>Number(direct(b.v))-Number(direct(a.v))||b.v.Up-a.v.Up||b.v.Last-a.v.Last);
  function show(){
    const q=search.value.trim().toLowerCase();
    const items=matches.filter(({p,v})=>{
      if(filter.value==='direct'&&!direct(v)||filter.value==='fields'&&!v.Fields?.length||filter.value==='other'&&direct(v))return false;
      return !q||[p.name,v.Domain,v.Category,v.Purpose,v.Service,...(v.Fields||[])].some(t=>t?.toLowerCase().includes(q));
    });
    rows.replaceChildren();
    if(!items.length)rows.append(note('No retained destinations match this filter.'));
    let offset=0;
    function more(){
      for(const {p,d,v} of items.slice(offset,offset+4)){
        const item=el('details',null,'service-contact'),summary=el('summary');
        const name=v.Custom?'Your list · '+p.name:v.Purpose||p.name+' · '+v.Category;
        const headline=box();
        const fields=(v.Fields||[]).map(f=>f==='Coordinates'?'Coordinate pair':f);
        const visibility=!v.Up?'No upload observed':fields.length?'Sent fields · '+fields.join(' · '):
          ['TLS SNI','QUIC SNI'].includes(v.Method)?'Encrypted · contents unknown':'Contents unknown';
        headline.append(el('b',name),el('small',v.Domain+' · '+confidence(v)),el('small',visibility,fields.length?'visible-type':''));
        if(!id)headline.append(el('small',label(d)));
        summary.append(headline,el('strong','↑ '+bytes(v.Up)));
        const when=t=>new Date(t*1000).toISOString().slice(11,19);
        item.append(summary,el('small',p.name+' · '+adMethods[v.Method]+' · '+when(v.First)+' – '+when(v.Last)+' UTC'),
          el('small',adDirection({sent:v.Up,total:size(v)})));
        if(fields.length)item.append(note('Pattern matches in outgoing HTTP. Types may come from separate requests. Values discarded.'));
        if(v.Domain==='pagead2.googlesyndication.com')item.append(note(fields.includes('Publisher ID')?'Publisher ID pattern on the AdSense script request. An ad display is unconfirmed.':'Shared ad infrastructure. The hostname alone cannot confirm an AdSense impression.'));
        if(d.WireGuardRole==='server'||d.WireGuardRole==='mixed')item.append(note('This gateway may forward traffic from another device.'));
        if(!id)item.append(button('View device privacy',()=>selectDevice(d)));
        rows.append(item);
      }
      offset+=4;
      if(offset<items.length){
        const next=button('More destinations · '+(items.length-offset)+' left',()=>{next.remove();more();});
        rows.append(next);
      }
    }
    more();
  }
  show();
  panel.append(note('Retained destinations by device and source, ordered by bytes sent within each evidence level. Totals below include these bytes. Service names describe possible uses.'));
  parent.append(panel);
}
function destinationRows(details,p){
  const items=p.destinations;
  if(!items.length){
    details.append(note('No destination breakdown was saved for this provider. Request contents are unknown.'));
    return;
  }
  items.sort((a,b)=>(b.v.Fields?.length||0)-(a.v.Fields?.length||0)||b.v.Up-a.v.Up||b.v.Last-a.v.Last);
  const known=items.reduce((sum,{v})=>sum+size(v),0);
  const clock=n=>new Date(n*1000).toISOString().slice(11,19);
  const wrap=box('ad-destinations');
  wrap.append(el('h3','Where the traffic went'));
  if(known<p.total)wrap.append(note('Included in the provider total without a hostname breakdown · '+bytes(p.total-known)));
  let shown=0;
  function more(){
    for(const {d,v} of items.slice(shown,shown+4)){
      const block=el('article',null,'ad-destination');
      const source=adMethods[v.Method]||'Source unavailable';
      const when=clock(v.First)+(v.First===v.Last?'':' – '+clock(v.Last))+' UTC';
      const who=[label(d),d.Scope,d.IP].filter((text,i,all)=>text&&all.indexOf(text)===i).join(' · ');
      const line=box('ad-host');
      const host=el('b');
      for(const part of v.Domain.split('.')){
        if(host.childNodes.length)host.append('.',el('wbr'));
        host.append(part);
      }
      line.append(host,el('span',who+' · '+when));
      const purpose=v.Custom?'Your list · '+v.Category:v.Purpose||adRoles[v.Category]||v.Category;
      const detail=el('p',purpose+(v.Service&&v.Service!==p.name?' · Service label '+v.Service:''));
      const volume=box('ad-direction');
      volume.append(el('span','↑ '+bytes(v.Up)+' sent'),el('span','↓ '+bytes(v.Down)+' received'));
      volume.title=v.Up.toLocaleString('en')+' bytes sent · '+v.Down.toLocaleString('en')+' bytes received';
      block.append(line,detail,volume,el('small',source,'ad-method'));
      if(v.Service==='WireGuard')block.append(el('small','Saved tunnel endpoint · sites inside are unknown.'));
      else if(d.WireGuardRole==='server'||d.WireGuardRole==='mixed')block.append(el('small','Possible VPN gateway · local or forwarded traffic.'));
      if(v.Fields?.length){
        const evidence=box('ad-visible');
        evidence.append(el('b','Field types seen in outgoing HTTP'));
        const tags=box('ad-field-types');
        for(const field of v.Fields)tags.append(el('span',field==='Coordinates'?'Coordinate pair':field));
        evidence.append(tags);
        if(v.Fields.length>1)evidence.append(el('small','These types can come from different requests. Values were discarded.'));
        if(v.Fields.includes('Coordinates'))evidence.append(el('small','A coordinate pair could be a map point or estimate. It does not establish GPS access.'));
        if(v.Fields.includes('IP address'))evidence.append(el('small','An address was present in the request data. It could belong to a different device.'));
        if(v.Fields.includes('Vendor ID'))evidence.append(el('small','A vendor ID is separate from an advertising ID. Neither identifies a person here.'));
        block.append(evidence);
      }else{
        const encrypted=v.Method==='TLS SNI'||v.Method==='QUIC SNI';
        const reason=!v.Up?'No upload in this sample.':encrypted?'Encrypted · contents unknown':
          v.Method==='HTTP Host'&&snapshot.AdFieldCheck==null?'Field details unavailable in this view':
          v.Method==='HTTP Host'?'Contents unknown · no field types recorded':'Contents unknown · a name alone cannot reveal the request';
        block.append(el('small',reason,'ad-unknown'));
      }
      wrap.append(block);
    }
    shown+=4;
    if(shown<items.length){
      const next=button('More destinations · '+(items.length-shown)+' left',()=>{next.remove();more();});
      wrap.append(next);
    }
  }
  more();
  wrap.append(note('Times cover recorded traffic. Bytes include headers and acknowledgements. A service label cannot identify the app that opened a connection.'));
  details.append(wrap);
}
function providerRows(providers,selectDevice){
  const wrap=box('privacy-providers'),rows=box(),controls=box('switches');
  const recurring=providers.filter(p=>p.recurring);
  const observed=providers.filter(p=>p.fields.length);
  const all=button('All providers · '+providers.length,()=>show(providers),true);
  const repeats=button('Recurring · '+recurring.length,()=>show(recurring),false);
  const fields=button('Fields seen · '+observed.length,()=>show(observed),false);
  let selected=providers;
  const order=picker('Sort providers',[['total','Most traffic'],['sent','Most sent']],'total',()=>show(selected));
  controls.append(all,repeats);
  if(observed.length)controls.append(fields);
  if(providers.some(p=>p.sent!=null))controls.append(order);
  const periods=n=>n?n+' five-minute '+(n===1?'window':'windows')+(n>=6?' · recurring':''):'Timing unavailable';
  function show(source,focus){
    selected=source;
    const byUpload=order.value==='sent';
    const items=byUpload?[...source].sort((a,b)=>(b.sent??-1)-(a.sent??-1)):source;
    rows.replaceChildren();
    all.setAttribute('aria-pressed',source===providers);
    repeats.setAttribute('aria-pressed',source===recurring);
    fields.setAttribute('aria-pressed',source===observed);
    if(!items.length)rows.append(note('No provider was seen in six recorded windows on one device.'));
    let shown=0;
    function more(){
      const limit=focus?Math.max(12,items.indexOf(focus)+1):12;
      for(const p of items.slice(shown,shown+limit)){
        const first=p.devices[0],details=box('privacy-detail');
        const device=id?'':p.devices.length>1?'Most active device · ':label(first.d)+' · ';
        const count=id?'':p.devices.length+(p.devices.length===1?' device':' devices')+' · ';
        const entry=row(p.name,count+[...p.roles.keys()].sort().join(' · '),bytes(p.total),()=>{
          if(!details.childElementCount)expand();
          details.hidden=!details.hidden;
          entry.setAttribute('aria-expanded',String(!details.hidden));
        });
        entry.firstChild.append(el('small',adDirection(p)),el('small',device+periods(first.periods),'pulse-evidence'));
        const services=[...new Set(p.destinations.filter(({v})=>!v.Custom&&v.Purpose).map(({v})=>v.Purpose))];
        if(services.length)entry.firstChild.append(el('small',services.slice(0,3).join(' · ')+(services.length>3?' +'+(services.length-3):'')));
        if(p.fields.length){
          const n=new Set(p.destinations.filter(({v})=>v.Fields?.length).map(({d})=>d)).size;
          const intro=p.devices.length>1?'Fields seen on '+n+' of '+p.devices.length+' devices':'Fields seen';
          const tags=p.fields.slice(0,2).map(f=>f==='Coordinates'?'Coordinate pair':f);
          if(p.fields.length>2)tags.push((p.fields.length-2)+' more');
          entry.firstChild.append(el('small',intro+' · '+tags.join(' · '),'ad-field-preview'));
        }else if(p.destinations.length)entry.firstChild.append(el('small',p.destinations[0].v.Domain+(p.destinations.length>1?' · more…':'')));
        entry.setAttribute('aria-expanded','false');
        details.hidden=true;
        function expand(){
          insights.reference(details,p);
          destinationRows(details,p);
          if(p.roles.size>1)for(const [role,value] of p.roles)details.append(row(role,adDirection(value),bytes(value.total)));
          if(!id)for(const value of p.devices){
            const d=value.d;
            const line=row(label(d),d.Scope+' · '+d.IP+' · '+periods(value.periods),bytes(value.total)+' ›',()=>selectDevice(d));
            line.firstChild.append(el('small',adDirection(value)));
            details.append(line);
          }
        }
        rows.append(entry,details);
        if(focus===p){entry.click();entry.focus({preventScroll:true});entry.scrollIntoView({block:'start'});}
      }
      shown+=limit;
      if(shown<items.length){
        const next=button('Show more providers',()=>{next.remove();more();});
        rows.append(next);
      }
    }
    more();
  }
  wrap.append(controls,rows);
  body.append(wrap,note('Recurring means six or more five-minute windows on one device. Expand a provider to see hostnames, times, and device activity.'));
  show(providers);
  return p=>show(providers,p);
}
const namedSources=[
  ['Observed','Direct observation'],['DNS','DNS association'],['Recorded','Other recorded names']
];
const nameGaps=[
  ['TCP443','TCP 443'],['UDP443','UDP 443'],['OtherTCP','Other TCP'],
  ['OtherUDP','Other UDP'],['OtherIP','Other IP traffic']
];
function nameBreakdown(devices){
  const total={};
  // A missing counter on any device precludes a complete combined breakdown.
  for(const d of devices){
    if(!d.NameCoverage||!Number.isSafeInteger(size(d)))return;
    for(const [fields,expected] of [[namedSources,d.Resolved],[nameGaps,size(d)-d.Resolved]]){
      let amount=0;
      for(const [key] of fields){
        const n=d.NameCoverage[key];
        if(!Number.isSafeInteger(n)||n<0)return;
        amount+=n;
        total[key]=(total[key]||0)+n;
        if(!Number.isSafeInteger(total[key]))return;
      }
      if(amount!==expected)return;
    }
  }
  const rank=fields=>fields.map(([key,label])=>[label,total[key]])
    .filter(([,n])=>n>0).sort((a,b)=>b[1]-a[1]);
  return {names:rank(namedSources),gaps:rank(nameGaps)};
}
// These are overlapping views of the same Internet bytes. Use measured
// intersections only. A tunnel can have a name of its own.
const count=n=>Number.isSafeInteger(n)&&n>=0;
function measured(list){
  const fields=['Bytes','Named','WireGuard','WireGuardNamed','Upload','UploadNamed','Port443','Port443Named','ContinuedDNS'];
  const r=Object.fromEntries(fields.map(k=>[k,0]));
  for(const d of list){
    const v=d.Visibility;
    if(!v)continue;
    if(!fields.every(k=>count(v[k]))||!v.Bytes||v.Bytes>size(d)||v.Named>v.Bytes||
       v.Named>d.Resolved||v.Bytes-v.Named>size(d)-d.Resolved||v.Upload>d.Up||
       v.Bytes-v.Upload>d.Down||v.ContinuedDNS>v.Named)return;
    for(const key of ['WireGuard','Port443','Upload']){
      const named=v[key+'Named'];
      if(named>v[key]||named>v.Named||v[key]-named>v.Bytes-v.Named)return;
    }
    for(const k of fields)if(!count(r[k]+=v[k]))return;
  }
  if(r.Bytes)return r;
}

// SiteTraffic started later than Visibility. Never combine their upload or
// port counters. The newer sample excludes tunnel bytes from every site row.
function siteSample(list){
  const fields=['Bytes','WireGuard','WireGuardUpload','Named','Upload','UploadNamed','TCP443','TCP443Named','UDP443','UDP443Named'];
  const total=Object.fromEntries(fields.map(k=>[k,0]));
  for(const d of list){
    const s=d.SiteTraffic,v=d.Visibility;
    if(!s)continue;
    if(!v||!fields.every(k=>count(s[k]))||!s.Bytes||s.Bytes>v.Bytes||
       s.WireGuard>v.WireGuard||s.WireGuardUpload>s.WireGuard)return;
    const outside=s.Bytes-s.WireGuard,known=v.Named-v.WireGuardNamed;
    if(s.Named>outside||s.Named>known||outside-s.Named>v.Bytes-v.WireGuard-known||
       s.Upload+s.WireGuardUpload>v.Upload||s.Bytes-s.WireGuardUpload-s.Upload>v.Bytes-v.Upload||
       s.UploadNamed>v.UploadNamed||s.Upload-s.UploadNamed>v.Upload-v.UploadNamed||
       s.Named-s.UploadNamed>v.Named-v.UploadNamed||
       outside-s.Upload-s.Named+s.UploadNamed>v.Bytes-v.Upload-v.Named+v.UploadNamed||
       s.TCP443Named+s.UDP443Named>v.Port443Named||
       s.TCP443-s.TCP443Named+s.UDP443-s.UDP443Named>v.Port443-v.Port443Named)return;
    for(const [n,named] of [[s.Upload,s.UploadNamed],[s.TCP443,s.TCP443Named],[s.UDP443,s.UDP443Named],
      [s.TCP443+s.UDP443,s.TCP443Named+s.UDP443Named]]){
      if(named>n||named>s.Named||n-named>outside-s.Named)return;
    }
    for(const k of fields)if(!count(total[k]+=s[k]))return;
  }
  if(total.Bytes)return total;
}

// A complete earlier day can answer this narrower question using its
// disjoint transport gaps. Never use a truncated port map as a denominator.
function oldPort443(list){
  let port=0,named=0;
  if(!nameBreakdown(list))return;
  for(const d of list){
    if(d.Limited||!d.Ports)return;
    const all=(d.Ports['TCP 443']??0)+(d.Ports['UDP 443']??0);
    const known=all-d.NameCoverage.TCP443-d.NameCoverage.UDP443;
    if(!count(all)||!count(known)||known>d.Resolved||all>size(d))return;
    port+=all;named+=known;
  }
  if(port)return {Port443:port,Port443Named:named};
}
function tunnelUse(list,sample){
  let bytes=0,largest=0,device,capped=false;
  for(const d of list){
    let n=0;
    if(sample&&d.Visibility?.Bytes===size(d)){
      n=d.Visibility.WireGuard;
    }else{
      const peers=Object.values(d.VPN||{});
      if(peers.length>=12)capped=true;
      for(const p of peers){
        if(!count(p?.Up)||!count(p.Down))return;
        n+=p.Up+p.Down;
      }
      // Even if peer detail was dropped, the sample is a lower bound.
      if(sample&&d.Visibility?.WireGuard>n){n=d.Visibility.WireGuard;capped=true;}
    }
    if(!count(n)||n>size(d))return;
    bytes+=n;
    if(n>largest){largest=n;device=d;}
  }
  if(bytes)return {bytes,capped,device,largest};
}
const vpnRole=window.whVPNRole;
function vpnGuidance(role){
  switch(role){
  case 'server':return 'The server’s own connections and traffic it forwards can appear together. Provider matches can’t identify a particular VPN client.';
  case 'client':return 'Sites inside the tunnel are hidden here. A monitor at the VPN server may see forwarded connections.';
  case 'mixed':return 'Handshakes started in both directions. This device’s role is uncertain.';
  default:return 'No clear handshake evidence for the local role. Forwarded connections can appear separately from the encrypted tunnel.';
  }
}
function visibility(list,sum,resolved){
  if(!count(sum)||!count(resolved)||resolved>sum||
     !list.every(d=>count(d.Up)&&count(d.Down)&&count(d.Resolved)&&d.Resolved<=size(d))){
    return {total:0,named:0,missing:0,invalid:true};
  }
  const sample=measured(list),vpn=tunnelUse(list,sample);
  const sites=sample&&siteSample(list);
  const outside=!!(vpn&&sample);
  const total=outside?sample.Bytes-sample.WireGuard:sum;
  const named=outside?sample.Named-sample.WireGuardNamed:resolved;
  const legacy=!!vpn&&(!sample||sample.Bytes<sum||sample.WireGuardNamed>0&&sites?.Bytes!==sum);
  return {sample,vpn,sites,total,named,missing:total-named,outside,legacy,partial:outside&&sample.Bytes<sum};
}
function hasSiteNames(d){
  const view=visibility([d],size(d),d.Resolved);
  return view.named>0&&!view.legacy;
}
function visibilityContext(list,sum,share,selectDevice,partial,view){
  const {sample,vpn,sites,total,named,outside}=view;
  const title=outside?'Outside WireGuard':vpn?'All traffic · includes WireGuard':'Site visibility';
  const detail=total?bytes(named)+' of '+bytes(total)+' with a hostname':view.invalid?'Name coverage unavailable.':
    outside?'Only tunnel traffic in this sample.':'No recorded traffic.';
  const visible=row(title,detail,share(named,total));
  visible.classList.add('privacy-coverage');
  if(view.partial)visible.firstChild.append(el('small','Partial sample · '+bytes(sample.Bytes)+' of '+bytes(sum)+' observed'));
  if(vpn&&!sample)visible.firstChild.append(el('small','Site coverage outside the tunnel is unavailable.'));
  body.append(visible);
  const data=sites||sample||(!partial&&oldPort443(list));
  if(!data&&!vpn)return;
  const wrap=box('visibility-context');
  if(vpn){
    const tunnel=box('tunnel-summary'),reason=box(),role=vpn.device.WireGuardRole;
    reason.append(el('b','WireGuard · '+(vpn.capped?'at least ':'')+share(vpn.bytes,sum)+' of traffic'));
    if(id)reason.append(el('span',vpnRole(role),'tunnel-role'));
    reason.append(el('small',list.length===1?vpnGuidance(role):
      'Tunnel contents are hidden. A VPN server can also make visible connections of its own or forward them for clients.'));
    tunnel.append(reason);
    if(!id){
      const link=button('',()=>selectDevice(vpn.device));
      link.append(el('span',label(vpn.device)),el('small',vpnRole(role)+' · '+bytes(vpn.largest)),el('b','›'));
      link.setAttribute('aria-label','View privacy for '+label(vpn.device)+' · '+vpn.device.Scope+' '+vpn.device.IP+' · '+vpnRole(role));
      tunnel.append(link);
    }
    wrap.append(tunnel);
    if(sites?.WireGuard){
      const split=box('traffic-split');
      if(sites.Bytes<sum)split.append(el('small','Partial sample · '+bytes(sites.Bytes)+' of '+bytes(sum)+' observed'));
      for(const [name,n,sent] of [['Tunnel',sites.WireGuard,sites.WireGuardUpload],
        ['Outside WireGuard',sites.Bytes-sites.WireGuard,sites.Upload]]){
        const cell=box();
        cell.append(el('span',name),el('b',bytes(n)),el('small',adDirection({total:n,sent})));
        split.append(cell);
      }
      wrap.append(split);
    }else reason.append(el('small',(vpn.capped?'At least ':'')+bytes(vpn.bytes)+' in the tunnel'));
  }
  if(data){
    const cards=box('visibility-bases');
    function card(title,n,all){
      if(!all)return;
      const cell=box();
      cell.append(el('span',title),el('strong',share(n,all)),el('small',bytes(n)+' of '+bytes(all)));
      cards.append(cell);
    }
    if(sites){
      card('TCP 443',sites.TCP443Named,sites.TCP443);
      card('UDP 443',sites.UDP443Named,sites.UDP443);
    }else card('Port 443',data.Port443Named,data.Port443);
    card('Uploads',data.UploadNamed,data.Upload);
    if(cards.childNodes.length){
      const title=box('visibility-caption');
      title.append(el('b','Bytes with a hostname'+(vpn?sites?' outside WireGuard':' · all traffic':'')));
      if(data.Bytes<sum&&!sites?.WireGuard)title.append(el('small','Partial sample · '+bytes(data.Bytes)+' of '+bytes(sum)));
      wrap.append(title,cards);
    }
  }
  if(wrap.childNodes.length)body.append(wrap);
}
function nameDetails(list,sum,resolved,share,{sample,vpn,sites}){
  const report=Number.isSafeInteger(sum)&&nameBreakdown(list);
  if(!report){
    body.append(note('Name sources and transport detail unavailable for this selection.'));
    return;
  }
  const detail=el('details',null,'privacy-names');
  detail.append(el('summary','Name sources & gaps'));
  if(vpn)detail.append(note('All traffic · '+share(resolved,sum)+' with a hostname. Includes tunnel endpoints. WireGuard handshakes suggest a local role. Either peer can renew a connection.'));
  const columns=box('name-columns');
  for(const [heading,rows,total] of [['With a hostname',report.names,resolved],['Without a hostname',report.gaps,sum-resolved]]){
    if(!rows.length)continue;
    const section=box();
    section.append(el('h3',heading+' · '+bytes(total)));
    for(const [label,n] of rows){
      const line=box('name-amount'),bar=el('progress');
      bar.max=total;bar.value=n;bar.setAttribute('aria-hidden','true');
      line.append(el('span',label),el('strong',bytes(n)+' · '+share(n,total)),bar);
      section.append(line);
    }
    columns.append(section);
  }
  detail.append(columns);
  if(sites&&sample){
    const parts=[];
    if(sample.Port443)parts.push('Port 443 · '+share(sample.Port443Named,sample.Port443));
    if(sample.Upload)parts.push('Uploads · '+share(sample.UploadNamed,sample.Upload));
    if(parts.length)detail.append(note('With a hostname in '+bytes(sample.Bytes)+' of recorded traffic · '+parts.join(' · ')));
  }
  if(sample?.ContinuedDNS)detail.append(note(bytes(sample.ContinuedDNS)+' of the DNS total kept a name from the same active connection.'));
  if(resolved)detail.append(note('Direct names come from a visible handshake or HTTP host. DNS can link several names to one address. Other names include imports without local confirmation.'));
  detail.append(note('These percentages measure bytes, including downloads and headers. A port alone cannot identify a site or prove tracking.'));
  if(sum>resolved)detail.append(callout('Check Monitor health for gaps. Encrypted DNS or a missed handshake can hide names.'));
  body.append(detail);
}
// Privacy incidents are an alternate view of retained site evidence.
// Group by address, never by a mutable device label or a guessed VPN client.
const incidentGuide={
  Identity:['Ad identity services','These services can link browser IDs across sites. An ID exchange is unconfirmed.','Block third-party cookies and enable strict tracking protection. Revisit the site and compare contacts.'],
  'Session replay':['Session replay services','These tools can record clicks, scrolling, and page content. Recording is unconfirmed.','Check the browser or in-app sites used at the time. On iPhone, look up the domain in App Privacy Report.'],
  Camera:['Camera cloud storage','Storage traffic may include event clips or diagnostics. Audio and video are unconfirmed.','Check cloud recording in Lollipop. Private Connection disables event videos and limits live viewing to your local network.'],
  Financial:['Finance app telemetry','These collection hosts may receive usage events. No account or trading data is visible here.','Review optional analytics in the finance app. Compare a day with the app closed.'],
  Diagnostics:['App diagnostics','Diagnostic services may receive errors, device details, or performance events.','Check which app ran at the listed times. Review optional diagnostics and log settings.'],
  Advertising:['Advertising services','Ad delivery or bidding infrastructure. A contact does not prove an ad, auction, or click.','Check site permissions and browser ad settings. Compare after enabling content blocking.'],
  Audience:['Audience measurement','These services may measure page views, visit duration, or audience segments.','Reject optional audience measurement on the site and check whether contacts recur.'],
  Verification:['Ad verification','These services check ad visibility or invalid traffic. An impression is unconfirmed.','Review ad preferences on the site or enable browser tracking protection.'],
  Analytics:['Usage analytics','These services may collect page views, clicks, or app events.','Disable optional usage analytics in the app or site and compare another day.'],
  Consent:['Consent management','A privacy prompt or preference check can cause this contact. It does not show your consent choice.','Review saved consent preferences. Blocking the service can prevent a choice from being saved.']
};
const incidentHints={
  'Datadog Logs':'Log intake may receive messages, error details, and app metadata.',
  'Datadog Browser':'Browser monitoring may receive performance and error events.',
  Sentry:'Error reports can include stack traces and context.',
  'Firebase Installations':'App registration can use an installation ID. This alone does not indicate ad tracking.',
  'Firebase Remote Config':'App settings can be fetched by installation. Blocking this may affect app behaviour.',
  Microsoft:'Microsoft event collection can include app and device diagnostics.',
  ID5:'ID5 supports cookie matching. Multiple hosts can belong to one provider.'
};
const incidentActions={
  'Datadog Logs':'Check log forwarding and redact secrets at the source.',
  'Datadog Browser':'Review the site’s analytics preferences.',
  Sentry:'Review crash reporting in the app.',
  Microsoft:'Review optional diagnostic data in Windows and Microsoft apps.',
  Mozilla:'Review sponsored shortcuts and stories in Firefox Home settings.',
  Brave:'Check sponsored images and Brave Rewards settings.'
};
function incidentGroups(report,list,all,week){
  const groups=new Map(),addresses=new Map(),history=new Map();
  const address=d=>JSON.stringify([d.Scope,d.IP]);
  const visible=new Set(list.map(address));
  for(const d of all){
    const key=address(d);
    addresses.set(key,addresses.has(key)?null:d);
  }
  for(const v of report.Services||[]){
    const addr=address(v),d=addresses.get(addr);
    if(list.length!==all.length&&!visible.has(addr))continue;
    if(!history.has(addr))history.set(addr,new Set());
    const prior=history.get(addr);
    if(v.Day<report.Through)prior.add(v.Provider);
    const key=JSON.stringify([addr,v.Category]);
    if(!groups.has(key))groups.set(key,{d,v,rows:[],prior,days:new Set(),sent:0});
    const group=groups.get(key);
    if(!week&&v.Day!==report.Through)continue;
    group.rows.push(v);
    group.days.add(v.Day);
    group.sent+=v.Sent;

  }
  const order=Object.keys(incidentGuide);
  return [...groups.values()].filter(g=>g.rows.length).sort((a,b)=>
    order.indexOf(a.v.Category)-order.indexOf(b.v.Category)||b.sent-a.sent);
}
let incidentJob;
function incidentPanel(data,list,selectDevice){
  const wrap=box('incident-panel'),results=box(),controls=box('switches'),selected=!!id;
  const job=incidentJob=new AbortController();
  let week=false,filter='',report;
  const dayName=t=>new Date(t*1000).toISOString().slice(0,10);
  const clock=t=>new Date(t*1000).toISOString().slice(11,16);
  const count=(n,word)=>n+' '+word+(n===1?'':'s');
  wrap.append(el('h3','Privacy incidents'),controls,results);
  body.append(wrap);
  results.append(note('Checking retained hostnames…'));
  function draw(){
    const groups=incidentGroups(report,list,Object.values(data.Devices),week);
    controls.replaceChildren(button('Selected day',()=>{week=false;draw();},!week),
      button('7 days',()=>{week=true;draw();},week),
      picker('Privacy category',[['','All categories'],...Object.entries(incidentGuide).map(([k,v])=>[k,v[0]])],filter,k=>{filter=k;draw();}));
    const visible=groups.filter(g=>!filter||filter===g.v.Category);
    results.replaceChildren(note((week?dayName(report.Through-6*86400)+' – ':'')+dayName(report.Through)+' UTC · Retained hostname matches, including DNS associations. Contents unknown. Totals overlap other reports.'));
    if(report.Limited)results.append(note('Incomplete sample. Some records could not be included.'));
    if(!report.Minutes){results.append(note('No retained detail for this period.'));return;}
    if(week)results.append(note('Grouped by network address. Labels can change, and VPN traffic may come from another device.'));
    if(!visible.length){results.append(note('No matches in this sample. Missing names or history can hide contacts.'));return;}
    let i=0;
    function more(){
      const end=Math.min(i+6,visible.length);
      for(;i<end;i++){
        const {v,d,rows,prior,days,sent}=visible[i];
        const [title,meaning,action]=incidentGuide[v.Category];
        const providers=[...new Set(rows.map(r=>r.Provider))];
        const card=el('details',null,'incident-card'),summary=el('summary'),text=box();
        const who=(d&&label(d)!==v.IP?(week?'Report label · ':'')+label(d)+' · ':'')+v.Scope+' '+v.IP;
        const names=providers.slice(0,3).join(' · ')+(providers.length>3?' +'+(providers.length-3):'');
        text.append(el('b',title),el('small',who),el('small',names));
        if(d===null)text.append(el('small','Shared address · device uncertain'));
        if(d?.WireGuardRole)text.append(el('small',vpnRole(d.WireGuardRole)+' · source app or client unknown'));
        const hosts=new Set(rows.flatMap(r=>r.Hosts));
        const activity=hosts.size+(rows.some(r=>r.Capped)?'+':'')+(hosts.size===1?' host':' hosts')+' · '+bytes(sent)+' sent';
        const first=clock(Math.min(...rows.map(r=>r.First))),last=clock(Math.max(...rows.map(r=>r.End))-1);
        const when=week?count(days.size,'day'):first+(first===last?'':'–'+last)+' UTC';
        text.append(el('strong',activity+' · '+when));
        const tips=[providers.length===1&&Object.hasOwn(incidentActions,providers[0])?incidentActions[providers[0]]:action];
        if(d?.WireGuardRole==='server')tips.unshift('Check the connected VPN devices before changing the gateway.');
        summary.append(text);card.append(summary,note(meaning),callout(tips.join(' ')));
        if(!week&&prior.size&&!report.Limited&&d){
          const added=providers.filter(p=>!prior.has(p));
          if(added.length)text.append(el('small','Unseen in prior 6-day sample · '+added.join(' · ')));
        }
        for(const p of providers){
          const records=rows.filter(r=>r.Provider===p);
          const detail=el('details',null,'incident-provider');
          detail.open=providers.length===1;
          detail.append(el('summary',p+' · '+bytes(records.reduce((s,r)=>s+r.Sent,0))+' sent'));
          if(Object.hasOwn(incidentHints,p))detail.append(note(incidentHints[p]));
          if(providers.length>1&&Object.hasOwn(incidentActions,p))detail.append(callout(incidentActions[p]));
          for(const r of records){
            const last=clock(r.End-1);
            detail.append(el('b',dayName(r.Day)+' · '+clock(r.First)+(last===clock(r.First)?'':'–'+last)+' UTC'),
              note(bytes(r.Sent)+' sent · '+bytes(r.Received)+' received'),
              el('small',r.Hosts.join(' · ')+(r.Capped?' · Additional hosts omitted':'')));
          }
          card.append(detail);
        }
        card.append(note('Times span the first and last matching intervals, rounded to retained detail. Traffic may be intermittent.'));
        if(d&&!selected)card.append(button('View device privacy',()=>selectDevice(d)));
        results.append(card);
      }
      if(i<visible.length){const next=button('More incidents · '+(visible.length-i),()=>{next.remove();more();});results.append(next);}
    }
    more();
  }
  get('privacy-incidents?day='+day.toLowerCase(),job.signal).then(([v])=>{
    if(job.signal.aborted)return;
    if(v.Through!==data.Day)throw Error();
    report=v;draw();
  }).catch(()=>{if(!job.signal.aborted)results.replaceChildren(note('Incident history unavailable. Refresh to retry.'));});
}

function privacyReport(data,list,sum,resolved){
  const keys=new Map(Object.entries(data.Devices).map(([k,d])=>[d,k]));
  const selectDevice=d=>openPrivacy(keys.get(d));
  function previousDevice(d){
    if(day!=='Today'||!d.Identity||snapshot.Yesterday?.Day!==data.Day-86400)return;
    const prev=snapshot.Yesterday.Devices?.[keys.get(d)];
    if(prev?.Identity===d.Identity&&prev.AddressKey===d.AddressKey)return prev;
  }
  incidentPanel(data,list,selectDevice);
  const providers=privacyProviders(list);
  function share(part,whole){
    if(!whole)return '—';
    if(part>0&&part<whole/1000)return '<0.1%';
    if(part<whole&&part>whole*.999)return '>99.9%';
    return (100*part/whole).toFixed(1)+'%';
  }
  const view=visibility(list,sum,resolved);
  let openProvider=()=>{};
  if(!view.invalid&&!view.legacy){
    insights.alerts(body,providers,data,p=>openProvider(p));
    serviceIntelligence(body,providers,selectDevice);
  }
  visibilityContext(list,sum,share,selectDevice,data.Partial,view);
  nameDetails(list,sum,resolved,share,view);
  if(!view.invalid&&list.some(d=>d.ProbableProviders)){
    const records=list.map(d=>{
      const s=d.Identity&&measured([d])&&siteSample([d]);
      if(!s)return {missing:size(d)-d.Resolved};
      const missing=s.Bytes-s.WireGuard-s.Named,up=s.Upload-s.UploadNamed;
      return {sample:d.ProbableProviders,missing,up,down:missing-up,named:s.Named,device:d};
    });
    const deviceButton=({device:d,sent,received})=>{
      const b=button('',()=>selectDevice(d));
      b.title='View daily privacy for '+label(d);
      b.append(el('b',label(d)),el('small',d.Scope+' · '+d.IP),
        el('small','↑ '+bytes(sent)+' sent · ↓ '+bytes(received)+' received'));
      return b;
    };
    window.whProbableProviders({parent:body,el,records,partial:data.Partial||list.some(d=>d.Limited),
      deviceButton:!id&&list.length>1&&deviceButton});
  }
  if(id)insights.timeline(body,id,list[0],data,providers,p=>openProvider(p),view);
  else insights.overview(body,list,providers,selectDevice);
  if(!id&&list.length){
    const devices=el('details',null,'privacy-devices');
    devices.append(el('summary','Visibility by device'),note('Largest amounts without a hostname first. Select a device for its privacy report.'));
    const records=list.map(d=>({d,...visibility([d],size(d),d.Resolved)}));
    for(const {d,total,named,missing,vpn,outside,sites,partial,invalid} of records.sort((a,b)=>b.missing-a.missing)){
      const gap=invalid?'Name coverage unavailable':total?bytes(missing)+' without a name':outside?'Tunnel only':'No readings';
      const entry=row(label(d),d.Scope+' · '+d.IP+' · '+gap,share(named,total)+' ›',()=>selectDevice(d));
      if(vpn){
        entry.firstChild.append(el('small',outside?'Outside WireGuard'+(partial?' · partial sample':''):'Including WireGuard'));
        entry.firstChild.append(el('small',vpnRole(d.WireGuardRole)+' · '+(vpn.capped?'at least ':'')+bytes(vpn.bytes)+' in tunnel'));
      }
      let largest;
      if(!vpn)largest=nameBreakdown([d])?.gaps[0];
      else if(missing&&outside&&sites&&sites.Bytes-sites.WireGuard===total){
        const tcp=sites.TCP443-sites.TCP443Named,udp=sites.UDP443-sites.UDP443Named;
        largest=[['TCP 443',tcp],['UDP 443',udp],['Other',missing-tcp-udp]].sort((a,b)=>b[1]-a[1])[0];
      }
      if(largest)entry.firstChild.append(el('small','Largest gap · '+largest[0]+' · '+bytes(largest[1])));
      devices.append(entry);
    }
    body.append(devices);
  }
  if(providers.length){
    const matched=providers.reduce((s,p)=>s+p.total,0);
    const count=list.filter(d=>Object.keys(d.Ads).length).length;
    const legacy=view.legacy;
    const detail=(id?'':count+' of '+list.length+' devices · ')+(legacy||!view.named||matched>view.named?'Saved matches':
      share(matched,view.named)+' of named traffic'+(view.vpn?' outside WireGuard':''));
    const sent=providers.every(p=>p.sent!=null)?providers.reduce((s,p)=>s+p.sent,0):null;
    const summary=row('Ads & analytics',detail,bytes(matched));
    summary.firstChild.append(el('small',adDirection({total:matched,sent})));
    if(legacy)summary.firstChild.append(el('small','Older matches may include VPN endpoints.'));
    body.append(summary);
    const prompt=el('p',snapshot.AdFieldCheck==null?'Select a provider to see the destinations and how they were identified.':'Select a provider to see the destinations and any visible field types.','ad-explainer');
    body.append(prompt);
    openProvider=providerRows(providers,selectDevice);
    if(providers.some(p=>p.fields.length))body.append(note('Field types are pattern matches. Values are discarded. A request cannot establish delivery or onward sharing.'));
  }else{
    body.append(note(!view.named?'No names were available to check. Tracking activity is unknown.':
      view.vpn&&!view.outside?'No saved provider matches. This report cannot distinguish VPN endpoints from other names.':
      'No listed names matched. Ads and tracking can still occur on unlisted sites or in traffic without a hostname.'));
  }
  if(snapshot.AdFieldCheck!=null){
    const status=snapshot.AdFieldCheck?'Readable field checks are on. Only complete, supported requests in a single captured HTTP packet qualify.':'Readable field checks are off. A signed-in administrator can enable them under Settings → Privacy rules.';
    body.append(note(status+' Encrypted content stays unknown.'));
  }
  if(id&&day==='Today'){
    const d=list[0],prev=previousDevice(d);
    if(prev){
      const amount=Object.values(prev.Ads).reduce((s,n)=>s+n,0);
      const previous=visibility([prev],size(prev),prev.Resolved);
      const known=hasSiteNames(prev);
      const detail=known?bytes(previous.named)+' with a hostname'+(previous.outside?' outside WireGuard':''):'Site coverage unavailable';
      const incomplete=prev.Limited||snapshot.Yesterday.Partial||previous.legacy;
      body.append(row('Yesterday · listed traffic',detail+(incomplete?' · partial report':''),amount||known&&!incomplete?bytes(amount):'—'));
    }
  }
  privacyBaseline(list,data.Partial,previousDevice);
}
function openPrivacy(key){
  id=key;tab='Privacy';render();
  body.querySelector('select[aria-label="Device"]').focus({preventScroll:true});
}
// The week is read on demand. Never infer missing hours or split legacy totals.
function chartSummary(report,key,anchor){
  const devices=report?.Devices;
  if(!devices)return;
  const own=devices[key];
  if(key&&(!own||!anchor||(!anchor.current&&(!anchor.Identity||own.Identity!==anchor.Identity||
      !anchor.AddressKey||own.AddressKey!==anchor.AddressKey||own.Limited||anchor.Limited))))return;
  const list=key?[own]:Object.values(devices);
  const sum=fn=>list.reduce((n,d)=>n+fn(d),0);
  const total=sum(size);
  if(!total)return;
  const split=list.every(d=>d.Breakdown);
  const parts=(v,s,n)=>[v,s,n-v-s];
  const hours=Array.from({length:24},(_,i)=>{
    const n=sum(d=>d.Hours[i]);
    const up=split?sum(d=>d.Breakdown.Up[i]):!key?report.HourUp?.[i]:undefined;
    const groups=split?parts(sum(d=>d.Breakdown.Video[i]),sum(d=>d.Breakdown.Social[i]),n):null;
    return {n,up,groups};
  });
  return {total,up:sum(d=>d.Up),down:sum(d=>d.Down),hours,split,
    groups:list.every(d=>d.Categories)?parts(sum(d=>d.Video),sum(d=>d.Social),total):null,
    partial:report.Partial||list.some(d=>d.Limited)};
}
function chartStack(value,max,groups){
  const stack=box('lagoon-stack');
  stack.style.height=100*value/max+'%';
  if(groups&&value)for(const n of groups){
    const part=el('i');part.style.height=100*n/value+'%';stack.append(part);
  }
  return stack;
}
function chartTotals(day,end){
  if(!day||!end)return;
  if(end===24)return [day.down,day.up];
  const rows=day.hours.slice(0,end);
  if(!rows.some(h=>h.n)||rows.some(h=>h.n&&h.up==null))return;
  return rows.reduce(([down,up],h)=>[down+h.n-(h.up||0),up+(h.up||0)],[0,0]);
}
function directions(current,prior,end,labels){
  const table=el('table',null,'lagoon-directions');
  const pairs=[current,prior].map(d=>chartTotals(d,end));
  const caption=end?'00:00–'+String(end).padStart(2,'0')+':00 UTC · Recorded traffic':'Waiting for the first full hour';
  table.append(el('caption',caption));
  const head=table.createTHead().insertRow();
  for(const name of ['Traffic',...labels]){const th=el('th',name);th.scope='col';head.append(th);}
  const rows=table.createTBody();
  for(const [i,name] of ['↓ Download','↑ Upload'].entries()){
    const tr=rows.insertRow(),th=el('th',name);th.scope='row';tr.append(th);
    for(const pair of pairs)tr.insertCell().textContent=pair?bytes(pair[i]):'—';
  }
  return table;
}
function weeklyChart(root,response,base,origin,key){
  const utc=86400,dates=new Map((response.Days||[]).map(d=>[d.Day,d]));
  const device=origin.Devices[key];
  const today=Math.floor(response.Now/utc)*utc;
  const date=i=>today-(7-i)*utc;
  const format=(stamp,opts)=>new Date(stamp*1000).toLocaleDateString(undefined,{...opts,timeZone:'UTC'});
  const name=i=>i===7?'Today':i===6?'Yesterday':format(date(i),{weekday:'short'});
  const data=Array.from({length:8},(_,i)=>chartSummary(dates.get(date(i)),key,
    device&&{...device,current:date(i)===origin.Day}));
  const peak=Math.max(1,...data.slice(1).map(d=>d?.total||0));
  const week=box('lagoon-week'),detail=box(),headline=box(),panel=box('lagoon');
  const chosen=day==='Today'?7:6;
  if(Number.isFinite(origin.Day)&&origin.Day!==date(chosen)){
    root.replaceChildren(note('The UTC day changed. Refresh the report.'),button('Refresh',refresh));return;
  }
  const controls=[];
  const select=i=>{
    const d=data[i];
    for(const [j,b] of controls.entries())b.setAttribute('aria-pressed',String(j+1===i));
    base.hidden=i!==chosen;
    for(const b of body.querySelectorAll('.pulse-tools button[aria-pressed]')){
      b.setAttribute('aria-pressed',String(name(i)===b.textContent));
    }
    headline.replaceChildren(el('small',name(i)+' · '+format(date(i),{day:'numeric',month:'short',year:'numeric'})+' UTC'));
    detail.replaceChildren();
    if(!d){detail.append(note('No retained readings for this selection.'));return;}
    headline.append(el('strong',bytes(d.total)+(i===7?' so far':'')));
    headline.append(el('small','↓ '+bytes(d.down)+'   ↑ '+bytes(d.up)));
    const plot=box('lagoon-hours'),axis=box('pulse-axis'),readout=el('output');
    const max=Math.max(1,...d.hours.map(h=>h.n));
    const label=h=>String(h).padStart(2,'0')+':00 UTC · '+(d.hours[h].n?bytes(d.hours[h].n):'No readings');
    let active;
    function inspect(h){
      active=(h+24)%24;
      [...plot.children].forEach((b,j)=>{b.tabIndex=j===active?0:-1;b.setAttribute('aria-pressed',String(j===active));});
      readout.textContent=(d.hours[active].n===max?'Peak · ':'')+label(active);
    }
    d.hours.forEach((h,j)=>{
      const b=button('',()=>inspect(j));
      b.title=label(j);b.setAttribute('aria-label',b.title);
      b.append(chartStack(h.n,max,h.groups));
      b.onkeydown=e=>{
        if(!['ArrowLeft','ArrowRight'].includes(e.key))return;
        e.preventDefault();inspect(j+(e.key==='ArrowRight'?1:-1));plot.children[active].focus();
      };
      plot.append(b);
    });
    inspect(Math.max(0,d.hours.findIndex(h=>h.n===max)));
    for(const t of ['00','06','12','18','24'])axis.append(el('span',t));
    const nav=box('hour-readout');
    const step=delta=>{
      const b=button(delta<0?'‹':'›',()=>inspect(active+delta));
      b.setAttribute('aria-label',delta<0?'Previous hour':'Next hour');return b;
    };
    nav.append(step(-1),readout,step(1));
    detail.append(plot,axis,nav);
    if(d.groups){
      const legend=box('lagoon-key');
      for(const [j,category] of ['Video','Social','Other'].entries()){
        const item=el('span',category);item.append(el('b',bytes(d.groups[j])));legend.append(item);
      }
      detail.append(legend);
      legend.title='Other includes traffic without an identified app.';

    }
    const end=i===7?Math.floor((response.Now-today)/3600):24;
    const prev=data[i-1];
    detail.append(directions(d,prev,end,[name(i),name(i-1)]));
    if(!d.split||!chartTotals(d,end)||!chartTotals(prev,end)||d.partial||prev?.partial){
      const message=[];
      if(!d.split)message.push('Grey bars show totals without category detail.');
      if(end&&(!chartTotals(d,end)||!chartTotals(prev,end)))message.push('— No matching direction data.');
      if(d.partial||prev?.partial)message.push('Some records are incomplete.');
      if(message.length)detail.append(note(message.join(' ')));
    }
  };
  for(let i=1;i<=7;i++){
    const d=data[i],b=button('',()=>select(i)),slot=box('lagoon-slot');
    b.disabled=!d;
    b.title=format(date(i),{dateStyle:'medium'})+' · '+(d?bytes(d.total):'No matching readings');
    b.setAttribute('aria-label',b.title);
    slot.append(d?chartStack(d.total,peak,d.groups):el('span','—'));
    b.append(slot,el('span',format(date(i),{weekday:'short'})));
    week.append(b);controls.push(b);
  }
  const prior=data.slice(1,7);
  if(prior.every(d=>d&&!d.partial)){
    const mean=prior.reduce((s,d)=>s+d.total,0)/6;
    const avg=el('span','avg','lagoon-average');
    avg.style.bottom='calc(1.65rem + '+100*mean/peak+'% - '+1.65*mean/peak+'rem)';
    avg.title='Previous six days · '+bytes(Math.round(mean));week.append(avg);
  }
  panel.append(headline,week,detail);
  select(chosen);root.replaceChildren(panel);
}
async function loadWeek(root,base,origin,key){
  const current=snapshot;
  try{
    const [response]=await (current.week??=get('pulse?week=1',request.signal));
    if(root.isConnected&&current===snapshot)weeklyChart(root,response,base,origin,key);
  }catch{
    delete current.week;
    if(root.isConnected)root.replaceChildren(note('Weekly comparison unavailable.'),button('Retry',()=>loadWeek(root,base,origin,key)));
  }
}

function render(){
  insights.stop();incidentJob?.abort();
  body.replaceChildren();body.scrollTop=0;
  title.textContent=({Health:'Monitor health',Budgets:'Traffic budgets',Privacy:'Daily privacy'})[tab]||'Daily report';
  if(tab==='Health'){health();return;}
  if(tab==='Budgets'){budgets();return;}
  const data=snapshot[day]||{Devices:{},Day:day==='Today'?snapshot.Yesterday?.Day+86400:snapshot.Today?.Day-86400};
  const all=ranked(data.Devices);
  if(!data?.Devices[id])id='';
  const list=all.filter(([k])=>!id||k===id).map(([,d])=>d);
  const controls=box('pulse-tools');
  for(const name of ['Today','Yesterday'])controls.append(button(name,()=>{day=name;render();},name===day));
  controls.append(picker('Device',[['','All devices'],...all.map(([k,d])=>[k,label(d)+' · '+d.Scope+(label(d)!==d.IP?' · '+d.IP:'')])],id,k=>{
    if(tab==='Privacy')openPrivacy(k);
    else{id=k;render();}
  }),button('↻',refresh));
  controls.lastChild.setAttribute('aria-label','Refresh report');body.append(controls);
  if(!list.length&&tab!=='Changes'){body.append(note('No device report for this UTC day. Reports start with the first monitored Internet transfer.'));return;}
  const total=key=>list.reduce((sum,d)=>sum+d[key],0);
  const sum=total('Up')+total('Down');
  const hours=Array.from({length:24},(_,i)=>list.reduce((s,d)=>s+d.Hours[i],0));
  const yesterday=snapshot.Yesterday;
  const baseline=day==='Today'&&yesterday?.Day===data.Day-86400&&yesterday.Last-yesterday.First>=72000&&!yesterday.Partial&&!data.Partial;
  const matched=(d,prev)=>d.Identity&&prev?.Identity===d.Identity&&prev.AddressKey===d.AddressKey&&!prev.Limited&&!d.Limited&&prev.Hours.filter(Boolean).length>=12;
  const maximum=Math.max(1,...hours);
  const chart=box('pulse-chart pulse-hours'),peak=hours.indexOf(Math.max(...hours));
  const readout=el('output'),axis=box('pulse-axis');
  const hour=i=>String(i).padStart(2,'0')+':00';
  const describe=i=>(i===peak?'Peak · ':'')+hour(i)+' UTC · '+(hours[i]?bytes(hours[i]):'No readings');
  let selected=peak;
  function inspect(i){
    selected=i;
    for(const [j,b] of [...chart.children].entries()){
      b.setAttribute('aria-pressed',i===j);b.tabIndex=i===j?0:-1;
    }
    readout.textContent=describe(i);
  }
  for(const [i,n] of hours.entries()){
    const bar=el('progress');bar.max=maximum;bar.value=n;
    const cell=button('',()=>inspect(i));cell.title=describe(i);cell.setAttribute('aria-label',cell.title);
    cell.onkeydown=e=>{
      if(!['ArrowLeft','ArrowRight'].includes(e.key))return;
      e.preventDefault();
      const next=(i+(e.key==='ArrowRight'?1:23))%24;
      inspect(next);chart.children[next].focus();
    };
    cell.append(bar);
    chart.append(cell);
  }
  inspect(peak);
  const hourControls=box('hour-readout');
  const step=delta=>{
    const control=button(delta<0?'‹':'›',()=>inspect((selected+delta+24)%24));
    control.title=delta<0?'Previous hour':'Next hour';
    control.setAttribute('aria-label',control.title);
    return control;
  };
  hourControls.append(step(-1),readout,step(1));
  for(const caption of ['00','06','12','18','24'])axis.append(el('span',caption));
  const hero=box('pulse-hero');
  hero.append(row(bytes(sum),'↓ '+bytes(total('Down'))+'   ↑ '+bytes(total('Up')),sum?Math.round(100*total('Named')/sum)+'% linked to apps':'—'),
    note(new Date(data.Day*1000).toISOString().slice(0,10)+' UTC · '+hours.filter(Boolean).length+' active '+(hours.filter(Boolean).length===1?'hour':'hours')),chart,axis,hourControls);
  if(tab==='Privacy')body.append(note(new Date(data.Day*1000).toISOString().slice(0,10)+' UTC · '+bytes(sum)+' observed'));
  else if(tab!=='Changes')body.append(hero);
  if(data.Partial||list.some(d=>d.Limited))body.append(note('Partial report · Some details exceeded the local summary limit.'));
  const tabs=box('switches pulse-tabs');
  for(const name of ['Devices','Apps','Privacy','Changes','VPN'])tabs.append(button(name,()=>{tab=name;render();},tab===name));
  body.append(tabs);
  if(tab==='Devices'&&list.length){
    const [top]=metric(list,'Apps');
    if(top)body.append(note('Top app · '+top[0]+' · '+bytes(top[1])));
  }
  if(tab==='Devices'){
    for(const [k,d] of all)if(!id||k===id){
      const r=row(label(d),d.Scope+' · '+d.IP,bytes(size(d))+' ›',()=>{id=k;tab='Apps';render();});
      r.firstChild.append(el('small','↓ '+bytes(d.Down)+'   ↑ '+bytes(d.Up)));
      body.append(r);
    }
  }else if(tab==='Changes'){
    const weekly=box(),changes=box();
    weekly.append(note('Reading daily summaries…'));
    body.append(weekly,changes);
    loadWeek(weekly,changes,data,id);
    if(day!=='Today'||!list.length){return;}
    if(!baseline){
      changes.append(note('Building a baseline. A comparison needs at least 20 hours of coverage yesterday and the same device active in 12 of those hours.'));return;
    }
    if(!id)changes.append(note('Hourly totals include all devices. Individual comparisons require a reliable match.'));
    const learning=[];
    for(const [k,d] of all)if(!id||k===id){
      const prev=snapshot.Yesterday?.Devices[k];
      if(!matched(d,prev)){
        learning.push(label(d));continue;
      }
      const fresh=key=>Object.keys(d[key]).filter(v=>!prev[key][v]).slice(0,4);
      const card=box('device-change');
      card.append(el('b',label(d)));
      const max=Math.max(size(d),size(prev),1);
      for(const [name,value] of [['Today so far',size(d)],['Yesterday',size(prev)]]){
        const line=box('change-meter'),meter=el('meter');
        meter.min=0;meter.max=max;meter.value=value;
        meter.setAttribute('aria-label',name+' · '+bytes(value));
        line.append(el('span',name),meter,el('strong',bytes(value)));card.append(line);
      }
      changes.append(card);
      for(const key of ['Apps','Countries','Ports'])if(fresh(key).length)card.append(row('New since yesterday',fresh(key).join(', '),key));
      if(d.Up>prev.Up&&prev.Up>0)card.append(note('Uploads are '+bytes(d.Up-prev.Up)+' above yesterday’s total.'));
      const known=new Set(Object.keys(prev.Associations||{}));
      const peers=Object.entries(d.Associations||{}).filter(([ip])=>!known.has(ip)).map(([ip,a])=>a.Shared?ip:a.Domain);
      if(peers.length)card.append(row('Absent from yesterday’s address sample',peers.slice(0,3).join(' · '),String(peers.length)));
      if(d.Name&&prev.Name&&d.Name!==prev.Name)card.append(note('Observed name changed from '+prev.Name+' to '+d.Name));
    }
    if(learning.length)changes.append(row('Waiting for a reliable match',learning.slice(0,4).join(' · ')+(learning.length>4?' …':''),String(learning.length)));
  }else if(tab==='VPN'){
    body.append(note('WireGuard · Two-way traffic. Local roles come from matched handshakes. Either peer can renew a connection.'));
    let count=0;
    for(const [key,d] of all)if(!id||key===id)for(const [k,v] of Object.entries(d.VPN||{}))if(v?.Up&&v.Down){
      const item=row(label(d)+' · '+vpnRole(v.Role),'Peer · '+k,bytes(size(v))+' ›',()=>openPrivacy(key));
      item.firstChild.append(el('small',adDirection({total:size(v),sent:v.Up})),
        el('small',when(new Date(v.First*1000).toISOString())+' – '+when(new Date(v.Last*1000).toISOString())+' · '+v.Windows+(v.Windows===1?' period':' periods')));
      count++;body.append(item);
    }
    body.append(note(count?'Select a row for local device privacy. A pause over two minutes starts a new period. One device can use several peer addresses.':'No two-way WireGuard activity recorded.'));
  }else if(tab==='Privacy'){
    privacyReport(data,list,sum,total('Resolved'));
    if(!id&&day==='Today'){
      const days=Object.entries(snapshot.TrackerDays||{});
      const chart=box('pulse-chart'),max=Math.max(1,...days.map(([,n])=>n));
      const reading=note('Select a day for details. A dash means no report or no confirmed name coverage.');
      for(let i=6;i>=0;i--){
        const stamp=data.Day-86400*i,value=snapshot.TrackerDays?.[stamp],named=snapshot.TrackerNamed?.[stamp];
        const label=new Date(stamp*1000).toISOString().slice(5,10)+' · '+(value==null?'No report or coverage unknown':bytes(value)+' listed'+(named?' · '+bytes(named)+' with a hostname':' · name coverage unknown'));
        const bar=el('progress');bar.max=max;bar.value=value||0;
        const cell=button('',()=>{reading.textContent=label;});cell.setAttribute('aria-label',label);cell.title=label;
        cell.append(value==null?el('span','—','pulse-gap'):bar,el('small',new Date(stamp*1000).toLocaleDateString('en',{weekday:'short',timeZone:'UTC'})));chart.append(cell);
      }
      const heading=el('h3','Listed traffic · 7 days');
      body.append(heading,chart,reading);
    }
  }else{
    const values=metric(list,'Apps');
    body.append(note('Locally identified families. Several sites can provide the same service.'));
    if(!values.length)body.append(note('No recognised apps in this sample.'));
    for(const [name,n] of values){
      const contributors=list.filter(d=>d.Apps[name]);
      const evidence=[...new Set(contributors.flatMap(d=>Object.keys(d.Domains).filter(h=>d.Domains[h]===name)))];
      const line=row(name,evidence.slice(0,3).join(' · ')||'Service label only',bytes(n));
      const recipients=[...new Set(contributors.flatMap(d=>(d.AdDestinations||[]).filter(v=>v.Service===name).map(v=>v.Provider)))];
      if(recipients.length)line.firstChild.append(el('small','Listed providers · '+recipients.slice(0,4).join(' · ')+(recipients.length>4?' …':'')));
      body.append(line);
    }
    if(list.some(d=>Object.keys(d.Ads||{}).length))body.append(button('View ad and analytics providers',()=>{tab='Privacy';render();}));
    const sources=metric(list,'Evidence');
    if(sources.length){
      body.append(el('h3','How we know'));
      const proof={'TLS SNI':'Site named at connection time','QUIC SNI':'Site named at connection time','HTTP Host':'Website requested directly',Probable:'A recent DNS answer on this device',Classified:'Protocol inspection',Assigned:'Your saved label',Reported:'From the local IDS','Transport only':'No app or site identified',Unverified:'Recorded without direct proof',Unknown:'No supporting evidence saved'};
      for(const [key,n] of sources){
        const item=row(key,proof[key]||'Recorded locally',bytes(n));
        const bar=el('progress');bar.max=sum||1;bar.value=n;bar.setAttribute('aria-label',key+' share');item.firstChild.append(bar);body.append(item);
      }
      const covered=sources.reduce((s,[,v])=>s+v,0);
      if(sum>covered)body.append(note(bytes(sum-covered)+' recorded before evidence was available or beyond the report limit.'));
    }
    const hints=metric(list,'Hints');
    if(hints.length){
      body.append(el('h3','Possible matches'),note('Low confidence · This device saw the same address yesterday. Shared hosting can mislead. These bytes stay unidentified.'));
      for(const [key,n] of hints)body.append(row(key,'Previously seen by this device',bytes(n)));
    }
    if(id){
      const associations=Object.entries(list[0].Associations||{}).sort((a,b)=>b[1].Last-a[1].Last);
      if(associations.length)body.append(el('h3','Names seen at each address'),note('Based on this device’s traffic. An address may serve several sites.'));
      for(const [ip,a] of associations)body.append(row(a.Shared?'Several names':a.Domain,ip+' · '+a.Method+' · '+when(new Date(a.Last*1000).toISOString()),a.Shared?'Shared':a.Confidence));
    }
  }
}
function diagnostic(){
  const panel=box('probe-panel'),out=box(),chart=box('probe-chart'),run=button('Run 8 s check',start);
  out.setAttribute('role','status');
  const title=box('section-title');
  title.append(el('h3','Connection check'),run);
  panel.append(title,note('Measures this browser’s path to Wirehound. No speed test or internet request.'),out);
  async function start(){
    const signal=request.signal;
    run.disabled=true;
    chart.replaceChildren();out.replaceChildren(chart);
    const samples=[];
    try{
      for(let i=0;i<9;i++){
        if(signal.aborted||!panel.isConnected||document.hidden)return;
        const t=performance.now(),[r]=await get('pulse?probe=1',signal);
        const ms=performance.now()-t;
        samples.push({...r,t,ms});
        const bar=el('i');bar.className=ms>150?'slow':'';
        bar.title=Math.round(ms)+' ms';chart.append(bar);
        const max=Math.max(20,...samples.map(x=>x.ms));
        Array.from(chart.children).forEach((b,j)=>b.style.height=Math.max(5,samples[j].ms/max*100)+'%');
        run.textContent=(i+1)+' / 9';
        if(i<8)await new Promise(resolve=>setTimeout(resolve,1000));
      }
      const a=samples[0],b=samples.at(-1),elapsed=(b.t-a.t)/1000;
      const peak=Math.max(...samples.map(v=>v.ms)),median=samples.map(v=>v.ms).sort((a,b)=>a-b)[4];
      const db=Math.max(...samples.map(v=>v.ReadMS));
      out.append(row('Dashboard response','Typical '+Math.round(median)+' ms · local read peaked at '+db.toFixed(1)+' ms',Math.round(peak)+' ms peak'));
      if(a.Process&&a.Process===b.Process&&b.CPUSeconds>=a.CPUSeconds){
        out.append(row('Wirehound CPU','Share of one core during this check',((b.CPUSeconds-a.CPUSeconds)*100/elapsed).toFixed(1)+'%'));
        const missed=b.CaptureMissed+b.QueueMissed-a.CaptureMissed-a.QueueMissed;
        if(samples.every(x=>x.Available)&&b.Frames>a.Frames&&missed>=0){
          const rate=Math.max(...samples.slice(1).map((x,i)=>1000*(x.Frames-samples[i].Frames)/(x.t-samples[i].t)));
          out.append(row('Traffic observed',(b.Frames-a.Frames).toLocaleString()+' frames · '+missed.toLocaleString()+' missed',Math.round(rate).toLocaleString()+' frames/s peak'));
        }else out.append(note('No new capture counters available during this check.'));
      }else out.append(note('Process changed or counters unavailable. Run again.'));
      if(peak>150)out.append(callout(db>100?'Local reads were slow. Review storage and CPU.':'Local reads were quick. Compare over Ethernet to check Wi-Fi or upload congestion.'));
    }catch(e){if(!signal.aborted)out.append(note('Check interrupted. Try again when connected.'));}
    finally{run.disabled=false;run.textContent='Run again';if(samples.length<9&&panel.isConnected)out.replaceChildren(note('Check interrupted. Keep this tab open and try again.'));}
  }
  return panel;
}
function health(){
  const s=snapshot;
  const status={testing:'Checking traffic · rollback armed',confirmed:'Checks passed',restored:'Previous version restored',inspect:'Check recovery on the router'};
  if(status[s.Upgrade])body.append(row('Last guarded upgrade','Since this router started',status[s.Upgrade]));
  body.append(diagnostic());
  const visibility=document.querySelector('#capture-detail p');
  if(visibility)body.append(row('Capture',visibility.textContent,''));
  body.append(row('Processor','Average since the last report',cpu),row('Memory','Active app data · excludes plugins and system buffers',bytes(s.Memory)),
    row('Database','Used pages · excludes temporary files',bytes(s.Used)+(s.Budget?' / '+bytes(s.Budget):'')),
    row('Protocol summaries',s.Buckets+' saved intervals',bytes(s.Cache)),
    row('Coverage','Minutes with summaries today · UTC',String(s.Minutes)),button('Refresh',refresh));
  let forecast='Check again after an hour to estimate growth.';
  try{
    const now=Date.now(),key='wh.storage.sample',old=JSON.parse(localStorage.getItem(key));
    if(old&&now-old.at>=3600000&&s.Budget>0){
      const growth=(s.Used-old.used)*86400000/(now-old.at);
      forecast=growth>0?'At recent growth, about '+Math.max(0,Math.floor((s.Budget-s.Used)/growth))+' days to the storage budget. Cleanup can extend this.':'No net database growth since the previous sample.';
    }
    if(!old||now-old.at>=86400000)localStorage.setItem(key,JSON.stringify({at:now,used:s.Used}));
  }catch{}
  body.append(note(forecast),el('h3','Internet history · UTC'));
  for(const d of s.History.slice().reverse())body.append(row(new Date(d.Day*1000).toISOString().slice(0,10),d.Minutes+' minutes recorded','↓ '+bytes(d.Down)+'  ↑ '+bytes(d.Up)));
}
function budgets(){
  if(!window.whSaveBudget||!window.whBudgetRules){body.append(note('Waiting for local rules.'),button('Retry',refresh));return;}
  const members=new Map(),totals=new Map(),out=el('output');
  for(const [,d] of ranked(snapshot.Today?.Devices)){
    members.set(d.AddressKey,{name:label(d),keys:[d.AddressKey],text:label(d)+' · '+d.IP});
    totals.set(d.AddressKey,(totals.get(d.AddressKey)||0)+size(d));
  }
  for(const g of layout.groups||[])if(g.members?.length)members.set('group/'+g.name,{name:g.name,keys:g.members,text:'Group · '+g.name});
  body.append(note('Get one alert when Internet downloads and uploads reach the limit. Traffic keeps flowing. Groups use the addresses selected now, even if membership changes.'));
  async function update(change){
    if(await window.whSaveBudget(change,out))render();
  }
  for(const [i,b] of window.whBudgetRules.entries()){
    const source=b.Monthly?new Map(Object.entries(snapshot.Month||{})):totals;
    const used=b.Members.reduce((n,k)=>n+(source.get(k)||0),0);
    const r=row(b.Name,(b.Monthly?'Month':'Day')+' · '+(used?bytes(used):'No readings')+' of '+bytes(b.MB*1000000),'');
    r.lastChild.replaceWith(button('Remove',()=>update(p=>p.Budgets.splice(i,1))));
    body.append(r);
  }
  if(members.size){
    const form=el('form',null,'pulse-form'),who=picker('Device or group',[...members].map(([k,v])=>[k,v.text]),members.keys().next().value,()=>{});
    const period=picker('Budget period',[['day','Daily'],['month','Monthly']],'day',()=>{});
    const limit=el('input');Object.assign(limit,{type:'number',value:'1000',min:'1',max:'100000000',required:true});
    for(const [text,node] of [['Device or group',who],['Period',period],['Limit in MB',limit]]){
      const field=el('label',text);field.append(node);form.append(field);
    }
    form.append(el('button','Add budget'));
    form.onsubmit=e=>{
      e.preventDefault();const m=members.get(who.value);
      update(p=>{p.Budgets??=[];p.Budgets.push({Name:m.name,Members:m.keys,Monthly:period.value==='month',MB:Number(limit.value)});});
    };
    body.append(form);
  }else body.append(note('Choose a device once it has sent traffic today.'));
  body.append(out,note('UTC calendar periods. Only saved observations count. Short retention or gaps can make monthly totals incomplete.'));
}
function transfer(){
  title.textContent='Transfer settings';
  const out=el('output'),file=el('input'),preview=box();
  file.type='file';file.accept='.json';file.setAttribute('aria-label','Choose Wirehound settings');
  const sections=[['workspace','Names, groups, and layout'],['endpoint-rules','Endpoint labels, watches, and budgets']];
  const section=picker('Section',sections,'workspace',()=>{file.value='';preview.replaceChildren();out.textContent='';});
  body.append(note('Save one section at a time. Files can contain private device and website names. Passwords, alert destinations, and traffic history stay here.'),section,
    button('↓ Save a copy',async()=>{
      const part=section.value;
      try{
        const [data]=await get(part);
        if(part==='endpoint-rules')delete data.AdFields;
        save(part,{format:1,part,data});
      }catch{out.textContent='Could not read these settings.';}
    }),el('h3','Restore a saved copy'),file,preview,out);
  file.onchange=async()=>{
    const f=file.files[0],part=section.value;preview.replaceChildren();out.textContent='';
    if(!f)return;
    try{
      if(f.size>262144)throw Error();
      const obj=JSON.parse(await f.text());
      if(obj.format!==1||obj.part!==part||!obj.data||typeof obj.data!=='object')throw Error();
      const describe=d=>part==='workspace'?Object.keys(d.devices).length+' devices · '+d.groups.length+' groups':
        Object.keys(d.Labels||{}).length+' labels · '+Object.keys(d.Watch||{}).length+' watches · '+(d.Budgets||[]).length+' budgets';
      const [before,version]=await get(part);
      if(file.files[0]!==f||part!==section.value)return;
      // This device's inspection preference requires its own explicit choice.
      if(part==='endpoint-rules')obj.data.AdFields=!!before.AdFields;
      const confirm=button('Replace this section',async()=>{
        confirm.disabled=true;
        try{
          const res=await fetch('/api/v1/'+part,{method:'PUT',headers:{'Content-Type':'application/json','If-Match':version,'X-Wirehound-CSRF':document.getElementById('local').dataset.token},body:JSON.stringify(obj.data)});
          if(!res.ok)throw Error();
          preview.replaceChildren(note('Saved. Reload to see the changes.'),button('Reload',()=>location.reload()));
        }catch{out.textContent='Restore failed. Check the file and reload the latest settings.';}
      });
      preview.replaceChildren(note('Here · '+describe(before)),note('From file · '+describe(obj.data)),confirm);
    }catch{out.textContent='Choose a matching Wirehound settings file up to 256 KB.';}
  };
}
let investigation;
const caseKey='wirehound.case.'+document.getElementById('local')?.dataset.dataset;
function forget(){try{sessionStorage.removeItem(caseKey);}catch{}}
async function reopen(dataset,id,at){
  const host=document.getElementById('pinned-case');
  if(!host||!id||!at||dataset!==document.getElementById('local')?.dataset.dataset)return;
  investigation?.abort();const job=investigation=new AbortController();
  try{
    const [v]=await get('alert-flows?'+new URLSearchParams({dataset,id}),job.signal);
    if(job.signal.aborted||(window.whSettings?.backgroundHash()??location.hash)!=='#investigate')return;
    if(v.Event?.At!==at)throw Error();
    pinCase(v,dataset,id);
  }catch{
    if(job.signal.aborted)return;
    host.hidden=false;
    const msg=note('The original alert changed or is unavailable. Reopen it from Alerts.');
    if(host.childElementCount)host.prepend(msg);
    else host.append(msg,button('Dismiss',()=>{host.hidden=true;host.replaceChildren();forget();}));
  }
}
if(location.hash==='#investigate'){
  try{const pinned=JSON.parse(sessionStorage.getItem(caseKey));if(pinned)reopen(pinned.dataset,pinned.id,pinned.at);}catch{}
}
window.whPin=(body,result,dataset,id)=>{
  if(!result.Event||!document.getElementById('pinned-case'))return;
  body.append(button('Pin to Investigate',()=>{
    document.getElementById('alert-case').close();location.hash='investigate';
    pinCase(result,dataset,id);
  }));
};
function pinCase(result,dataset,id){
  const event=result.Event,host=document.getElementById('pinned-case');
    try{sessionStorage.setItem(caseKey,JSON.stringify({dataset,id,at:event.At}));}catch{}
    host.hidden=false;
    investigation?.abort();
    let radius=30;
    const anchor=Date.parse(event.At),first=result.Flows.find(f=>['upload','download'].includes(f.Direction));
    const client=first&&(first.Direction==='upload'?first.From:first.To),scope=first?.Scope;
    const tools=box('switches'),lines=box('pulse-lines');
    host.replaceChildren(row('◆ '+when(event.At),[event.Source,event.Destination].filter(Boolean).join(' → '),event.Rule?'Rule '+event.Rule+(event.Revision?' · rev '+event.Revision:''):'Event'),
      note([event.RecordedName&&'Recorded as '+event.RecordedName,event.Kind,result.Match].filter(Boolean).join(' · ')),tools,lines);
    if(client){
      const old=result.Baseline;
      if(old){
        const compare=el('details'),summary=el('summary','Previous UTC day · '+bytes(size(old)));
        compare.append(summary,note('Same address and hardware · '+old.Hours.filter(Boolean).length+' active hours. Only retained observations are compared.'));
        const port=first.Port&&first.Protocol+' '+first.Port;
        const peer=first.Direction==='download'?first.From:first.To;
        for(const [what,key,prior] of [['Service',first.Service,old.Apps],['Port',port,old.Ports],['Country',first.Country,old.Countries]]){
          if(key&&key!=='Unknown'&&key!=='Unlocated')compare.append(row(what,key,prior[key]?bytes(prior[key]):'Absent from sample'));
        }
        compare.append(row('Peer',peer,old.Associations?.[peer]?'Seen in sample':'No prior name'));
        host.insertBefore(compare,tools);
      }else host.insertBefore(note('No reliable previous-day comparison for this event.'),tools);
    }
    function show(items,nearby){
      lines.replaceChildren();
      const evidence=picker('Evidence',[['','All sources'],...Array.from(new Set(items.map(f=>f.Method).filter(Boolean)),k=>[k,k])],'',draw);
      const quality=picker('Confidence',[['','All confidence levels'],...Array.from(new Set(items.map(f=>f.Confidence).filter(Boolean)),k=>[k,k])],'',draw);
      const rows=box();
      const names=new Map();
      for(const f of items){
        const ip=f.Direction==='download'?f.From:f.To;
        if(f.Domain&&f.Domain!=='Unknown')names.set(ip,(names.get(ip)||new Set()).add(f.Domain));
      }
      lines.append(note(nearby?'Nearby device activity · may be unrelated. First page plus a sample of nearby alerts.':'Alert candidates · '+(result.More?'More matches available':'Retained matches')),evidence,quality,rows);
      function draw(){
        rows.replaceChildren();
        const alerts=nearby?(result.Nearby||[]).filter(a=>Math.abs(Date.parse(a.At)-anchor)<=radius*1000).map(a=>({End:a.At,alert:a})):[];
        for(const f of [...items,...alerts].sort((a,b)=>Date.parse(a.End)-Date.parse(b.End))){
          if(f.alert){
            if(evidence.value||quality.value)continue;
            const article=el('article'),open=button('Inspect',null);
            const dt=Math.round((Date.parse(f.End)-anchor)/1000);
            article.className='pulse-related';
            open.dataset.alert=f.alert.ID;open.dataset.dataset=dataset;
            article.append(el('strong',(dt>0?'+':'')+dt+'s · '+f.alert.Title),open);
            rows.append(article);continue;
          }
          if(evidence.value&&f.Method!==evidence.value||quality.value&&f.Confidence!==quality.value)continue;
          const offset=Math.round((Date.parse(f.End)-anchor)/1000);
          const ip=f.Direction==='download'?f.From:f.To;
          const detail=[names.get(ip)?.size>1?'Shared IP':null,f.From+' → '+f.To,f.ApplicationProtocol||f.Protocol,f.Method,f.Confidence,f.Summary?'Summary':''].filter(Boolean);
          rows.append(row((offset>0?'+':'')+offset+'s · '+[f.Service,f.Domain].filter(v=>v&&v!=='Unknown').join(' · '),detail.join(' · '),bytes(f.Bytes)));
        }
        if(!rows.children.length)rows.append(note('No retained matches for this filter.'));
      }
      draw();
    }
    function reset(){radius=30;investigation?.abort();show(result.Flows,false);}
    tools.append(button('Matches',reset));
    if(client&&scope){
      function range(){
        return {from:new Date(anchor-radius*1000).toISOString(),to:new Date(anchor+radius*1000).toISOString()};
      }
      async function nearby(seconds){
        radius=seconds;investigation?.abort();const job=investigation=new AbortController();
        lines.replaceChildren(note('Reading nearby activity…'));
        try{
          const [r]=await get('local?'+new URLSearchParams({dataset,layout:'flows',focus:client,zone:scope,...range()}),job.signal);
          if(!job.signal.aborted)show(r.Flows||[],true);
        }catch{if(!job.signal.aborted)lines.replaceChildren(note('This interval is unavailable. Try Matches.'));}
      }
      for(const [n,t] of [[30,'±30s'],[300,'±5m']])tools.append(button(t,()=>nearby(n)));
      const custom=el('input');
      Object.assign(custom,{type:'number',min:'1',max:'30',step:'1',placeholder:'1–30',required:true});
      custom.setAttribute('aria-label','Minutes either side of alert');
      const interval=el('form',null,'pulse-custom');interval.append(custom,el('button','± minutes'));
      interval.onsubmit=e=>{e.preventDefault();nearby(Number(custom.value)*60);};
      tools.append(interval);
      tools.append(button('Open flows ↗',()=>{location.hash='flows?'+new URLSearchParams({...range(),client,scope});}));
    }
    tools.append(button('Refresh case',()=>reopen(dataset,id,event.At)),button('Unpin',()=>{investigation?.abort();forget();host.hidden=true;host.replaceChildren();}));reset();
}
})();
