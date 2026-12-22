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
dialog.onclose=()=>request?.abort();
document.querySelectorAll('[data-report]').forEach(b=>b.onclick=()=>{
  tab=b.dataset.report;day='Today';id='';dialog.showModal();refresh();
});
async function refresh(){
  request?.abort();
  const job=request=new AbortController();
  body.replaceChildren(note('Reading local activity…'));
  try{
    if(tab==='Transfer'){transfer();return;}
    const [[data],[space]]=await Promise.all([get(tab==='Health'?'pulse?history=1':'pulse',job.signal),tab==='Health'?[{}]:get('workspace',job.signal).catch(()=>[{}])]);
    if(job.signal.aborted)return;
    snapshot=data;layout=space;
    const now=performance.now(),delta=now-sample?.at;
    cpu=sample?.pid===data.Process&&data.Process&&delta>1000&&data.CPUSeconds>=sample.value?
      ((data.CPUSeconds-sample.value)*100000/delta).toFixed(1)+'% of one core':'Refresh in a few seconds';
    sample={pid:data.Process,at:now,value:data.CPUSeconds};render();
  }catch(e){
    if(!job.signal.aborted)body.replaceChildren(note('Activity unavailable. Try again shortly.'),button('Retry',refresh));
  }
}
function label(d){return layout.devices?.[d.AddressKey]?.name||d.Name||d.IP;}
const size=d=>d.Up+d.Down;
function ranked(items){
  return Object.entries(items||{}).sort((a,b)=>size(b[1])-size(a[1]));
}
function metric(items,key){
  const out=new Map();
  for(const d of items)for(const [name,v] of Object.entries(d[key]||{}))out.set(name,(out.get(name)||0)+v);
  return [...out].sort((a,b)=>b[1]-a[1]);
}
function privacyBaseline(list,partial){
  const providers=d=>new Set(Object.keys(d?.Ads||{}).map(k=>k.split(' · ')[0]));
  const changes=[];
  let best=0;
  for(const d of list){
    if(partial||d.Limited||!d.Identity||!d.Resolved)continue;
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
    if(day==='Today' && d.ProviderHistory[0]>=0){
      const yesterday=providers(Object.values(snapshot.Yesterday?.Devices||{}).find(v=>v.Identity===d.Identity&&v.AddressKey===d.AddressKey));
      const fresh=[...seen].filter(n=>!yesterday.has(n));
      if(fresh.length)line.firstChild.append(el('small','Absent yesterday · '+fresh.slice(0,4).join(', ')+(fresh.length>4?' +'+(fresh.length-4):'')));
    }
    changes.push(line);
  }
  body.append(el('h3','Ad providers per device'));
  if(changes.length)body.append(...changes);
  else if(best>=3)body.append(note('No unusual increase among devices with enough history.'));
  else body.append(note('Comparisons need three previous days of named traffic for the same device. Short retention or gaps may prevent a comparison.'));
}
function render(){
  body.replaceChildren();body.scrollTop=0;
  title.textContent=({Health:'Monitor health',Budgets:'Traffic budgets'})[tab]||'Daily report';
  if(tab==='Health'){health();return;}
  if(tab==='Budgets'){budgets();return;}
  const data=snapshot[day],all=ranked(data?.Devices);
  if(!data?.Devices[id])id='';
  const list=all.filter(([k])=>!id||k===id).map(([,d])=>d);
  const controls=box('pulse-tools');
  for(const name of ['Today','Yesterday'])controls.append(button(name,()=>{day=name;render();},name===day));
  controls.append(picker('Device',[['','All devices'],...all.map(([k,d])=>[k,label(d)+' · '+d.Scope+(label(d)!==d.IP?' · '+d.IP:'')])],id,k=>{id=k;render();}),button('↻',refresh));
  controls.lastChild.setAttribute('aria-label','Refresh report');body.append(controls);
  if(!list.length){body.append(note('No device report for this UTC day. Reports start with the first monitored Internet transfer.'));return;}
  const total=key=>list.reduce((sum,d)=>sum+d[key],0);
  const sum=total('Up')+total('Down');
  const hours=Array.from({length:24},(_,i)=>list.reduce((s,d)=>s+d.Hours[i],0));
  const chart=box('pulse-chart pulse-hours'),peak=hours.indexOf(Math.max(...hours));
  const readout=el('output'),axis=box('pulse-axis');
  const hour=i=>String(i).padStart(2,'0')+':00';
  const describe=i=>(i===peak?'Peak · ':'')+hour(i)+' UTC · '+(hours[i]?bytes(hours[i]):'No readings');
  function inspect(i){
    for(const [j,b] of [...chart.children].entries()){
      b.setAttribute('aria-pressed',i===j);b.tabIndex=i===j?0:-1;
    }
    readout.textContent=describe(i);
  }
  for(const [i,n] of hours.entries()){
    const bar=el('progress');bar.max=hours[peak]||1;bar.value=n;
    const cell=button('',()=>inspect(i));cell.title=describe(i);cell.setAttribute('aria-label',cell.title);
    cell.onkeydown=e=>{
      if(!['ArrowLeft','ArrowRight'].includes(e.key))return;
      e.preventDefault();
      const next=(i+(e.key==='ArrowRight'?1:23))%24;
      inspect(next);chart.children[next].focus();
    };
    cell.append(bar);chart.append(cell);
  }
  inspect(peak);
  for(const caption of ['00','06','12','18','24'])axis.append(el('span',caption));
  const hero=box('pulse-hero');
  hero.append(row(bytes(sum),'↓ '+bytes(total('Down'))+'   ↑ '+bytes(total('Up')),sum?Math.round(100*total('Named')/sum)+'% linked to apps':'—'),
    note(new Date(data.Day*1000).toISOString().slice(0,10)+' UTC · '+hours.filter(Boolean).length+' active '+(hours.filter(Boolean).length===1?'hour':'hours')),chart,axis,readout);
  body.append(hero);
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
    if(day!=='Today'){body.append(note('Choose Today to compare with yesterday.'));return;}
    if(!snapshot.Yesterday||snapshot.Yesterday.Last-snapshot.Yesterday.First<72000||snapshot.Yesterday.Partial||data.Partial){
      body.append(note('Building a baseline. A comparison needs at least 20 hours of coverage yesterday and the same device active in 12 of those hours.'));return;
    }
    const learning=[];
    for(const [k,d] of all)if(!id||k===id){
      const prev=snapshot.Yesterday?.Devices[k];
      if(!d.Identity||!prev||prev.Limited||d.Limited||prev.Hours.filter(Boolean).length<12){
        learning.push(label(d));continue;
      }
      const fresh=key=>Object.keys(d[key]).filter(v=>!prev[key][v]).slice(0,4);
      body.append(row(label(d),'Yesterday '+bytes(size(prev))+' · Today so far',bytes(size(d))));
      for(const key of ['Apps','Countries','Ports'])if(fresh(key).length)body.append(row('New since yesterday',fresh(key).join(', '),key));
      if(d.Up>prev.Up&&prev.Up>0)body.append(note('Uploads are '+bytes(d.Up-prev.Up)+' above yesterday’s total.'));
      const known=new Set(Object.keys(prev.Associations||{}));
      const peers=Object.entries(d.Associations||{}).filter(([ip])=>!known.has(ip)).map(([ip,a])=>a.Shared?ip:a.Domain);
      if(peers.length)body.append(row('Absent from yesterday’s address sample',peers.slice(0,3).join(' · '),String(peers.length)));
      if(d.Name&&prev.Name&&d.Name!==prev.Name)body.append(note('Observed name changed from '+prev.Name+' to '+d.Name));
    }
    if(learning.length)body.append(row('Waiting for a reliable match',learning.slice(0,4).join(' · ')+(learning.length>4?' …':''),String(learning.length)));
  }else if(tab==='VPN'){
    body.append(note('WireGuard endpoints with two-way traffic. A pause over two minutes starts another activity window. One device can use several addresses.'));
    let count=0;
    for(const d of list)for(const [k,v] of Object.entries(d.VPN))if(v.Up&&v.Down){
      count++;body.append(row(label(d)+' ↔ '+k,when(new Date(v.First*1000).toISOString())+' – '+when(new Date(v.Last*1000).toISOString())+' · '+v.Windows+' windows',bytes(size(v))));
    }
    if(!count)body.append(note('No two-way WireGuard activity recorded.'));
  }else{
    const privacy=tab==='Privacy',key=privacy?'Ads':'Apps',values=metric(list,key);
    body.append(note(privacy?'Traffic to listed domains, including downloads. A match cannot tell what was shared.':'Locally identified families. Several sites can provide the same service.'));
    if(privacy){
      privacyBaseline(list,data.Partial);
      const resolved=total('Resolved');
      body.append(row('Site visibility','Traffic with a domain available for matching',sum?Math.round(100*resolved/sum)+'%':'—'));
      if(!resolved&&sum)body.append(note('Names were unavailable. A quiet list cannot rule out tracking.'));
      if(values.length)body.append(note('Recurring means six or more separate five-minute periods. Select a device to see its activity.'));
    }
    if(privacy&&values.length){
      const matched=values.reduce((s,[,v])=>s+v,0);
      const contributors=list.filter(d=>Object.keys(d.Ads).length).length;
      body.append(row('Ads & analytics',contributors+' of '+list.length+' devices · '+(100*matched/sum).toFixed(1)+'% of traffic',bytes(matched)));
    }
    if(!values.length)body.append(note(privacy?'No listed domains in the recorded traffic.':'No recognised apps in this sample.'));
    for(const [name,n] of values){
      const contributors=list.filter(d=>d[key][name]);
      const evidence=privacy?contributors.map(label):[...new Set(contributors.flatMap(d=>Object.keys(d.Domains).filter(h=>d.Domains[h]===name)))];
      const entry=row(name,evidence.slice(0,3).join(' · ')||'Service label only',bytes(n));
      if(privacy){
        const counted=contributors.filter(d=>d.AdPeriods?.[name]).sort((a,b)=>b.AdPeriods[name]-a.AdPeriods[name]);
        if(counted.length){
          const first=counted[0],times=first.AdPeriods[name];
          entry.firstChild.append(el('small',(id?'':label(first)+' · ')+times+' active 5 min '+(times===1?'period':'periods')+(times>=6?' · recurring':''),'pulse-evidence'));
        }
      }
      body.append(entry);
    }
    if(!privacy){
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
    }
    if(!privacy&&id){
      const associations=Object.entries(list[0].Associations||{}).sort((a,b)=>b[1].Last-a[1].Last);
      if(associations.length)body.append(el('h3','Names seen at each address'),note('Based on this device’s traffic. An address may serve several sites.'));
      for(const [ip,a] of associations)body.append(row(a.Shared?'Several names':a.Domain,ip+' · '+a.Method+' · '+when(new Date(a.Last*1000).toISOString()),a.Shared?'Shared':a.Confidence));
    }
    if(privacy&&!id&&day==='Today'&&Object.keys(snapshot.TrackerDays||{}).length){
      const days=Object.entries(snapshot.TrackerDays).sort(([a],[b])=>a-b);
      const chart=box('pulse-chart'),max=Math.max(1,...days.map(([,n])=>n));
      const reading=note('Tap a day for details. A dash means no report.');
      for(let i=6;i>=0;i--){
        const stamp=data.Day-86400*i,value=snapshot.TrackerDays[stamp];
        const label=new Date(stamp*1000).toISOString().slice(5,10)+' · '+(value==null?'No report':bytes(value));
        const bar=el('progress');bar.max=max;bar.value=value||0;
        const cell=button('',()=>{reading.textContent=label;});cell.setAttribute('aria-label',label);cell.title=label;
        cell.append(value==null?el('span','—','pulse-gap'):bar,el('small',new Date(stamp*1000).toLocaleDateString('en',{weekday:'short',timeZone:'UTC'})));chart.append(cell);
      }
      const heading=el('h3','Listed traffic · 7 days');
      body.insertBefore(heading,tabs.nextSibling);heading.after(chart,reading);
    }
    if(privacy&&id&&day==='Today'&&snapshot.Yesterday){
      const prev=Object.entries(snapshot.Yesterday.Devices).filter(([k])=>!id||k===id&&list[0].Identity).map(([,d])=>d);
      if(prev.length)body.append(row('Yesterday','Listed traffic observed · full UTC day range',bytes(metric(prev,'Ads').reduce((s,[,n])=>s+n,0))));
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
      if(peak>150)out.append(note(db>100?'Local reads were slow. Review storage and CPU.':'Local reads were quick. Compare over Ethernet to check Wi-Fi or upload congestion.'));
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
  const sections=[['workspace','Names, groups and layout'],['endpoint-rules','Endpoint labels, watches and budgets']];
  const section=picker('Section',sections,'workspace',()=>{file.value='';preview.replaceChildren();out.textContent='';});
  body.append(note('Save one section at a time. Files can contain private device and website names. Passwords, alert destinations and traffic history stay here.'),section,
    button('↓ Save a copy',async()=>{
      const part=section.value;
      try{const [data]=await get(part);save(part,{format:1,part,data});}catch{out.textContent='Could not read these settings.';}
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
    if(job.signal.aborted||location.hash!=='#investigate')return;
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
