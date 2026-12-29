function visibilityNotice(){
  const box=document.getElementById('capture-warning'),close=box?.querySelector('button');
  if(!close)return;
  const message=box.querySelector('a').textContent;
  box.hidden=false;
  try{box.hidden=sessionStorage.getItem('wh-visibility-dismissed')===message;}catch{}
  close.onclick=()=>{
    box.hidden=true;
    try{sessionStorage.setItem('wh-visibility-dismissed',message);}catch{}
  };
}
visibilityNotice();
// Leave every section readable when scripts are disabled.
for (const group of document.querySelectorAll('.panels')) {
  const panes = [...group.children];
  const preferred = [group.querySelector('#hour-apps')?'Trend':'Devices', 'findings', 'transfers'];
  const tabs = document.createElement('div');
  tabs.className = 'switches tabs';
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', group.dataset.label);
  group.prepend(tabs);
  const usage=group.closest('#usage');
  if(usage)tabs.after(document.getElementById('sort'),document.getElementById('quick-progress'),document.getElementById('quick-details'));
  const buttons = panes.map(pane => {
    const title = pane.querySelector('h3');
    const button = document.createElement('button');
    button.id = 'tab-'+pane.id;
    button.textContent = title.textContent;
    button.setAttribute('role', 'tab');
    button.setAttribute('aria-controls', pane.id);
    pane.setAttribute('role', 'tabpanel');
    pane.setAttribute('aria-labelledby', button.id);
    pane.tabIndex = 0;
    title.hidden = true;
    tabs.append(button);
    return button;
  });
  function choose(index) {
    // Keep the page tall enough for this scroll position during async replacement.
    if(usage&&document.body.dataset.page==='analytics'){
      group.style.minHeight=Math.max(0,innerHeight-group.getBoundingClientRect().top)+'px';
    }
    buttons.forEach((button,i) => {
      button.setAttribute('aria-selected', String(index===i));
      button.tabIndex = index===i ? 0 : -1;
      panes[i].hidden = index!==i;
    });
    if (group.closest('#usage')) {
      document.querySelector('#sort').hidden=panes[index].id==='Trend';
      queueMicrotask(()=>{
        if(panes[index].hidden)return;
        if(panes[index].id==='Trend'){rankingJob?.abort();document.getElementById('quick-details').hidden=true;document.getElementById('quick-progress').hidden=true;hourApps();}
        else if(usageRange&&!document.getElementById('usage-rankings').hidden) detailedUsage(usageRange.from,usageRange.to,panes[index]);
      });
    }
  }
  const initial = panes.findIndex(pane => preferred.includes(pane.id));
  if (initial>0) {
    tabs.prepend(buttons[initial]);
    buttons.unshift(...buttons.splice(initial,1));
    panes.unshift(...panes.splice(initial,1));
  }
  buttons.forEach((button,i) => {
    button.onclick = () => choose(i);
    button.onkeydown = event => {
      const next = {Home:0, End:buttons.length-1, ArrowLeft:(i+buttons.length-1)%buttons.length, ArrowRight:(i+1)%buttons.length}[event.key];
      if (!Number.isInteger(next)) return;
      event.preventDefault();
      choose(next);
      buttons[next].focus();
    };
  });
  function revealLinkedPanel() {
    const index = panes.findIndex(pane => '#'+pane.id===location.hash);
    if (index<0) return;
    choose(index);
    group.scrollIntoView({block:'start'});
  }
  choose(0);
  revealLinkedPanel();
  window.addEventListener('hashchange', revealLinkedPanel);
  document.querySelectorAll('a[href^="#"]').forEach(link => {
    if (panes.some(pane => '#'+pane.id===link.hash)) {
      link.addEventListener('click', () => { if (link.hash===location.hash) revealLinkedPanel(); });
    }
  });
}

const sort = document.querySelector('#sort');
sort?.addEventListener('click', event => {
  const key=event.target.dataset.sort;
  if (!key) return;
  for (const button of sort.querySelectorAll('button')) button.setAttribute('aria-pressed', String(button.dataset.sort===key));
  for (const panel of document.querySelectorAll('#usage .pane')) {
    const rows = [...panel.querySelectorAll('[data-size]')];
    rows.sort((a,b) => Number(BigInt(b.dataset[key]) - BigInt(a.dataset[key])));
    const peak=BigInt(rows[0]?.dataset[key]||1)||1n;
    for(const row of rows){
      const {size,up,down}=row.dataset;
      const [upload,download]=row.querySelectorAll('rect');
      const width=v=>String(BigInt(v)*1000n/peak);
      upload.setAttribute('width',width(row.dataset[key]));
      download.setAttribute('width',key==='up'?'0':width(down));
      const label=row.querySelector(':scope > span');
      label.replaceChildren();
      for(const [text,kind] of [['↓ '+bytes(down),'lan-down'],['↑ '+bytes(up),'lan-up']]){
        const part=document.createElement('span');part.className=kind;part.textContent=text;label.append(part,' ');
      }
      row.querySelector('span + b').textContent=bytes(row.dataset[key]);
      row.title=BigInt(size).toLocaleString('en')+' bytes total';
    }
    panel.append(...rows);
  }
});
let usageNetwork='',usageMinutes=60,usagePreset=true;
let historyJob,rankingJob,usageRange,compareJob;
function countryFlows(code,range){
  const params=new URLSearchParams({country:code});
  if(range?.from&&range.to){
    params.set('from',range.from);params.set('to',range.to);
  }else params.set('live','1');
  if(range?.network)params.set('network',range.network);
  return '#flows?'+params;
}
function watchedCountries(){
  return new Set((document.getElementById('country-count')?.dataset.codes??document.querySelector('.map-data')?.dataset.watch??'').split(','));
}
function decorateLocations(){
  const watched=watchedCountries();
  for(const link of document.querySelectorAll('#Locations .country')){
    const code=link.textContent;
    link.classList.toggle('watched',watched.has(code));
    link.href=countryFlows(code,{...usageRange,network:usageNetwork});
  }
}
function drawPins(){
  const box=document.querySelector('.atlas');
  if(!box||!window.countryShapes)return;
  const ns='http://www.w3.org/2000/svg';
  const world=document.createElementNS(ns,'svg');
  world.setAttribute('viewBox','0 0 720 320');
  world.setAttribute('aria-label','Countries by observed traffic');
  const data=document.querySelector('#global .map-data');
  if(!data)return;
  const watched=watchedCountries();
  const totals=new Map([...data.children].map(el=>[el.dataset.code,el.dataset.bytes]));
  const unknown=document.querySelector('#global .atlas + .row a');
  if(unknown)unknown.href=countryFlows('Unlocated',data.dataset);
  const chips=document.createElement('div');
  chips.className='map-codes';
  const paths=[];
  for(const [code,[x,y,d,name]] of Object.entries(window.countryShapes)){
    const path=document.createElementNS(ns,'path');
    path.setAttribute('d',d);
    path.setAttribute('fill-rule','evenodd');
    const total=totals.get(code);
    if(!total){world.append(path);continue;}
    const a=document.createElementNS(ns,'a');
    const href=countryFlows(code,data.dataset);
    a.setAttribute('href',href);
    const watch=watched.has(code);
    a.classList.toggle('watched',watch);
    const title=document.createElementNS(ns,'title');
    title.textContent=name+' · '+bytes(total)+(watch?' · Watched country':'')+' · View flows';
    a.append(title,path);
    if(!d||d.length<80){
      const dot=document.createElementNS(ns,'circle');
      dot.setAttribute('cx',x);dot.setAttribute('cy',y);dot.setAttribute('r',4);a.append(dot);
    }
    paths.push(a);
    const pin=document.createElement('a');pin.href=href;
    pin.className='pin';pin.title=title.textContent;
    pin.textContent=code+' · '+bytes(total);
    pin.setAttribute('aria-label',title.textContent);
    pin.classList.toggle('watched',watch);
    for(const item of [pin,a]){
      for(const event of ['focus','mouseenter'])item.addEventListener(event,()=>{a.classList.add('lit');pin.classList.add('lit');});
      for(const event of ['blur','mouseleave'])item.addEventListener(event,()=>{a.classList.remove('lit');pin.classList.remove('lit');});
    }
    chips.append(pin);
  }
  world.append(...paths);
  box.replaceChildren(world,chips);
}

// Keep the exact policy document available for advanced selectors and new rules.
// Country codes come from the embedded map. Use the checkbox list for
// small territories and keyboard navigation.
const watch=document.getElementById('watch-dialog');
if(watch){
 const by=id=>document.getElementById('watch-'+id);
 const label=document.getElementById('country-count'),local=document.getElementById('local');
 const shapes=window.countryShapes||{},inputs=new Map(),paths=new Map(),ns='http://www.w3.org/2000/svg';
 let saved=label.dataset.codes.split(',').filter(Boolean);
 const draw=()=>{
  label.textContent=saved.length?saved.length+' selected · '+saved.slice(0,6).join(' ')+(saved.length>6?' …':''):'Off · No countries selected';
 };
 const svg=document.createElementNS(ns,'svg');
 svg.setAttribute('viewBox','0 0 720 320');by('map').append(svg);
 const names=new Intl.DisplayNames(['en'],{type:'region'});
 const all=new Set([...Object.keys(shapes),...saved]);
 for(const code of [...all].sort((a,b)=>names.of(a).localeCompare(names.of(b)))){
  const option=document.createElement('label'),box=document.createElement('input');
  box.type='checkbox';box.value=code;inputs.set(code,box);
  option.append(box,document.createTextNode(names.of(code)+' · '+code));
  by('list').append(option);
  const d=shapes[code]?.[2];
  if(d){
   const path=document.createElementNS(ns,'path'),title=document.createElementNS(ns,'title');
   path.setAttribute('d',d);title.textContent=names.of(code);path.append(title);
   path.onclick=()=>box.click();svg.append(path);paths.set(code,path);
  }
  box.onchange=()=>paths.get(code)?.classList.toggle('chosen',box.checked);
 }
 const choose=codes=>{for(const [code,box] of inputs){box.checked=codes.includes(code);box.onchange();}};
 by('search').oninput=e=>{for(const box of inputs.values())box.parentNode.hidden=!box.parentNode.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase());};
 by('clear').onclick=()=>choose([]);
 by('close').onclick=()=>watch.close();
 const status=watch.querySelector('output');
 document.getElementById('edit-watch').onclick=()=>{
  status.textContent='';by('search').value='';by('search').dispatchEvent(new Event('input'));
  choose(saved);watch.showModal();
 };
 by('form').onsubmit=async e=>{
  e.preventDefault();
  const codes=[...inputs].filter(([,box])=>box.checked).map(([code])=>code);
  by('save').disabled=true;
  try{
   const body=new URLSearchParams({dataset:local.dataset.dataset,csrf:local.dataset.token,kind:'country-watch',countries:codes.join(' ')});
   const r=await fetch('/action',{method:'POST',body});
   if(r.status!==204)throw Error();
   saved=codes;label.dataset.codes=codes.join(',');draw();watch.close();drawPins();decorateLocations();
  }catch{status.textContent='Could not save. Refresh and try again.';}
  finally{by('save').disabled=false;}
 };
 draw();
}
const hostTools=document.getElementById('host-tools');
if(hostTools){
 const athar=document.getElementById('module-athar');
 const shortcut=document.createElement('a');
 shortcut.href=athar?'#module-athar':'#plugin-requirements';
 shortcut.textContent=athar?.dataset.plugin?(athar.dataset.active==='true'?'Athar active · Manage':'Set up Athar'):'Athar · Check support';
 shortcut.className='athar-shortcut';
 document.getElementById('ai-summary')?.after(shortcut);
 const hint=document.createElement('small');hint.textContent='Recognises visible HTTP server software. Encrypted websites remain private.';
 shortcut.after(hint);
}

const policyForm=document.querySelector('#rules form[action="/rules"]');
if(policyForm){
  const raw=policyForm.elements.policy,editor=document.createElement('div');
  const toggle=document.createElement('button');
  toggle.type='button';toggle.textContent='Advanced · JSON';
  toggle.setAttribute('aria-expanded','false');
  raw.before(editor,toggle);
  function controls(){
    let config;
    try{config=JSON.parse(raw.value);if(!Array.isArray(config.Rules)||!config.Rules.length)return false;}
    catch{return false;}
    editor.replaceChildren();
    for(const rule of config.Rules){
      if(!rule||typeof rule!=='object')return false;
      const row=document.createElement('fieldset'),legend=document.createElement('legend');
      row.className='privacy-editor';
      const descriptions={'local-only':'Devices tagged local-only sending traffic outside the LAN',tracker:'Connections to the matching domain or its subdomains',resolver:'Port 53 traffic to a DNS server other than the approved address',cleartext:'Traffic labelled with the specified unencrypted service',signature:'Security signature matches','new-service':'Previously unseen service','new-device':'Previously unseen device',upload:'Uploads above the configured threshold'};
      legend.textContent=descriptions[rule.Kind]||rule.Kind;legend.title=rule.ID;
      row.append(legend);
      const original=JSON.stringify(rule),rev=rule.Revision;
      function update(){
        rule.Revision=rev;
        if(JSON.stringify(rule)!==original)rule.Revision=Number(rev)+1;
        raw.value=JSON.stringify(config,null,2);
      }
      if(rule.Kind==='upload'){
        legend.textContent='Outbound data';
        const line=document.createElement('div'),amount=document.createElement('input'),unit=document.createElement('select'),period=document.createElement('input');
        line.className='rule-sentence';
        amount.type=period.type='number';amount.required=period.required=true;amount.min='0.000001';amount.step='any';amount.max='1000000';period.min='1';period.max='1440';
        amount.setAttribute('aria-label','Upload amount');unit.setAttribute('aria-label','Upload units');period.setAttribute('aria-label','Window in minutes');
        unit.append(new Option('MB','1000000'),new Option('GB','1000000000'));
        unit.value=rule.Threshold%1000000000===0?'1000000000':'1000000';
        amount.value=rule.Threshold/Number(unit.value);period.value=rule.WindowMinutes;
        line.append('Devices sending at least ',amount,unit,' outside the LAN in ',period,' minutes');
        row.append(line);
        line.oninput=()=>{rule.Threshold=Math.round(amount.valueAsNumber*Number(unit.value));rule.WindowMinutes=period.valueAsNumber;update();};
      }
      for(const [key,title,type,max] of [['Enabled','Include','checkbox'],['Severity','Severity','number',5],['WindowMinutes','Group minutes','number',1440],['Value',({tracker:'Domain suffix',cleartext:'Service',resolver:'Approved resolver'})[rule.Kind]||'Match','text']]){
        if(key==='WindowMinutes'&&rule.Kind==='upload')continue;
        if(key==='Value'&&!['tracker','cleartext','resolver'].includes(rule.Kind))continue;
        const label=document.createElement('label'),input=document.createElement('input');
        label.textContent=title;
        input.type=type;
        if(key==='Severity'){
          const level=document.createElement('select');
          ['Low','Advisory','Review','High','Urgent'].forEach((text,i)=>level.add(new Option(text,String(i+1))));
          level.value=rule.Severity;level.onchange=()=>{rule.Severity=Number(level.value);update();};
          label.append(level);row.append(label);continue;
        }
        if(type==='checkbox')input.checked=!!rule[key];
        else{
          input.required=true;input.value=rule[key]??'';
          if(max){input.min=1;input.max=max;}
        }
        input.oninput=()=>{
          rule[key]=type==='checkbox'?input.checked:max?input.valueAsNumber:input.value;
          update();
        };
        label.append(input);row.append(label);
      }
      editor.append(row);
    }
    return true;
  }
  document.getElementById('add-upload').onclick=()=>{
    let config;try{config=JSON.parse(raw.value);}catch{raw.focus();return;}
    if(!Array.isArray(config.Rules)||config.Rules.length>=16){policyForm.querySelector('output').textContent='Up to 16 local rules.';return;}
    let i=1;while(config.Rules.some(x=>x.ID==='upload-'+i))i++;
    config.Rules.push({ID:'upload-'+i,Kind:'upload',Revision:1,Severity:3,WindowMinutes:5,Threshold:50000000,Enabled:true});
    raw.value=JSON.stringify(config,null,2);raw.hidden=controls();editor.hidden=false;
    editor.lastElementChild.querySelector('input').focus();
  };
  raw.hidden=controls();
  toggle.onclick=()=>{
    if(!raw.hidden&&!controls()){raw.focus();return;}
    raw.hidden=!raw.hidden;editor.hidden=!raw.hidden;
    for(const field of editor.children)field.disabled=editor.hidden;
    toggle.textContent=raw.hidden?'Edit rule definitions':'Show controls';
    toggle.setAttribute('aria-expanded',String(!raw.hidden));
  };
  policyForm.refreshRules=()=>{if(raw.hidden)controls();};
  // The shortcut submits the same preview as Dry run. Only Apply saves findings.
  document.getElementById('rule-check').onclick=()=>{
    if(!policyForm.checkValidity())document.getElementById('custom-rules').open=true;
    policyForm.requestSubmit(policyForm.querySelector('[value=preview]'));
  };
}
policyForm?.addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const preview=document.getElementById('rule-preview'),editorOutput=form.querySelector('output');
  preview.textContent=editorOutput.textContent='';
  const output=document.getElementById('custom-rules').open?editorOutput:preview;
  const body = new URLSearchParams(new FormData(form));
  body.set('mode', event.submitter.value);
  output.textContent = 'Evaluating…';
  try {
    const response = await fetch(form.action, {method:'POST', body,headers:form.dataset.livePolicy?{'X-Wirehound-Policy':'live'}:{}});
    const result = await response.json();
    if (!response.ok) {
      output.textContent = result.message;
      return;
    }
    if(!result.DryRun)form.refreshRules();
    output.textContent = [
      [result.DryRun ? 'Preview' : 'Saved', result.Matches+' matches',
        result.Findings+' new findings',result.Insufficient+' insufficient',result.Replayed+' replayed'].join(' · '),
      ...Object.entries(result.Reasons).map(([reason, count]) => count+' × '+reason)
    ].join('\n');
  } catch {
    output.textContent = 'Unable to confirm the result. Reload to check saved findings.';
  }
});

const recordings = document.querySelector('#recordings');
if (recordings) {
  const find = selector => recordings.querySelector(selector);
  const status = find('#job-status');
  const results = find('#results');
  const form = find('#job');
  const endpoint = '/api/v1/capture-jobs';
  const headers = {'Content-Type':'application/json','X-Wirehound-CSRF':recordings.dataset.key};
  let current = '', allowExport = false, generation = 0;
  const run = fn => async event => {
    try { await fn(event); } catch (error) { status.textContent = error.message; }
  };
  async function request(url, method='GET', body) {
    const response = await fetch(url,{method,headers,body:JSON.stringify(body)});
    if (!response.ok) throw Error((await response.json()).message);
    return response;
  }
  function button(parent, label, handler) {
    const b = document.createElement('button');
    b.textContent = label;
    b.onclick = run(handler);
    parent.append(b);
  }
  function choice(parent, value, label) {
    const wrap = document.createElement('label');
    const box = document.createElement('input');
    box.type='checkbox';
    box.value=value;
    wrap.append(box,label);
    parent.append(wrap);
  }
  async function refresh() {
    const {Manifest:m,Decoder,Export} = await (await request('/api/v1/recordings')).json();
    allowExport = Export;
    form.elements.deep.disabled = form.elements.filter.disabled = !Decoder;
    const list = find('.segments');
    list.replaceChildren();
    find('#coverage').textContent = (m.Oldest ? 'Oldest accessible · '+m.Oldest : 'No accessible recordings')+
      ' · '+m.Expired+' expired · '+(m.Unavailable || []).length+' unavailable'+(Decoder?'':' · TShark unavailable');
    for (const s of m.Segments || []) {
      if (m.Unavailable?.includes(s.ID)) continue;
      choice(list,s.ID,s.First+' – '+s.Last+' · '+s.Frames+' frames · '+s.ID.slice(0,8)+(s.Pinned?' · pinned':''));
    }
  }
  run(refresh)();
  find('#refresh-ring').onclick = run(refresh);
  async function release() {
    generation++;
    const old = current;
    current = '';
    results.replaceChildren();
    find('#bytes').hidden = true;
    status.textContent = '';
    if (old) await request(old,'DELETE');
  }
  find('#release').onclick = run(release);
  async function page(url, offset) {
    while (current===url) {
      const data = await (await request(url+'?offset='+offset)).json();
      if (current!==url) return;
      if (data.State==='running') {
        await new Promise(resolve=>setTimeout(resolve,200));
        continue;
      }
      results.replaceChildren();
      find('#bytes').hidden = true;
      status.textContent = data.Total+' packets · results expire after two minutes';
      (data.Packets || []).forEach((packet,i) => {
        const row = document.createElement('div');
        row.className='row';
        const id = offset+i;
        choice(row,id,packet.Segment.slice(0,8)+' #'+packet.Ordinal);
        button(row,[packet.Time,packet.Summary,packet.Protocol,packet.Stream].filter(Boolean).join(' · '), async () => {
          const detail = await (await request(url+'?offset='+offset+'&packet='+id)).json();
          if (current!==url) return;
          find('#bytes').textContent=detail.Hex;
          find('#bytes').hidden=false;
        });
        results.append(row);
      });
      if (offset) button(results,'Previous',()=>page(url,offset-50));
      if (offset+50<data.Total) button(results,'Next',()=>page(url,offset+50));
      if (allowExport && data.Total) button(results,'Download selected frames',async () => {
        const ids = [...results.querySelectorAll(':checked')].map(box=>Number(box.value));
        const a = document.createElement('a');
        a.href=URL.createObjectURL(await (await request(url,'POST',ids)).blob());
        a.download='selection.pcapng';
        a.click();
        setTimeout(()=>URL.revokeObjectURL(a.href),1000);
      });
      return;
    }
  }
  const imported = document.querySelector('#decode-file');
  if (imported) imported.onclick=run(async ()=>{
    const f = new FormData(imported.form);

    recordings.scrollIntoView();
    await submit({Dataset:f.get('dataset'),Frames:f.getAll('frame').map(Number),Deep:true});
  });
  form.onsubmit=run(async event=>{
    event.preventDefault();
    const f = new FormData(form);
    const query = {Segments:[...recordings.querySelectorAll('.segments :checked')].map(box=>box.value),
      From:f.get('from')||null, To:f.get('to')||null, Address:f.get('address'),
      Deep:f.has('deep'), Filter:f.has('deep')?f.get('filter'):''};
    await submit(query);
  });
  async function submit(query){
    await release();
    const epoch = generation;
    status.textContent='Reading selected packets…';
    const {ID} = await (await request(endpoint,'POST',query)).json();
    const url = endpoint+'/'+ID;
    if (epoch!==generation) return request(url,'DELETE');
    current=url;
    await page(url,0);
  }
}

// Refresh server-rendered measurements without replacing controls, drafts or jobs.
let archive=false,inboxOffset=0,inboxSeq=0,inboxSaving=false;
const inbox=document.getElementById('inbox-list'),help=document.getElementById('inbox-help');
async function refreshPanel(node,headers,valid){
  const key=JSON.stringify(headers);
  if(node.dataset.panel===key&&node.dataset.etag)headers['If-None-Match']=node.dataset.etag;
  const response=await fetch(location.pathname+location.search,{headers,cache:'no-store'});
  if(response.status===304)return;
  if(!response.ok)throw Error();
  const doc=new DOMParser().parseFromString(await response.text(),'text/html');
  if(!valid()||(node!==inbox&&usageNetwork))return;
  if(node===inbox){
    if(!doc.getElementById('signatures'))throw Error();
    // Both lists scroll independently of the page. Anchor a visible
    // surviving row even if another alert arrived during acknowledgement.
    const visible=input=>input.closest('article,.finding')?.getClientRects().length;
    const opened=new Set();
    const disclosureKey=d=>JSON.stringify([d.className,d.closest('article')?.querySelector('input[name=id]')?.value,d.closest('article')?.querySelector('[data-alert]')?.dataset.alert,
      d.querySelector('[data-alert]')?.dataset.alert]);
    if(node.dataset.panel===key||!node.dataset.panel){
      for(const d of node.querySelectorAll('#signatures details[open]'))opened.add(disclosureKey(d));
    }
    const positions=[...node.querySelectorAll('#signatures,#findings')].map(list=>{
      const top=list.getBoundingClientRect().top;
      const anchors=[...list.querySelectorAll('input[name=id]')].filter(visible).map(input=>({
        id:input.value,offset:input.closest('article,.finding').getBoundingClientRect().top-top
      })).sort((a,b)=>Math.abs(a.offset)-Math.abs(b.offset));
      return {id:list.id,y:list.scrollTop,anchors};
    });
    const pageY=window.scrollY;
    node.replaceChildren(...doc.body.childNodes);
    digest();
    for(const d of node.querySelectorAll('#signatures details'))if(opened.has(disclosureKey(d)))d.open=true;
    for(const {id,y,anchors} of positions){
      const list=node.querySelector('#'+id);
      if(!list||!y)continue;
      const targets=new Map([...list.querySelectorAll('input[name=id]')].filter(visible).map(el=>[el.value,el]));
      const anchor=anchors.find(a=>targets.has(a.id));
      list.scrollTop=anchor?targets.get(anchor.id).closest('article,.finding').getBoundingClientRect().top-list.getBoundingClientRect().top-anchor.offset:y;
    }
    if(inboxSaving)window.scrollTo({top:pageY,behavior:'instant'});
  }else{
    const source=doc.getElementById(node.id);
    if(!source)throw Error();
    source.querySelector('h3').hidden=true;
    node.replaceChildren(...source.childNodes);
    for(const el of document.querySelectorAll('[data-counter]')){
      const value=source.dataset[el.dataset.counter];
      if(value)el.dataset.volumeLabel=value;
    }
    redrawWidgets();
  }
  node.dataset.panel=key;node.dataset.etag=response.headers.get('ETag')||'';
  if(node!==inbox)digest();
}
const dashboardHash=()=>window.whSettings?.backgroundHash()??location.hash;
async function refreshInbox(force=false){
  if(!inbox||!force&&(inboxSaving||archive||inboxOffset||inbox.contains(document.activeElement)||document.querySelector('#alert-case[open],#country-case[open]')))return;
  const seq=++inboxSeq;
  await refreshPanel(inbox,{'X-Wirehound-Panel':'inbox','X-Wirehound-Inbox':archive?'history':'open','X-Wirehound-Offset':String(inboxOffset)},()=>seq===inboxSeq&&(force||document.body.dataset.page==='alerts'&&!inbox.contains(document.activeElement)));
  window.paintAssociations?.(inbox);
}
if(inbox){
  const focusCountry=async()=>{
    const country=/^#alerts[?]country=([A-Z]{2})$/.exec(location.hash)?.[1];
    inbox.dataset.highlight=country||'';
    if(!country){
      if(location.hash==='#alerts')refreshInbox().catch(()=>{help.textContent='Could not refresh alerts.';});
      return;
    }
    const current=location.hash;
    help.textContent='Looking for '+country+' alerts…';
    try{
      for(const history of [false,true]){
        archive=history;inboxOffset=0;
        await refreshInbox(true);
        if(dashboardHash()!==current)return;
        for(const tab of document.querySelectorAll('[data-review-tab]'))tab.setAttribute('aria-pressed',String(archive===(tab.dataset.reviewTab==='history')));
        const button=inbox.querySelector('[data-country-events="'+country+'"]');
        if(button){
          help.textContent=country+' · '+(archive?'Reviewed alerts':'Open alerts')+' · View by category or time.';
          const watches=button.closest('.alert-watches');
          if(watches)watches.open=true;
          button.focus({preventScroll:true});
          button.closest('article').scrollIntoView({block:'center'});
          return;
        }
      }
      archive=false;
      await refreshInbox(true);
      if(dashboardHash()!==current)return;
      for(const tab of document.querySelectorAll('[data-review-tab]'))tab.setAttribute('aria-pressed',String(tab.dataset.reviewTab==='open'));
      help.textContent=country+' traffic was seen on the map. No saved country alert was found. Check your country watch in Settings.';
    }catch{help.textContent='Could not load '+country+' alerts. Try again.';}
  };
  window.addEventListener('hashchange',focusCountry);
  queueMicrotask(focusCountry);
  document.getElementById('alerts').addEventListener('click',async e=>{
    const b=e.target.closest('[data-review-tab],[data-inbox-step]');
    if(!b||inboxSaving)return;
    const oldArchive=archive,oldOffset=inboxOffset;
    if(b.dataset.reviewTab){archive=b.dataset.reviewTab==='history';inboxOffset=0;}
    else inboxOffset=Math.max(0,inboxOffset+Number(b.dataset.inboxStep)*100);
    try{
      await refreshInbox(true);
      for(const t of document.querySelectorAll('[data-review-tab]'))t.setAttribute('aria-pressed',String(archive===(t.dataset.reviewTab==='history')));
      help.textContent=archive?'Reviewed events · Reopen to return to the inbox. History follows data retention.':'Acknowledge or clear an alert to keep it in History.';
    }catch{archive=oldArchive;inboxOffset=oldOffset;help.textContent='Could not refresh alerts. Try again.';}
  });
  inbox.addEventListener('submit',async e=>{
    e.preventDefault();
    if(inboxSaving||!e.submitter)return;
    const form=e.target,body=new URLSearchParams(new FormData(form));
    body.set('state',e.submitter.value);
    const wasChange=form.closest('article')?.querySelector('strong')?.textContent.includes('MAC');
    inboxSaving=true;++inboxSeq;
    try{
      const res=await fetch('/action',{method:'POST',body,headers:{'X-Wirehound-Review':'1'}});
      if(res.status!==204)throw Error();
      if(wasChange)document.querySelector('#address-notice')?.replaceChildren();
      await refreshInbox(true);
      help.textContent=body.get('state')==='hide'?'Repeats hidden. See History to investigate or restore.':
        body.get('state')==='restore'?'Restored. Matching alerts can appear in the inbox again.':
        archive?'Alert reopened.':'Review saved. See History to reopen.';
    }catch{help.textContent='Could not confirm this change. Reload the inbox and check for new matches.';}
    finally{inboxSaving=false;}
  });
}
const engineState=document.getElementById('engine-state');
if(engineState){
 if(engineState.textContent.trim())document.getElementById('engine-setup').hidden=true;
 else engineState.textContent='Check requirements below';
 for(const guide of document.querySelectorAll('[data-guide]')){
  const key=guide.dataset.guide,card=document.getElementById('module-'+key);
  const link=document.createElement('a');
  link.href=card?'#module-'+key:'#ids-setup';
  link.textContent=card?(card.dataset.active==='true'?'Enabled':'Inactive')+' · Manage →':'Setup required →';
  if(card&&!card.dataset.plugin)link.textContent='Requirements →';
  if(!card&&key!=='suricata'){link.href='#plugin-requirements';}
  guide.append(link);
 }
}
async function storageStats(){
 const box=document.getElementById('storage-stats');
 if(!box||document.body.dataset.page!=='settings')return;
 try{
  const res=await fetch(location.pathname+location.search,{headers:{'X-Wirehound-Panel':'storage'},cache:'no-store'});
  if(!res.ok)throw Error();
  const h=await res.json(),used=100*h.Used/h.Budget;
  const behavior=document.getElementById('behavior-status');
  if(behavior)behavior.textContent=h.BehaviorMinutes?Math.floor(h.BehaviorMinutes/14.4)+'% observed · '+(h.BehaviorReady||0)+' devices ready':'Waiting for history';
  box.replaceChildren();
  const tile=(name,value,hint)=>{
    const node=document.createElement('article');
    for(const [tag,text] of [['small',name],['strong',value],['span',hint]]){
      const el=document.createElement(tag);el.textContent=text;node.append(el);
    }
    box.append(node);
  };
  const status=document.getElementById('eve-state');
  if(status){
   status.textContent=h.ExternalIDS?'Listening · '+h.ExternalIDS:'Off · No local listener';
   if(h.ExternalIDS)document.getElementById('eve-address').textContent=h.ExternalIDS.split(' ')[1];
  }
  const capacity=h.Charged&&h.Minutes?h.Limit/h.Charged*h.Minutes/1440:null;
  tile('▥ Database',used.toFixed(1)+'%',used>=90?'Expiring older data':used>=80?'Reducing flow detail':bytes(h.Used)+' of '+bytes(h.Budget));
  tile('◷ Recent detail',h.Minutes?(h.Minutes/60).toFixed(1)+' h':'Preparing',h.Oldest?'Earliest record · '+when(h.Oldest*1000):'Waiting for traffic');
  tile('▦ Summary space',bytes(h.Charged)+' / '+bytes(h.Limit),capacity?'At this rate, space for about '+capacity.toFixed(1)+' days':'Waiting for observations');
  tile('↔ Older detail',h.QuarterHours+' × 15m',h.Hours+' hourly summaries · gaps possible');
 }catch{box.textContent='Storage statistics unavailable.';const status=document.getElementById('eve-state');if(status)status.textContent='Listener status unavailable';}
}
window.addEventListener('wh-settings',e=>{
  if(['storage','advanced','alerts'].includes(e.detail))storageStats();
});
const live = document.querySelector('#live');
if (live && Number(live.dataset.refresh)>0) {
  const pause = live.querySelector('#pause-live');
  const once=live.querySelector('#refresh-now'),pace=live.querySelector('#pace'),menu=live.querySelector('#pace-menu');
  const status = live.querySelector('#freshness');
  const cadence=document.querySelector('#cadence');
  let period=(Number(live.dataset.refresh)===1?1:Math.max(30,Number(live.dataset.refresh)))*1000;
  if(![...cadence.options].some(o=>Number(o.value)*1000===period))cadence.add(new Option(period/1000+'s',period/1000));
  cadence.value=String(period/1000);
  try{const saved=localStorage.getItem('wirehound.cadence');if([...cadence.options].some(o=>o.value===saved))cadence.value=saved;}catch{}
  period=Number(cadence.value)*1000;
  function paintPace(){
    pace.textContent='◷ '+cadence.value+'s';
    for(const b of menu.querySelectorAll('[data-delay]'))b.setAttribute('aria-pressed',String(b.dataset.delay===cadence.value));
  }
  for(const option of cadence.options){
    const b=document.createElement('button');b.dataset.delay=option.value;
    b.textContent=option.textContent;
    b.onclick=()=>{cadence.value=option.value;cadence.onchange();menu.close();};
    menu.querySelector('div').append(b);
  }
  pace.onclick=()=>menu.showModal();
  paintPace();
  cadence.onchange=()=>{
    paintPace();
    period=Number(cadence.value)*1000;
    try{localStorage.setItem('wirehound.cadence',cadence.value);}catch{}
    if(!paused)freshness();schedule();
  };
  let timer, busy=false, paused=false, summaryAt=0,activity=Date.now(),cost=0;
  const historical=()=>location.hash.startsWith('#investigate?')&&traceParams().has('to')||document.body.dataset.page==='analytics'&&!!usageRange||window.localBoard?.fixed();
  const idle=()=>Date.now()-activity>60000;
  function active(){
    const wake=idle();activity=Date.now();
    if(wake&&!historical())schedule(0);
  }
  for(const event of ['pointerdown','keydown','wheel','touchstart'])document.addEventListener(event,active,{passive:true});
  function delayForPage(){
    if(!document.getElementById('live-overview'))return Math.min(period,3000);
    if(document.body.dataset.page==='investigate')return 60000;
    return Math.max(period,idle()?60000:0,Math.min(60000,cost*4));
  }
  function schedule(delay=period) {
    clearTimeout(timer);
    if (!paused && !document.hidden && !busy) timer=setTimeout(update,delay===0?0:delayForPage());
  }
  window.addEventListener('hashchange',()=>queueMicrotask(()=>{if(!paused)freshness();schedule();}));
  window.addEventListener('wh-settings',()=>{if(!paused)freshness();schedule();});
  function freshness() {
    if(document.body.dataset.page==='settings'){status.textContent='Settings';return;}
    if(document.body.dataset.page==='investigate'){status.textContent=historical()?'History · fixed interval':'Investigate · 60s refresh';return;}
    const stats=document.querySelector('#feed-stats');
    if (!stats?.dataset.last){status.textContent='Checking every '+period/1000+'s';return;}
    const last=Date.parse(stats.dataset.last);
    const seconds=Math.max(0,Math.round((Date.now()-last)/1000));
    status.textContent = seconds>60 ? 'No recent traffic · '+seconds+'s ago' :
      'Last traffic '+seconds+'s ago · updates every '+period/1000+'s';
  }
  once.onclick=()=>update(true);
  async function update(manual=false) {
    if (busy || paused&&!manual || document.hidden) return;
    const startPage=document.body.dataset.page;
    if(!manual&&(historical()||startPage==='settings'||window.localBoard?.scrolling())){
      if(historical())status.textContent='History · fixed interval';
      schedule();return;
    }
    const begun=performance.now();
    busy=true;once.disabled=true;
    try {
      if(startPage==='settings'){if(manual)await storageStats();return;}
      if(startPage==='alerts'){await refreshInbox(manual);return;}
      if(startPage==='investigate'){await loadInvestigation();freshness();return;}
      if(startPage==='analytics'){
        if(usageNetwork&&usageMinutes===1){await quickHistory(1);return;}
        if(usageRange){
          if(manual){loadedRanks.clear();if(!document.getElementById('Trend').hidden)await hourApps();else await detailedUsage(usageRange.from,usageRange.to);}
          return;
        }
        const node=document.querySelector('#usage-rankings:not([hidden]) .pane:not([hidden])');
        if(!node||node.contains(document.activeElement))return;
        if(node.id==='Trend'){if(manual)await hourApps();return;}
        await refreshPanel(node,{'X-Wirehound-Panel':'rankings','X-Wirehound-Title':node.id},()=>!node.hidden&&startPage===document.body.dataset.page&&!node.contains(document.activeElement));
        document.querySelector('#sort [aria-pressed=true]')?.click();
        return;
      }
      if (window.localBoard?.visible()&&startPage!=='analytics') {
        await window.localBoard.refresh(manual);
        if (!paused) status.textContent='Live · '+period/1000+'s refresh';
        if(startPage==='overview'&&trendMode==='hour'&&(manual||Date.now()-trendAt>60000)){
          await trend('hour',true);return;
        }
        if(startPage==='flows'||!manual&&trendMode!=='minute'||!manual&&Date.now()-summaryAt<Math.max(30000,period))return;
        summaryAt=Date.now();
      }
      const response=await fetch(location.pathname+location.search,{cache:'no-store'});
      if (!response.ok) throw Error();
      const next=new DOMParser().parseFromString(await response.text(),'text/html');
      if (startPage!==document.body.dataset.page || document.hidden || !manual&&(paused || window.localBoard?.scrolling())) return;
      const marker=next.querySelector('#live');
      if (!marker || marker.dataset.dataset!==live.dataset.dataset) {
        status.textContent='Session ended · sign in again';
        paused=true;
        pause.hidden=true;
        return;
      }
      for(const id of ['capture-warning','capture-detail']){
        const current=document.getElementById(id),updated=next.getElementById(id);
        if(current && updated)current.replaceChildren(...updated.childNodes);
      }
      visibilityNotice();
      if (!next.querySelector('#live-overview')) return;
      if(inbox&&!archive&&!inboxOffset&&!inboxSaving&&next.querySelector('#inbox-list')){
        inbox.replaceChildren(...next.querySelector('#inbox-list').childNodes);
        delete inbox.dataset.etag;
      }
      if (!document.querySelector('#live-overview')) {
        location.reload();
        return;
      }
      for (const panel of document.querySelectorAll('#live-overview,#address-notice,.pane:not(#rules),footer')) {
        const source=next.querySelector(panel.id ? '#'+panel.id : 'footer');
        if(panel.closest('#inbox-list')||panel.id==='live-overview'&&trendMode!=='minute')continue;
        if(panel.closest('#investigate'))continue;
        if (!source || panel.contains(document.activeElement) || panel.id==='Trend'&&!panel.hidden) continue;
        const scroll=panel.scrollTop;
        if (panel.closest('.panels')) source.querySelector('h3').hidden=true;
        panel.replaceChildren(...source.childNodes);
        panel.scrollTop=scroll;
      }
      if(trendMode==='minute')drawPins();
      redrawWidgets();
      digest();
      sort?.querySelector('[aria-pressed="true"]')?.click();
      freshness();
    } catch {
      if (!paused) status.textContent='Refresh failed · showing previous results';
    } finally {
      cost=Math.round(performance.now()-begun);busy=false;once.disabled=false;
      if(paused)status.textContent='Updates paused';
      schedule();
    }
  }
  pause.onclick=()=>{
    paused=!paused;
    if(!paused)summaryAt=0;
    pause.textContent=paused?'Resume':'Pause';
    window.localBoard?.pause(paused);
    pause.setAttribute('aria-pressed',String(paused));
    status.textContent=paused?'Updates paused':'Refreshing…';
    schedule(0);
  };
  document.addEventListener('visibilitychange',()=>schedule(0));
  window.addEventListener('hashchange',()=>{if (!window.localBoard?.visible()&&!['investigate','alerts'].includes(document.body.dataset.page)) schedule(0);});
  freshness();
  schedule();
}

const updates=document.querySelector('#updates');
if (updates) {
  const review=updates.querySelector('#review-download');
  const choose=updates.querySelector('#choose-copy');
  const file=updates.querySelector('#local-copy');
  const dialog=updates.querySelector('#internet');
  const message=updates.querySelector('#update-status');
  const status=updates.querySelector('#copy-status');
  async function replaceCopy(local) {
    review.disabled=choose.disabled=true;
    message.textContent=local?'Validating local file…':'Downloading from Spamhaus…';
    try {
      const response=await fetch('/api/v1/reputation',{
        method:'POST',body:local || null,
        headers:{'X-Wirehound-CSRF':updates.dataset.csrf,
          'X-Wirehound-Source':local?'offline-file':'internet-once'}
      });
      const result=await response.json();
      if (response.ok) {
        status.textContent=result.message;
        message.textContent='Saved locally. Refresh the dashboard to see updated matches.';
      } else message.textContent=result.message;
    } catch {
      message.textContent='Could not confirm the update. Reload to check the local copy.';
    } finally {review.disabled=choose.disabled=false;}
  }
  review.onclick=()=>{dialog.returnValue='';dialog.showModal();};
  dialog.onclose=()=>{if (dialog.returnValue==='allow') replaceCopy(null);};
  choose.onclick=()=>file.click();
  file.onchange=()=>{
    const local=file.files[0];
    file.value='';
    if (!local) return;
    if (local.size>2097152) message.textContent='Choose a file up to 2 MiB.';
    else replaceCopy(local);
  };
}

const ruleChooser=document.querySelector('#choose-rules');
if (ruleChooser) {
  const file=document.querySelector('#packet-file');
  const remove=document.querySelector('#disable-rules');
  const status=document.querySelector('#packet-status');
  const feedback=document.querySelector('#packet-feedback');
  const dialog=document.querySelector('#packet-confirm');
  let selected;
  function review(local) {
    selected=local;
    document.querySelector('#packet-prompt').textContent=local
      ? 'Replace local rules with '+local.name+'? Matching begins immediately after validation. No internet request is made.'
      : 'Delete the local rule file and stop matching? Existing alerts will stay in history.';
    document.querySelector('#packet-apply').textContent=local?'Validate and replace':'Remove and stop';
    dialog.returnValue='';
    dialog.showModal();
  }
  document.querySelector('#read-rules').onclick=async()=>{
    try{
      const res=await fetch('/api/v1/packet-rules',{method:'POST',headers:{'X-Wirehound-CSRF':updates.dataset.csrf,'X-Wirehound-Source':'read-current'}});
      if(!res.ok)throw Error();
      document.querySelector('#rule-text').value=await res.text();
      document.querySelector('#rule-editor').hidden=false;
    }catch{feedback.textContent='Cannot load active rules.';}
  };
  const editor=document.getElementById('rule-text'),find=document.getElementById('find-rule'),match=document.getElementById('rule-match');
  document.getElementById('next-rule').onclick=()=>{
    const q=find.value.trim().toLowerCase(),text=editor.value.toLowerCase();
    if(!q){find.focus();return;}
    let pos=text.indexOf(q,editor.selectionEnd);
    if(pos<0)pos=text.indexOf(q);
    if(pos<0){match.textContent='No matching signature';return;}
    const line=text.slice(0,pos).split('\n').length;
    match.textContent='Line '+line;
    editor.focus();editor.setSelectionRange(pos,pos+q.length);
    editor.scrollTop=(line-1)*parseFloat(getComputedStyle(editor).lineHeight);
  };
  find.onkeydown=e=>{if(e.key==='Enter')document.getElementById('next-rule').click();};
  document.getElementById('copy-rules').onclick=()=>{
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([editor.value],{type:'text/plain'}));
    a.download='wirehound.rules';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
  };
  document.querySelector('#review-rules').onclick=()=>review(new File([document.querySelector('#rule-text').value],'edited.rules'));
  ruleChooser.onclick=()=>file.click();
  remove.onclick=()=>review(null);
  file.onchange=()=>{
    const local=file.files[0];
    file.value='';
    if (!local) return;
    if (local.size>Number(ruleChooser.dataset.limit)) feedback.textContent=ruleChooser.dataset.limit==='8388608'?'Choose a rules file up to 8 MiB.':'Choose a rules file up to 256 KiB.';
    else review(local);
  };
  dialog.onclose=async()=>{
    const local=selected;
    selected=null;
    if (dialog.returnValue!=='apply') return;
    ruleChooser.disabled=remove.disabled=true;
    feedback.textContent='Updating local rules…';
    try {
      const headers={'X-Wirehound-CSRF':updates.dataset.csrf};
      if (!local) headers['X-Wirehound-Remove']='confirm';
      const res=await fetch('/api/v1/packet-rules',{method:local?'POST':'DELETE',headers,body:local});
      const data=await res.json();
      if (res.ok) {
        status.textContent=data.message;
        feedback.textContent=local?'Saved locally. Watching new packets.':'Matching stopped. Previous alerts retained.';
      } else feedback.textContent=data.message;
    } catch {
      feedback.textContent='Could not confirm the change. Reload to check the active rules.';
    } finally {ruleChooser.disabled=remove.disabled=false;}
  };
}

if (document.querySelector('#dir-open')) {
  const field=id=>document.querySelector('#dir-'+id);
  const dialog=field('confirm');
  let action, file, pending=false;
  function confirmChange(mode,local=null) {
    if(pending)return;
    action=mode;file=local;
    const online=mode==='internet-once';
    field('title').textContent=online?'Allow internet access once?':local?'Replace the local directory?':'Restore previous directory?';
    field('site').hidden=!online;
    field('text').textContent=online?'The publisher sees your public IP and a Wirehound HTTPS request. DNS can reveal the hostname. No traffic records are sent. Only a valid signed update can replace your local data.':local?'Verify and install '+local.name+' locally. No internet connection is used.':'Restore the previous signed data locally. Existing traffic history stays unchanged.';
    field('apply').textContent=online?'Download once':local?'Verify and install':'Restore';
    dialog.returnValue='';dialog.showModal();
  }
  field('open').onclick=()=>field('file').click();
  field('file').onchange=()=>{const f=field('file').files[0];field('file').value='';if(f&&f.size<=4194304)confirmChange('offline-file',f);else if(f)field('status').textContent='Choose a file up to 4 MiB.';};
  field('back').onclick=()=>confirmChange('rollback');
  if(field('online'))field('online').onclick=()=>confirmChange('internet-once');
  dialog.onclose=async()=>{
    if(dialog.returnValue!=='apply')return;
    pending=true;
    field('status').textContent='Verifying directory…';
    try{
      const res=await fetch('/api/v1/directory',{method:'POST',headers:{'X-Wirehound-CSRF':updates.dataset.csrf,'X-Wirehound-Source':action},body:file});
      const data=await res.json();
      if(!res.ok){field('status').textContent=data.message;return;}
      field('version').textContent=data.Version;
      field('back').disabled=!data.Rollback;
      field('history').replaceChildren(...data.History.map(v=>{const li=document.createElement('li');li.textContent=v;return li;}));
      field('status').textContent='Verified and saved locally.';
    } catch{field('status').textContent='Cannot confirm update. Reload to check.';}
    finally{pending=false;file=null;}
  };
}

// Keep display choices local to this browser. Store no addresses or traffic.
function redrawWidgets() {
  decorateLocations();
  const widgets=document.querySelector('#widgets');
  if (!widgets) return;
  const display=document.querySelector('#preferences article');
  if(display&&widgets.parentElement!==display)display.append(widgets);
  widgets.hidden=!display;
  for(const n of document.querySelectorAll('[data-volume-label]')){
    n.textContent=bytes(n.dataset.volumeLabel);n.title=BigInt(n.dataset.volumeLabel).toLocaleString('en')+' bytes';
  }
  for(const label of document.querySelectorAll('.rank>:first-child')){
    if(!label.textContent.endsWith(' ?'))continue;
    const hint=document.createElement('span');
    hint.className='inference';hint.tabIndex=0;hint.textContent='ⓘ';
    hint.title='Inferred from the network port. Encrypted traffic may use a different protocol.';
    hint.setAttribute('aria-label',hint.title);
    label.textContent=label.textContent.slice(0,-2)+' ';label.append(hint);
  }
  const bars=[...document.querySelectorAll('.spark span')];
  const peak=Math.max(1,...bars.map(b=>Number(b.dataset.volume)));
  bars.forEach((b,i)=>{
    const amount=b.dataset.volume;
    const rate=amount?(BigInt(amount)*2n).toString().padStart(2,'0'):'';
    b.title=(60-5*i)+'–'+(55-5*i)+'s ago · '+(amount?rate.slice(0,-1)+'.'+rate.slice(-1)+' B/s':'No observations');
    b.setAttribute('aria-label',b.title);
    b.style.height=amount?Math.max(6,Math.round(100*Number(amount)/peak))+'%':'3px';
  });
  for(const button of widgets.querySelectorAll('button')){
    const part=button.dataset.part;
    const widget=document.querySelector('#live-overview .'+part);
    if(!widget)continue;
    const key='wirehound.widget.'+part;
    function show(visible){
      widget.hidden=!visible;
      button.setAttribute('aria-pressed',String(visible));
    }
    let enabled=part!=='facts'&&part!=='paths';
    try { enabled=localStorage.getItem(key)===null?enabled:localStorage.getItem(key)==='on'; } catch {}
    show(enabled);
    button.onclick=()=>{
      show(widget.hidden);
      try {localStorage.setItem(key,widget.hidden?'off':'on');} catch {}
    };
  }
  if(document.querySelector('#hour-apps'))return;
  const hours=[...document.querySelectorAll('#Trend .hour')].reverse();
  if(document.querySelector('#playback')?.contains(document.activeElement)) return;
  document.querySelector('#playback')?.remove();
  if(!hours.length) return;
  const panel=document.createElement('div'), slider=document.createElement('input'), link=document.createElement('a');
  panel.id='playback';
  slider.type='range';
  slider.min=0;
  slider.max=hours.length-1;
  slider.value=slider.max;
  slider.setAttribute('aria-label','Browse active hours');
  slider.oninput=()=>{
    const label=hours[slider.value].textContent;
    const start=Date.parse(label.slice(0,10)+'T'+label.slice(11,16)+':00Z');
    const url=new URL(location.href);
    url.searchParams.set('from',new Date(start).toISOString());
    url.searchParams.set('to',new Date(start+3600000).toISOString());
    url.hash='analytics';
    link.href=url;
    link.textContent='Inspect '+window.whTime.wall(start).replace('T',' ').slice(0,16)+' '+window.whTime.zone+' · '+hours[slider.value].nextElementSibling.textContent;
  };
  slider.oninput();
  panel.append(slider,link);
  if(hours.length>1 && !document.querySelector('.pulse')){
    const play=document.createElement('button');
    let timer;
    function stop(){clearInterval(timer);timer=null;play.textContent='Play hours';}
    stop();
    play.onclick=()=>{
      if(timer){stop();return;}
      if(slider.value===slider.max) slider.value=0;
      slider.oninput();
      play.textContent='Pause hours';
      timer=setInterval(()=>{
        if(!panel.isConnected||document.hidden){stop();return;}
        slider.stepUp();
        slider.oninput();
        if(slider.value===slider.max) stop();
      },1100);
    };
    panel.prepend(play);
  }
  document.querySelector('#Trend .note').after(panel);
}
redrawWidgets();
sort?.querySelector('[data-sort=size]')?.click();

function networkPicker(id,change){
  const bar=document.getElementById(id+'-network');
  const select=value=>{
    if(!bar)return;
    for(const b of bar.children)b.setAttribute('aria-pressed',String(b.dataset.net===value));
  };
  if(bar)bar.onclick=e=>{
    const value=e.target.dataset.net;
    if(value===undefined||e.target.getAttribute('aria-pressed')==='true')return;
    select(value);change(value);
  };
  return select;
}
networkPicker('usage',value=>{
  usageNetwork=value;
  const range=usageMinutes===1||(!value&&usagePreset)?null:usageRange;
  if(range&&(Date.parse(range.to)-Date.parse(range.from))!==usageMinutes*60000){usagePreset=false;usageMinutes=(Date.parse(range.to)-Date.parse(range.from))/60000;}
  quickHistory(usageMinutes,range);
});
const traceNetwork=networkPicker('investigate',value=>{
  const q=traceParams();
  if(value)q.set('network',value);else q.delete('network');
  openTrace(q);
});
const usagePeriod=document.querySelector('#usage-period');
function useRange(page,from,to){
  const url=new URL(location.href);
  for(const key of ['from','to'])url.searchParams.delete(key);
  if(from&&to){url.searchParams.set('from',from);url.searchParams.set('to',to);}
  url.hash=page;
  location.assign(url);
}
function renderConversation({info,points,names,proto,stamp}){
  const times=points.map(p=>p.time).filter(Number.isFinite);
  const first=Math.min(...times),last=Math.max(...times);
  const step=Math.max(1,Math.ceil((last-first+1)/36000));
  if(!times.length){info.textContent=stamp+' · No timing information';return;}
  const buckets=Array.from({length:36},()=>[0n,0n]);
  let down=0n,up=0n,lan=0n;
  for(const p of points){
    const i=Math.floor((last-p.time)/(step*1000))||0;
    buckets[35-i][p.dir==='upload'?1:0]+=p.size;
    if(p.dir==='upload')up+=p.size;else if(p.dir==='download')down+=p.size;else lan+=p.size;
  }
  const peak=buckets.reduce((n,[a,b])=>a+b>n?a+b:n,0n);
  const text=(tag,value)=>{const node=document.createElement(tag);node.textContent=value;return node;};
  const title=new Set([proto,...[...names].slice(0,3)]);
  const head=text('strong',[...title].map(n=>n.replace(/\s*\?$/,' (port hint)')).join(' · '));
  const chart=text('div','');chart.className='burst-chart';chart.setAttribute('role','img');
  const units=step+'s';
  const summary=[down?'↓ '+bytes(down):'',up?'↑ '+bytes(up):'',lan?'LAN '+bytes(lan):''].filter(Boolean).join('   ');
  const active=buckets.filter(([a,b])=>a+b>0n).length;
  const note=(Number.isFinite(last)?window.whTime.wall(last).slice(5,19).replace('T',' '):stamp)+' · '+points.length+' records · '+active+' active intervals · '+units+' each';
  chart.setAttribute('aria-label',note+' · '+summary);
  for(const [i,[a,b]] of buckets.entries()){
    const col=text('i','');
    col.title=window.whTime.wall(last-(35-i)*step*1000).slice(5,19).replace('T',' ')+' · '+(a+b?bytes(a+b):'No sample');
    for(const n of [a,b]){
      const mark=text('i','');mark.style.height=n?Math.max(4,Number(100n*n/peak))+'%':'0';col.append(mark);
    }
    chart.append(col);
  }
  const detail=text('small',window.whTime.wall(last).slice(11,19)+' · '+(active>1?
    active+' active bars · '+units+' each · Peak '+bytes(peak/BigInt(step))+'/s':'One interval · rate unknown'));
  info.replaceChildren(head,chart,text('b',summary),detail);
}
function coverageBar(r){
  const label=document.createElement('div'),bar=document.createElement('progress');
  label.className='minute-coverage';
  bar.max=r.WindowMinutes;bar.value=Math.min(bar.max,r.ObservedMinutes);
  bar.setAttribute('aria-label','Observed network minutes');
  const note=document.createElement('span');
  note.textContent=bar.value.toLocaleString()+' / '+bar.max.toLocaleString()+' minutes with traffic';
  label.append(bar,note);
  return label;
}
async function comparePeriod(from,to){
  compareJob?.abort();
  const closed=Date.parse(to)>Date.now();
  if(closed){
    from=new Date(Date.parse(from)-60000).toISOString();
    to=new Date(Date.parse(to)-60000).toISOString();
  }
  const job=compareJob=new AbortController(),panel=document.getElementById('comparison');
  panel.hidden=false;panel.textContent='Comparing saved minutes…';
  try{
    const response=await fetch('/?'+new URLSearchParams({dataset:live.dataset.dataset,from,to}),{headers:{'X-Wirehound-Panel':'compare'},cache:'no-store',signal:job.signal});
    if(!response.ok)throw Error();
    const pair=await response.json();
    if(job.signal.aborted)return;
    panel.replaceChildren();
    for(const [i,r] of pair.entries()){
      const tile=document.createElement('article'),heading=document.createElement('strong'),time=document.createElement('small');
      heading.textContent=(i?(closed?'Latest complete minutes':'Selected'):'Previous')+' · '+(r.Usage?bytes(r.Usage.Total):'No observations');
      time.textContent=when(r.Start)+' – '+when(r.End);
      tile.append(heading,time);
      if(r.Usage)tile.append('↓ '+bytes(r.Usage.Download)+'   ↑ '+bytes(r.Usage.Upload));
      tile.append(coverageBar(r));panel.append(tile);
    }
    const note=document.createElement('small');
    if(pair.every(r=>r.Usage&&!r.Usage.Partial)&&Date.parse(to)<=Date.now()){
      const diff=BigInt(pair[1].Usage.Total)-BigInt(pair[0].Usage.Total);
      note.textContent=diff===0n?'Same volume':bytes(diff<0n?-diff:diff)+(diff<0n?' less':' more')+' than the previous period';
    }else note.textContent='Incomplete periods · only recorded traffic shown';
    panel.append(note);
  }catch{if(!job.signal.aborted)panel.textContent='Comparison unavailable. Try again.';}
}

const originalRanks=new Map(),loadedRanks=new Set();
function resetRankings(){
  rankingJob?.abort();
  document.getElementById('quick-progress').hidden=true;
  for(const [pane,original] of originalRanks){
    pane.replaceChildren(...original.childNodes);
    Object.assign(pane.dataset,original.dataset);
  }
  originalRanks.clear();loadedRanks.clear();
}
async function detailedUsage(from,to,pane=document.querySelector('#usage-rankings .pane:not([hidden])')){
  if(!pane||pane.id==='Trend'){document.getElementById('tab-Devices').click();pane=document.getElementById('Devices');}
  rankingJob?.abort();
  const job=rankingJob=new AbortController(),progress=document.getElementById('quick-progress');
  progress.hidden=true;
  document.getElementById('quick-details').hidden=true;
  if(loadedRanks.has(pane))return;
  if(!originalRanks.has(pane))originalRanks.set(pane,pane.cloneNode(true));
  pane.replaceChildren();
  progress.hidden=false;progress.textContent='Reading '+pane.id.toLowerCase()+'…';
  const params=new URLSearchParams(location.search);
  params.set('from',from);params.set('to',to);params.set('dataset',live.dataset.dataset);
  if(usageNetwork)params.set('network',usageNetwork);
  try{
    for(let i=0;i<600&&!job.signal.aborted;i++){
      if(document.hidden||document.body.dataset.page!=='analytics'){await new Promise(done=>setTimeout(done,1000));continue;}
      const r=await fetch('/?'+params,{cache:'no-store',signal:job.signal,headers:{'X-Wirehound-Panel':'rankings','X-Wirehound-Title':pane.id}});
      if(r.status===202){await new Promise(done=>setTimeout(done,160));continue;}
      if(!r.ok)throw Error();
      const doc=new DOMParser().parseFromString(await r.text(),'text/html'),next=doc.getElementById(pane.id);
      if(job.signal.aborted)return;
      if(!next)throw Error();
      next.querySelector('h3').hidden=true;
      pane.replaceChildren(...next.childNodes);Object.assign(pane.dataset,next.dataset);
      if(r.headers.get('X-Wirehound-Detail')){
        const note=document.createElement('p');note.className='note';note.textContent='Older summaries lack this detail. Their traffic appears under Unknown.';pane.prepend(note);
      }
      loadedRanks.add(pane);
      document.getElementById('usage-rankings').hidden=false;
      document.getElementById('quick-details').hidden=true;
      progress.hidden=true;
      document.querySelector('#sort [aria-pressed=true]').click();
      redrawWidgets();return;
    }
    if(!job.signal.aborted)throw Error();
  }catch{if(!job.signal.aborted){progress.hidden=true;const retry=document.getElementById('quick-details');retry.hidden=false;retry.textContent='Retry detailed rankings';}}
}
async function quickHistory(minutes,custom){
  usageMinutes=minutes;
  if(!custom||custom!==usageRange)usagePreset=!custom;
  hourJob?.abort();
  const span=({60:'hour',1440:'day',10080:'week'})[minutes];
  historyJob?.abort();
  const job=historyJob=new AbortController();
  const box=document.getElementById('quick-history'),summary=document.getElementById('quick-totals');
  const plot=document.getElementById('quick-chart'),link=document.getElementById('quick-flows'),details=document.getElementById('quick-details');
  for(const b of usagePeriod.querySelectorAll('[data-min]'))b.setAttribute('aria-pressed',String(Number(b.dataset.min)===minutes));
  resetRankings();usageRange=null;
  const apps=document.getElementById('hour-apps'),compare=document.getElementById('compare-period');
  function clearComparison(){
    compareJob?.abort();compare.hidden=true;
    document.getElementById('comparison').hidden=true;
    document.getElementById('period-coverage').replaceChildren();
  }
  clearComparison();
  apps.replaceChildren();apps.removeAttribute('aria-busy');
  box.querySelector('.section-title .note').textContent=usageNetwork?usageNetwork==='guest'?'Guest network':'Main network':'All devices · saved minute totals';
  if(usageNetwork&&!custom){
    const end=Date.now();
    custom={from:new Date(end-minutes*60000).toISOString(),to:new Date(end).toISOString()};
  }
  box.hidden=minutes===1&&!custom;
  document.getElementById('usage-rankings').hidden=false;
  if(box.hidden){
    if(!document.getElementById('Trend').hidden)hourApps();
    return;
  }
  plot.hidden=!!custom;
  function show(from,to){
    resetRankings();

    usageRange={from,to};
    clearComparison();compare.hidden=!!usageNetwork||Date.parse(to)-Date.parse(from)>7*86400000||Date.parse(to)>Date.now()+60000;
    compare.onclick=()=>comparePeriod(from,to);
    link.href='#flows?'+new URLSearchParams(usageNetwork?{from,to,network:usageNetwork}:{from,to});
    details.textContent='Retry rankings';
    details.onclick=()=>detailedUsage(from,to);
    link.hidden=false;details.hidden=true;
    if(!document.getElementById('Trend').hidden)hourApps(apps);else detailedUsage(from,to);
  }
  if(custom){
    summary.textContent=when(custom.from)+' – '+when(custom.to);
    show(custom.from,custom.to);return;
  }
  plot.replaceChildren();summary.textContent='Reading saved totals…';link.hidden=details.hidden=true;
  try{
    const res=await fetch('/api/v1/trend?'+new URLSearchParams({dataset:live.dataset.dataset,span}),{signal:job.signal,cache:'no-store'});
    if(!res.ok)throw Error();
    const bins=await res.json();
    if(job.signal.aborted)return;
    const width=minutes*60000/bins.length,first=Date.parse(bins[0].Name);
    const peak=Math.max(1,...bins.map(b=>Number(b.Total||0)));
    let up=0n,down=0n,seen=0;
    const select=(start,end,u,d,note)=>{
      const from=new Date(start).toISOString(),to=new Date(end).toISOString();
      summary.replaceChildren();
      for(const v of [bytes(u+d)+' total','↓ '+bytes(d),'↑ '+bytes(u),when(from)+' – '+when(to)+' · '+note]){
        const el=document.createElement('span');el.textContent=v;summary.append(el);
      }
      show(from,to);
    };
    for(const bin of bins){
      const b=document.createElement('button'),start=Date.parse(bin.Name);
      b.title=when(bin.Name)+' · '+(bin.Total?bytes(bin.Total):'No observation');
      b.setAttribute('aria-label',b.title);
      if(bin.Total){
        const u=BigInt(bin.Upload),d=BigInt(bin.Download);
        seen++;up+=u;down+=d;
        b.style.setProperty('--bar-height',Math.max(7,Number(bin.Total)*100/peak)+'%');
        const part=document.createElement('span');part.style.height=Number(d)*100/Math.max(1,Number(bin.Total))+'%';
        const column=document.createElement('i');
        column.className='bar-column';column.append(part);b.append(column);
        b.onclick=()=>{
          const again=b.getAttribute('aria-pressed')==='true';
          for(const other of plot.children)other.setAttribute('aria-pressed','false');
          if(again)all();else{b.setAttribute('aria-pressed','true');select(start,start+width,u,d,'Tap again for full range');}
        };
      }else b.disabled=true;
      plot.append(b);
    }
    function all(){select(first,first+minutes*60000,up,down,seen+'/'+bins.length+' intervals observed');}
    if(seen)all();else summary.textContent='No observations in this range.';
  }catch(e){if(!job.signal.aborted)summary.textContent='History unavailable. Select the period to retry.';}
}
if(usagePeriod){
  const investigation=document.getElementById('investigate-period');
  if(investigation)investigation.replaceChildren(...[...usagePeriod.children].map(b=>b.cloneNode(true)));
  const params=new URLSearchParams(location.search);
  const delta=(Date.parse(params.get('to'))-Date.parse(params.get('from')))/60000;
  for(const [bar,page] of [[usagePeriod,'analytics'],[investigation,'investigate']]){
    if(!bar)continue;
    if(bar===investigation&&live){
      const apply=(from,to)=>{
        const q=traceParams();
        q.delete('from');q.delete('to');q.delete('span');
        if(from&&to){q.set('from',from);q.set('to',to);}
        openTrace(q);
      };
      for(const b of bar.children)b.onclick=()=>{
        const now=Date.now(),minutes=Number(b.dataset.min);
        if(minutes===1){const q=traceParams();q.delete('from');q.delete('to');q.set('span','minute');return openTrace(q);}
        apply(new Date(now-minutes*60000).toISOString(),new Date(now).toISOString());
      };
      whCalendar(bar,apply,()=>apply(),false,()=>{
        const q=traceParams();
        return q.has('from')&&q.has('to')?{start:Date.parse(q.get('from')),end:Date.parse(q.get('to'))}:null;
      });
      continue;
    }
    const inline=bar===usagePeriod&&live&&document.getElementById('history-card')&&![...params.keys()].some(k=>k!=='dataset'&&params.get(k));
    const apply=(a,b)=>inline?quickHistory(a?(Date.parse(b)-Date.parse(a))/60000:1,a?{from:a,to:b}:null):useRange(page,a,b);
    for(const b of bar.children){
      const minutes=Number(b.dataset.min);
      b.setAttribute('aria-pressed',String(minutes===(delta||(live?1:0))));
      b.onclick=()=>{
        if(inline&&[1,60,1440,10080].includes(minutes))return quickHistory(minutes);
        if(minutes===1&&live)return apply();
        const end=inline?(Math.floor(Date.now()/60000)+1)*60000:Date.now();apply(new Date(end-minutes*60000).toISOString(),new Date(end).toISOString());
      };
    }
    whCalendar(bar,apply,()=>apply(),!!inline,()=>usageRange&&({start:Date.parse(usageRange.from),end:Date.parse(usageRange.to)}));
  }
}
whCalendar(document.getElementById('ranges'),(a,b)=>useRange('overview',a,b));
let hourJob;
async function hourApps(box=document.querySelector('#hour-apps')){
  const board=document.querySelector('#local');
  if(!box||!board||!document.querySelector('#live'))return;
  const params=new URLSearchParams(location.search);
  const end=new Date(usageRange?.to||params.get('to')||Date.now());
  const start=new Date(usageRange?.from||params.get('from')||end-60000);
  const args=new URLSearchParams({dataset:board.dataset.dataset,from:start.toISOString(),to:end.toISOString(),span:end-start>=86400000?'apps':'window'});
  for(const [k,v] of new URLSearchParams(location.search))if(v&&['scope','client','country','domain','service','protocol','direction','q','category'].includes(k))args.set(k,v);
  if(usageNetwork)args.set('network',usageNetwork);
  hourJob?.abort();
  const job=hourJob=new AbortController();
  box.setAttribute('aria-busy','true');box.textContent='Reading applications…';
  try{
    let result;
    for(;;){
      if(document.hidden||document.body.dataset.page!=='analytics'){await new Promise(done=>setTimeout(done,1000));if(job.signal.aborted)return;continue;}
      const res=await fetch('/api/v1/inspector?'+args,{cache:'no-store',signal:job.signal});
      if(res.status===202){
        await new Promise(resolve=>setTimeout(resolve,args.get('span')==='apps'?150:300));
        if(job.signal.aborted||!box.isConnected||box.closest('.pane')?.hidden)return;
        continue;
      }
      if(!res.ok)throw Error();
      result=await res.json();break;
    }
    if(job.signal.aborted)return;
    const usage=result.Usage;
    if(usageNetwork&&usage){
      const totals=document.getElementById('quick-totals');
      totals.replaceChildren();
      for(const text of [bytes(usage.Total)+' total','↓ '+bytes(usage.Download),'↑ '+bytes(usage.Upload),when(start.toISOString())+' – '+when(end.toISOString())]){
        const stat=document.createElement('span');stat.textContent=text;totals.append(stat);
      }
    }
    if(usageRange&&!usageNetwork)document.getElementById('period-coverage').replaceChildren(coverageBar(result));
    args.delete('span');
    const groups=new Map();
    for(const site of usage?.Sites||[]){
      const name=site.Other?'Other':site.Service==='Unknown'?site.Domain:site.Service;
      const item=groups.get(name)||{up:0n,down:0n,site,name};
      item.up+=BigInt(site.Upload);item.down+=BigInt(site.Download);
      groups.set(name,item);
    }
    box.textContent=groups.size?when(start.toISOString())+' – '+when(end.toISOString())+' · '+bytes(usage.Total)+(result.MissingDetail?' · Partial history':''):'No retained applications in this period.';
    if(groups.size){
      const caption=document.createElement('div');caption.className='rank-period';
      caption.textContent=box.textContent;box.replaceChildren(caption);
      const header=document.createElement('div');header.className='hour-app hour-label';
      for(const title of ['Application','↓ Down','↑ Up','Total']){
        const h=document.createElement('button'),key=['name','down','up','total'][header.children.length];
        h.type='button';h.textContent=title;header.append(h);
        h.onclick=()=>{
          const asc=h.dataset.order?h.dataset.order!=='asc':key==='name';
          header.querySelectorAll('button').forEach(b=>{delete b.dataset.order;b.removeAttribute('aria-description');});
          h.dataset.order=asc?'asc':'desc';h.setAttribute('aria-description',asc?'Ascending':'Descending');
          const rows=[...box.querySelectorAll('.hour-app:not(.hour-label)')];
          rows.sort((a,b)=>(asc?1:-1)*(key==='name'?a.dataset.name.localeCompare(b.dataset.name):Number(BigInt(a.dataset[key])-BigInt(b.dataset[key]))));
          box.append(...rows);
        };
        if(key==='total')h.dataset.order='desc';
      }
      box.append(header);
    }
    for(const item of [...groups.values()].sort((a,b)=>Number(b.up+b.down-a.up-a.down))){
      const row=document.createElement(item.site.Other?'div':'a');
      row.className='hour-app';Object.assign(row.dataset,{name:item.name,up:item.up,down:item.down,total:item.up+item.down});
      if(!item.site.Other){
        const q=new URLSearchParams(args);q.delete('layout');
        q.set(item.site.Service==='Unknown'?'domain':'service',item.name);
        row.href='#flows?'+q;
        row.title='View matching flows for this period';
      }
      for(const [value,cls] of [[item.name,''],['↓ '+bytes(item.down),'lan-down'],['↑ '+bytes(item.up),'lan-up'],[bytes(item.up+item.down),'']]){
        const n=document.createElement('span');n.textContent=value;n.className=cls;row.append(n);
      }
      if(window.serviceBadge)row.firstElementChild.prepend(window.serviceBadge(item.site));
      const share=document.createElementNS('http://www.w3.org/2000/svg','svg');
      share.setAttribute('viewBox','0 0 1000 4');share.setAttribute('preserveAspectRatio','none');share.setAttribute('aria-hidden','true');
      const max=BigInt(usage.Total)||1n;
      for(const [size,colour] of [[item.up+item.down,'#b29bf9'],[item.down,'#5ce1bd']]){
        const fill=document.createElementNS(share.namespaceURI,'rect');
        fill.setAttribute('width',String(size*1000n/max));fill.setAttribute('height','4');fill.setAttribute('fill',colour);share.append(fill);
      }
      row.lastElementChild.append(share);
      box.append(row);
    }
  }catch{if(job.signal.aborted)return;box.textContent='Application breakdown unavailable for this period.';}
  finally{if(!job.signal.aborted)box.removeAttribute('aria-busy');}
}

const pluginPanel=document.getElementById('plugins');
if (pluginPanel) {
  const dialog=document.getElementById('plugin-confirm');
  const feedback=document.getElementById('plugin-feedback');
  const copy={
    install:'Only the package approved for this build will be installed. It stays disabled until you enable it.',
    enable:'This starts local inspection of new traffic. No traffic is blocked or sent to the internet.',
    disable:'Stop inspection immediately. Your rules and history stay on this device.',
    remove:'Delete the installed plugin files. Your saved rules and previous findings stay on this device.'
  };
  let pending;
  const review=(card,action,file)=>{
    const name=card.querySelector('h3').textContent;
    const verb=action[0].toUpperCase()+action.slice(1);
    document.getElementById('plugin-title').textContent=verb+' '+name+'?';
    document.getElementById('plugin-prompt').textContent=(file?file.name+' · ':'')+copy[action]+(card.dataset.plugin==='suricata'&&action==='enable'?' Additional inspection uses CPU and memory. Review engine status after starting.':'');
    document.getElementById('plugin-apply').textContent=verb;
    pending={id:card.dataset.plugin,action,file};
    dialog.returnValue="";
    dialog.returnValue='';
    dialog.showModal();
  };
  for(const card of pluginPanel.querySelectorAll('[data-plugin]')){
    const input=card.querySelector('input');
    if(input)input.onchange=()=>{
      const file=input.files[0];
      input.value='';
      if(!file)return;
      if(file.size>20971520||!file.size){feedback.textContent='Choose a non-empty .whp file up to 20 MiB.';return;}
      review(card,'install',file);
    };
    card.onclick=event=>{
      const action=event.target.dataset.action;
      if(action==='file')input.click();
      else if(action==='rules')window.whSettings.go('plugin-rules');
      else if(action)review(card,action);
    };
  }
  dialog.onclose=async()=>{
    if(dialog.returnValue!=='apply'||!pending)return;
    const {id,action,file}=pending;
    pending=null;
    const visit=window.whSettings.visit;
    const buttons=pluginPanel.querySelectorAll('[data-action]');
    buttons.forEach(b=>b.disabled=true);
    feedback.textContent='Applying local change…';
    try {
      const headers={'X-Wirehound-CSRF':updates.dataset.csrf};
      if(action==='remove')headers['X-Wirehound-Remove']='confirm';
      const res=await fetch('/api/v1/plugins/'+id+'/'+action,{method:'POST',headers,body:file||null});
      if(!res.ok){feedback.textContent=(await res.json()).message;return;}
      if(window.whSettings.visit!==visit){
        feedback.textContent='Plugin changed. Reload to see its current state.';
        return;
      }
      history.replaceState(history.state,'','#module-'+id);
      location.reload();
    } catch {feedback.textContent='Could not confirm the change. Refresh Settings to check the plugin.';}
    finally {buttons.forEach(b=>b.disabled=false);}
  };
}
// The history strip reads only two counters per active minute. It does not
// widen the live topology query or turn long intervals into packet searches.
const chart=document.querySelector('#trend-chart'), ranges=document.querySelector('#ranges');
let trendRequest,savedOverview,trendMode='minute';
function bytes(n){
  const v=BigInt(n);
  for(const [scale,label] of [[1000000000000n,'TB'],[1000000000n,'GB'],[1000000n,'MB'],[1000n,'KB']]){
    if(v>=scale)return (Number((v*10n+scale/2n)/scale)/10).toLocaleString()+' '+label;
  }
  return v+' B';
}
function when(value){return window.whTime.when(value);}
let trendAt=0;
async function trend(span,background=false){
  trendAt=Date.now();
  trendMode=span;
  trendRequest?.abort();
  trendRequest=new AbortController();
  for(const b of ranges.children)b.setAttribute('aria-pressed',String(b.dataset.span===span));
  const readout=document.querySelector('#trend-readout');
  if(!background)chart.replaceChildren();
  chart.hidden=span==='minute';
  document.body.classList.toggle('past',!chart.hidden);
  if(!background)readout.textContent=chart.hidden?'':'Reading totals…';
  const overview=document.getElementById('live-overview');
  const job=trendRequest;
  if(chart.hidden){
    if(savedOverview){overview.replaceChildren(...savedOverview.childNodes);savedOverview=null;drawPins();redrawWidgets();}
    return;
  }
  if(!savedOverview)savedOverview=overview.cloneNode(true);
  if(!background)overview.replaceChildren();
  const loading=document.createElement('p');loading.className='note';loading.textContent='Matching traffic and countries to this period…';if(!background)overview.append(loading);
  try{
    const response=await fetch('/api/v1/trend?'+new URLSearchParams({dataset:live.dataset.dataset,span}),{signal:trendRequest.signal});
    if(!response.ok)throw Error();
    const bins=await response.json();
    if(span!==trendMode||job.signal.aborted)return;
    chart.replaceChildren();
    const peak=Math.max(1,...bins.map(b=>Number(b.Total)));
    let down=0n,up=0n,count=0;
    for(const bin of bins){
      const b=document.createElement('button');
      const label=when(bin.Name)+' · '+(bin.Total?'↓ '+bytes(bin.Download)+'   ↑ '+bytes(bin.Upload):'No observations');
      b.title=label;b.setAttribute('aria-label',label);
      if(bin.Total){
        count++;up+=BigInt(bin.Upload);down+=BigInt(bin.Download);
        b.style.setProperty('--bar-height',Math.max(6,Number(bin.Total)*100/peak)+'%');
        const part=document.createElement('span');part.style.height=Number(bin.Download)*100/Math.max(1,Number(bin.Total))+'%';
        const column=document.createElement('i');
        column.className='bar-column';column.append(part);b.append(column);
      }else b.className='gap';
      b.onclick=()=>{readout.textContent=label;};
      chart.append(b);
    }
    readout.textContent=when(bins[0].Name)+' → now · All devices · '+(count?'↓ '+bytes(down)+'   ↑ '+bytes(up)+' · '+count+'/'+bins.length+' intervals observed':'No observations yet')+' · Select a bar for details';
    const start=Date.parse(bins[0].Name);
    const minutes={hour:60,day:1440,week:10080,month:43200}[span];
    const range=new URLSearchParams({dataset:live.dataset.dataset,from:new Date(start).toISOString(),to:new Date(start+minutes*60000).toISOString()});
    for(let i=0;i<600&&!job.signal.aborted;i++){
      const response=await fetch('/?'+range,{signal:job.signal,cache:'no-store',headers:{'X-Wirehound-Trend':'1'}});
      if(response.status===202){await new Promise(done=>setTimeout(done,250));continue;}
      if(!response.ok)throw Error();
      const doc=new DOMParser().parseFromString(await response.text(),'text/html');
      if(job.signal.aborted)return;
      const view=doc.getElementById('live-overview');
      if(!view)throw Error();
      overview.replaceChildren(...view.childNodes);
      drawPins();redrawWidgets();return;
    }
    if(!job.signal.aborted)throw Error();
  }catch(e){if(e.name!=='AbortError')loading.textContent='Matching summary unavailable. Select the period to retry.';}
}
// Start only visible history panels. Keep explicit links and later choices.
let startedTrend=false,startedUsage=false;
function defaultHour(){
  if(!live||!ranges||[...new URLSearchParams(location.search)].some(([k,v])=>k!=='dataset'&&v))return;
  const page=document.body.dataset.page;
  if(page==='overview'&&!startedTrend){startedTrend=true;trend('hour');}
  if(page==='analytics'&&usagePeriod&&!startedUsage){startedUsage=true;quickHistory(60);}
}
window.addEventListener('hashchange',defaultHour);
queueMicrotask(defaultHour);
if(ranges) ranges.onclick=e=>{if(e.target.dataset.span)trend(e.target.dataset.span);};
// Investigate keeps its range in the tab link so it never reloads unrelated panels.
const trace=document.querySelector('#trace-search');
let traceRequest;
function traceParams(){
  const hash=dashboardHash();
  return new URLSearchParams(hash.startsWith('#investigate?')?hash.split('?')[1]:location.search);
}
function openTrace(params){
  params.delete('dataset');
  const target='#investigate'+(params.size?'?'+params:'');
  if(location.hash===target)loadInvestigation();
  else location.hash=target;
}
async function loadInvestigation(){
  if(!trace||!live)return;
  const q=traceParams(),current=dashboardHash();
  traceNetwork(q.get('network')||'');
  q.set('dataset',live.dataset.dataset);
  if(!q.has('from')&&!q.has('to')&&q.get('span')!=='minute'){
    const now=Date.now();q.set('from',new Date(now-3600000).toISOString());q.set('to',new Date(now).toISOString());
  }
  q.delete('span');
  const range=(Date.parse(q.get('to'))-Date.parse(q.get('from')))/60000;
  for(const b of document.querySelectorAll('#investigate-period [data-min]')){
    b.setAttribute('aria-pressed',String(Number(b.dataset.min)===(range||1)));
  }
  traceRequest?.abort();
  const job=traceRequest=new AbortController(),status=document.getElementById('trace-status');
  status.hidden=false;status.textContent='Reading transfers…';
  try{
    const page=new URLSearchParams(q),proof=new Set();
    let doc,count=0,expired=false,span=15;
    for(let part=0;part<3000;part++){
      const headers={'X-Wirehound-Panel':'investigation'};
      if(span<15)headers['X-Wirehound-Span']=String(span);
      const res=await fetch('/?'+page,{headers,cache:'no-store',signal:job.signal});
      if(res.status===503&&span>1&&page.has('from')&&page.has('to')){span=Math.floor(span/2);continue;}
      if(res.status===410&&doc){expired=true;break;}
      if(!res.ok)throw Error(String(res.status));
      const chunk=new DOMParser().parseFromString(await res.text(),'text/html');
      if(job.signal.aborted||dashboardHash()!==current)return;
      if(!doc){
        doc=chunk;
        for(const id of ['transfers','attribution']){
          const section=doc.getElementById(id);
          section.querySelector('h3').hidden=true;
          for(const row of section.querySelectorAll('.row')){
            if(id==='transfers')count++;else proof.add(row.textContent);
          }
        }
      }else{
        for(const row of chunk.querySelectorAll('#transfers .row,#attribution .row')){
          const id=row.parentNode.id;
          if(id==='transfers'&&count<100){doc.getElementById(id).append(row);count++;}
          if(id==='attribution'&&proof.size<50&&!proof.has(row.textContent)){proof.add(row.textContent);doc.getElementById(id).append(row);}
        }
      }
      const before=res.headers.get('X-Wirehound-Before');
      if(!before||count>=100)break;
      if(Date.parse(before)>=Date.parse(page.get('to')))throw Error('cursor');
      page.set('to',before);
      status.textContent='Searching back to '+when(before)+' · '+count+' matches';
      await new Promise(done=>setTimeout(done,45));
    }
    if(job.signal.aborted||dashboardHash()!==current)return;
    for(const id of ['transfers','attribution']){
      const target=document.getElementById(id),src=doc.getElementById(id);
      if(src.querySelector('.row'))src.querySelector('p:not(.note)')?.remove();
      const scroll=target.scrollTop;
      target.replaceChildren(...src.childNodes);target.scrollTop=scroll;
    }
    digest();
    if(q.has('to')&&Number.isInteger(range)&&range>0)traceInterval(q,job);
    status.hidden=!q.has('to');
    status.textContent=status.hidden?'':when(q.get('from'))+' – '+when(q.get('to'))+(expired?' · Earlier detail expired':'');
  }catch(error){
    if(job.signal.aborted||dashboardHash()!==current)return;
    status.textContent=error.message==='410'?'This history has expired. Choose a more recent range.':'Could not load this range. Try a shorter interval or clear the search.';
    for(const id of ['transfers','attribution']){
      const pane=document.getElementById(id);
      pane.replaceChildren(pane.querySelector('h3'));
    }
    document.getElementById('case-summary').replaceChildren();
  }
}
if(trace&&live){
  const routeTrace=()=>{
    if(!/^#investigate(?:[?]|$)/.test(location.hash)){traceRequest?.abort();return;}
    trace.elements.trace.value=traceParams().get('q')||'';
    loadInvestigation();
  };
  window.addEventListener('hashchange',routeTrace);
  queueMicrotask(routeTrace);
}
if(trace)trace.onsubmit=e=>{
  e.preventDefault();
  if(live){
    const params=traceParams(),term=trace.elements.trace.value.trim();
    if(term)params.set('q',term);else params.delete('q');
    return openTrace(params);
  }
  const url=new URL(location.href);
  url.searchParams.set('q',trace.elements.trace.value.trim());url.hash='investigate';location.assign(url);
};
// Recent transfers is deliberately capped. Rank pairs from the same interval
// as Flows, using retained summaries and the server's bounded scan cache.
async function traceInterval(filters,job){
  const box=document.getElementById('case-summary'),q=new URLSearchParams(filters);
  q.set('span','window');
  const label=document.createElement('p');
  label.textContent='Ranking connections for this period…';
  box.replaceChildren(label);
  try{
    for(let i=0;i<600&&!job.signal.aborted;i++){
      const res=await fetch('/api/v1/inspector?'+q,{signal:job.signal,cache:'no-store'});
      if(res.status===202){await new Promise(done=>setTimeout(done,300));continue;}
      if(!res.ok)throw Error();
      const report=await res.json();
      if(job.signal.aborted)return;
      const pairs=report.Connections||[];
      label.textContent=(pairs.length?'Largest connections in this period':'No retained connections for this period')+
        (report.Limited||report.MissingDetail||report.ObservedMinutes<report.WindowMinutes?' · Partial coverage':'');
      for(const f of pairs.slice(0,5)){
        const link=document.createElement('a'),params=new URLSearchParams(filters);
        params.delete('dataset');params.set('q',f.To);params.set('client',f.From);params.set('scope',f.Scope);
        link.href='#investigate?'+params;link.title=f.From+' ↔ '+f.To;
        for(const value of [(f.FromName||f.From)+' ↔ '+(f.Domain||f.ToName||f.To),f.Service||f.Provider||(f.Domain?f.To:''),bytes(f.Bytes)]){
          const part=document.createElement('span');part.textContent=value;link.append(part);
        }
        box.append(link);
      }
      return;
    }
    throw Error();
  }catch{if(!job.signal.aborted)label.textContent='Interval ranking unavailable. Recent transfers below show a sample only.';}
}
function digest(){
  const alertGroups=new Map();
  for(const label of document.querySelectorAll('#signatures > article .alert-level[data-related]')){
    const key=label.dataset.related;
    if(!key||label.dataset.priority==='High priority')continue;
    if(!alertGroups.has(key))alertGroups.set(key,[]);
    alertGroups.get(key).push(label.closest('article'));
  }
  for(const [first,...related] of alertGroups.values()){
    if(!related.length)continue;
    const fold=document.createElement('details'),title=document.createElement('summary');
    fold.className='alert-related';
    title.textContent=related.length+' earlier '+(related.length===1?'alert':'alerts')+' · same source and rule';
    fold.append(title,...related);
    first.after(fold);
  }
  const list=document.getElementById('signatures');
  if(list&&!archive&&!list.dataset.sorted){
    list.dataset.sorted='true';
    const urgent=[],review=[],watches=[],routine=[];
    for(const row of list.querySelectorAll(':scope > article')){
      const label=row.querySelector('.alert-level');
      const target=label?.dataset.priority==='High priority'?urgent:
        row.querySelector('[data-country-events]')?watches:label?.dataset.routine?routine:review;
      const history=row.nextElementSibling;
      target.push(row);
      if(history?.classList.contains('alert-related'))target.push(history);
      // Leave the action and evidence link visible. Keep the longer
      // technical context available on demand for native notices.
      if(row.querySelector('.alert-device')&&target===review){
        const detail=document.createElement('details'),summary=document.createElement('summary');
        detail.className='alert-context';
        summary.textContent='Details';
        detail.append(summary);
        const body=row.querySelector('strong').parentElement;
        body.querySelector('form').after(detail);
        detail.append(...body.querySelectorAll(':scope > :is(.alert-original,.alert-meta,.app-estimate,[data-associate],.incident-signals)'));
      }
    }
    list.append(...urgent,...review);
    if(!urgent.length&&!review.length&&!list.querySelector('.alert-empty')){
      const empty=document.createElement('p');
      empty.className='alert-empty';
      empty.textContent='No device or security alerts to review on this page.';
      list.append(empty);
    }
    for(const [items,kind,text] of [[watches,'alert-watches','Watched locations'],[routine,'alert-routine','Earlier activity']]){
      if(!items.length)continue;
      const fold=document.createElement('details'),title=document.createElement('summary');
      fold.className=kind;
      title.textContent=text;
      fold.append(title,...items);
      list.append(fold);
    }
  }
  for(const p of document.querySelectorAll('.alert-short:not([data-short])')){
    const code=p.closest('article')?.querySelector('[data-country-events]')?.dataset.countryEvents;
    const country=code&&window.countryShapes?.[code]?.[3];
    if(country)p.previousElementSibling.textContent='Watched location · '+country+' ('+code+')';
    p.dataset.short='true';
    p.textContent=p.textContent.replace(/\d{4}-\d\d-\d\dT[0-9:.]+Z/g,stamp=>window.whTime.wall(stamp).slice(5,19).replace('T',' '));
    p.dataset.zoned='true';
  }
  const cards=document.querySelectorAll('#signatures > .alert-event').length;
  const alerts=document.querySelectorAll('#signatures .alert-event').length;
  const heading=document.querySelector('#signatures > h3 b');
  if(heading)heading.textContent=String(archive?alerts:cards);
  const badge=document.getElementById('alert-count');
  if(badge&&!archive&&!inboxOffset){
    const findings=document.querySelectorAll('#findings .finding').length;
    const count=cards+findings;
    const older=!!document.querySelector('#inbox-list [data-inbox-step="1"]');
    badge.hidden=!count&&!older;
    badge.textContent=count?String(count):older?'…':'';
    badge.title=older&&!count?'Older records may need review':'To review on this page · '+cards+' alerts · '+findings+' privacy findings';
  }
  for(const line of document.querySelectorAll('#findings .finding p,#signatures .alert-event p,#attribution .row span')){
    if(line.dataset.zoned)continue;
    line.dataset.zoned='true';
    for(const n of line.childNodes)if(n.nodeType===Node.TEXT_NODE){
      n.data=n.data.replace(/\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z| UTC|(?= – ))/g,(raw,d,t)=>{
        const value=Date.parse(d+'T'+t+'Z');
        return Number.isFinite(value)?window.whTime.stamp(value):raw;
      });
    }
  }
  window.localBoard?.decorateRankings();
  const box=document.querySelector('#case-summary');
  if(!box)return;
  const rows=[...document.querySelectorAll('#transfers .row')],traces=new Map();
  const groups=new Map();
  for(const row of rows){
    const a=row.querySelector('a'),info=row.querySelector('span');
    if(!a||!info||info.querySelector('.burst-chart'))continue;
    if(live&&a.search){
      const q=new URL(a.href).searchParams;q.delete('dataset');
      if(dashboardHash().startsWith('#investigate')){const original=traceParams();original.delete('dataset');original.set('q',q.get('q'));a.href='#investigate?'+original;}
      else a.href='#investigate?'+q;
    }
    const [stamp,dir,raw,proto,domain,...rest]=info.textContent.split(' · ');
    const service=rest.join(' · ');
    if(!raw||!/^\d+ B$/.test(raw))continue;
    const label=a.textContent;
    const [clientIP,remoteIP]=label.split(' ↔ ');
    if(remoteIP){
      a.title=label;
      const resolved=domain&&domain!=='Unknown'?domain:service.startsWith('Possible ')?service.split(' · ')[0]:service.startsWith('Network ')?service.split(' · AS registered')[0]:'';
      a.textContent=(row.dataset.clientName||clientIP)+' ↔ '+(resolved||remoteIP);
    }
    const x=groups.get(label)||{total:0n,href:a.href,protocols:new Set()};
    x.total+=BigInt(raw.split(' ')[0]);
    x.protocols.add(domain&&domain!=='Unknown'?domain:service&&service!=='Unknown'?service:proto);
    groups.set(label,x);
    const time=Date.parse(stamp.replace(' ','T').replace(' UTC','Z'));
    // One row per endpoint pair and transport, using observed end times only.
    const key=JSON.stringify([row.dataset.scope,label,proto]);
    let series=traces.get(key);
    if(!series){
      series={info,points:[],names:new Set(),stamp,proto,link:a,client:row.dataset.clientName||clientIP,remoteIP,domains:new Set()};
      traces.set(key,series);
    }
    if(domain&&domain!=='Unknown')series.domains.add(domain);
    for(const v of [domain,service])if(v&&v!=='Unknown')series.names.add(v);
    series.points.push({time:Date.parse(row.dataset.at)||time,size:BigInt(raw.split(' ')[0]),dir});
    if(series.info!==info){row.remove();continue;}
    if(live&&['upload','download'].includes(dir)&&label.includes(' ↔ ')&&!row.querySelector('.endpoint-open')){
      const [client,peer]=label.split(' ↔ ');
      const launch=endpointButton({client,peer,scope:row.dataset.scope,at:row.dataset.at||(Number.isFinite(time)?new Date(time).toISOString():undefined)});
      const left=document.createElement('div');a.replaceWith(left);left.append(a,launch);
    }
  }
  for(const series of traces.values()){
    if(series.remoteIP&&series.domains.size){
      const name=series.domains.size===1?[...series.domains][0]:series.remoteIP+' ('+series.domains.size+' domains)';
      series.link.textContent=series.client+' ↔ '+name;
    }
    renderConversation(series);
  }
  if(!groups.size&&rows.some(r=>r.querySelector('a')))return;
  box.replaceChildren();
  const title=document.createElement('p');title.textContent=groups.size?'Largest connections in the latest '+rows.length+' transfers · select to trace a peer':'No matching transfers. Clear filters or choose another time.';box.append(title);
  for(const [name,x] of [...groups].sort((a,b)=>Number(b[1].total-a[1].total)).slice(0,5)){
    const a=document.createElement('a');a.href=x.href;
    for(const text of [name,[...x.protocols].slice(0,3).join(' / '),bytes(x.total)]){
      const part=document.createElement('span');part.textContent=text;a.append(part);
    }
    box.append(a);
  }
}
function setupFilters(){
  const dates=['from','to'].map(name=>({field:{value:new URLSearchParams(location.search).get(name)}}));
  const period=document.querySelector('.period');
  if(period)period.firstChild.textContent=dates.map(({field},i)=>field.value?when(field.value):i?'now':'start').join(' → ')+' · ';
  const keep=document.querySelector('.retention');
  if(keep){
    const parts=keep.textContent.match(/Detail from (\S+) · older summaries at (\S+) · expired before (\S+)/);
    if(parts){
      keep.title=keep.textContent;keep.replaceChildren();
      for(const label of ['◷ Detail since '+when(parts[1]),'▥ Older data · '+parts[2].replace(/m0s$/,' min'),'◴ Earliest '+when(parts[3])]){
        const tag=document.createElement('span');tag.textContent=label;keep.append(tag);
      }
    }
  }
}
setupFilters();digest();drawPins();
const navArt=['M1 7L8 1L15 7V15H10V10H6V15H1Z','M1 9H4V15H1ZM6 5H9V15H6ZM11 1H14V15H11Z','M7 1H9V3H12V6H13V11H15V13H1V11H3V6H4V3H7ZM6 14H10V16H6Z','M3 1H10V3H12V10H11L16 14L14 16L9 12H3V10H1V3H3ZM4 4V9H9V4Z','M1 3H4V1H7V3H15V5H7V7H4V5H1ZM1 11H9V9H12V11H15V13H12V15H9V13H1Z'];
navArt.splice(2,0,'M1 3H12V1L16 5L12 9V7H1ZM15 10H5V8L1 12L5 16V14H15Z');
document.querySelectorAll('.main-nav a').forEach((a,i)=>{
 const icon=document.createElementNS('http://www.w3.org/2000/svg','svg');
 icon.setAttribute('viewBox','0 0 16 16');icon.setAttribute('aria-hidden','true');
 const path=document.createElementNS(icon.namespaceURI,'path');path.setAttribute('fill-rule','evenodd');
 path.setAttribute('d',navArt[i]);icon.append(path);a.prepend(icon);
});

document.querySelectorAll('.criteria a,.period a').forEach(a=>a.addEventListener('click',()=>a.hash=location.hash.split('?')[0]));

function updatePlan(id,path,source,host,frequency){
  const button=document.getElementById(id);
  if(!updates||!button)return;
  const result=document.getElementById(id+'-result');
  let enabled=false;
  async function load(change=false){
    button.disabled=true;
    try{
      const headers={'X-Wirehound-CSRF':updates.dataset.csrf};
      if(change)headers['X-Wirehound-Source']=enabled?'offline':source;
      const res=await fetch('/api/v1/'+path+'/schedule',{method:change?'POST':'GET',headers});
      const state=await res.json();
      if(!res.ok)throw Error(state.message||'Reload to check the schedule.');
      enabled=state.enabled;
      button.textContent=enabled?'Turn off '+frequency:'Enable '+frequency+'…';
      const available=id!=='weekly'||document.getElementById('application-intelligence');
      button.disabled=!available&&!enabled;
      result.textContent=[enabled?'On':'Off',!available?'Requires Applications':state.result,
        state.last>0?new Date(state.last*1000).toLocaleString():''].filter(Boolean).join(' · ');
      if(change&&enabled)setTimeout(()=>load(),10000);
    }catch(e){result.textContent=e.message;button.textContent='Reload to check';button.disabled=false;button.onclick=()=>location.reload();}
  }
  button.onclick=async()=>{
    if(enabled||await whConfirm('Allow Wirehound to contact '+host+' over the internet now and '+frequency+' when due? The publisher sees your public IP. No traffic records are sent.'))load(true);
  };
  load();
}
updatePlan('daily','reputation','spamhaus-daily','www.spamhaus.org','daily');
updatePlan('weekly','applications','github-weekly','codeload.github.com','weekly');

const ruleDaily=document.querySelector('#rule-daily');
if(ruleDaily&&updates){
  const message=document.querySelector('#rule-publisher');
  async function ruleSchedule(action='schedule-status',pin=''){
    ruleDaily.disabled=true;
    try{
      const res=await fetch('/api/v1/packet-rules',{method:'POST',headers:{
        'X-Wirehound-CSRF':updates.dataset.csrf,'X-Wirehound-Source':action,'X-Wirehound-Publisher':pin}});
      const s=await res.json();
      if(!res.ok){message.textContent=s.message;return;}
      message.textContent=[s.URL,s.Enabled?'Daily internet access enabled':'Offline',s.Revision?'Revision '+s.Revision:'',s.Result].filter(Boolean).join(' · ');
      ruleDaily.textContent=s.Enabled?'Turn off signed updates':'Enable daily signed updates…';
      ruleDaily.hidden=false;
      ruleDaily.onclick=async()=>{
        if(s.Enabled||await whConfirm('Allow daily HTTPS requests to '+s.URL+' and its .sig file? The publisher sees your public IP. New signed revisions replace the entire active rule list. Turn off this schedule before editing manually.'))
          ruleSchedule(s.Enabled?'schedule-off':'schedule-on',s.Source);
      };
    }catch{message.textContent='Unable to confirm schedule. Reload to check.';}
    finally{ruleDaily.disabled=false;}
  }
  ruleSchedule();
}

document.addEventListener('click',event=>{
  const dialog=event.target;
  if(!(dialog instanceof HTMLDialogElement)||!dialog.open)return;
  const {left,right,top,bottom}=dialog.getBoundingClientRect();
  if(event.clientX<left||event.clientX>=right||event.clientY<top||event.clientY>=bottom)dialog.close('cancel');
},true);

// Keep the evidence for this event stable across refreshes of the alert list.
document.addEventListener('click',async event=>{
  const button=event.target.closest('button[data-alert]');
  if(!button)return;
  const dialog=document.getElementById('alert-case'),body=dialog.querySelector('.report-scroll');
  const line=(tag,text)=>{
    const node=document.createElement(tag);
    node.textContent=text;body.append(node);
  };
  body.replaceChildren();
  const card=button.closest('article');
  const heading=card.querySelector('strong').textContent;
  line('strong',heading);
  const device=card.querySelector('.alert-device')?.textContent;
  if(device)line('small',device);
  body.scrollTop=0;
  line('p','Looking up the alert…');
  for(const detail of card.querySelectorAll('.alert-meta,.action-callout'))body.append(detail.cloneNode(true));
  if(button.dataset.advice)line('small',button.dataset.advice);
  const job=new AbortController();
  dialog.onclose=()=>job.abort();
  dialog.showModal();
  if(button.dataset.client){
    const nearby=document.createElement('button'),note=document.createElement('small');
    nearby.textContent='Check nearby apps';
    body.append(nearby,note);
    nearby.onclick=async()=>{
      nearby.disabled=true;
      note.textContent='Checking the same device…';
      const {client,scope,dataset,at}=button.dataset,t=Date.parse(at);
      const query=new URLSearchParams({dataset,layout:'flows',scope,client,from:new Date(t-30000).toISOString(),to:new Date(t+30000).toISOString()});
      try{
        const response=await fetch('/api/v1/local?'+query,{signal:job.signal,cache:'no-store'});
        if(!response.ok)throw Error();
        const data=await response.json(),counts=new Map();
        for(const f of data.Flows){
          if(!f.Domain||f.Domain==='Unknown'||f.Summary||f.Scope!==scope||(f.From!==client&&f.To!==client))continue;
          counts.set(f.Domain,(counts.get(f.Domain)||0)+1);
        }
        const names=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,8).map(([name])=>name);
        note.textContent=client+' · Within 30 seconds of the last match'+(data.MoreFlows?' · latest 50 records':'')+' · '+
          (names.length?'Other activity may be unrelated. '+names.join(' · '):'No names found in these detailed flows.');
        nearby.remove();
      }catch{note.textContent='Could not check nearby traffic.';nearby.disabled=false;}
    };
  }
  try{
    const params=new URLSearchParams({dataset:button.dataset.dataset,id:button.dataset.alert});
    const res=await fetch('/api/v1/alert-flows?'+params,{signal:job.signal,cache:'no-store'});
    if(!res.ok)throw Error();
    const result=await res.json();
    if(job.signal.aborted)return;
    body.querySelector('p').textContent=result.Match;
    const membership=result.Event?.Rule===9900043&&result.Event.Destination==='224.0.0.22'&&
      button.dataset.alert.startsWith('packet/behavior/')&&result.Flows?.find(f=>f.From===result.Event.Source&&f.To==='224.0.0.22'&&['IP 2','IGMP'].includes(f.Protocol));
    if(membership){
      const name=membership.FromName;
      body.querySelector('strong').textContent=(name?name+' · ':'')+'Local network check-in (IGMP)';
      body.querySelector('p').textContent='The device tells your router which local traffic it wants to receive. These messages stay on your network.';
      body.querySelector('.alert-meta')?.remove();
    }
    window.whPin?.(body,result,button.dataset.dataset,button.dataset.alert);
    if(result.Context&&!result.Flows?.length)body.append(endpointButton(result.Context));
    if(!result.Flows.length)line('p','No matching flow detail retained.');
    if(result.Flows.length){
      const table=document.createElement('table'),header=table.createTHead().insertRow(),rows=table.createTBody();
      for(const name of ['Time','Service / domain','Source','Destination','Protocol','Size']){const th=document.createElement('th');th.textContent=name;header.append(th);}
      const wrap=document.createElement('div');wrap.className='trace-scroll';wrap.append(table);body.append(wrap);
      const info=document.createElement('div');info.className='trace-packet';body.append(info);
      const select=(row,f)=>{
        for(const other of rows.rows)other.classList.toggle('current',row===other);
        info.replaceChildren();
        if(['upload','download'].includes(f.Direction)){
          const selection=endpointFlow(f);
          info.append(endpointButton(selection));
          window.offerAssociation?.(info,selection.peer,canAssociate(f.Service)?f.Service:'');
        }
        const title=document.createElement('b');title.textContent=f.Summary?'Summary bucket':'Flow observation';info.append(title);
        for(const [k,v] of [['Observed',when(f.End)],['Source',f.From],['Destination',f.To],['Transport',f.Protocol],['Remote port',f.Port],['Packets',f.Packets],['Volume',bytes(f.Bytes)],['Service',f.Service],['Domain',f.Domain],['Identification',f.Method && f.Method!=='Unknown'?f.Confidence+' · '+f.Method:f.Evidence]]){
          if(v==null||v===''||v==='Unknown')continue;
          const label=document.createElement('small'),value=document.createElement('span');label.textContent=k;value.textContent=v;info.append(label,value);
        }
      };
      for(const f of [...result.Flows].reverse()){
        const row=rows.insertRow();row.tabIndex=0;
        const identity=[...new Set([f.Domain,f.Service].filter(x=>x&&x!=='Unknown'))].join(' · ');
        for(const value of [window.whTime.wall(f.End).slice(11),identity||'—',f.FromName||f.From,f.ToName||f.To,f.ApplicationProtocol||f.Protocol,bytes(f.Bytes)])row.insertCell().textContent=value;
        row.onclick=()=>select(row,f);row.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(row,f);}};
        if(f===result.Flows[0])select(row,f);
      }
      line('small','Select a row to inspect retained fields. Packet payloads are not recorded here.');
    }
    if(result.More)line('small','Showing the latest '+result.Flows.length+' matches.');
  }catch{
    if(!job.signal.aborted)body.querySelector('p').textContent='Could not retrieve this alert. Reopen to retry.';
  }
});

// Country records stay available after review. Exceptions apply only to future matches.
{
 const dialog=document.getElementById('country-case');
 if(dialog){
  const scroll=dialog.querySelector('.country-scroll');
  const rows=document.getElementById('country-rows'),status=dialog.querySelector('output');
  const prev=document.getElementById('country-prev'),next=document.getElementById('country-next');
  const views=document.getElementById('country-views');
  const manager=document.getElementById('watch-muted'),local=document.getElementById('local');
  let dataset,code,stack,page,job;
  const add=(parent,tag,text)=>{
   const el=document.createElement(tag);el.textContent=text;parent.append(el);return el;
  };
  const form=document.getElementById('country-add'),choice=document.getElementById('allow-country'),field=document.getElementById('allow-target');
  function countries(){
   const watched=document.getElementById('country-count').dataset.codes.split(',');
   const options=[...document.querySelectorAll('#watch-list input')];
   choice.replaceChildren();
   for(const active of [true,false]){
    const group=add(choice,'optgroup','');
    group.label=active?'Watched':'Other countries';
    for(const box of options){
     if(watched.includes(box.value)===active)group.append(new Option(box.parentNode.textContent,box.value));
    }
    if(!group.children.length)group.remove();
   }
   if(!choice.options.length)choice.append(new Option('Choose country',''));
  }
  async function save(country,target,muted,ip){
   if(form.dataset.busy)return;
   if(!page){status.textContent='Wait for the list to load, then retry.';return;}
   if(!muted&&!await whConfirm('Mute '+country+' country alerts for '+target+' on all devices? '+(ip?'This includes every service sharing that IP. ':'Only this exact domain will match. ')+'You can restore alerts in Settings.'))return;
   const current=job;
   form.dataset.busy='true';
   status.textContent='Saving…';
   try{
    const body=new URLSearchParams({dataset,csrf:local.dataset.token,kind:'country-mute',country,target,operation:muted?'restore':'mute'});
    const res=await fetch('/action',{method:'POST',body});
    if(job!==current)return;
    if(res.status!==204)throw Error();
    if(!code){
     if(!muted)field.value='';
     await load(['']);
     if(!page||status.textContent)return;
    }else{
     page.Mutes=(page.Mutes||[]).filter(m=>m.Code!==country||m.Target!==target);
     if(!muted)page.Mutes.push({Code:country,Target:target});
     const y=scroll.scrollTop;
     render();scroll.scrollTop=y;
    }
    status.textContent=(muted?'Restored alerts for ':'Muted ')+target+' · '+country;
   }catch{
    if(job===current)status.textContent='Enter a single IP or exact domain without a URL, wildcard, or subnet. Limit 128 entries.';
   }finally{delete form.dataset.busy;}
  }
  form.onsubmit=e=>{
   e.preventDefault();
   const target=field.value.trim().toLowerCase();
   if(!target||/[*/\s]/.test(target)){status.textContent='Use an exact domain or IP without a URL, wildcard, or subnet.';return;}
   save(choice.value,target,false,target.includes(':')||/^[0-9.]+$/.test(target));
  };
  function control(parent,country,target,muted,ip=false){
   if(!target||!manager||dataset!==local.dataset.dataset)return;
   const b=add(parent,'button',muted?(code?(ip?'Restore IP':'Restore domain'):'Restore alerts'):ip?'Mute IP':'Mute domain');
   b.title=target;
   if(!muted)pixel(b,'mute');
   b.onclick=()=>save(country,target,muted,ip);
  }
  const symbols={
    device:'M1 2h14v10H9v1h3v2H4v-2h3v-1H1zM3 4v6h10V4z',
    globe:'M5 1h6v1h2v2h2v8h-2v2h-2v1H5v-1H3v-2H1V4h2V2h2zM6 3H4v4h2zM8 3H7v4h2V3zM10 3v4h2V3zM4 9v4h2V9zM7 9v4h2V9zM10 9v4h2V9z',
    network:'M5 1h6v5H9v2h5v3h2v4h-6v-4h2v-1H4v1h2v4H0v-4h2V8h5V6H5z',
    lock:'M5 1h6v2h2v4h1v8H2V7h1V3h2zM5 7h6V4H5zM7 9v4h2V9z',
    mute:'M1 6h3l5-4v12l-5-4H1zM10 6l1-1 2 2 2-2 1 1-2 2 2 2-1 1-2-2-2 2-1-1 2-2z',
    search:'M4 1h6v2h2v7h-1l5 5h-3l-4-4H4V9H2V3h2zM4 3v6h6V3z'
  };
  function pixel(parent,key,service){
    const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');
    svg.setAttribute('viewBox','0 0 16 16');svg.setAttribute('aria-hidden','true');
    const path=(d,fill)=>{
      const shape=document.createElementNS(ns,'path');
      shape.setAttribute('d',d);shape.setAttribute('fill',fill);shape.setAttribute('fill-rule','evenodd');svg.append(shape);
    };
    const art=service&&window.applicationArt?.(service);
    if(art){path('M2 0h12v2h2v12h-2v2H2v-2H0V2h2z',art[0]);path(art[1],'white');}
    else path(symbols[key],'currentColor');
    parent.prepend(svg);
  }
  const portHint=(proto,port)=>({'TCP/443':'encrypted web or app','UDP/443':'QUIC','TCP/80':'web','TCP/22':'SSH','UDP/53':'DNS','TCP/53':'DNS','TCP/853':'encrypted DNS','UDP/123':'time sync','UDP/3478':'possible connection check'}[proto+'/'+port]);
  const eventTime=t=>window.whTime.wall(t).slice(0,19).replace('T',' ');
  function timeRange(first,last){
    const start=eventTime(first),end=eventTime(last);
    return start+(start===end?'':' – '+(start.slice(0,10)===end.slice(0,10)?end.slice(11):end));
  }
  function occurrence(row,item,matches,muted){
    row.className='occurrence';
    const {Domain,Peer,Operator,Protocol,Port,Estimate:estimate}=item;
    const transport=Protocol+(Port!=null?' / '+Port:'');
    const protocol=portHint(Protocol,Port);
    const title=add(row,'div','');title.className='event-title';
    const name=add(title,'strong',estimate?(estimate.Confidence==='Low'?'Possible · ':'')+estimate.Name:Domain||'Unidentified app');
    pixel(name,Port===443?'lock':'globe',estimate?.Name);
    add(title,'b',item.Hits===1?'1 match':item.Hits+' matches');
    if(estimate){
      const box=add(row,'div','');box.className='app-estimate';box.dataset.confidence=estimate.Confidence;
      add(box,'em',estimate.Confidence+' confidence');
      add(box,'p',estimate.Reason);
    }
    const route=add(row,'div','');route.className='event-route';
    for(const ip of [item.Src,item.Dst]){
      if(route.childElementCount)add(route,'b','→');
      const end=add(route,'code',ip);pixel(end,ip===Peer?'globe':'device');
    }
    const when=timeRange(item.First,item.Last);
    const meta=add(row,'div','');meta.className='event-meta';
    for(const value of [transport,when,item.State])add(meta,'span',value);
    const line=(icon,label,value,cls='')=>{
      const el=add(row,'div','');el.className='event-fact '+cls;
      const head=add(el,'span',label);pixel(head,icon);add(el,'p',value);
    };
    const hint=protocol?'Possible '+protocol+' traffic based on port '+Port:'';
    if(!estimate&&hint)line(Port===443?'lock':'network','Traffic',hint);
    if(Domain&&estimate&&!estimate.Reason.includes(Domain))line('globe','Domain',Domain);
    if(Operator)line('network','Network',Operator);
    const trusted=!Domain&&!matches.length&&muted.find(m=>m.Code===code&&item.Related?.includes(m.Target));
    const cited=name=>estimate?.Reason.split(' ').includes(name);
    const others=(item.Related||[]).filter(n=>!cited(n)&&n!==trusted?.Target);
    if(others.length)line('globe','Also at this IP',others.join(' · '));
    if(trusted)line('mute','Muted site',(cited(trusted.Target)?'':trusted.Target+' is muted. ')+'Consider muting '+Peer+' only if you trust every site on this IP.','caution');
    if(matches.length)line('mute','Muted',matches.map(m=>m.Target).join(' · '));
    return [estimate&&estimate.Name+' · '+estimate.Confidence+' confidence',estimate?.Reason,Domain,transport,Operator].filter(Boolean).join(' · ');
  }
  function render(){
   rows.replaceChildren();
   prev.hidden=next.hidden=!code;prev.disabled=stack.length<2;next.disabled=!page.Next;
   const muted=page.Mutes||[];
   if(!code){
    for(const m of muted){
     const row=add(rows,'article','');
     add(row,'strong',m.Code+' · '+m.Target);
     control(row,m.Code,m.Target,true);
    }
    if(!muted.length)add(rows,'p','No exceptions yet. Add a domain or IP above.');
    return;
   }
   for(const item of page.Events||[]){
    const row=add(rows,'article','');
    const matches=muted.filter(m=>m.Code===code&&(m.Target===item.Domain||m.Target===item.Peer));
    const advice=occurrence(row,item,matches,muted);
    const tools=add(row,'div','');tools.className='jump';
    const inspect=add(tools,'button','Investigate');
    if(item.Scope&&item.Peer&&(item.Peer===item.Src||item.Peer===item.Dst)){
      inspect.dataset.client=item.Peer===item.Src?item.Dst:item.Src;
      inspect.dataset.scope=item.Scope;inspect.dataset.at=item.Last;
    }
    window.offerAssociation?.(row.querySelector('.app-estimate')||row,item.Peer,item.Estimate?.Name);
    pixel(inspect,'search');
    inspect.dataset.advice=advice;inspect.dataset.alert=item.ID;inspect.dataset.dataset=dataset;
    control(tools,code,item.Domain,matches.some(m=>m.Target===item.Domain));
    control(tools,code,item.Peer,matches.some(m=>m.Target===item.Peer),true);
   }
   if(!page.Events?.length)add(rows,'p','No retained records on this page.');
  }
  const count=(n,one,many=one+'s')=>n.toLocaleString()+' '+(n===1?one:many);
  function previousDays(g){
    const b=g.Baseline;
    if(!b||!Number.isInteger(b.Days)||b.Days<3||b.Days>7||
       !Number.isInteger(b.Seen)||b.Seen<0||b.Seen>b.Days)return;
    const day=Math.floor(Date.parse(g.Records[0].Last)/86400000)*86400;
    if(b.Day===day)return b;
  }
  // A category is a display label. Count repeats and attach evidence on the
  // exact routes returned by the store, before combining different servers.
  const hits=g=>g.SentHits+g.ReceivedHits;
  const matches=n=>count(n,'match','matches');
  function trafficKind(g){
    const hint=portHint(g.Protocol,g.Port);
    if(hint==='time sync')return 'Time sync';
    if(g.Provider)return 'Ads & analytics';
    if(g.Service)return g.Service;
    if(hint==='possible connection check')return 'Possible connection checks';
    if(hint==='DNS'||hint==='encrypted DNS')return 'DNS';
    if(hint==='encrypted web or app'||hint==='QUIC')return 'Encrypted web & apps';
    if(hint==='web')return 'Web';
    if(hint==='SSH')return 'Remote access';
    return g.Domain?'Other sites':'Unidentified traffic';
  }
  function guidance(kind){
    switch(kind){
      case 'Possible connection checks':return 'VPN and calling apps often use UDP 3478 to find a connection path (STUN). Check whether you use one on this device. The port alone cannot identify the app.';
      case 'Time sync':return 'UDP 123 suggests NTP. Compare IPs with your time servers. For unknown IPs, use Investigate → Check nearby apps.';
      case 'DNS':return 'Possible DNS lookup. Check the server against device or router DNS settings.';
      case 'Remote access':return 'Possible SSH on port 22. Check backup and login times.';
      case 'Encrypted web & apps':return 'Port 443 suggests encrypted traffic. Investigate unfamiliar sites or apps.';
      case 'Web':return 'Possible web traffic on port 80. Check the site and active apps.';
      case 'Ads & analytics':return 'A hostname matches your privacy list. Check Daily privacy for the provider and upload volume.';
      case 'Unidentified traffic':return 'Select Investigate → Check nearby apps.';
      case 'Other sites':return 'Compare with sites you visited. Sites can share an IP.';
    }
  }
  // Preferences are private to this browser origin. Keep scoped digests,
  // never addresses, names, alert IDs, device identifiers or raw records.
  const expectationKey='wirehound.country.expected.v1',markLife=30*86400000;
  const windowOf=record=>Math.floor(Date.parse(record.Last)/300000);
  const directions=['','sent','received','both'];
  const states=['Changed','New','Needs review','Expected'];
  function writeMarks(marks){
    if(marks.length)localStorage.setItem(expectationKey,JSON.stringify(marks));
    else localStorage.removeItem(expectationKey);
  }
  function readMarks(){
    try{
      const raw=localStorage.getItem(expectationKey);
      if(raw===null)return [];
      if(raw.length>65536)return null;
      const saved=JSON.parse(raw),now=Date.now(),digest=/^[a-f0-9]{64}$/;
      if(!Array.isArray(saved)||saved.length>128)return null;
      const valid=saved.every(m=>m&&Object.keys(m).length===9&&m.until>0&&m.until<=now+markLife&&Number.isSafeInteger(m.until)&&
        Number.isSafeInteger(m.since)&&Number.isSafeInteger(m.through)&&m.since<=m.through&&
        [m.address,m.route,m.proof].every(k=>typeof k==='string'&&digest.test(k))&&
        (m.site===''||typeof m.site==='string'&&digest.test(m.site))&&typeof m.device==='boolean'&&
        directions.indexOf(m.direction)>0);
      if(!valid)return null;
      const active=saved.filter(m=>m.until>now);
      // Check again before housekeeping. Never overwrite malformed data,
      // changed choices or another tab's update just to expire a mark.
      if(active.length!==saved.length&&localStorage.getItem(expectationKey)===raw){
        try{writeMarks(active);}catch{} // Read-only storage still honours expiry.
      }
      return active;
    }catch{return null;}
  }
  // Use two observed intervals to avoid declaring a missing reply just
  // because an exchange straddled the five-minute boundary.
  function recentDirection(g){
    const windows=new Set();
    let mask=0;
    for(const record of g.Records){
      windows.add(windowOf(record));
      if(windows.size>2)break;
      mask|=record.Received?2:1;
    }
    return directions[mask];
  }
  function watchReview(summary,data,refilter){
    let saved=readMarks();
    const through=Math.floor(Date.parse(data.Last)/300000);
    const latest=new Map(),labels=new Map(),renderers=new Map();
    for(const g of data.Groups)if(g.Pattern)latest.set(g.Pattern.Route,windowOf(g.Records[0]));
    const line=add(summary,'small','');
    line.className='watch-evaluation';
    const prose={sent:'sent only',received:'received only',both:'both directions'};
    function assess(g){
      const p=g.Pattern,direction=recentDirection(g),was=saved?.find(m=>m.route===p?.Route);
      const changed=old=>['Changed','Previously '+prose[old]+', now '+prose[direction]+'. Check the latest records. Received traffic may be a reply.'];
      // A return to the marked direction must not hide an intervening
      // change still in the sample. Only scan records since this mark.
      const added=(old,since)=>old!=='both'&&g.Records.some(r=>windowOf(r)>=since&&r.Received===(old==='sent'));
      const earlier=old=>['Changed',old==='sent'?'Received traffic also appeared after the sent-only pattern. Check whether it was a reply.':'Sent traffic also appeared after the receive-only pattern. Check earlier records.'];
      if(was){
        const newest=latest.get(p.Route);
        if(newest<was.since)return ['Needs review','These records predate your mark. Check them separately.'];
        const incomplete=was.direction==='both'&&direction!=='both'&&
          !g.Records.some(r=>windowOf(r)>=was.since&&windowOf(r)<newest);
        if(was.device&&p.Comparable&&was.proof!==p.Proof)
          return ['Changed','The device at this address differs from your mark.'+(was.direction===direction||incomplete?' Check which device it is.':' Traffic direction also changed.')];
        if(incomplete)return ['Needs review','Only one interval to compare. Check again after the next exchange.'];
        if(was.direction!==direction)return changed(was.direction);
        if(added(was.direction,was.since))return earlier(was.direction);
        if(was.device===p.Comparable&&was.proof===p.Proof)
          return ['Expected',was.device?'Matches the device, destination, and directions you marked here.':'You marked these records. New activity will need review.'];
        return ['Needs review',was.device?'Device identity is no longer clear. Check these records again.':'The records you marked have changed. Check the latest activity.'];
      }
      // Do not compare concurrent connections or infer changes from a
      // different service at an unrelated destination in the same country.
      const first=windowOf(g.Records.at(-1));
      const related=p&&!data.Limited&&saved?.find(m=>first>m.through&&!(latest.get(m.route)>=first)&&
        (m.address===p.Address||p.Site&&m.site===p.Site));
      if(related){
        if(related.address!==p.Address)return ['Changed','Same site, different IP. Check for multiple servers.'];
        if(related.site!==(p.Site||''))return ['Changed','Hostname changed. Check for a shared server or missing name.'];
        return ['Changed','Different protocol or port. Check the service.'];
      }
      if(p?.Previous&&p.Previous!=='both'&&p.Previous!==direction)return changed(p.Previous);
      if(p?.Previous&&added(p.Previous,-Infinity))return earlier(p.Previous);
      const prior=previousDays(g);
      if(prior?.Seen===0&&!g.PreviouslyReviewed)return ['New','No '+code+' traffic seen for this device on '+prior.Days+' comparable days. Check the destination.'];
      if(g.PreviouslyReviewed)return ['Needs review','Addresses seen in History. Confirm the service separately.'];
      if(g.RepeatHits)return ['Needs review','Repeat match. Verify the device and destination.'];
      return ['Needs review',prior?'This device had traffic with '+code+' before. Check this specific destination.':'Limited device history. Check the destination.'];
    }
    function refresh(){
      const counts=new Map(states.map(s=>[s,0]));
      for(const g of data.Groups){
        const assessment=assess(g);
        labels.set(g,assessment);
        counts.set(assessment[0],counts.get(assessment[0])+1);
      }
      line.textContent='Status · '+states.filter(s=>counts.get(s)).map(s=>counts.get(s)+' '+(s==='Needs review'?'to review':s.toLowerCase())).join(' · ');
      for(const render of renderers.values())render();
    }
    function attach(g,description,facts){
      description.append(' ');
      const signal=add(description,'span','');signal.className='watch-signal';
      const note=add(facts,'div','');note.className='watch-assessment';
      const reason=add(note,'p','');
      const tools=add(note,'div',''),scope=add(tools,'small',''),options=add(tools,'span','');
      options.className='watch-options';
      const mark=add(options,'button','Mark expected'),forget=add(options,'button','Remove mark');
      mark.type=forget.type='button';
      const p=g.Pattern;
      function render(){
        const [state,text]=labels.get(g);
        signal.textContent=signal.dataset.state=state;
        reason.textContent=text;
        mark.hidden=!saved||!p||state==='Expected';
        forget.hidden=!p||!saved?.some(m=>m.route===p.Route);
        if(!p||!saved){scope.textContent=p?'Browser storage unavailable. Marks are off.':'';return;}
        scope.textContent=(p.Comparable?'Up to 30 days here':'These records only')+' · Alerts stay on';
      }
      function choose(remove){
        const current=readMarks();
        try{
          if(!current)throw Error();
          const previous=records=>records.find(m=>m.route===p.Route);
          if(JSON.stringify(previous(current))!==JSON.stringify(previous(saved))){
            saved=current;refresh();refilter();status.textContent='This mark changed. Check it before trying again.';return;
          }
          const next=current.filter(m=>m.route!==p.Route);
          if(!remove)next.unshift({address:p.Address,site:p.Site||'',route:p.Route,proof:p.Proof,device:p.Comparable,
            direction:recentDirection(g),since:windowOf(g.Records[0]),through,until:Date.now()+markLife});
          writeMarks(next.slice(0,128));
          saved=next.slice(0,128);
          status.textContent=remove?'Mark removed.':'Marked expected in this browser. Alerts stay on.';
        }catch{
          scope.textContent=status.textContent='Could not save this mark. Check browser storage.';return;
        }
        const focused=options.contains(document.activeElement);
        refresh();refilter();
        if(focused&&options.isConnected)(remove?mark:forget).focus({preventScroll:true});
      }
      mark.onclick=()=>choose(false);
      forget.onclick=()=>choose(true);
      renderers.set(g,render);render();
    }
    refresh();
    return {attach,state:g=>labels.get(g)[0],clear:()=>renderers.clear()};
  }
  function routeDetails(parent,g,hasHistory,review){
    const detail=add(parent,'details','');detail.className='watch-route';
    const summary=add(detail,'summary','');
    add(summary,'strong',g.Domain||g.Peer);
    const description=add(summary,'small',(g.CurrentName||g.Client)+' · '+matches(hits(g)));
    add(summary,'span',count(g.Records.length,'record')).className='watch-record-count';
    const port=g.Protocol+(g.Port!=null?' / '+g.Port:'');
    const client=g.Client+' ('+g.Scope+')';
    const facts=add(detail,'div','');facts.className='watch-facts';
    add(facts,'span',client+' ↔ '+g.Peer);
    const evidence=[g.Provider||g.Service,g.Category,port];
    if(!g.Domain)evidence.push('No hostname');
    add(facts,'small',evidence.filter(Boolean).join(' · '));
    if(g.CurrentName)add(facts,'small','Current label · '+g.CurrentName);
    const badges=add(facts,'div','');badges.className='watch-badges';
    if(g.RepeatHits)add(badges,'span',count(hits(g)-g.RepeatHits,'initial match','initial matches')+' · '+count(g.RepeatHits,'repeat'));
    if(g.PreviouslyReviewed)add(badges,'span','Also seen in History');
    const prior=previousDays(g);
    if(prior){
      const text=prior.Seen?'seen on '+prior.Seen+' of '+prior.Days:'unseen on '+prior.Days;
      add(badges,'span',code+' '+text+' prior days').className=prior.Seen?'watch-seen':'watch-unseen';
      add(facts,'small','Device at this address on '+new Date(prior.Day*1000).toISOString().slice(0,10)+' UTC · All services in '+code);
    }else if(hasHistory)add(badges,'span','Device history unavailable');
    add(facts,'small','↑ '+g.SentHits.toLocaleString()+' sent · ↓ '+g.ReceivedHits.toLocaleString()+' received');
    review?.attach(g,description,facts);
    let drawn=0;
    function more(){
      for(const item of g.Records.slice(drawn,drawn+12)){
        const line=add(detail,'div','');line.className='watch-record';
        const label=add(line,'span',eventTime(item.Last));
        add(label,'small',(item.Received?'Received':'Sent')+' · '+matches(item.Hits)+(item.State==='open'?'':' · '+item.State));
        const inspect=add(line,'button','Investigate');
        Object.assign(inspect.dataset,{client:g.Client,scope:g.Scope,at:item.Last,alert:item.ID,dataset,
          advice:[g.Domain,g.Peer,port,g.Category].filter(Boolean).join(' · ')});
        drawn++;
      }
      if(drawn<g.Records.length){
        const older=add(detail,'button','Show older records');
        older.onclick=()=>{older.remove();more();};
      }
    }
    detail.ontoggle=()=>{if(detail.open&&!drawn)more();};
  }
  const lastMatch=new Intl.DateTimeFormat('en-GB',{timeZone:window.whTime.zone,month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
  function categoryCard(list,category,hasHistory,review){
    const {kind,routes,total,repeats}=category;
    const card=add(list,'article','');card.className='watch-category';
    const title=add(card,'div','');title.className='watch-category-title';
    add(title,'strong',kind);
    add(title,'b',matches(total));
    const peers=new Set(routes.map(g=>g.Peer));
    add(card,'small',count(peers.size,'remote IP')+' · '+count(repeats,'repeat')+' · Last '+lastMatch.format(new Date(category.last)));
    const advice=guidance(kind);
    if(advice)add(card,'p',advice).className='watch-guide';
    let shown=0;
    function more(){
      for(const g of routes.slice(shown,shown+6)){
        routeDetails(card,g,hasHistory,review);
        shown++;
      }
      if(shown<routes.length){
        const button=add(card,'button','Show more ('+(routes.length-shown)+')');
        button.onclick=()=>{button.remove();more();};
      }
    }
    more();
  }
  function renderCategories(data,view){
    const all=data.Groups;
    const seen=g=>previousDays(g)?.Seen>0,unseen=g=>previousDays(g)?.Seen===0;
    const familiar=all.filter(seen).length,absent=all.filter(unseen).length;
    const comparable=familiar+absent;
    const sample=view==='history'?'History':'Inbox';
    const summary=add(rows,'div','');summary.className='watch-summary';
    if(data.Limited)add(summary,'small','Partial sample · Newest 1,024 country records across Inbox and History.');
    if(!data.Records){
      add(summary,'p','No '+sample+' records in this sample. Choose Time for all records.');
      return;
    }
    add(summary,'small',sample+' · '+timeRange(data.First,data.Last));
    const overview=add(summary,'div','');overview.className='watch-overview';
    add(overview,'strong',matches(data.Hits));
    const known=data.Hits-data.UnresolvedHits;
    if(known){
      const later=data.RepeatHits;
      const ratio=Math.round(later/known*100);
      const percent=ratio===100&&later<known?'>99%':ratio===0&&later>0?'<1%':ratio+'%';
      const share=data.UnresolvedHits?' of '+known.toLocaleString():'';
      add(overview,'b',count(later,'repeat')+share+' ('+percent+')');
      const bar=add(summary,'progress','');
      bar.max=known;bar.value=later;bar.setAttribute('aria-label','Repeat matches');
      const method=add(summary,'details','');method.className='watch-method';
      add(method,'summary','How counts work');
      add(method,'small','Repeats match the same addresses, site, protocol, and port in later 5-minute intervals. Replies count too.');
      add(method,'small','Prior days cover all services in this country for that device over 3–7 comparable UTC days.');
      if(view==='open')add(method,'small','Status compares each address pair and service. Directions use the two latest intervals. Keep up to 128 marks in this browser for 30 days. Alerts stay on.');
      const history=add(method,'small','');history.className='watch-days';
      history.textContent=comparable?'Prior activity by address pair and service · '+familiar+' seen · '+absent+' unseen · '+(all.length-comparable)+' unavailable':'Device history unavailable';
      const unnamed=all.filter(g=>!g.Domain).reduce((n,g)=>n+hits(g),0);
      const prior=all.filter(g=>g.PreviouslyReviewed).reduce((n,g)=>n+hits(g),0);
      add(method,'small',count(data.Clients,'local address','local addresses')+' · '+count(data.Peers,'remote IP')+' · '+count(data.Records,'record'));
      if(unnamed)add(method,'small',matches(unnamed)+' without a hostname');
      if(prior)add(method,'small',matches(prior)+' on connections seen in History. These may include repeats.');
    }
    if(data.UnresolvedHits)add(summary,'p',matches(data.UnresolvedHits)+' without enough detail to categorise. Choose Time to see them.');
    if(!all.length)return;
    const controls=add(rows,'div','');controls.className='watch-filters';
    const filter=add(controls,'select','');filter.setAttribute('aria-label','Filter activity');
    const filters=[
      ['All activity',()=>true],
      ['With repeats',g=>g.RepeatHits>0],
      ['Without repeats',g=>!g.RepeatHits],
      ['IP only',g=>!g.Domain],
      ['Ads & analytics',g=>trafficKind(g)==='Ads & analytics']
    ];
    const review=view==='open'?watchReview(summary,data,()=>{
      if(filters[filter.selectedIndex][2]){draw();filter.focus();}
    }):null;
    if(review){
      filters.push(['Exclude expected',g=>review.state(g)!=='Expected',true]);
      for(const label of states)filters.push([label,g=>review.state(g)===label,true]);
    }
    if(view==='open')filters.push(['Also seen in History',g=>g.PreviouslyReviewed]);
    if(comparable)filters.push(['Seen on prior days',seen],['Unseen on prior days',unseen],['History unavailable',g=>!previousDays(g)]);
    filters.forEach(([label],i)=>filter.add(new Option(label,String(i))));
    const search=add(controls,'input','');search.type='search';search.placeholder='Device, site, or category';search.maxLength=253;
    search.setAttribute('aria-label','Search activity');
    const displayed=add(rows,'small','');displayed.className='watch-result';displayed.setAttribute('role','status');
    const list=add(rows,'div','');list.className='watch-list';
    function draw(){
      const q=search.value.trim().toLowerCase(),test=filters[filter.selectedIndex][1];
      const categories=new Map();
      let total=0;
      for(const g of all){
        if(!test(g))continue;
        const kind=trafficKind(g);
        if(q&&![kind,kind==='Time sync'?'NTP clock':kind==='Possible connection checks'?'STUN':'',g.Client,g.CurrentName,g.Scope,g.Peer,g.Domain,g.Service,g.Provider,g.Category,g.Protocol,g.Port].join(' ').toLowerCase().includes(q))continue;
        const last=g.Records[0].Last;
        if(!categories.has(kind))categories.set(kind,{kind,routes:[],total:0,repeats:0,last});
        const item=categories.get(kind);
        item.routes.push(g);
        item.total+=hits(g);item.repeats+=g.RepeatHits;
        if(Date.parse(last)>Date.parse(item.last))item.last=last;
        total+=hits(g);
      }
      const selected=[...categories.values()].sort((a,b)=>b.total-a.total);
      if(review)review.clear();
      list.replaceChildren();
      displayed.textContent=count(selected.length,'category','categories')+' · '+matches(total)+' · Most matches first';
      let shown=0;
      function append(){
        for(const item of selected.slice(shown,shown+12)){categoryCard(list,item,comparable>0,review);shown++;}
        if(shown<selected.length){
          const more=add(list,'button','More categories ('+(selected.length-shown)+')');
          more.onclick=()=>{more.remove();append();};
        }
      }
      append();
      if(!selected.length)add(list,'p','No activity matches these filters.');
    }
    search.oninput=filter.onchange=draw;draw();
  }
  async function loadCategories(){
    job?.abort();job=new AbortController();
    const signal=job.signal,view=archive?'history':'open';
    status.textContent='Comparing retained records…';
    try{
      const q=new URLSearchParams({dataset,country:code,view});
      const res=await fetch('/api/v1/country-groups?'+q,{signal,cache:'no-store'});
      if(!res.ok)throw Error();
      const data=await res.json();
      if(signal.aborted)return;
      status.textContent='';renderCategories(data,view);
    }catch{
      if(!signal.aborted)status.textContent='Could not load categories. Retry Category or choose Time.';
    }
  }
  async function load(cursors){
   job?.abort();job=new AbortController();
   const signal=job.signal;
   status.textContent='Loading…';prev.disabled=next.disabled=true;
   try{
    const q=new URLSearchParams({dataset,country:code,cursor:cursors.at(-1)});
    const res=await fetch('/api/v1/country-events?'+q,{signal,cache:'no-store'});
    if(!res.ok)throw Error();
    const data=await res.json();
    if(signal.aborted)return;
    page=data;stack=cursors;status.textContent='';render();scroll.scrollTop=0;
   }catch{
    if(signal.aborted)return;
    if(page)render();
    status.textContent='Unable to load records. Close and retry.';
   }
  }
  function show(id,country,view='category'){
   dataset=id;code=country;page=null;rows.replaceChildren();form.hidden=!!code;
   const byCategory=!!code&&view==='category';
   if(!code){countries();field.value='';}
   views.hidden=!code;
   prev.hidden=next.hidden=true;
   for(const b of views.children)b.setAttribute('aria-pressed',String(view===b.dataset.countryView));
   dialog.querySelector('h2').textContent=code?'⚑ '+(window.countryShapes?.[code]?.[3]||code)+' · Country watch':'IP & domain allowlist';
   const note=dialog.querySelector('.country-scroll>.note');
   note.hidden=byCategory;
   note.textContent=!code?'Applies to all devices in the selected country watch. Domains match exactly. An IP covers every service at that address. IDS alerts are unaffected.':
     'Newest first · Includes open and reviewed records. Each record covers one direction.';
   if(!dialog.open)dialog.showModal();
   scroll.scrollTop=0;
   if(byCategory)loadCategories();else load(['']);
  }
  views.onclick=e=>{const b=e.target.closest('[data-country-view]');if(b)show(dataset,code,b.dataset.countryView);};
  prev.onclick=()=>load(stack.slice(0,-1));
  next.onclick=()=>load([...stack,page.Next]);
  dialog.onclose=()=>{if(!dialog.open)job?.abort();};
  manager?.addEventListener('click',()=>show(local.dataset.dataset,''));
  if(manager)window.prepareTrust=(address,country)=>{
    for(const d of document.querySelectorAll('dialog[open]'))if(d!==dialog&&d.id!=='settings-dialog')d.close();
    show(local.dataset.dataset,'');field.value=address;
    if([...choice.options].some(o=>o.value===country))choice.value=country;
    else{if(!choice.querySelector('option[value=""]'))choice.prepend(new Option('Choose a country',''));choice.value='';}
    field.focus();
  };
  document.addEventListener('click',e=>{
   const b=e.target.closest('[data-country-events]');
   if(b)show(b.dataset.dataset,b.dataset.countryEvents);
  });
 }
}

// Endpoint context is loaded only on request. No network lookups on opening.
function canAssociate(name){
  return name && name.length<=48 && !name.endsWith('?') &&
    !/^(?:Unknown|UDP|TCP|HTTPS?|TLS( \/ HTTPS)?|QUIC|DNS|Other|Unidentified)$/i.test(name);
}
function endpointFlow(f){
  const incoming=f.Direction==='download';
  return {peer:incoming?f.From:f.To,client:incoming?f.To:f.From,at:f.End,scope:f.Scope,flow:f};
}
function endpointButton(selection){
  const button=document.createElement('button');
  button.type='button';button.className='endpoint-open';button.textContent='Identify endpoint ↗';
  button.onclick=e=>{e.stopPropagation();showEndpoint(selection);};
  return button;
}
let endpointJob;
async function showEndpoint({peer,client,scope,at,flow}){
  const panel=document.getElementById('endpoint-card'),body=document.getElementById('endpoint-body');
  const local=document.getElementById('local'),dataset=local?.dataset.dataset||live?.dataset.dataset;
  if(!dataset)return;
  endpointJob?.abort();
  const job=endpointJob=new AbortController();
  panel.onclose=()=>job.abort();
  body.replaceChildren();
  const add=(box,tag,text,cls)=>{
    const n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;box.append(n);return n;
  };
  const action=(box,title,fn)=>{const b=add(box,'button',title);b.type='button';b.onclick=fn;return b;};
  const section=title=>{const box=add(body,'section','');add(box,'h3',title);return box;};
  const known=x=>x&&x!=='Unknown'&&!x.endsWith('?');
  const compact=(...values)=>values.filter(Boolean).join(' · ');
  add(body,'strong',peer,'endpoint-ip');
  add(body,'small',compact(client&&'Device '+client,at&&when(at)));
  if(flow){
    const direct=flow.Evidence==='Direct';
    const box=section(direct?'Observed on this flow':'Selected flow');
    add(box,'b',compact(known(flow.Domain)&&flow.Domain,known(flow.Service)&&flow.Service)||'No verified name');
    add(box,'small',compact(known(flow.Method)?flow.Confidence+" · "+flow.Method:known(flow.Evidence)&&flow.Evidence,flow.ApplicationProtocol||flow.Protocol,flow.Port&&'Port '+flow.Port,flow.Country));
    if(flow.Activity)add(box,'small','Traffic pattern · '+flow.Activity);
  }
  const loading=add(body,'p','Checking saved evidence…');
  if(!panel.open)panel.showModal();
  const q=new URLSearchParams({dataset,peer});
  if(client)q.set('client',client);
  if(scope)q.set('scope',scope);
  if(at)q.set('at',at);
  try{
    const res=await fetch('/api/v1/endpoint?'+q,{cache:'no-store',signal:job.signal});
    if(!res.ok)throw Error();
    const r=await res.json();
    if(job.signal.aborted)return;
    loading.remove();
    const near=r.Nearby||[],past=r.History||[];
    const clues=(box,list)=>{
      for(const c of list){
        const row=add(box,'div','','endpoint-clue');
        const app=c.Service;
        add(row,'b',compact(app,c.Domain!==app&&c.Domain));
        add(row,'small',compact(c.Method==='History'?'Saved groups':c.Method,'× '+c.Count));
      }
    };
    if(near.length){
      const related=section(client?'Correlated · same device and IP':'Related traffic · all devices');
      add(related,'small','Within 30 seconds either side. Nearby activity may be a different connection.');
      clues(related,near);
    }
    const network=section('Network operator');
    add(network,'b',r.Operator||'No network label available');
    add(network,'small','The operator can host several unrelated services.');
    add(network,'small',r.Reputation,r.Reputation.startsWith('Spamhaus')?'endpoint-warning':'');
    const historyBox=section('Saved history · preceding 24 hours');
    if(r.Samples){
      add(historyBox,'b','↓ '+bytes(r.Download)+'   ↑ '+bytes(r.Upload));
      add(historyBox,'small',when(r.First)+' – '+when(r.Last)+' · '+r.Intervals+' matching intervals');
      add(historyBox,'small','Devices · '+r.Devices.join(', '));
      add(historyBox,'small',r.Named+' of '+r.Samples+' saved records had a name. Totals cover available records only.');
      const names=new Set([...near,...past].map(c=>c.Domain).filter(Boolean));
      if(names.size>1)add(historyBox,'p','Multiple names share this IP. Trust a specific domain where possible.','endpoint-warning');
      if(past.length){
        const top=past[0];
        if(!near.length&&names.size<=1&&r.Intervals>=3&&top.Count*5>=r.Samples*4)
          add(historyBox,'p','Inferred from repeated history · '+(top.Domain||top.Service));
        clues(historyBox,past);
      }
      if(r.Limited)add(historyBox,'small','Partial history · showing the most frequent associations.');
    }else add(historyBox,'small','No match in the available history. Recent flows may still be available.');
    const actions=add(body,'div','','endpoint-actions');
    const close=()=>{for(const d of document.querySelectorAll('dialog[open]'))d.close();};
    action(actions,'View history',()=>{
      close();
      const end=Date.parse(at)||Date.now();
      const query=new URLSearchParams({q:peer,from:new Date(end-86400000+1000).toISOString(),to:new Date(end+1000).toISOString()});
      if(scope)query.set('scope',scope);
      if(live)openTrace(query);else{query.set('dataset',dataset);location.assign('/?'+query+'#investigate');}
    });
    if(window.prepareTrust){
      const names=[...new Set([flow?.Domain,...near.map(c=>c.Domain),...past.map(c=>c.Domain)].filter(x=>known(x)&&x.includes('.')&&!x.includes(' ')))];
      const pick=add(actions,'select','');pick.setAttribute('aria-label','Endpoint target');
      for(const name of [...names,peer])pick.append(new Option(name,name));
      action(actions,'Mute country alerts',()=>window.prepareTrust(pick.value,flow?.Country));
      const services=[...new Set([flow?.Service,...near.map(c=>c.Service),...past.map(c=>c.Service)].filter(canAssociate))].slice(0,4);
      if(window.endpointActions)window.endpointActions({actions,pick,peer,names,services,section,action,add});
    }
    if(r.LookupKey&&local?.dataset.token){
      const lookup=action(actions,'Reverse DNS ↗',async()=>{
        if(!await whConfirm('Look up '+peer+' now? This one request may contact the internet and disclose this IP to your DNS provider. A reply identifies a hostname only.'))return;
        lookup.disabled=true;
        try{
          const response=await fetch('/api/v1/endpoint/ptr',{method:'POST',signal:job.signal,headers:{'X-Wirehound-Lookup':'confirm-public-ptr','X-Wirehound-CSRF':local.dataset.token,'X-Wirehound-Endpoint':r.LookupKey}});
          if(!response.ok)throw Error();
          add(network,'small','Reverse DNS · '+await response.json());
        }catch{if(!job.signal.aborted){lookup.disabled=false;add(network,'small','Lookup unavailable. No name confirmed.');}}
      });
    }
  }catch{if(!job.signal.aborted)loading.textContent='Endpoint context unavailable. Reopen to retry.';}
}

// The archive has its own UTC date selector. Never mix a saved day with live totals.
const dailyPlan=document.getElementById('daily-plan');
if(dailyPlan){
  const enabled=dailyPlan.elements.enabled,days=dailyPlan.elements.days,save=dailyPlan.querySelector('button:not([type])');
  const status=dailyPlan.querySelector('output'),view=document.getElementById('daily-view');
  document.body.append(view);
  const dates=view.querySelector('select'),report=document.getElementById('daily-report');
  let current,revision=0,loading=false,dirty=false;
  async function archive(headers={},method='GET'){
    const r=await fetch('/api/v1/archive',{method,headers:{'X-Wirehound-CSRF':dailyPlan.dataset.token,...headers},cache:'no-store'});
    if(!r.ok)throw Error('Check available storage and reload Settings.');
    return r.json();
  }
  function estimate(){
    enabled.disabled=!current||loading;
    days.disabled=enabled.disabled||!enabled.checked;
    if(refreshDisk)refreshDisk.disabled=loading;
    const n=days.valueAsNumber;
    document.getElementById('daily-estimate').textContent=!enabled.checked?'Off · No new reports':!current?'Checking local disk…':
      n>=1&&n<=current.Capacity?'Up to '+bytes(n*current.BytesPerDay)+' · Grows as reports are saved':'Space available for up to '+current.Capacity+' days.';
    save.disabled=enabled.disabled||enabled.checked&&(!Number.isInteger(n)||n<1||n>current.Capacity);
  }
  const health=document.querySelector('#backup-health [role=status]');
  const refreshDisk=document.querySelector('[data-check-storage]');
  function storageInfo(info){
    if(!health)return;
    health.replaceChildren();
    const grid=text(health,'div','');grid.className='backup-grid';
    const metric=(name,val)=>{
      const item=text(grid,'div','');
      text(item,'small',name);text(item,'strong',val);
    };
    const {Backups:b,FreeBytes:free,ReserveBytes:reserve}=info;
    const known=Number.isSafeInteger(free)&&Number.isSafeInteger(reserve);
    metric('Disk free',known?bytes(free):'Unknown');
    metric('Keep available',known?bytes(reserve):'Unknown');
    metric('Above reserve',known&&free>=reserve?bytes(free-reserve):'—');
    const plan=info.Days?info.Days+' daily reports':'live history';
    const warning=known&&free<reserve;
    const message=!known?'Free space unavailable. Check the storage volume before an upgrade.':warning?
      'Below reserve by '+bytes(reserve-free)+'. Move or compress a verified older backup before adding reports or updating.':
      'Reserve covers the live database budget, 512 MiB of working space, and room for '+plan+'. A test restore needs additional temporary space.';
    text(health,'p',message).className=warning?'storage-warning':'note';
    if(!b){
      text(health,'p','Backup inventory unavailable. Check the appliance before upgrading.').className='note';return;
    }
    const date=new Date(b.AsOf*1000).toISOString().slice(0,16).replace('T',' ');
    text(health,'b',b.Backups+' database '+(b.Backups===1?'backup':'backups')+' · '+bytes(b.Bytes));
    const savings=b.OriginalBytes>b.Bytes?' · '+bytes(b.OriginalBytes-b.Bytes)+' saved':'';
    text(health,'p',b.Compressed+' compressed'+savings+' · Inventory at '+date+' UTC').className='note';
    text(health,'small','Recorded at maintenance. A backup on this disk cannot protect against disk failure.');
  }
  async function loadStorage(){
    if(loading)return;
    loading=true;
    estimate();
    try{apply(await archive(),!!current&&dirty);}
    catch(err){
      status.textContent=err.message;
      if(health)health.textContent='Storage unavailable. Try refreshing again.';
    }finally{loading=false;estimate();}
  }
  if(refreshDisk)refreshDisk.onclick=loadStorage;
  function apply(info,keepDraft=false){
    current=info;
    storageInfo(info);
    if(!keepDraft){
      enabled.checked=!!info.Days;
      days.value=info.Days||Math.min(365,info.Capacity||365);
      dirty=false;
    }
    status.textContent=info.Warning||((info.Dates||[]).length+' reports saved'+(info.Days?' · Updated after midnight UTC':''));
    estimate();
  }
  dailyPlan.oninput=()=>{dirty=true;estimate();};
  dailyPlan.onsubmit=async e=>{
    e.preventDefault();
    if(loading||!current||enabled.disabled||save.disabled)return;
    const n=enabled.checked?days.valueAsNumber:0;
    loading=true;estimate();
    try{
      if(n>0&&(n<current.Days||(!current.Days&&current.Dates?.length))&&!await whConfirm('Remove reports older than '+n+' days?'))return;
      apply(await archive({'X-Wirehound-Days':String(n)},'POST'));
    }catch(err){status.textContent=err.message;}
    finally{loading=false;estimate();}
  };
  window.addEventListener('wh-settings',e=>{
    if(e.detail==='storage'&&!current)loadStorage();
  });
  function text(parent,tag,value){
    const item=document.createElement(tag);item.textContent=value;parent.append(item);return item;
  }
  dates.onchange=async()=>{
    const ticket=++revision;
    report.textContent='Reading local report…';
    try{
      const {Day:d}=await archive({'X-Wirehound-Day':dates.value});
      if(ticket!==revision)return;
      const total=d.Total;
      report.replaceChildren();
      text(report,'h3',bytes(total.Total)+' · ↓ '+bytes(total.Download)+' · ↑ '+bytes(total.Upload));
      text(report,'p',d.Minutes+(d.Minutes===1?' minute':' minutes')+' with recorded internet traffic. Blank hours have no observations.');
      const plot=text(report,'div','');plot.className='daily-bars';
      const peak=Math.max(1,...d.Hours.map(x=>Number(x.Total)));
      const detail=text(report,'output','Select an hour for download and upload.');
      for(const h of d.Hours){
        const bar=text(plot,'button','');
        bar.style.gridColumn=Number(h.Name.slice(0,2))+1;
        bar.style.setProperty('--bar-height',Math.max(4,100*Number(h.Total)/peak)+'%');
        bar.title=h.Name+' UTC · ↓ '+bytes(h.Download)+' · ↑ '+bytes(h.Upload);
        bar.setAttribute('aria-label',bar.title);
        bar.onclick=()=>detail.textContent=bar.title;
      }
      if(d.Partial)text(report,'p','Some names or rankings are missing. Totals include all recorded internet traffic.');
      if(d.Watches?.length||d.WatchLimited){
        text(report,'h3','Country watch');
        text(report,'p','Retained matches, including reviewed activity. Time sync is a hint from UDP port 123.'+(d.WatchLimited?' Partial sample.':''));
        const clock=n=>new Date(n*1000).toISOString().slice(11,19);
        for(const w of d.Watches||[]){
          const line=text(report,'div','');line.className='daily-row';
          text(line,'span',w.Code+' · '+clock(w.First)+' – '+clock(w.Last)+' UTC');
          text(line,'strong',w.Hits+(w.Hits===1?' match':' matches'));
          if(w.Clock)text(line,'small',w.Clock+' possible time sync');
        }
      }
      const privacy=d.Privacy?.filter(v=>v.Providers?.length);
      if(privacy?.length){
        text(report,'h3','Ads & analytics by device');
        text(report,'p','Leading providers from named traffic. Already included in usage. No request fields saved here.');
        for(const device of privacy){
          const group=text(report,'details','');group.className='saved-providers';
          const same=d.Privacy.filter(row=>row.Scope===device.Scope&&row.IP===device.IP);
          const suffix=same.length>1?' · Record '+(same.indexOf(device)+1):'';
          text(group,'summary',device.IP+' · '+device.Scope+suffix+(device.Limited?' · Partial list':''));
          for(const v of device.Providers){
            const line=text(group,'div','');line.className='daily-row';
            text(line,'span',v.Name);
            text(line,'strong',bytes(v.Total));
            text(line,'small',v.Sent==null?'Direction unavailable':'↑ '+bytes(v.Sent)+' · ↓ '+bytes(v.Total-v.Sent));
          }
        }
      }
      for(const group of d.Rankings||[]){
        text(report,'h3',group.Title);
        for(const r of group.Rows){
          const row=text(report,'div','');row.className='daily-row';
          text(row,'span',r.Name);text(row,'strong',bytes(r.Total));text(row,'small','↓ '+bytes(r.Download)+' · ↑ '+bytes(r.Upload));
        }
      }
    }catch(e){if(ticket===revision)report.textContent=e.message;}
  };
  for(const button of document.querySelectorAll('[data-browse]'))button.onclick=async()=>{
    ++revision;view.showModal();dates.hidden=true;report.textContent='Checking saved days…';
    try{
      const info=await archive();
      if(!view.open)return;
      if(!info.Dates?.length){report.textContent=info.Warning||(info.Days?'Waiting for a completed day of traffic.':'Turn on long-term history in Settings → Storage & history.');return;}
      dates.replaceChildren(...info.Dates.map(d=>new Option(d,d)));dates.hidden=false;dates.onchange();
    }catch(e){report.textContent=e.message;}
  };
}

const notifySwitch=document.getElementById('notify-switch');
if(notifySwitch){
  const note=document.getElementById('notify-result'),format=document.getElementById('notify-format');
  async function updateNotifications(action=''){
    notifySwitch.disabled=true;
    const headers={'X-Wirehound-CSRF':notifySwitch.dataset.token};
    if(action)headers['X-Wirehound-Notify']=action;
    try{
      const r=await fetch('/api/v1/notifications',{method:action?'POST':'GET',headers});
      if(!r.ok)throw Error();
      const data=await r.json();
      notifySwitch.textContent=data.enabled?'Stop notifications':'Enable notifications';
      format.disabled=data.enabled;
      if(data.enabled)format.value=data.status.startsWith('ntfy')?'ntfy':'on';
      notifySwitch.onclick=()=>updateNotifications(data.enabled?'off':format.value);
      note.textContent=data.status||'Off';
    }catch{
      note.textContent='Could not confirm delivery settings.';
      notifySwitch.textContent='Check again';
      notifySwitch.onclick=()=>updateNotifications();
    }finally{notifySwitch.disabled=false;}
  }
  updateNotifications();
}

// The shared catalogue is separate from the 16 on-demand finding rules.
if(policyForm&&document.getElementById('ad-settings')){
  const get=id=>document.getElementById('ad-'+id);
  const editor=get('editor'),filter=editor.querySelector('[type=search]'),list=get('list');
  const note=editor.querySelector('[role=status]'),message=get('settings').querySelector('[role=status]');
  const node=(tag,text)=>{const e=document.createElement(tag);e.textContent=text;return e;};
  let state,version,review={},busy=false;
  async function read(method='GET',custom){
    const headers={'X-Wirehound-CSRF':policyForm.elements.csrf.value};
    if(method==='PUT')Object.assign(headers,{'Content-Type':'application/json','If-Match':version});
    if(method==='POST')headers['X-Wirehound-Confirm']='github-once';
    const res=await fetch('/api/v1/ad-services',{method,headers,body:custom&&JSON.stringify(custom)});
    const data=await res.json();
    if(!res.ok)throw Error(data.message||'Unable to load services.');
    if(method==='POST')return data;
    version=res.headers.get('ETag');state=data;
    if(method==='PUT')window.dispatchEvent(new Event('ad-list-change'));
  }
  async function run(fn){
    if(busy)return;
    busy=true;
    const target=editor.open?note:message;
    target.textContent='Working…';
    try{await fn();if(target.textContent==='Working…')target.textContent='';}
    catch(e){target.textContent=e.message;}
    finally{busy=false;}
  }
  function watch(rules){
    const raw=policyForm.elements.policy,cfg=JSON.parse(raw.value);
    const add=rules.filter(r=>!cfg.Rules.some(v=>v.ID===r.ID||v.Kind==='tracker'&&v.Value===r.Value));
    if(cfg.Rules.length+add.length>16)throw Error('Up to 16 checks. Choose individual domains with Watch.');
    cfg.Rules.push(...add);
    raw.value=JSON.stringify(cfg,null,2);
    policyForm.refreshRules?.();
    if(editor.open)editor.close();
    document.getElementById('custom-rules').open=true;
    if(document.body.dataset.page==='settings')policyForm.scrollIntoView({block:'nearest'});
    message.textContent=add.length?add.length+' added to the editor. Try Dry run before saving.':'Already in the editor.';
  }
  get('check').onclick=()=>run(async()=>{
    await read();
    get('check-result').textContent=state.Check?'Passed · Known ad site matched and control excluded. Local test only.':'List check failed · Review the local entries.';
  });
  function draw(){
    const all={...review,...state.Custom,...state.Builtin},q=filter.value.toLowerCase().trim();
    const domains=Object.keys(all).filter(d=>[d,all[d].Provider,all[d].Category].join(' ').toLowerCase().includes(q));
    list.replaceChildren();
    note.textContent=domains.length+' matches · '+Object.keys(state.Custom).length+'/256 additions'+(Object.keys(review).length?' · Suggestions first. Nothing added automatically.':'');
    let offset=0;
    function next(){
      for(const domain of domains.slice(offset,offset+40)){
        const data=all[domain],custom=Object.hasOwn(state.Custom,domain),suggested=!custom&&!Object.hasOwn(state.Builtin,domain);
        const row=node('div',''),label=node('strong',data.Provider);
        label.append(node('small',data.Category+' · '+domain));row.append(label);
        if(custom||suggested){
          const edit=node('button',custom?'Remove':'Add to stats');
          edit.onclick=()=>run(async()=>{
            const copy={...state.Custom};
            if(custom)delete copy[domain];else copy[domain]=data;
            await read('PUT',copy);draw();
          });row.append(edit);
        }
        const button=node('button','Watch');
        button.onclick=()=>run(async()=>{
          let i=1;const cfg=JSON.parse(policyForm.elements.policy.value);
          while(cfg.Rules.some(r=>r.ID==='ad-watch-'+i))i++;
          watch([{ID:'ad-watch-'+i,Kind:'tracker',Value:domain,Revision:1,Severity:2,Enabled:true,WindowMinutes:60}]);
        });
        row.append(button);list.append(row);
      }
      offset+=40;
      if(offset<domains.length){const more=node('button','Show more');more.onclick=()=>{more.remove();next();};list.append(more);}
    }
    next();
  }
  get('open').onclick=()=>run(async()=>{
    const visit=window.whSettings.visit;
    await read();
    if(window.whSettings.visit!==visit)return;
    draw();editor.showModal();
  });
  editor.querySelector('header button').onclick=()=>editor.close();
  filter.oninput=()=>{if(state)draw();};
  get('add').onsubmit=e=>{
    e.preventDefault();
    const form=e.currentTarget,fields=form.elements;
    run(async()=>{
      const domain=fields.domain.value.trim().toLowerCase();
      if(Object.hasOwn(state.Builtin,domain)||Object.hasOwn(state.Custom,domain))throw Error('Already in your list.');
      await read('PUT',{...state.Custom,[domain]:{Category:fields.kind.value,Provider:fields.provider.value.trim()}});
      form.reset();filter.value=domain;draw();
    });
  };
  get('update').onclick=()=>run(async()=>{
    if(!await whConfirm('Contact codeload.github.com over the internet once to review V2Fly ad suggestions? GitHub sees your public IP. No traffic records leave this device.'))return;
    const text=await read('POST');
    review={};
    for(const line of text.trim().split('\n')){
      const [domain,Provider]=line.split('\t');
      if(!Object.hasOwn(state.Builtin,domain)&&!Object.hasOwn(state.Custom,domain))review[domain]={Provider,Category:'Ads'};
    }
    filter.value='';draw();
  });
  get('pack').onclick=()=>run(async()=>{await read();watch(state.Pack.Rules);});
  get('ids').onclick=()=>run(async()=>{
    await read();
    const a=node('a','');a.download='ad-privacy.rules';a.href=URL.createObjectURL(new Blob([state.Signatures],{type:'text/plain'}));
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
    message.textContent='Append to your existing Suricata rules. Import replaces the current set.';
  });
}

// Display labels, exact watches and country exceptions have independent effects.
function firewallCommands(ip,windows){
  // Only canonical IPs from the endpoint response. Never interpolate a label.
  if(!/^[a-fA-F0-9:.]{2,45}$/.test(ip))return [];
  if(!ip.includes(":")&&!/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip))return [];
  try{
    const host=ip.includes(':')?'['+ip+']':ip;
    if(new URL('http://'+host).hostname!==host)return [];
  }catch{return [];}
  const name='Wirehound-'+ip.replaceAll(':','_');
  if(windows)return [
    "New-NetFirewallRule -Name '"+name+"' -DisplayName '"+name+"' -Direction Outbound -Action Block -RemoteAddress "+ip,
    "Remove-NetFirewallRule -Name '"+name+"'"
  ];
  const tool=ip.includes(':')?'sudo ip6tables':'sudo iptables';
  const spec=' OUTPUT -d '+ip+' -m comment --comment '+name+' -j DROP';
  return [tool+' -C'+spec+' || '+tool+' -I'+spec,tool+' -D'+spec];
}
{
 const root=document.getElementById('endpoint-settings'),token=document.getElementById('local')?.dataset.token;
 if(root&&token){
  const list=document.getElementById('endpoint-list'),form=document.getElementById('endpoint-watch');
  const repeat=root.querySelector('#ad-repeat'),out=root.querySelector('#watch-feedback'),serviceOut=document.getElementById('service-feedback');
  const adFields=root.querySelector('#ad-fields');
  let rules,version,busy=false;
  const make=(tag,text)=>{const el=document.createElement(tag);el.textContent=text;return el;};
  window.whSaveBudget=sync;
  async function sync(change,status=out){
    if(busy){status.textContent='A change is in progress. Try again.';return;}
    busy=true;
    repeat.disabled=true;
    if(adFields)adFields.disabled=true;
    try{
      const headers={'X-Wirehound-CSRF':token},options={headers,cache:'no-store'};
      if(change){
        if(!version)throw Error('Reload Settings before editing.');
        const copy=JSON.parse(JSON.stringify(rules));
        change(copy);
        if(!!copy.AdFields!==!!rules.AdFields)headers['X-Wirehound-Ad-Fields']='change';
        headers['Content-Type']='application/json';headers['If-Match']=version;
        options.method='PUT';options.body=JSON.stringify(copy);
      }
      const res=await fetch('/api/v1/endpoint-rules',options);
      if(!res.ok)throw Error(res.status===412?'Another viewer edited this list. Reload before saving.':'Cannot save. Use an exact domain or public IP, up to 128 entries.');
      rules=await res.json();version=res.headers.get('ETag');
      rules.Labels??={};rules.Watch??={};rules.Services??={};window.whServices=rules.Services;window.whLabels=rules.Labels;window.whBudgetRules=rules.Budgets||[];
      repeat.value=String(rules.AdMinutes);
      list.replaceChildren();
      for(const kind of ['Services','Labels','Watch'])for(const [target,value] of Object.entries(rules[kind])){
        const row=make('div',''),remove=make('button',kind==='Services'?'Remove service':kind==='Labels'?'Remove label':'Stop watching');
        row.append(make('span',kind!=='Watch'?target+' → '+value:'Watching · '+target),remove);
        remove.onclick=()=>sync(p=>delete p[kind][target],serviceOut);list.append(row);
      }
      if(change)status.textContent='Saved on this monitor.';
      window.dispatchEvent(new Event('endpoint-labels'));
      return true;
    }catch(e){status.textContent=e.message;if(rules)repeat.value=String(rules.AdMinutes);}
    finally{
      busy=false;
      repeat.disabled=!rules;
      if(adFields){adFields.checked=!!rules?.AdFields;adFields.disabled=!rules;}
    }
  }
  sync();
  form.onsubmit=async e=>{
    e.preventDefault();
    const input=form.querySelector('input'),target=input.value.trim().toLowerCase();
    if(await sync(p=>{p.Watch={...p.Watch,[target]:true};},serviceOut))input.value='';
  };
  repeat.onchange=()=>sync(p=>{p.AdMinutes=Number(repeat.value);});
  if(adFields)adFields.onchange=()=>{
    const enabled=adFields.checked;
    sync(p=>{p.AdFields=enabled;});
  };
  // One local label per IP. An association never changes observed evidence or alert policy.
  function paint(slot){
    const ip=slot.dataset.associate, name=slot.dataset.service;
    if(!rules||!ip)return;
    const saved=rules.Services[ip];
    if(!saved&&!canAssociate(name)){slot.replaceChildren();return;}
    const button=make('button',saved?'Remove service':'Confirm '+name);
    button.type='button';
    const conflict=saved&&name&&saved!==name;
    const status=make('small',saved?'✓ Your label · '+saved+' · '+ip+(conflict?' · Shared IP? This suggestion differs.':''):ip+' · May be shared. Alerts stay on.');
    if(conflict)status.className='endpoint-warning';
    status.setAttribute('role','status');
    button.onclick=async()=>{
      button.disabled=true;
      await sync(p=>{
        if(p.Services[ip]!==saved)throw Error('Service changed. Check the saved label.');
        if(saved)delete p.Services[ip];else p.Services[ip]=name;
      },status);
      button.disabled=false;
    };
    slot.replaceChildren(button,status);
  }
  window.paintAssociations=parent=>parent.querySelectorAll('[data-associate]').forEach(paint);
  window.offerAssociation=(parent,ip,name)=>{
    const slot=make('div','');slot.dataset.associate=ip;slot.dataset.service=name||'';
    parent.append(slot);paint(slot);
  };
  window.addEventListener('endpoint-labels',()=>window.paintAssociations(document));
  window.paintAssociations(document);
  window.endpointActions=({actions,pick,peer,names,services,section,action,add})=>{
    if(services.length||rules?.Services[peer]){
      const group=section('Recognise this service');
      add(group,'small','Shared IPs can host several services. Your label is a reminder for everyone on this monitor.');
      const draw=()=>{
        group.querySelectorAll('[data-associate]').forEach(el=>el.remove());
        for(const name of rules?.Services[peer]?[rules.Services[peer]]:services)window.offerAssociation(group,peer,name);
      };
      draw();
      window.addEventListener('endpoint-labels',draw,{signal:endpointJob.signal});
    }
    const panel=section('Name this address');
    panel.className='endpoint-label';
    add(panel,'small','A label appears in Flows for everyone. Shared IPs can serve unrelated sites. It never mutes or triggers alerts.');
    const input=add(panel,'input','');input.placeholder='example.org';input.setAttribute('aria-label','Display domain');
    input.value=rules?.Labels[peer]||names[0]||'';
    const status=add(panel,'output','');status.setAttribute('role','status');
    action(panel,'Save label',async()=>{
      const value=input.value.trim().toLowerCase();
      if(await sync(p=>{p.Labels[peer]=value;},status))status.textContent=peer+' labelled '+value;
    });
    panel.append(status);
    pick.onchange=()=>{if(pick.value!==peer)input.value=pick.value;};
    action(actions,'Watch target',async()=>{
      const target=pick.value;
      if(await sync(p=>{p.Watch[target]=true;},status))status.textContent='Watching '+target+' · Manage in Settings';
    });
    const commands=firewallCommands(peer,false);
    if(!commands.length)return;
    const box=section('Firewall rules');box.hidden=true;
    action(actions,'Firewall rules',()=>{box.hidden=!box.hidden;if(!box.hidden)box.scrollIntoView({block:'nearest'});});
    add(box,'p','For a separate computer. Blocks outbound traffic to every service on this IP. Run only on the intended host with administrator rights. Wirehound never runs these commands.','endpoint-warning');
    const os=add(box,'select','');os.setAttribute('aria-label','Operating system');
    os.append(new Option('Linux · iptables','linux'),new Option('Windows · PowerShell','windows'));
    const body=add(box,'div','');
    os.onchange=()=>{
      body.replaceChildren();
      firewallCommands(peer,os.value==='windows').forEach((command,i)=>{
        const row=add(body,'div','','command-row');
        const text=add(row,'input','');text.value=command;text.readOnly=true;text.setAttribute('aria-label',i?'Unblock':'Block');
        const label=i?'Copy unblock':'Copy block';
        const btn=action(row,label,async()=>{
          text.select();
          try{
            if(navigator.clipboard)await navigator.clipboard.writeText(command);
            else if(!document.execCommand('copy'))throw Error();
            btn.textContent='Copied';
          }catch{btn.textContent='Selected · Copy manually';}
          setTimeout(()=>btn.textContent=label,2000);
        });
      });
    };
    os.onchange();
  };
 }
}
