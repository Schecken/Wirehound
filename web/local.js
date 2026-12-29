// Role is local to the monitored endpoint. Missing evidence is normal
// when recording starts in the middle of an established tunnel.
window.whVPNRole=function(role){
  switch(role){
  case 'server':return 'Likely VPN server';
  case 'client':return 'Likely VPN client';
  case 'mixed':return 'Mixed handshake directions';
  default:return 'VPN role unknown';
  }
};

// Only request a topology when the operator opens the board. No external
// artwork, persistent endpoint history or active LAN discovery.
(() => {
  const board = document.querySelector('#local');
  if (!board) return;
  const $ = id => document.getElementById('lan-'+id);
  const ns = 'http://www.w3.org/2000/svg';
  const el = (tag, text, cls) => {
    const n=document.createElement(tag);
    if (text!=null) n.textContent=text;
    if (cls) n.className=cls;
    return n;
  };
  const svg = (tag, attrs) => {
    const node=document.createElementNS(ns,tag);
    for (const [k,v] of Object.entries(attrs)) node.setAttribute(k,v);
    return node;
  };
  // Original 24 x 20 pixel silhouettes. Palette slots are shell, shade,
  // display, accent and reflection. Unknown devices have a neutral chip.
  const art = {
    computer:['M2 1h20v14H2zM10 15h4v2h4v2H6v-2h4z','M4 3h16v10H4z','M5 4h14v8H5z','M6 10h6v1H6zM6 6h2v2H6z'],
    phone:['M8 0h8v1h2v18h-2v1H8v-1H6V1h2z','M8 3h8v13H8z','M9 4h6v10H9z','M11 17h2v1h-2zM9 4h3v2H9z'],
    tv:['M1 2h22v14H1zM4 16h3v2H4zM17 16h3v2h-3z','M3 4h18v10H3z','M4 5h16v8H4z','M10 6h2v1h2v1h2v2h-2v1h-2v1h-2z'],
    printer:['M6 1h12v5h4v10h-4v3H6v-3H2V6h4z','M5 11h14v5H5z','M7 13h10v5H7zM7 2h10v4H7z','M17 8h3v1h-3zM8 14h7v1H8z'],
    camera:['M2 4h15v3h2V6h3v10h-3v-1h-2v2H2z','M5 6h10v9H5z','M7 7h6v7H7z','M8 8h3v2H8zM3 5h1v2H3z'],
    vm:['M1 1h16v5h6v13H7v-5H1z','M3 3h12v9H3zM9 8h12v9H9z','M4 5h9v1H7v5H4zM10 10h10v6H10z','M11 11h2v1h1v1h-1v1h-2v-1h1v-1h-1zM15 14h4v1h-4z'],
    server:['M4 1h16v18H4z','M6 3h12v4H6zM6 8h12v4H6zM6 13h12v4H6z','M7 4h6v2H7zM7 9h6v2H7zM7 14h6v2H7z','M15 4h2v2h-2zM15 9h2v2h-2zM15 14h2v2h-2z'],
    router:['M3 2h2v9h14V2h2v9h2v7H1v-7h2z','M3 13h18v3H3z','M8 5h8v2H8zM10 8h4v2h-4z','M4 14h2v1H4zM8 14h2v1H8zM12 14h2v1h-2z'],
    console:['M4 5h16v2h2v5h1v6h-5v-2h-2v-2H8v2H6v2H1v-6h1V7h2z','M4 9h6v2H4zM6 7h2v6H6z','M15 10h2v2h-2z','M18 7h2v2h-2z'],
    device:['M5 3h14v14H5zM2 5h20v2H2zM2 9h20v2H2zM2 13h20v2H2zM7 1h2v18H7zM11 1h2v18h-2zM15 1h2v18h-2z','M6 4h12v12H6z','M8 6h8v8H8z','M9 7h3v2H9z'],
    globe:['M8 0h8v1h2v2h2v2h1v2h1v6h-1v2h-1v2h-2v2h-2v1H8v-1H6v-2H4v-2H3v-2H2V7h1V5h1V3h2V1h2z','M8 1h8v1h2v2h2v3h1v6h-1v2h-2v2h-2v2H8v-2H6v-2H4v-2H3V7h1V5h1V4h1V2h2z','M7 2h5v2h-2v2H8v2H6v2H4V6h1V4h2zM7 9h3v1h3v3h-2v3H9v-2H8v-3H7zM15 3h3v2h2v4h-2v3h-2V9h-3V6h2zM16 14h3v2h-3z','M7 3h3v1H7zM4 6h2v2H4zM14 6h3v1h-3z'],
    remote:['M8 1h8v2h3v2h2v10h-2v2h-3v2H8v-2H5v-2H3V5h2V3h3z','M8 3h8v2h3v10h-3v2H8v-2H5V5h3z','M4 9h16v2H4zM10 2h4v2h-4zM8 4h2v12H8zM14 4h2v12h-2zM10 16h4v2h-4z','M6 5h3v2H6zM15 11h3v3h-3z'],
    tunnel:['M11 1h2v1h4v2h4v8h-2v3h-3v2h-2v2h-4v-2H8v-2H5v-3H3V4h4V2h4z','M10 4h4v1h2v3h1v6H7V8h1V5h2z','M10 6h4v2h-4z','M11 10h2v3h-2z']
  };
  Object.assign(art,window.householdArt);
  function sprite(kind) {
    const icon=svg('svg',{viewBox:'0 0 24 20','aria-hidden':'true','shape-rendering':'crispEdges'});
    const palette=kind==='globe'?['#9ce6ff','#277aca','#66dfa9','#c6ffe5']:['#b4cde2','#10202e',kind==='tunnel'?'#ffbf73':kind==='remote'?'#ae9aff':'#279b91','#95ffe3'];
    (art[kind]||art.device).forEach((d,i)=>icon.append(svg('path',{d,fill:palette[i]})));
    return icon;
  }
  let fixedTime=null, data, received=0, focus=null, peer=null, detail=null, paused=false, motion=true;
  let hosts=0, peers=0, flows=0, revision=0, running=null, stale=false;
  let lastScroll=-1000;
  const scrolling=()=>!!drag||!!press||$('picker').open||(innerWidth<=960 && performance.now()-lastScroll<600);
  window.addEventListener('scroll',()=>{lastScroll=performance.now();},{passive:true,capture:true});
  const pageHash=()=>window.whSettings?.backgroundHash()??location.hash;
  const flowPage=()=>pageHash()==='#flows'||pageHash().startsWith('#flows?');
  const visible=()=>flowPage()||['','#flows','#overview','#local','#analytics','#global','#usage','#Trend','#Devices','#Peers','#Locations','#Services','#Protocols','#Domains','#Categories'].includes(pageHash());
  const key=(scope,ip)=>JSON.stringify([scope,ip]);
  const stamp=window.whTime.stamp;
  const amount=n=>BigInt(n).toLocaleString('en')+' B';
  let layout='wires',site=null;
  try {
    motion=localStorage.getItem('lan-motion')!=='off';
  } catch {}
  const labels={tracking:'Tracking · GPS',vm:'Virtual machine (VM)',auto:'Automatic',ac:'Air conditioner',tv:'TV',bulb:'Light bulb',coffee:'Coffee maker',washer:'Washing machine',vacuum:'Robot vacuum',smoke:'Smoke alarm',solar:'Solar inverter',charger:'EV charger',garage:'Garage door',device:'Generic',plug:'Smart plug'};
  const nameOf=k=>labels[k]||k[0].toUpperCase()+k.slice(1);
  // Keep unknown hosts neutral until we have hardware or user evidence.
  const deviceArt=host=>sprite(host.Icon);
  const nameKey=h=>h.AddressKey||h.IconKey;
  const localKey=h=>'wirehound.nickname.'+nameKey(h);
  const localIconKey=h=>'wirehound.icon.'+h.IconKey;
  let press,ignoreClick=null;
  function cancelPress(){
    if(press)clearTimeout(press.timer);
    press=null;
  }
  function editable(node,h){
    node.device=h;
    node.classList.toggle('editable-device',!!h?.IconKey);
    if(h?.IconKey)node.setAttribute('aria-haspopup','dialog');
    if(node.boundEditor)return;
    node.boundEditor=true;
    function open(){
      cancelPress();
      if(!node.device?.IconKey||$('picker').open)return;
      openEditor(node.device);
    }
    node.addEventListener('contextmenu',e=>{
      if(!node.device?.IconKey)return;
      e.preventDefault();if(!drag)open();
    });
    node.addEventListener('keydown',e=>{
      if(e.key==='ContextMenu'||e.shiftKey&&e.key==='F10'){e.preventDefault();open();}
    });
    node.addEventListener('pointerdown',e=>{
      cancelPress();
      if(e.pointerType==='mouse'||e.button!==0||!e.isPrimary||!node.device?.IconKey)return;
      press={x:e.clientX,y:e.clientY,id:e.pointerId,timer:setTimeout(()=>{
        ignoreClick=node;
        setTimeout(()=>{if(ignoreClick===node)ignoreClick=null;},800);
        open();
      },530)};
    });
    node.addEventListener('click',e=>{
      if(node===ignoreClick){e.preventDefault();e.stopImmediatePropagation();ignoreClick=null;}
    },true);
  }
  window.addEventListener('pointermove',e=>{
    if(press&&(e.pointerId!==press.id||Math.hypot(e.clientX-press.x,e.clientY-press.y)>9))cancelPress();
  },{passive:true});
  for(const evt of ['pointerup','pointercancel','scroll','blur'])window.addEventListener(evt,cancelPress,true);
  function labelHost(h){
    if(!Object.hasOwn(h,'detected')){
      h.detected=h.Name;
      h.autoIcon=h.Manual?'':h.Icon;
    }
    h.Name=h.detected;
    const id=h.IconKey,legacy=h.LegacyKey;
    if(shared){
      if(legacy&&legacy!==id){
        if(!groups.some(g=>g.members.includes(id))){
          for(const g of groups){
            if(g.gateway===legacy)g.gateway=id;
            g.members=g.members.map(k=>k===legacy?id:k);
          }
        }
        if(!order.includes(id))order=order.map(k=>k===legacy?id:k);
        if(positions[legacy]){positions[id]??=positions[legacy];delete positions[legacy];}
        // A bridge can report a guest's MAC. Never move a saved name by hardware ID.
        if(appearances[legacy]?.icon&&!appearances[id]?.icon){
          appearances[id]={...appearances[id],icon:appearances[legacy].icon};
          delete appearances[legacy].icon;
          if(!appearances[legacy].name)delete appearances[legacy];
        }
      }
      const override=appearances[nameKey(h)];
      h.Name=override?.name||h.Alias||h.Name;
      if(override?.icon){h.Icon=override.icon;h.Manual=true;}
      return;
    }
    if(!board.dataset.token){
      try{
        const icon=localStorage.getItem(localIconKey(h));
        if(icon&&Object.hasOwn(art,icon)){
          h.Icon=icon;h.Manual=true;
        }
      }catch{}
    }
    let personal='';
    try{personal=localStorage.getItem(localKey(h))||'';}catch{}
    h.Name=(!board.dataset.token&&personal)||h.Alias||h.Name;
  }
  function edit(h){
    const b=el('button','Edit device','lan-edit');
    b.dataset.key='edit'+h.IconKey;
    b.setAttribute('aria-label','Edit device '+(h.Name||h.Address));
    b.onclick=()=>openEditor(h);
    return b;
  }
  function openEditor(h){
    const picker=$('picker'),choices=$('choices'),output=picker.querySelector('output');
    if(picker.open)return;
    const common=shared||!!board.dataset.token,input=$('name');
    const observed=known(h.detected||'');
    $('picker-title').textContent='Edit '+(h.Name||'device');
    $('address').textContent=h.Address+' · '+h.Scope;
    $('save-scope').textContent=(common?'Shared with LAN viewers.':'Only in this browser.')+' Reset the label if the address changes hands.';
    $('observed').textContent=observed?'Diagram name · '+observed:'No name observed';
    $('evidence').textContent=h.Evidence;
    input.value=common?(appearances[nameKey(h)]?.name||h.Alias||''):'';
    try{if(!common)input.value=localStorage.getItem(localKey(h))||'';}catch{}
    input.placeholder=observed||'Enter a name';
    const find=$('hostname'),hint=$('lookup-hint'),submit=$('alias').querySelector('[type=submit]');
    const fits=name=>[...name].length<=48&&new TextEncoder().encode(name).length<=128;
    const usable=name=>name&&fits(name)&&!/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/u.test(name);
    const live=shared&&data.Live;
    const manufacturer=known(h.Manufacturer||'');
    find.hidden=!(live||usable(observed)||usable(manufacturer));
    hint.hidden=!live||!!usable(observed);
    if(hint.hidden)find.removeAttribute('aria-describedby');
    else find.setAttribute('aria-describedby',hint.id);
    $('reset-name').hidden=!input.value;
    let lookup,filled='';
    function cancelLookup(){
      lookup?.abort();
      lookup=null;
      find.disabled=false;
      find.textContent='Find name';
    }
    picker.onclose=cancelLookup;
    cancelLookup();
    input.oninput=()=>{cancelLookup();filled='';output.textContent='';};
    function suggest(name,source){
      // A saved label or an operator's draft always takes priority.
      if(input.value&&input.value!==filled){
        output.textContent=source+' · '+(input.value===name?'Matches your name.':name+' · Your label is unchanged.');
        return;
      }
      input.value=name;
      filled=name;
      output.textContent=source+' · Review before saving.';
    }
    find.onclick=async()=>{
      if(lookup||submit.disabled)return;
      if(usable(observed)){suggest(observed,'Diagram name');return;}
      const job=lookup=new AbortController();
      // Use one request chain per editor. A late miss must not start a
      // direct query for a device the operator has already left.
      const current=()=>picker.open&&picker.onclose===cancelLookup&&lookup===job;
      find.disabled=true;
      find.textContent='Finding…';
      try{
        if(live){
          for(const method of ['PTR','mDNS']){
            const direct=method==='mDNS';
            output.textContent=direct?'Asking this device…':'Checking local DNS…';
            const r=await fetch('/api/v1/hostname?key='+encodeURIComponent(h.IconKey),{
              headers:{'X-Wirehound-Lookup':method},cache:'no-store',redirect:'error',signal:job.signal
            });
            if(!current())return;
            if(r.ok){
              const name=known((await r.text()).trim());
              if(!current())return;
              if(usable(name)){suggest(name,direct?'Reported by device':'Local DNS');return;}
            }else if(r.status===429){
              output.textContent='Lookup busy. Wait two seconds and retry.';return;
            }else if(r.status===409){
              output.textContent='Refresh the live diagram and select a private IPv4 device.';return;
            }else if(r.status===403&&direct){
              output.textContent='Direct requests are limited to devices on a monitored LAN.';return;
            }else if(r.status!==404&&!(r.status===503&&!direct)){
              output.textContent='Lookup unavailable. Reload Wirehound and retry.';return;
            }
          }
        }
        if(usable(manufacturer))suggest(manufacturer,'Manufacturer only');
        else output.textContent='No name found. You can enter one.';
      }catch{
        if(current())output.textContent='Could not reach Wirehound. Check the connection and retry.';
      }finally{if(current())cancelLookup();}
    };
    let icon;
    submit.disabled=false;
    $('alias').onsubmit=async e=>{
      e.preventDefault();
      if(submit.disabled)return;
      cancelLookup();
      const name=input.value.trim();
      if(!fits(name)){output.textContent='Please shorten the name.';return;}
      submit.disabled=true;
      try{
        if(shared)await saveAppearance(h,name,icon);
        else if(board.dataset.token){
          const response=await fetch('/api/v1/device-name',{method:'POST',headers:{'X-Wirehound-CSRF':board.dataset.token},body:new URLSearchParams({key:nameKey(h),name})});
          if(!response.ok)throw Error();
          if(icon!==undefined){
            const r=await fetch('/api/v1/device-icon',{method:'POST',headers:{'X-Wirehound-CSRF':board.dataset.token},body:new URLSearchParams({key:h.IconKey,icon})});
            if(!r.ok)throw Error();
          }
        }else{
          if(name)localStorage.setItem(localKey(h),name);else localStorage.removeItem(localKey(h));
          if(icon==='auto')localStorage.removeItem(localIconKey(h));
          else if(icon)localStorage.setItem(localIconKey(h),icon);
        }
        if(picker.onclose===cancelLookup){picker.close();change(()=>{});}
      }catch(error){
        if(picker.onclose===cancelLookup)output.textContent=shared?error.message:'Could not save. Check storage or reload.';
      }finally{if(picker.onclose===cancelLookup)submit.disabled=false;}
    };
    $('reset-name').onclick=()=>{
      if(submit.disabled)return;
      input.value='';
      icon=undefined;
      preview(h.Manual?h.Icon:'auto');
      $('alias').requestSubmit();
    };
    output.textContent='';
    choices.replaceChildren();
    function preview(k){
      $('icon-preview').replaceChildren(sprite(k==='auto'?h.autoIcon:k));
      $('selection').textContent=k==='auto'&&h.autoIcon?'Automatic · '+nameOf(h.autoIcon):nameOf(k);
      for(const option of choices.children)option.setAttribute('aria-pressed',String(option.dataset.icon===k));
    }
    for(const k of ['auto',...Object.keys(art).filter(k=>!['remote','tunnel','globe'].includes(k))]){
      const button=el('button');
      button.dataset.icon=k;
      button.append(sprite(k==='auto'?h.autoIcon:k),el('span',nameOf(k)));
      button.onclick=()=>{icon=k;preview(k);};
      choices.append(button);
    }
    preview(h.Manual?h.Icon:'auto');
    picker.showModal();
    const selected=choices.querySelector('[aria-pressed=true]');
    if(selected)choices.scrollTop=selected.offsetTop;
    picker.scrollTop=0;
  }
  $('close').onclick=()=>$('picker').close();
  function switchLayout(next){
    change(()=>{
      layout=next;
      peer=site=null;
      peers=flows=0;
    });
  }
  for(const b of $('layouts').children) b.onclick=()=>switchLayout(b.dataset.layout);
  $('filter').querySelector('button').onclick=()=>change(()=>{site=null;hosts=flows=peers=0;});
  const known=v=>v && v!=='Unknown'?v:'';
  const titleOf=s=>s.Other?'Other sites':known(s.Service)||known(s.Domain)||'Unidentified';
  // Embedded marks only. Never request a favicon or resolve a captured name.
  const brands=[
    ['YouTube','youtube.com googlevideo.com youtu.be','#ed3948','M6 4h2v1h2v2h2v2h-2v2H8v1H6z'],
    ['iCloud','icloud.com icloud-content.com','#338ee4','M2 8h2V6h2V4h5v2h2v2h1v4H2z'],
    ['Netflix','netflix.com nflxvideo.net','#ce223d','M4 3h2v2h2v2h2V3h2v10h-2v-2H8V9H6v4H4z'],
    ['Spotify','spotify.com scdn.co','#178353','M3 4h8v1h2v2h-2V6H3zM4 7h6v1h2v2h-2V9H4zM5 10h4v1h2v2H9v-1H5z'],
    ['Microsoft','microsoft.com windows.net live.com','#317dbb','M3 3h4v4H3zM9 3h4v4H9zM3 9h4v4H3zM9 9h4v4H9z'],
    ['Google','google.com googleapis.com gstatic.com','#3475cc'],['Apple','apple.com','#596e8e'],
    ['Amazon','amazon.com amazon.com.au','#bc640f'],['Discord','discord.com discordapp.com','#6467cc'],
    ['GitHub','github.com githubusercontent.com','#524b6e'],['Twitch','twitch.tv','#8644ce'],
    ['Facebook','facebook.com fbcdn.net','#285ec2'],['Instagram','instagram.com cdninstagram.com','#c34080']
  ];
  function badge(s){
    const d=s.Domain.toLowerCase().replace(/\.$/,'');
    const service=known(s.Service);
    const match=brands.find(([name])=>name.toLowerCase()===service.toLowerCase()) ||
      (!service&&brands.find(([,domains])=>domains.split(' ').some(t=>d===t||d.endsWith('.'+t))));
    const custom=window.applicationArt(service||match?.[0]||'',s.Icon);
    const icon=match?.[3]&&!s.Icon?[match[2],match[3]]:custom;
    const mark=svg('svg',{viewBox:'0 0 16 16',class:'lan-mark','aria-hidden':true});
    mark.append(svg('path',{fill:icon?.[0]||'#425872',d:'M2 0h12v2h2v12h-2v2H2v-2H0V2h2z'}));
    if(icon)mark.append(svg('path',{fill:'white',d:icon[1],'fill-rule':'evenodd','shape-rendering':'crispEdges'}));
    else {
      const letter=svg('text',{x:8,y:12,'font-size':11,'text-anchor':'middle',fill:'white'});
      letter.textContent=s.Other?'+':(match?.[0]||known(s.Service)||known(s.Domain)||'?')[0].toUpperCase();
      mark.append(letter);
    }
    return mark;
  }
  window.serviceBadge=badge;
  function volume(n){
    const value=BigInt(n);
    for(const [unit,scale] of [['TB',1000000000000n],['GB',1000000000n],['MB',1000000n],['KB',1000n]]){
      if(value>=scale){
        const tenths=(value*10n+scale/2n)/scale;
        return (tenths/10n).toLocaleString('en')+'.'+(tenths%10n)+' '+unit;
      }
    }
    return amount(n);
  }
  function split(u){
    const line=el('small');
    line.append(el('span','↓ '+volume(u.Download),'lan-down'),el('span','↑ '+volume(u.Upload),'lan-up'));
    line.title='Downloaded '+amount(u.Download)+' · Uploaded '+amount(u.Upload);
    return line;
  }
  function tile(h){
    const tile=el('div',null,'lan-tile'),b=el('button',null,'lan-device');
    editable(b,h);
    b.dataset.icon=h.Icon;
    b.dataset.key='tile'+h.IconKey;
    b.setAttribute('aria-pressed',String(!!selected(h)));
    b.onclick=()=>chooseHost(h);
    const active=h.Active&&recent(h.LastSeen);
    const heading=el('span',null,'lan-heading');
    heading.append(el('strong',h.Name||h.Address),el('small',(h.Name?h.Address+' · ':'')+h.Scope),el('small',active?'Active':'Last '+window.whTime.wall(h.LastSeen).slice(11),active?'recent lan-signal':''));
    b.append(deviceArt(h),heading);
    const u=h.Usage;
    if(u){
      const marks=el('span',null,'lan-marks');
      for(const s of u.Sites){
        const item=el('span');
        item.title=titleOf(s)+' · '+amount(s.Total);
        item.append(badge(s),el('span',titleOf(s)+' · '+volume(s.Total)));
        marks.append(item);
      }
      b.append(el('b',volume(u.Total)+' Internet'),split(u),marks);
    } else b.append(el('small','No Internet observations'));
    tile.append(b);
    if(h.IconKey) tile.append(edit(h));
    return tile;
  }
  let gapsOpen=false;
  const certainty=v=>({'Pi-hole DNS':'Probable · Pi-hole DNS','DNS':'Probable · DNS','Direct':'Observed · hostname','nDPI':'Classified · nDPI','Suricata EVE':'Reported · Suricata','Manual':'Local rule','Mixed':'Mixed evidence','Recorded':'Recorded label'})[v]||v||'Unknown';
  function coverage(u){
    const box=el('details',null,'app-coverage');
    if(!u?.Identified||!BigInt(u.Total)){box.hidden=true;return box;}
    const percent=Number(BigInt(u.Identified)*1000n/BigInt(u.Total))/10;
    box.append(el('summary',percent+'% of Internet bytes identified'));
    box.open=gapsOpen;
    box.ontoggle=()=>{if(box.isConnected)gapsOpen=box.open;};
    box.append(el('p',volume(u.Identified)+' attributed to named services. Protocol and provider guesses are excluded.'));
    for(const [key,label] of [['UnmatchedDomain','Domain without an app rule'],['ProtocolOnly','Protocol only · no hostname'],['NoLabel','No service or hostname']]){
      if(u[key]&&BigInt(u[key])){
        const line=el('div',null,'app-gap');
        line.append(el('span',label),el('b',volume(u[key])));box.append(line);
      }
    }
    if(u.Gaps?.length){
      box.append(el('strong','Largest unidentified destinations'));
      if(u.Partial)box.append(el('small','Partial ranking · destination limit reached'));
      for(const gap of u.Gaps){
        const row=el('div',null,'app-gap');
        row.append(el('span',gap.Destination),el('b',volume(gap.Bytes)));
        if(gap.Provider)row.append(el('small',gap.Provider+' · network only'));
        if(window.assignApplication&&!gap.Destination.includes(':')&&!/^\d+\.\d+\.\d+\.\d+$/.test(gap.Destination)){
          const set=el('button','Assign');set.onclick=()=>window.assignApplication(gap.Destination);row.append(set);
        }
        box.append(row);
      }
    }
    return box;
  }
  function groupedSites(sites,total,summary){
    const list=el('div',null,'mini-sites'),groups=new Map();
    for(const s of sites){
      const id=JSON.stringify([!!s.Other,known(s.Service)||s.Domain]);
      if(!groups.has(id))groups.set(id,{items:[],Total:0n,Upload:0n,Download:0n});
      const group=groups.get(id);
      group.items.push(s);
      for(const k of ['Total','Upload','Download'])group[k]+=BigInt(s[k]);
    }
    for(const g of [...groups.values()].sort((a,b)=>Number(b.Total-a.Total))){
      if(g.items.length===1){list.append(serviceRow(g.items[0],total,summary));continue;}
      const fold=el('details'),head=el('summary');
      const site={...g.items[0],...g,Domain:'',Evidence:null};
      const row=serviceRow(site,total,true);
      const subtitle=row.querySelector('small');
      const update=()=>{subtitle.textContent=g.items.length+' entries · '+(fold.open?'Hide sites':'Show sites');};
      fold.ontoggle=update;update();
      head.append(row);fold.append(head);
      for(const s of g.items)fold.append(serviceRow(s,total,summary));
      list.append(fold);
    }
    return list;
  }
  function serviceRow(s,total,summary=false){
    const b=el(s.Other||summary?'div':'button',null,'lan-service');
    const label=el('span'),stats=el('span');
    label.append(el('strong',titleOf(s)),el('small',s.Other?'Remaining groups':known(s.Domain)&&known(s.Service)?s.Domain:known(s.Domain)?'Domain only':known(s.Service)?'Domain unavailable':'No domain or service label'));
    if(s.Evidence && !s.Other)label.append(el('small',certainty(s.Evidence),'app-confidence'));
    stats.append(el('b',volume(s.Total)),split(s));
    stats.title=amount(s.Total);
    const bar=svg('svg',{viewBox:'0 0 1000 5',preserveAspectRatio:'none','aria-hidden':true});
    const width=n=>Number(BigInt(n)*1000n/(BigInt(total)||1n));
    bar.append(svg('rect',{width:width(s.Total),height:5,fill:'#b29bf9'}),svg('rect',{width:width(s.Download),height:5,fill:'#5ce1bd'}));
    b.append(badge(s),label,stats,bar);
    if(!s.Other&&!summary){
      b.dataset.key=JSON.stringify([s.Domain,s.Service]);
      b.title='Show matching flows';
      b.onclick=()=>change(()=>{site=s;hosts=peers=flows=0;});
    }
    return b;
  }
  function profileForPage(rows){
    const p=intervalData?.Profile||data.Profile;
    if(!p)return;
    const page={...p,Tracks:Object.create(null),Protocols:Object.create(null),Records:0};
    for(const f of rows){
      const i=Math.floor((Date.parse(f.End)-Date.parse(p.Start))/(1000*(p.BinSeconds||1)));
      if((f.Summary&&!p.BinSeconds)||i<0||i>=p.Seconds||!['upload','download'].includes(f.Direction))continue;
      for(const [map,name] of [[page.Tracks,f.ProfileType||'Other'],[page.Protocols,f.ApplicationProtocol||f.Protocol]]){
        map[name]??={Download:Array(p.Seconds).fill(''),Upload:Array(p.Seconds).fill(''),Packets:'0'};
        const t=map[name],bins=f.Direction==='upload'?t.Upload:t.Download;
        bins[i]=String(BigInt(bins[i])+BigInt(f.Bytes));
        t.Packets=String(BigInt(t.Packets)+BigInt(f.Packets));
      }
      page.Records++;
    }
    return page;
  }
  function alternatives(){
    const box=$('alternative'),wires=layout==='wires';
    board.querySelector('.lan-diagram').hidden=!wires;
    box.hidden=wires;
    for(const b of $('layouts').children) b.setAttribute('aria-pressed',String(layout===b.dataset.layout));
    $('filter').hidden=!site;
    if(site) $('filter').firstChild.textContent=titleOf(site)+(site.Domain?' · '+site.Domain:'');
    if(wires) return;
    const top=box.scrollTop;
    if(layout==='devices'){
      const grid=el('div',null,'lan-tiles');
      grid.append(...data.Hosts.filter(h=>!isGuest(h)).map(tile));
      const visitors=data.Hosts.filter(isGuest);
      if(visitors.length)grid.append(el('h3',subnetLabel(board.dataset.guest)+' · '+board.dataset.guest,'guest-label'),...visitors.map(tile));
      if(!data.Hosts.length) grid.append(el('p','No devices in this time range.'));
      box.replaceChildren(grid);
      for(const [text,delta] of [['Previous 64',-64],['Next 64',64]]){
        if(delta<0?!hosts:!data.MoreHosts||hosts>=99968) continue;
        const page=el('button',text,'lan-page');
        page.onclick=()=>change(()=>{hosts+=delta;box.scrollTop=0;});
        box.append(page);
      }
    } else {
      const u=data.Usage;
      const head=el('div',null,'lan-summary');
      head.append(el('strong',focus?(focus.Name||focus.Address)+' · '+focus.Scope:'All hosts'),el('b',u?.Sites.length?volume(u.Total)+' Internet':'No Internet observations'));
      const legend=el('p');
      legend.append(el('span','↓ Download','lan-down'),el('span','↑ Upload','lan-up'),' · Select a service to filter flows.');
      box.replaceChildren(head,window.trafficProfile(data.Profile,volume),coverage(u),legend);
      if(u) for(const s of u.Sites) box.append(serviceRow(s,u.Total));
    }
    box.scrollTop=top;
  }
  let expire,tunnelExpiry;
  function activeTunnels(){
    if(!data?.Live||paused||stale)return [];
    const now=Date.parse(data.AsOf)+performance.now()-received;
    return (data.WireGuard||[]).filter(t=>Date.parse(t.Until)>now);
  }
  const socketID=t=>JSON.stringify([t.Scope,t.Local,t.Address,t.Port]);
  const socketName=t=>(t.Address.includes(':')?'['+t.Address+']':t.Address)+':'+t.Port;
  function tunnelRows(){
    const panel=$('tunnels'),sessions=activeTunnels().sort((a,b)=>socketID(a).localeCompare(socketID(b)));
    clearTimeout(tunnelExpiry);
    panel.hidden=!sessions.length;
    if(!sessions.length)return [];
    const summary=panel.querySelector('summary'),items=panel.querySelector('div');
    summary.replaceChildren(sprite('tunnel'),el('strong','WireGuard active'),el('span',sessions.length+(data.MoreTunnels?'+':'')+(sessions.length===1?' connection':' connections')));
    items.replaceChildren();
    const nodes=[];
    for(const t of sessions){
      const h=data.Hosts.find(h=>h.Address===t.Local&&h.Scope===t.Scope);
      const name=h?.Name||t.Local;
      const socket=socketName(t),id=socketID(t);
      const select=()=>choosePair({...t,Internal:false,tunnelID:id});
      const b=el('button');b.type='button';b.dataset.key='wireguard-'+id;
      const localRole=window.whVPNRole(t.Role);
      b.append(el('strong',name),el('span',localRole),el('small','Peer · '+socket));
      b.onclick=select;items.append(b);
      const remote=t.Role==='server'?'Likely client':t.Role==='client'?'Likely server':'Remote host';
      const n=card('tunnel',remote,t.Address,'UDP '+t.Port,true,peer&&peer.tunnelID===id,select,'vpn-'+id);
      n.title=socket+' ↔ '+name+' · '+localRole;
      n.route=t;n.classList.add('vpn-client');nodes.push(n);
    }
    const remaining=Math.min(...sessions.map(t=>Date.parse(t.Until)))-Date.parse(data.AsOf)-(performance.now()-received);
    tunnelExpiry=setTimeout(()=>{panel.hidden=!activeTunnels().length;if(visible())render();},Math.max(50,remaining+20));
    return nodes;
  }
  function expireActivity() {
    clearTimeout(expire);
    if(!data?.Live || paused || !visible() || stale || document.hidden) return;
    const times=[...data.Hosts.map(h=>h.LastSeen),...data.Peers.flatMap(p=>[p.Out,p.In])].filter(recent);
    if(times.length){
      const delay=Math.min(...times.map(t=>Date.parse(t)+10000-Date.parse(data.AsOf)))-(performance.now()-received);
      expire=setTimeout(()=>{ if (visible() && !paused && !document.hidden && !scrolling()) render(); },Math.max(50,delay+20));
    }
  }
  const recent=t=>{
    if (!data?.Live || !t || stale || paused) return false;
    const age=Date.parse(data.AsOf)-Date.parse(t)+performance.now()-received;
    return age>=0 && age<10000;
  };
  const pairKey=p=>JSON.stringify([p.Scope,p.Local,p.Address]);
  const selected=h=>focus && key(h.Scope,h.Address)===key(focus.Scope,focus.Address);
  const pairState=p=>{
    if(p.missing) return 'Outside current page';
    const sent=recent(p.Out), got=recent(p.In);
    if (sent && got) return 'Two-way now';
    if (sent || got) return sent?'Sent recently':'Received recently';
    return p.In && p.Out?'Two-way earlier':p.In?'Received earlier':p.Out?'Sent earlier':'Summary only';
  };
  function row(parent, label, value) {
    const line=el('div',null,'lan-field');
    line.append(el('span',label),el('b',value));
    parent.append(line);
  }
  function peerCard(p){
        const observed=p.Shared?'Multiple domains':p.ObservedName||data.Flows.find(f=>f.Scope===p.Scope&&((f.From===p.Address&&f.To===p.Local)||(f.To===p.Address&&f.From===p.Local))&&known(f.Domain))?.Domain;
        const b=card(p.Hint?'tunnel':p.Internal?'device':'remote',observed||p.Address,observed?p.Address:p.Hint||p.Local,pairState(p),recent(p.In)||recent(p.Out),peer&&pairKey(p)===pairKey(peer),()=>choosePair(p),pairKey(p));
        b.classList.toggle('linked',!!focus);
    return b;
  }
  let linkPage=0, exploreTerm='', exploreSort='Total', explorePage=0, expanded='';
  function explore(pane,related){
    const u=data.Usage;
    const tools=el('div',null,'explore-tools');
    const search=el('input');
    search.type='search';search.placeholder='Search apps, sites, or IPs';search.maxLength=100;
    search.setAttribute('aria-label','Search apps, sites, or IPs');
    search.dataset.key='explore-search';search.value=exploreTerm;
    tools.append(search);
    const totals=el('div',null,'explore-total');
    if(u?.Sites.length)totals.append(el('b',volume(u.Total)+' Internet'),split(u));
    const order=el('div',null,'explore-order');
    const apps=el('div',null,'explore-apps'), nav=el('div',null,'explore-nav');
    const list=el('div',null,'lan-leaves'), links=el('h3');
    const groupRows=new Map();
    for(const s of u?.Sites||[]){
      const id=JSON.stringify([s.Other||false,known(s.Service)||s.Domain]);
      if(!groupRows.has(id))groupRows.set(id,{id,title:titleOf(s),rows:[],Upload:0n,Download:0n,Total:0n});
      const g=groupRows.get(id);
      g.rows.push(s);
      for(const k of ['Total','Upload','Download'])g[k]+=BigInt(s[k]);
    }
    for(const [k,label] of [['Total','Total'],['Download','↓ Down'],['Upload','↑ Up']]){
      const b=el('button',label);b.dataset.key='sort-'+k;
      b.onclick=()=>{exploreSort=k;explorePage=0;paint();};
      order.append(b);
    }

    const linkNav=el('div',null,'explore-nav');
    function pages(node,n,page,set){
      node.replaceChildren();
      if(n<=6)return;
      for(const [label,delta] of [['←',-1],['→',1]]){
        const b=el('button',label);
        b.setAttribute('aria-label',(delta<0?'Previous ':'Next ')+(node===nav?'applications':'connections'));
        b.disabled=page+delta<0||(page+delta)*6>=n;
        b.onclick=()=>{set(page+delta);paint();};
        node.append(b);
        if(delta<0)node.append(el('span',(page+1)+' / '+Math.ceil(n/6)));
      }
    }
    function paint(){
      const term=exploreTerm.trim().toLowerCase();
      const groups=[...groupRows.values()].filter(g=>g.rows.some(s=>[s.Domain,s.Service,g.title].join(' ').toLowerCase().includes(term)));
      groups.sort((a,b)=>a[exploreSort]===b[exploreSort]?a.title.localeCompare(b.title):a[exploreSort]>b[exploreSort]?-1:1);
      for(const b of order.children)b.setAttribute('aria-pressed',String(b.dataset.key==='sort-'+exploreSort));
      explorePage=Math.min(explorePage,Math.max(0,Math.ceil(groups.length/6)-1));
      apps.replaceChildren();
      for(const g of groups.slice(explorePage*6,explorePage*6+6)){
        const s=g.rows[0],b=el(s.Other?'div':'button',null,'explore-tile');
        const title=el('strong',g.title);
        const bar=svg('svg',{viewBox:'0 0 100 4',preserveAspectRatio:'none','aria-hidden':true});
        const width=n=>Number(n*1000n/(groups[0][exploreSort]||1n))/10;
        const down=exploreSort==='Upload'?0:width(g.Download);
        bar.append(svg('rect',{width:width(g[exploreSort]),height:4,fill:'#b29bf9'}),svg('rect',{width:down,height:4,fill:'#5ce1bd'}));
        b.append(badge(s),title,el('b',volume(g[exploreSort])),split(g),bar);
        if(!s.Other){
          b.dataset.key='app-'+g.id;b.setAttribute('aria-expanded',String(expanded===g.id));
          b.onclick=()=>{expanded=expanded===g.id?'':g.id;paint();[...apps.children].find(x=>x.dataset.key===b.dataset.key)?.focus({preventScroll:true});};
        }
        apps.append(b);
        if(expanded===g.id){
          const drill=el('div',null,'explore-drill');
          drill.append(el('small','Select a destination to view flows'));
          for(const row of g.rows){
            const item=serviceRow(row,g.Total);
            item.onclick=()=>{site=row;hosts=peers=flows=0;location.hash='flows';};
            drill.append(item);
          }
          apps.append(drill);
        }
      }
      pages(nav,groups.length,explorePage,p=>explorePage=p);
      list.replaceChildren();
      const rows=related.filter(p=>[p.Local,p.Address,p.ObservedName,p.Hint].join(' ').toLowerCase().includes(term));
      links.textContent='Connections · '+rows.length+(data.MorePeers?' on this page':'');
      linkPage=Math.min(linkPage,Math.max(0,Math.ceil(rows.length/6)-1));
      for(const p of rows.slice(linkPage*6,linkPage*6+6))list.append(peerCard(p));
      pages(linkNav,rows.length,linkPage,p=>linkPage=p);
      if(!rows.length&&!groups.length)apps.append(el('p',term?'No matches in these results.':'No activity in this interval.'));
    }
    search.oninput=()=>{exploreTerm=search.value;explorePage=linkPage=0;expanded='';paint();};
    pane.append(totals,tools,order,apps,nav,links,list,linkNav,coverage(u));
    if(peers||data.MorePeers){
      const nav=el('div',null,'explore-nav');
      for(const delta of [-64,64]){
        const b=el('button',delta<0?'← Previous 64':'Next 64 →');
        b.disabled=delta<0?!peers:!data.MorePeers||peers>=99968;
        b.onclick=()=>change(()=>{peers+=delta;linkPage=0;});
        nav.append(b);
        if(delta<0)nav.append(el('span',(peers+1)+'–'+(peers+data.Peers.length)+' pairs'));
      }
      pane.append(nav);
    }
    paint();
  }
  // A historical snapshot belongs to the Inspector alone. Diagram activity
  // and the live flow feed keep their own clock and never trigger a rescan.
  const periods={minute:['1m','Last minute'],hour:['1h','Last hour'],day:['24h','Last day'],week:['7d','Last week'],month:['30d','Last 30 days']};
  let snapshot=null,defaultInspector=true;
  const recentReports=new Map();
  window.addEventListener('ad-list-change',()=>{recentReports.clear();cancelHistory();});
  function cancelHistory(){
    snapshot?.controller.abort();
    clearTimeout(snapshot?.timer);
    snapshot=null;
  }
  function refreshPeriod(){
    const active=document.activeElement;
    const key=active?.classList.contains("inspector-retry")?"inspect-"+snapshot?.span:active?.dataset.key;
    inspect();
    if(key?.startsWith('inspect-')){
      const controls=$('detail').querySelectorAll('.inspector-ranges button');
      [...controls].find(b=>b.dataset.key===key)?.focus({preventScroll:true});
    }
  }
  function showPeriod(span,from,to){
    defaultInspector=span!=='minute';
    cancelHistory();
    if(span==='minute'){refreshPeriod();return;}
    const query=new URLSearchParams({dataset:board.dataset.dataset,span});
    for(const [k,v] of new URLSearchParams(location.search)){
      if(v&&['scope','client','country','domain','service','protocol','direction','q','category'].includes(k))query.set(k,v);
    }
    if(focus){query.set('focus',focus.Address);query.set('zone',focus.Scope);}
    if(site){if(site.Domain)query.set('domain',site.Domain);if(site.Service)query.set('service',site.Service);}
    if(span==='window'){query.set('from',from);query.set('to',to);}
    const state=snapshot={span,controller:new AbortController()};
    const quick=query.size===2&&span!=='window';
    const closed=['day','week','month'].includes(span);
    if(closed)query.set('closed','latest');
    const cacheKey=query.toString(),cached=recentReports.get(cacheKey);
    if(cached&&Date.now()-cached.at<60000){
      state.result=cached.report;refreshPeriod();return;
    }
    state.preview=quick;
    refreshPeriod();
    const poll=async()=>{
      if(state!==snapshot)return;
      if(document.hidden){state.timer=setTimeout(poll,1000);return;}
      try{
        const response=await fetch('/api/v1/inspector?'+query,{cache:'no-store',signal:state.controller.signal});
        if(state!==snapshot)return;
        if(response.status===202){
          const progress=await response.json();
          if(snapshot!==state)return;
          const edge=response.headers.get('X-Wirehound-Closed');
          if(edge)query.set('closed',edge);
          const msg=$('detail').querySelector('[role=status]');
          if(msg&&progress.WindowMinutes)msg.textContent='Apps & peers · '+(progress.ScannedMinutes||0).toLocaleString()+' of '+progress.WindowMinutes.toLocaleString()+' min checked';
          state.timer=setTimeout(poll,250);return;
        }
        if(!response.ok)throw Error();
        const report=await response.json();
        if(snapshot!==state)return;
        if(closed&&state.summary?.Usage&&report.Usage){
          report.NetworkSnapshot=state.summary;
        }
        recentReports.delete(cacheKey);
        if(recentReports.size>=4)recentReports.delete(recentReports.keys().next().value);
        recentReports.set(cacheKey,{at:Date.now(),report});
        state.result=report;state.preview=false;
      }catch{state.error=true;}
      if(state===snapshot)refreshPeriod();
    };
    state.load=()=>{if(state.anchorTime&&Date.now()-state.anchorTime>300000){showPeriod(span);return;}state.error=false;refreshPeriod();poll();};
    if(!quick){poll();return;}
    fetch('/api/v1/inspector?'+query+'&summary=1',{cache:'no-store',signal:state.controller.signal})
      .then(res=>{
        const edge=res.headers.get('X-Wirehound-Closed');
        if(edge){query.set('closed',edge);state.anchorTime=Date.now();}
        return res.ok?res.json():null;
      }).then(r=>{
        if(snapshot!==state)return;
        state.summary=r;
        if(!r?.Usage){state.preview=false;poll();return;}
        state.result=r;
        state.load();
      }).catch(()=>{if(snapshot===state)poll();});
  }
  function adContacts(report){
    const {AdContacts:info,AdCheckedBytes:checked,Usage:{Total:total}}=report;
    const box=el('details',null,'ad-contacts');
    const heading=el('summary');
    const gaps=report.MissingDetail||report.ObservedMinutes<report.WindowMinutes;
    const counts=[total,checked,report.HostnameBytes,report.WireGuardBytes,report.WireGuardNamed];
    let coverage='Name coverage unavailable',detail='',limited=false,onlyTunnel=false;
    if(counts.every(n=>typeof n==='string'&&/^\d+$/.test(n))){
      const [all,sample,named,tunnel,peer]=counts.map(n=>BigInt(n));
      const pct=(n,d)=>n>0n&&n*1000n<d?'<0.1%':(Number(n*1000n/d)/10).toFixed(1)+'%';
      const outside=all-tunnel,visible=named-peer;
      if(all>0n&&peer<=tunnel&&sample<=visible&&visible<=outside){
        limited=visible>sample;
        onlyTunnel=outside===0n;
        coverage=onlyTunnel?'Only WireGuard traffic':pct(sample,outside)+' checked by hostname'+(tunnel?' outside WireGuard':'');
        if(tunnel){
          detail='WireGuard tunnel · '+volume(report.WireGuardBytes)+' · '+pct(tunnel,all)+' of traffic. ';
          detail+=onlyTunnel?'Sites inside the tunnel are hidden.':
            'Other Internet traffic · '+volume(String(outside))+'. A gateway may forward connections for several clients.';
        }
      }
    }else if(total&&checked&&/^\d+$/.test(total)&&/^\d+$/.test(checked)&&BigInt(total)>0n&&BigInt(checked)<=BigInt(total)){
      const tenths=Number(BigInt(checked)*1000n/BigInt(total));
      coverage=(tenths===0&&checked!=='0'?'<0.1':(tenths/10).toFixed(1))+'% checked by hostname';
    }
    const result=info?info.ProviderCount+' provider'+(info.ProviderCount===1?'':'s')+' · '+volume(info.Total):
      onlyTunnel?'No sites visible':checked==='0'?'No names available':'No listed names matched';
    heading.append(el('strong','Ads & analytics'),el('span',result),el('small',coverage));
    if(gaps||report.Limited)heading.append(el('small',gaps?'Some minutes lack readings or detail':'Limited site or peer detail'));
    box.append(heading);
    if(limited)box.append(el('small','Some named traffic exceeded the provider report limit.'));
    if(detail)box.append(el('small',detail,'ad-tunnel'));
    if(focus?.Scope&&focus.Address){
      const privacy=el('button','Today’s privacy for this address');
      privacy.type='button';
      privacy.dataset.report='Privacy';
      privacy.dataset.scope=focus.Scope;
      privacy.dataset.ip=focus.Address;
      box.append(privacy);
    }
    if(!info){
      box.append(el('small','Ads and tracking may still be present in traffic without names or outside the list.'));
      return box;
    }
    box.append(split(info));
    for(const item of info.Providers){
      const line=el('div');
      line.append(el('b',item.Provider),el('span',volume(item.Total)),
        el('small',item.Categories.join(' · ')+' · '+item.Domains+' domain'+(item.Domains===1?'':'s')),split(item));
      if(item.Destinations?.length){
        for(const dest of item.Destinations){
          const place=el('small',null,'ad-site');
          place.append(el('b',dest.Domain),el('small',dest.Purpose||dest.Category),
            el('small','↑ '+volume(dest.Upload)+' sent · ↓ '+volume(dest.Download)+' received'));
          line.append(place);
        }
        if(item.Domains>item.Destinations.length)line.append(el('small','Showing the top three domains.'));
      }else line.append(el('small',item.TopDomains.join(' · ')+(item.Domains>item.TopDomains.length?' …':'')));
      box.append(line);
    }
    if(info.ProviderCount>info.Providers.length)box.append(el('small','Showing the eight largest providers.'));
    box.append(el('small','Includes downloads and headers. A name match cannot show what was shared.'));
    return box;
  }
  function periodPanel(pane){
    if(!document.getElementById('history-card'))return false;
    const custom=new URLSearchParams(location.search);
    if(custom.get('from')||custom.get('to')){
      pane.append(el('small','Internet · Custom time range'));
      return false;
    }
    if(defaultInspector&&!snapshot&&document.body.dataset.page==='overview'&&layout==='wires'){
      queueMicrotask(()=>{if(defaultInspector&&!snapshot&&document.body.dataset.page==='overview'&&visible()&&!peer&&!site&&!detail)showPeriod('hour');});
    }
    const span=snapshot?.span||'minute';
    const controls=el('div',null,'inspector-ranges');
    controls.setAttribute('role','group');
    controls.setAttribute('aria-label','Inspector time range');
    for(const [id,[short,label]] of Object.entries(periods)){
      const b=el('button',short);
      b.dataset.key='inspect-'+id;b.title=label;b.setAttribute('aria-label',label);
      b.setAttribute('aria-pressed',String(id===span));
      b.onclick=()=>showPeriod(id);
      controls.append(b);
    }
    whCalendar(controls,(a,b)=>showPeriod('window',a,b),null,true);
    pane.append(controls);
    const caption=el('div',span==='window'?'Custom range':periods[span][1],'inspector-caption');
    pane.append(caption);
    if(!snapshot)return false;
    const detailReport=snapshot.result;
    const r=detailReport?.NetworkSnapshot||detailReport;
    if(!r){
      const msg=el('p',snapshot.error?'History unavailable. Tap the period to retry.':'Reading retained traffic…');
      msg.setAttribute('role','status');pane.append(msg);return true;
    }
    const local=window.whTime.when;
    caption.append(el('small','Snapshot · '+local(r.End)));
    caption.title=local(r.Start)+' – '+local(r.End);
    if(r.ResolutionMinutes)pane.append(el('small','Includes '+r.ResolutionMinutes+' min summaries · since '+local(r.Start),'history-gap'));
    else if(r.Rounded)pane.append(el('small','Aligned start · '+local(r.Start),'history-gap'));
    if(r.MissingDetail)pane.append(el('small','Some detailed records have expired. Totals below cover retained data only.','history-gap'));
    if(r.ObservedMinutes<r.WindowMinutes){
      pane.append(el('small','Partial coverage · '+r.ObservedMinutes.toLocaleString()+' of '+r.WindowMinutes.toLocaleString()+' network minutes observed','history-gap'));
    }
    const u=detailReport.Usage;
    if(!snapshot.preview&&!u.Sites.length&&!detailReport.NetworkSnapshot){pane.append(el('p',r.MissingDetail?'No matching detail available.':'No matching Internet traffic recorded.'));return true;}
    const total=el('div',null,'explore-total');
    total.append(el('b',volume(r.Usage.Total)+' Internet'),split(r.Usage));
    pane.append(total);
    const chart=svg('svg',{viewBox:'0 0 '+(r.Bins.length*6)+' 58',preserveAspectRatio:'none',role:'img','aria-label':'Downloads in mint and uploads in violet, oldest first'});
    chart.classList.add('inspector-chart');
    const peak=Math.max(1,...r.Bins.map(b=>Number(b.Total)));
    const step=span==='window'?r.WindowMinutes/60:{hour:1,day:30,week:240,month:720}[span];
    if(focus&&r.Bins.some(b=>Number(b.Total)>0)){
      const active=r.Bins.filter(b=>Number(b.Total)>0).length;
      const first=r.Bins.findIndex(b=>Number(b.Total)>0);
      pane.append(el('small','Device active in '+active+' of '+r.Bins.length+' bars · first active interval '+local(new Date(Date.parse(r.Start)+first*step*60000).toISOString()),'history-gap'));
    }
    const readout=el('small',step<1?Math.round(step*60)+' sec per bar · Tap to inspect':step<60?Number(step.toFixed(2))+' min per bar · Tap to inspect':(step/60)+' h per bar · Tap to inspect');
    r.Bins.forEach((b,i)=>{
      const height=n=>Number(n)*54/peak;
      const down=height(b.Download),up=height(b.Upload);
      chart.append(svg('rect',{x:i*6,y:56-down,width:5,height:down,fill:'#5ce1bd'}),svg('rect',{x:i*6,y:56-down-up,width:5,height:up,fill:'#b29bf9'}));
      if(!b.Total)chart.append(svg('rect',{x:i*6,y:55,width:4,height:1,fill:'#64768b'}));
    });
    chart.onclick=e=>{
      const rect=chart.getBoundingClientRect();
      const i=Math.min(r.Bins.length-1,Math.max(0,Math.floor((e.clientX-rect.left)*r.Bins.length/rect.width)));
      const b=r.Bins[i];
      readout.textContent=local(Date.parse(r.Start)+step*60000*i)+' · '+(b.Total?'↓ '+volume(b.Download)+'  ↑ '+volume(b.Upload):'No observation');
    };
    pane.append(chart,readout);
    if(snapshot.preview){
      if(!snapshot.error){
        const msg=el('p','Reading apps & peers…');
        msg.setAttribute('role','status');pane.append(msg);
      }else{
        const b=el('button','Retry apps & peers','inspector-retry');
        b.onclick=snapshot.load;pane.append(b);
      }
      return true;
    }
    // Compare only complete observed minutes, excluding the partial live bar.
    if(focus&&span==='hour'&&!r.MissingDetail&&r.ObservedMinutes>=r.WindowMinutes){
      const bins=r.Bins.slice(0,-1);
      for(const [key,title] of [['Upload','Upload'],['Download','Download']]){
        const baseline=bins.slice(0,-1).filter(b=>b.Total&&b[key]).map(b=>BigInt(b[key])).sort((a,b)=>a<b?-1:a>b?1:0);
        const recent=bins.at(-1)?.[key];
        if(!recent||baseline.length<20)continue;
        const typical=baseline[Math.floor(baseline.length*.9)];
        if(BigInt(recent)>=10000000n&&BigInt(recent)>typical*4n)
          pane.append(el('small','▲ '+title+' spike · '+volume(recent)+' in the last complete minute. 90% of earlier observed minutes were at or below '+volume(String(typical))+'.','history-gap'));
      }
    }
    if(detailReport.NetworkSnapshot&&(u.Total!==r.Usage.Total||detailReport.Start!==r.Start))
      pane.append(el('small','App detail · '+volume(u.Total)+' since '+local(detailReport.Start)+' · network totals use all recorded minutes','history-gap'));
    if(detailReport.Limited)pane.append(el('small','Top names and peers only · smaller entries are grouped','history-gap'));
    if(focus&&r.AdCheckedBytes&&BigInt(r.Usage.Total)>0n)pane.append(adContacts(r));
    if(focus&&r.ProbableProviders){
      const raw=[r.Usage.Total,r.Usage.Upload,r.Usage.Download,r.HostnameBytes,r.WireGuardBytes,r.WireGuardNamed];
      const [total,up,down,hosts,tunnel,outer]=raw.map(Number);
      if(raw.every(n=>typeof n==='string'&&/^\d+$/.test(n)&&Number.isSafeInteger(Number(n)))&&
         up+down===total&&outer<=tunnel&&outer<=hosts){
        const named=hosts-outer,missing=total-tunnel-named;
        window.whProbableProviders({parent:pane,el,format:volume,
          records:[{sample:r.ProbableProviders,missing,named,up,down}],
          partial:r.MissingDetail||r.Limited||r.ObservedMinutes<r.WindowMinutes});
      }
    }
    const services=groupedSites(u.Sites,u.Total,true);
    pane.append(el('h3','Apps & sites'),services);
    if(detailReport.Peers?.length){
      pane.append(el('h3','Internet peers'));
      for(const p of detailReport.Peers)row(pane,p.Name,volume(p.Total));
    }
    return true;
  }
  function inspect() {
    const pane=flowPage()?document.getElementById('flow-detail'):$('detail');
    pane.replaceChildren();
    if(flowPage()&&!detail)return;
    if (detail) {
      pane.append(el('h3',detail.Summary?'Retained summary':'Flow observation'));
      row(pane,'From',detail.FromName?detail.FromName+' · '+detail.From:detail.From);
      row(pane,'To',detail.ToName?detail.ToName+' · '+detail.To:detail.To);
      row(pane,'Scope',detail.Scope);
      row(pane,'Transport',detail.Protocol);
      row(pane,'Application protocol',detail.ApplicationProtocol);
      if(detail.Direction!=='internal')row(pane,'IP country',detail.Country==='CN'?'⚑ China · direct IP peer':detail.Country==='HK'?'⚑ Hong Kong · direct IP peer':detail.Country);
      row(pane,detail.Direction==='internal'?'Destination port':'Remote port',detail.Port??'Unavailable');
      row(pane,'Volume',volume(detail.Bytes)+' · '+BigInt(detail.Packets).toLocaleString('en')+' packets');
      row(pane,'Service',detail.Service);
      row(pane,'Domain',detail.Domain);
      row(pane,'Identification',detail.Method && detail.Method!=='Unknown' ? detail.Confidence+' · '+detail.Method : certainty(detail.Evidence));
      if(['upload','download'].includes(detail.Direction))pane.append(window.endpointButton(window.endpointFlow(detail)));
      if(detail.Provider)row(pane,'Network operator',detail.Provider);
      if(detail.Activity)row(pane,'Inferred activity',detail.Activity);
      if(known(detail.Category))row(pane,'Category',detail.Category);
      if(window.assignApplication&&known(detail.Domain)){
        const edit=el('button','Assign application');edit.onclick=()=>window.assignApplication(detail.Domain);pane.append(edit);
      }
      if(!known(detail.Domain)&&pairName(detail))row(pane,'Same endpoints in this interval',pairName(detail)+' · unconfirmed for this flow');
      row(pane,detail.Summary?'Time bucket':'Observed through',stamp(detail.End));
      if (detail.Frame) {
        const link=el('a','Inspect packet '+detail.Frame.Number+' →');
        const url=new URL(location.href);
        url.searchParams.set('dataset',board.dataset.dataset);
        url.searchParams.set('device',detail.Frame.Device);
        url.searchParams.set('conversation',detail.Frame.Conversation);
        url.searchParams.set('after',detail.Frame.Number-1);
        url.searchParams.set('packet',detail.Frame.Number);
        url.hash='detail';
        link.href=url;
        pane.append(link);
      }
      const close=el('button','×','close-flow');
      close.setAttribute('aria-label','Close flow');close.onclick=()=>{detail=null;inspect();};
      pane.prepend(close);
    } else if (peer) {
      pane.append(sprite(peer.Hint?'tunnel':peer.Internal?'device':'remote'),el('h3',peer.Address));
      row(pane,'Local endpoint',peer.Local);
      if(peer.ObservedName)row(pane,'Observed domain',peer.ObservedName);
      if(!peer.Internal)pane.append(window.endpointButton({peer:peer.Address,client:peer.Local,scope:peer.Scope,at:peer.LastSeen}));
      if(peer.Shared)row(pane,'Observed domains','Multiple names on this address');
      row(pane,'Network',peer.Internal?'LAN · '+peer.Scope:'Remote · '+peer.Scope);
      const tunnel=activeTunnels().find(t=>socketID(t)===peer.tunnelID);
      if(tunnel){
        row(pane,'WireGuard active',socketName(tunnel));
        row(pane,'Local role',window.whVPNRole(tunnel.Role));
        pane.append(el('p',tunnel.Role?'An observed handshake suggests the role. Either peer can renew a tunnel.':'A two-way connection was seen without a matched handshake.'));
      }
      row(pane,'Activity',pairState(peer));
      row(pane,'Last sent',peer.Out?stamp(peer.Out):'Unobserved');
      row(pane,'Last received',peer.In?stamp(peer.In):'Unobserved');
      if (peer.Hint) pane.append(el('p',peer.Hint+' · port hint only. Encrypted clients may be hidden.','lan-hint'));
      pane.append(el('p','Directions are grouped by address pair. They can include separate sessions.'));
    } else if (focus) {
      pane.append(deviceArt(focus),el('h3',focus.Name||focus.Address));
      row(pane,'IP address',focus.Address);
      if(focus.IconKey) pane.append(edit(focus));
      const active=activeTunnels().filter(t=>t.Local===focus.Address&&t.Scope===focus.Scope);
      if(active.length){
        const roles=new Set(active.map(t=>t.Role).filter(Boolean));
        row(pane,'WireGuard',window.whVPNRole(roles.size>1?'mixed':roles.values().next().value));
      }
      if(periodPanel(pane))return;
      if(focus.RecentApps?.length)row(pane,'Apps seen · 24h',focus.RecentApps.join(' · '));
      if(focus.detected && focus.detected!==focus.Name)row(pane,'Observed name',focus.detected);
      if(data.Usage?.Sites.length){
        const u=data.Usage;
        pane.append(el('b',volume(u.Total)+' Internet'),split(u));
        const services=groupedSites(u.Sites,u.Total,false);
        pane.append(services);
      }
      row(pane,'Scope',focus.Scope);
      row(pane,'Last seen',stamp(focus.LastSeen));
      row(pane,'Icon',focus.Manual?'Manual · '+nameOf(focus.Icon):'Automatic');
      row(pane,'Inference',focus.Evidence);
      if(layout!=='services'){
        const show=el('button','Show services');
        show.onclick=()=>switchLayout('services');
        pane.append(show);
      }
      if(layout==='wires'){
        const matches=data.Peers.filter(p=>p.Scope===focus.Scope && (p.Local===focus.Address || p.Internal&&p.Address===focus.Address));
        row(pane,'Linked pairs',matches.length+' on this page');
      }
    } else {
      pane.append(el('h3','Explore the network'));
      if(layout==='wires'&&periodPanel(pane))return;
      if(layout==='wires')return explore(pane,[...data.Peers].sort((a,b)=>Date.parse(b.LastSeen)-Date.parse(a.LastSeen)));
      pane.append(el('p',layout==='services'?'Use Devices to select one host. Labels come from passive evidence and may identify a shared service.':layout==='devices'?'Choose a device to inspect its flows, then open Show services for its Internet breakdown.':'Select a LAN host to follow its traffic. Choose a connection for its flows.'));
      row(pane,'Recent LAN hosts',data.Hosts.filter(h=>h.Active && recent(h.LastSeen)).length+' of '+data.Hosts.length+' shown');
      row(pane,'Two-way now',data.Peers.filter(p=>recent(p.Out)&&recent(p.In)).length+' pairs shown');

    }
    if(layout==='wires'&&!detail){
      const list=el('div',null,'lan-leaves');
      const related=data.Peers.filter(p=>!focus || p.Scope===focus.Scope&&(p.Local===focus.Address||p.Internal&&p.Address===focus.Address));
      if(focus)for(const f of data.Flows){
        const other=f.From===focus.Address?f.To:f.From;
        if(related.some(p=>p.Address===other||p.Local===other))continue;
        related.push({Local:focus.Address,Scope:focus.Scope,Address:other,Internal:f.Direction==='internal',LastSeen:f.End,
          In:!f.Summary&&f.To===focus.Address?f.End:null,Out:!f.Summary&&f.From===focus.Address?f.End:null});
      }
      related.sort((a,b)=>Date.parse(b.LastSeen)-Date.parse(a.LastSeen));

      if(peer){
        const go=el('a','View matching flows →');go.href='#flows';pane.append(go);
        return;
      }
      for(const p of related.slice(0,6))list.append(peerCard(p));
      if(related.length>6){
        const more=el('a','View all matching flows →');more.href='#flows';list.append(more);
      }
      if(related.length)pane.append(el('h3','Connections · '+related.length),list);
    }
  }
  function change(fn) {
    cancelHistory();
    revision++;
    running?.abort();
    fn();
    detail=null;
    refresh(true);
  }
  function chooseHost(h){
    inspectorSize(1);
    if(selected(h)&&!peer)return $('clear').click();
    change(()=>{focus=h;peer=site=null;flows=peers=0;});
    board.querySelector('.lan-inspector').scrollTop=0;
  }
  function choosePair(p){
    change(()=>{
      focus=data.Hosts.find(h=>key(h.Scope,h.Address)===key(p.Scope,p.Local)) ||
        {Address:p.Local,Scope:p.Scope,LastSeen:p.LastSeen,Evidence:'Outside host page',Icon:'device'};
      peer=p;flows=0;
    });
  }
  function card(icon,label,sub,desc,active,chosen,action,id) {
    const b=el('button',null,'lan-node');
    b.type='button';
    b.dataset.key=id;
    b.dataset.icon=icon;
    b.classList.toggle('recent',active);
    b.setAttribute('aria-pressed',String(Boolean(chosen)));
    b.append(sprite(icon),el('strong',label),el('small',sub),el('small',desc,'lan-signal'));
    b.title=[label,sub,desc].join(' · ');
    b.onclick=action;
    return b;
  }
  // The network root groups observations. It does not infer a physical switch.
  let zoom=1,autoFit=true;
  const viewport=$('grid'),plane=viewport.firstElementChild,canvas=plane.firstElementChild;
  // Scale the finished board as a unit. CSS zoom can leave phone text
  // at a minimum font size while shrinking its surrounding grid cells.
  function scaleTree(){
    if(!viewport.clientWidth)return;
    canvas.style.width=Math.max(parseFloat(canvas.style.minWidth)||0,viewport.clientWidth/zoom)+'px';
    canvas.style.transform='scale('+zoom+')';
    plane.style.width=Math.ceil((canvas.offsetWidth+292)*zoom)+'px';
    plane.style.height=Math.ceil(canvas.offsetHeight*zoom)+'px';
  }
  function resizeTree(delta){
    autoFit=delta===0;
    if(autoFit){fitTree();return;}
    zoom=Math.min(1.8,Math.max(.02,zoom+delta));
    scaleTree();
    $('fit').textContent=Math.round(zoom*100)+'%';
    scheduleDraw();
  }
  function fitTree(){
    if(!viewport.clientWidth||layout!=='wires')return;
    if(!autoFit){scaleTree();scheduleDraw();return;}
    const canopy=$('hosts').querySelector('.lan-canopy');
    if(!canopy)return;
    const width=parseFloat(canopy.style.width)+46;
    const height=(canopy.getBoundingClientRect().bottom-canvas.getBoundingClientRect().top)/zoom-160+20;
    const maxHeight=parseFloat(getComputedStyle(viewport).maxHeight);
    zoom=Math.min(1,(viewport.clientWidth-4)/width,(maxHeight-4)/Math.max(1,height));
    scaleTree();
    $('fit').textContent=Math.round(zoom*100)+'%';
    viewport.scrollTo(0,0);scheduleDraw();
  }
  window.addEventListener('resize',fitTree);
  new ResizeObserver(fitTree).observe(plane.parentElement.parentElement);
  viewport.addEventListener('wheel',e=>{
    if(layout!=='wires'||(!e.shiftKey&&!e.ctrlKey))return;
    e.preventDefault();
    const delta=e.deltaY||e.deltaX;
    if(!delta)return;
    const before=zoom,rect=viewport.getBoundingClientRect();
    const x=e.clientX-rect.left,y=e.clientY-rect.top;
    resizeTree(delta<0?.1:-.1);
    viewport.scrollTo((viewport.scrollLeft+x)*zoom/before-x,(viewport.scrollTop+y)*zoom/before-y);
  },{passive:false});
  let pinch=0;
  const distance=t=>Math.hypot(t[0].clientX-t[1].clientX,t[0].clientY-t[1].clientY);
  viewport.addEventListener('touchstart',e=>{
    if(e.touches.length===2){finishDrag();cancelPress();pinch=distance(e.touches);}
  },{passive:true});
  viewport.addEventListener('touchmove',e=>{
    if(!pinch||e.touches.length!==2)return;
    e.preventDefault();const next=distance(e.touches);
    if(next!==pinch)resizeTree(zoom*(next/pinch-1));pinch=next;
  },{passive:false});
  viewport.addEventListener('touchend',()=>pinch=0);
  $('plus').onclick=()=>resizeTree(.2);
  $('minus').onclick=()=>resizeTree(-.2);
  $('fit').onclick=()=>resizeTree(0);
  // Local display preferences only. Do not change accounting or routing.
  const groupKey='wirehound.groups.'+board.dataset.dataset;
  let groups=[],order=[],positions={},vpn=[],space=null,subnetNames={};
  try{const prefs=JSON.parse(localStorage.getItem(groupKey+'.grid')||'{}');subnetNames=prefs.subnetNames||{};space=prefs.space||null;positions=prefs.positions||{};vpn=prefs.vpn||[];}catch{}
  try{const old=JSON.parse(localStorage.getItem(groupKey+'.order'));if(Array.isArray(old))order=old;}catch{}
  try {
    const saved=JSON.parse(localStorage.getItem(groupKey)||'[]');
    if(Array.isArray(saved))groups=saved.filter(g=>g&&typeof g.name==='string'&&Object.hasOwn(art,g.icon)&&Array.isArray(g.members)).slice(0,64);
  }catch{}
  let version='',saving=false,lastSync=0;
  const shared=board.dataset.shared==='true';
  let appearances={},undo=null;
  function remember(snapshot){
    undo=snapshot;$('undo').disabled=!undo;
  }
  $('undo').onclick=async()=>{
    if(!undo||saving)return;
    const saved=undo;
    try{
      await storeGroups(saved.groups,saved.devices,saved.order,saved.positions,saved.vpn,saved.space,saved.subnetNames);
      groups=saved.groups;order=saved.order;vpnInput.value=vpn.join(', ');
      remember(null);change(()=>{});
    }catch(e){$('state').textContent=e.message;}
  };
  async function saveAppearance(h,name,icon){
    const id=nameKey(h),next={...appearances},choice={...next[id]};
    if(name)choice.name=name;else delete choice.name;
    if(icon==='auto')delete choice.icon;else if(icon)choice.icon=icon;
    if(Object.keys(choice).length)next[id]=choice;else delete next[id];
    await storeGroups(groups,next);
  }
  async function storeGroups(next,devices=appearances,sequence=order,points=positions,pools=vpn,area=space,names=subnetNames){
    const snapshot=structuredClone({groups,devices:appearances,order,positions,vpn,space,subnetNames});
    if(!shared){localStorage.setItem(groupKey,JSON.stringify(next));localStorage.setItem(groupKey+'.order',JSON.stringify(sequence));localStorage.setItem(groupKey+'.grid',JSON.stringify({positions:points,vpn:pools,space:area||undefined,subnetNames:Object.keys(names).length?names:undefined}));order=sequence;positions=points;vpn=pools;space=area;subnetNames=names;remember(snapshot);return;}
    if(!version||saving)throw Error('Wait for diagram sync and retry.');
    saving=true;
    try{
      const r=await fetch('/api/v1/workspace',{method:'PUT',headers:{'Content-Type':'application/json','If-Match':version},body:JSON.stringify({groups:next,devices,order:sequence,positions:points,vpn:pools,space:area||undefined,subnetNames:Object.keys(names).length?names:undefined})});
      if(!r.ok){lastSync=0;throw Error(r.status===412?'Diagram changed elsewhere. Reload and retry.':'Could not save shared diagram.');}
      version=r.headers.get('ETag');
      appearances=devices;order=sequence;positions=points;vpn=pools;space=area;subnetNames=names;remember(snapshot);
    }finally{saving=false;}
  }
  async function syncGroups(){
    if(!shared||saving||drawing||!spaceMenu.hidden||drag||groupDialog.open||subnetDialog.open||$('picker').open||Date.now()-lastSync<15000)return;
    lastSync=Date.now();
    const before=version;
    try{
      const r=await fetch('/api/v1/workspace');
      if(!r.ok)throw Error();
      const {groups:saved,devices,order:savedOrder=[],positions:points={},vpn:pools=[],space:area=null,subnetNames:names={}}=await r.json();
      if(saving||before!==version||drag||groupDialog.open||subnetDialog.open||$('picker').open){lastSync=0;return;}
      version=r.headers.get('ETag');
      if(version!==before)remember(null);
      appearances=devices;order=savedOrder;positions=points;vpn=pools;space=area;subnetNames=names;
      if(!vpnInput.matches(':focus')&&!vpnInput.dataset.dirty)vpnInput.value=vpn.join(', ');
      groups=saved;
    }catch{version='';$('state').textContent='Diagram sync unavailable. Reload to retry.';}
  }
  const membership=h=>h.IconKey||key(h.Scope,h.Address);
  const groupDialog=$('group'),subnetDialog=$('subnet');
  function subnetLabel(cidr){
    return subnetNames[cidr]||(cidr===board.dataset.guest?'Guest':cidr);
  }
  function nameSubnet(cidr){
    if(saving)return;
    const input=$('subnet-name'),form=subnetDialog.querySelector('form');
    const output=form.querySelector('output'),submit=form.querySelector('[type=submit]');
    input.value=subnetNames[cidr]||'';
    input.placeholder=cidr===board.dataset.guest?'Guest':cidr;
    $('subnet-help').textContent=cidr+' · '+(shared?'Shared diagram.':'Saved in this browser.')+' Leave blank to reset.';
    output.textContent='';
    form.onsubmit=async e=>{
      e.preventDefault();
      if(saving)return;
      const names={...subnetNames},name=input.value.trim();
      if(name)names[cidr]=name;else delete names[cidr];
      if(Object.keys(names).length>64){output.textContent='Maximum 64 subnet names.';return;}
      submit.disabled=true;
      try{
        await storeGroups(groups,appearances,order,positions,vpn,space,names);
        subnetDialog.close();render();
      }catch(err){output.textContent=err.message;}
      finally{submit.disabled=false;}
    };
    subnetDialog.showModal();input.select();
  }
  $('subnet-close').onclick=()=>subnetDialog.close();
  function editGroup(index=-1){
    if(!data)return;
    const old=groups[index],form=groupDialog.querySelector('form'),choices=$('members');
    $('group-title').textContent=old?'Edit group':'Add group';
    $('group-remove').hidden=!old;
    $('group-name').value=old?.name||'';
    $('group-icon').replaceChildren(...Object.keys(art).filter(k=>!['remote','tunnel','globe'].includes(k)).sort().map(id=>new Option(nameOf(id),id)));
    $('group-icon').value=old?.icon||'server';
    $('group-icon').onchange=()=>$('group-preview').replaceChildren(sprite($('group-icon').value));
    $('group-icon').onchange();
    $('group-route').checked=old?.route??true;
    choices.replaceChildren();
    const parent=$('parent'),route=$('group-route');
    parent.replaceChildren(new Option('No gateway',''));
    const selected=new Set(old?.members||[]);
    for(const h of data.Hosts){
      if(h.Address===board.dataset.gateway||placedInGuest(h))continue;
      const id=membership(h),label=el('label'),box=el('input');
      parent.add(new Option([h.Name,h.Address].filter(Boolean).join(' · '),id));
      box.dataset.member=id;
      box.type='checkbox';box.checked=selected.has(id);
      box.onchange=()=>box.checked?selected.add(id):selected.delete(id);
      const owner=groups.find(g=>g!==old&&g.members.includes(id));
      label.append(box,deviceArt(h),el('span',(h.Name?h.Name+' · ':'')+h.Address+(owner?' · Move from '+owner.name:'')));
      choices.append(label);
    }
    if(old?.gateway&&![...parent.options].some(o=>o.value===old.gateway))parent.add(new Option('Saved host · offline',old.gateway));
    parent.value=old?.gateway||'';
    parent.onchange=()=>{
      route.disabled=!!parent.value;
      if(parent.value){route.checked=true;selected.add(parent.value);}
      for(const box of choices.querySelectorAll('input')){
        box.disabled=box.dataset.member===parent.value;
        box.checked=selected.has(box.dataset.member);
      }
    };
    parent.onchange();
    const msg=groupDialog.querySelector('output');
    msg.textContent=shared?'Shared across the LAN. Routing changes only the drawing.':'Saved in this browser.';
    async function save(next){
      if(next.length>64||selected.size>512){msg.textContent='Maximum 64 groups and 512 members per group.';return;}
      try{await storeGroups(next);}catch(e){msg.textContent=e.message;return;}
      groups=next;groupDialog.close();render();
    }
    form.onsubmit=e=>{
      e.preventDefault();
      const name=$('group-name').value.trim();
      if(!name){msg.textContent='Enter a group name.';return;}
      const next=groups.map(g=>({...g,gateway:selected.has(g.gateway)?undefined:g.gateway,members:g.members.filter(id=>!selected.has(id))}));
      next[old?index:next.length]={...old,name,gateway:parent.value||undefined,icon:$('group-icon').value,route:$('group-route').checked,members:[...selected]};
      save(next);
    };
    $('group-remove').onclick=async()=>{if(await whConfirm('Remove this group and keep its devices?'))save(groups.filter(g=>g!==old));};
    groupDialog.showModal();$('group-name').focus();
  }
  groupDialog.addEventListener('click',e=>{
    const b=groupDialog.getBoundingClientRect();
    if(e.target===groupDialog&&(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom))groupDialog.close();
  });
  $('group-close').onclick=()=>groupDialog.close();
  $('group-add').onclick=()=>editGroup();
  const spaceMenu=$('space-menu'),subnets=spaceMenu.querySelector('[value=subnets]');
  let bySubnet=null;
  try{const mode=localStorage.getItem(groupKey+'.subnets');if(mode!==null)bySubnet=mode==='on';}catch{}
  let drawing=null;
  function showOptions(e){
    if(!data||layout!=='wires'||saving)return;
    spaceMenu.querySelector('[value=remove]').hidden=!space;
    subnets.hidden=!data.Hosts.some(h=>h.Subnet&&!isGuest(h));
    subnets.setAttribute('aria-pressed',String(!!bySubnet));
    subnets.textContent=bySubnet?'Restore loose devices':'Group by subnet';
    spaceMenu.hidden=false;
    const anchor=e.currentTarget.getBoundingClientRect();
    const x=e.clientX||anchor.left,y=e.clientY||anchor.top;
    spaceMenu.style.left=Math.max(6,Math.min(x,innerWidth-spaceMenu.offsetWidth-6))+'px';
    spaceMenu.style.top=Math.max(6,Math.min(y,innerHeight-spaceMenu.offsetHeight-6))+'px';
    spaceMenu.querySelector('button').focus({preventScroll:true});
  }
  document.body.append(spaceMenu);
  const hideOptions=()=>{spaceMenu.hidden=true;};
  viewport.addEventListener('contextmenu',e=>{
    if(e.target.closest('button:not(.space-size),.machine-group'))return;
    e.preventDefault();
    if(drawing)cancelBox();else showOptions(e);
  });
  document.addEventListener('pointerdown',e=>{if(!spaceMenu.contains(e.target))hideOptions();},true);
  document.addEventListener('focusin',e=>{if(!spaceMenu.contains(e.target))hideOptions();});
  document.addEventListener('keydown',e=>{if(e.key==='Escape')hideOptions();});
  for(const name of ['blur','resize','hashchange'])window.addEventListener(name,hideOptions);
  document.addEventListener('scroll',e=>{if(!spaceMenu.contains(e.target))hideOptions();},true);
  spaceMenu.onclick=e=>{
    const action=e.target.value;
    hideOptions();
    if(action==='subnets'){
      bySubnet=!bySubnet;
      try{localStorage.setItem(groupKey+'.subnets',bySubnet?'on':'off');}catch{}
      render();
    }
    if(action==='group')editGroup();
    if(action==='remove')saveBox(null);
    if(action==='draw'){
      drawing={};
      viewport.classList.add('drawing-space');
      $('state').textContent='Drag across the grid · Esc to cancel';
    }
  };
  function spaceBox(container,area){
    const box=el('div',null,'default-space'),handle=el('button','◢','space-size');
    handle.title='Resize default space';
    handle.setAttribute('aria-label',handle.title);
    handle.onclick=showOptions;
    box.append(handle);
    positionBox(box,area);
    container.append(box);
  }
  function positionBox(box,area){
    box.style.gridColumn=(area.x+1)+' / span '+area.columns;
    box.style.gridRow=(area.y+1)+' / span '+area.rows;
  }
  async function saveBox(area){
    const points={...positions};
    // Pin visible loose hosts only when choosing the initial area. Later
    // arrivals stay automatic until manually placed.
    if(area&&!space){
      bySubnet=false;try{localStorage.setItem(groupKey+'.subnets','off');}catch{}
      for(const n of $('hosts').querySelectorAll('.lan-canopy > .lan-branch')){
        points[membership(n.firstElementChild.host)]={x:Number(n.style.gridColumnStart)-1,y:Number(n.style.gridRowStart)-1};
      }
    }
    try{
      await storeGroups(groups,appearances,order,points,vpn,area);
      $('state').textContent=area?'Default space saved':'Default space removed';
    }catch(e){$('state').textContent=e.message;}
    render();
  }
  function cancelBox(){
    if(!drawing)return;
    const id=drawing.id;
    drawing=null;
    viewport.classList.remove('drawing-space');
    if(id!=null&&viewport.hasPointerCapture(id))viewport.releasePointerCapture(id);
    if(data)render();
    state();
  }
  function gridCell(e,rect){
    return {x:Math.max(0,Math.min(63,Math.floor(((e.clientX-rect.left)/zoom+7)/146))),
            y:Math.max(0,Math.min(127,Math.floor(((e.clientY-rect.top)/zoom+18)/160)))};
  }
  viewport.addEventListener('pointerdown',e=>{
    const resize=e.target.closest('.space-size');
    if((!drawing&&!resize)||e.button!==0||!e.isPrimary)return;
    e.stopImmediatePropagation();e.preventDefault();
    const grid=$('hosts').querySelector('.lan-canopy'),rect=grid.getBoundingClientRect();
    const start=resize&&space?space:gridCell(e,rect);
    if(!grid.querySelector('.default-space'))spaceBox(grid,{...start,columns:1,rows:1});
    const box=grid.querySelector('.default-space');
    drawing={id:e.pointerId,rect,start,box,resize:!!resize,x:e.clientX,y:e.clientY};
    viewport.setPointerCapture(e.pointerId);
  },true);
  viewport.addEventListener('pointermove',e=>{
    if(!drawing||e.pointerId!==drawing.id)return;
    if(e.pointerType==='mouse'&&!(e.buttons&1)){cancelBox();return;}
    if(Math.hypot(e.clientX-drawing.x,e.clientY-drawing.y)<4)return;
    const {start,rect,resize,box}=drawing,end=gridCell(e,rect);
    const x=resize?start.x:Math.min(start.x,end.x),y=resize?start.y:Math.min(start.y,end.y);
    drawing.area={x,y,columns:Math.max(start.x,end.x)-x+1,rows:Math.max(start.y,end.y)-y+1};
    positionBox(box,drawing.area);
  });
  viewport.addEventListener('pointerup',e=>{
    if(!drawing||e.pointerId!==drawing.id)return;
    const {area}=drawing;
    cancelBox();
    if(area)saveBox(area);
  });
  viewport.addEventListener('lostpointercapture',e=>{if(drawing?.id===e.pointerId)cancelBox();});
  window.addEventListener('pointercancel',cancelBox);
  window.addEventListener('keydown',e=>{if(e.key==='Escape')cancelBox();});
  window.addEventListener('blur',cancelBox);
  window.addEventListener('hashchange',cancelBox);

  $('grid').addEventListener('click',e=>{
    if(!drawing&&!panMoved&&!e.target.closest('button')&&(focus||peer||site))$('clear').click();
  });
  // Capture only a deliberate drag. The rest of each card still scrolls on touch.
  let drag=null,dragFrame;
  function targetAt(x,y){
    const hit=document.elementFromPoint(x,y);
    if(!hit||hit.closest('.subnet-group')||!$('grid').contains(hit))return null;
    return hit.closest('.lan-branch,.machine-group')||$('grid');
  }
  function followDrag(){
    if(!drag?.ghost)return;
    const {x,y,ghost}=drag,grid=$('grid'),box=grid.getBoundingClientRect();
    if(x>=box.left&&x<=box.right&&y>=box.top&&y<=box.bottom){
      const step=(at,low,high)=>at<low+32?-8:at>high-32?8:0;
      grid.scrollBy(step(x,box.left,box.right),step(y,box.top,box.bottom));
    }
    const target=targetAt(x,y);
    if(target!==drag.target){
      drag.target?.classList.remove('drop-ready');
      target?.classList.add('drop-ready');
      drag.target=target;
    }
    const group=target?.closest('.machine-group');
    ghost.textContent=!target?'Release to cancel':drag.group!=null?'Move group':
      group?.matches('.guest-group')?'Place in Guest · diagram only':target.matches('.lan-branch')?'Snap to slot':group?'Snap in '+groups[group.dataset.group].name:drag.node.closest('.machine-group')?'Move to workspace':'Snap to grid';
    ghost.style.left=Math.max(4,Math.min(x+14,innerWidth-ghost.offsetWidth-8))+'px';
    ghost.style.top=Math.max(4,y-48)+'px';
    dragFrame=requestAnimationFrame(followDrag);
  }
  async function finishDrag(e,commit=false){
    if(!drag||e?.pointerId!=null&&drag.id!==e.pointerId)return;
    const {node,ghost,host,id,target,group,offset}=drag;
    clearTimeout(drag.timer);node.classList.remove('armed');
    drag=null;
    cancelAnimationFrame(dragFrame);
    if(node.hasPointerCapture(id))node.releasePointerCapture(id);
    if(!ghost)return;
    cancelPress();
    ghost.remove();node.classList.remove('dragging');
    target?.classList.remove('drop-ready');
    ignoreClick=node;
    setTimeout(()=>{if(ignoreClick===node)ignoreClick=null;},600);
    if(!commit)return;
    const dest=targetAt(e.clientX,e.clientY);
    if(!dest)return;
    const box=group!=null?null:dest.closest('.machine-group');
    const intoGuest=box?.matches('.guest-group');
    const index=box&&!intoGuest?Number(box.dataset.group):-1;
    const choices={...appearances};
    const next=groups.map(g=>({...g,members:[...g.members]}));
    let sequence=order.slice();
    const points={...positions};
    const positionOf=n=>({x:Number(n.style.gridColumnStart)-1,y:Number(n.style.gridRowStart)-1});
    for(const branch of $('hosts').querySelectorAll('.lan-canopy > .lan-branch,.machine-members > .lan-branch')){
      if(branch.closest('.guest-group'))continue;
      const cell=positionOf(branch);
      if(cell.x>=0&&cell.y>=0&&cell.x<64&&cell.y<128)points[membership(branch.firstElementChild.host)]=cell;
    }
    for(const section of $('hosts').querySelectorAll('.machine-group')){
      if(section.hasAttribute("data-group"))next[section.dataset.group].position=positionOf(section);
    }
    const anchor=box?.querySelector('.machine-members')||$('hosts').querySelector('.lan-canopy');
    const rect=anchor.getBoundingClientRect();
    const point={x:Math.min(63,Math.max(0,Math.round(((e.clientX-rect.left)/zoom-66)/(box?138:146)))),
      y:Math.min(127,Math.max(0,Math.round(((e.clientY-rect.top)/zoom-62)/(box?156:160))))};
    if(box&&!intoGuest){point.x=Math.min(point.x,(next[index].columns||2)-1);point.y=Math.min(31,point.y);}
    if(group!=null){
      const moving=next[group];
      moving.position={
        x:Math.max(0,Math.min(64-(moving.columns||2),Math.round(((e.clientX-rect.left)/zoom-offset.x)/146))),
        y:Math.max(0,Math.min(127,Math.round(((e.clientY-rect.top)/zoom-offset.y)/160)))
      };
      settle(next,points,group);
    }else{
      const id=membership(host),choice={...choices[nameKey(host)]};
      if(intoGuest)choice.guest=true;else delete choice.guest;
      if(Object.keys(choice).length)choices[nameKey(host)]=choice;else delete choices[nameKey(host)];
      const over=dest.querySelector('.lan-node')?.host;
      const before=dest.matches('.lan-branch')&&over&&!dest.closest('.machine-parent')?membership(over):null;
      if(id===before||over&&membership(over)===id)return;
      const source=next.findIndex(g=>g.members.includes(id));
      if(source===index&&index>=0&&next[index].gateway===id)return;
      if(intoGuest)delete points[id];
      else if(before&&source===index&&points[before]&&points[id]){
        const previous=points[id];
        if(points[before])points[id]=points[before];else delete points[id];
        if(previous&&source===index)points[before]=previous;else delete points[before];
      }else if(!box||anchor.contains(document.elementFromPoint(e.clientX,e.clientY)))points[id]=point;
      else delete points[id];
      if(source>=0){
        const old=next[source];
        old.members.splice(old.members.indexOf(id),1);
        if(old.gateway===id)delete old.gateway;
      }
      if(index<0){
        for(const n of $('hosts').querySelectorAll('.lan-canopy > .lan-branch .lan-node')){
          const k=membership(n.host);
          if(!sequence.includes(k))sequence.push(k);
        }
      }
      const list=index<0?sequence:next[index].members;
      const prior=list.indexOf(id),slot=list.indexOf(before);
      if(prior>=0)list.splice(prior,1);
      if(index>=0&&list.length>=512){$('state').textContent='Group full · 512 members';return;}
      list.splice(slot<0?list.length:slot,0,id);
      if(sequence.length>1024)sequence=sequence.slice(-1024);
      if(index>=0&&before&&next[index].gateway!==before&&points[before]&&source!==index){
        points[id]=points[before];delete points[before];
      }
    }
    try{await storeGroups(next,choices,sequence,points);}
    catch(e){$('state').textContent=e.message;return;}
    groups=next;order=sequence;render();
    $('state').textContent='Layout saved';
  }
  function draggableDevice(node,host,group=null){
    const grip=el('span','⠿','device-grip');
    grip.title='Hold to move · Drop on a slot to reorder';
    grip.setAttribute('aria-hidden','true');
    node.append(grip);
    node.addEventListener('pointerdown',e=>{
      const touch=e.pointerType!=='mouse';
      if(drag||saving||e.button!==0||!e.isPrimary||touch&&e.target!==grip)return;
      cancelPress();
      node.setPointerCapture(e.pointerId);
      const item=drag={node,host,group,id:e.pointerId,startX:e.clientX,startY:e.clientY,ready:!touch};
      if(group!=null){
        const r=node.parentElement.getBoundingClientRect();
        item.offset={x:(e.clientX-r.left)/zoom,y:(e.clientY-r.top)/zoom};
      }
      if(touch)item.timer=setTimeout(()=>{
        if(drag!==item)return;
        item.ready=true;node.classList.add('armed');
      },480);
    });
    node.addEventListener('lostpointercapture',e=>finishDrag(e));
    node.addEventListener('click',e=>{
      if(e.target===grip||ignoreClick===node){e.preventDefault();e.stopImmediatePropagation();}
    },true);
  }
  window.addEventListener('pointermove',e=>{
    if(!drag||e.pointerId!==drag.id)return;
    if(e.pointerType==='mouse'&&!(e.buttons&1)){finishDrag(e);return;}
    drag.x=e.clientX;drag.y=e.clientY;
    if(drag.ghost||Math.hypot(drag.x-drag.startX,drag.y-drag.startY)<7)return;
    if(!drag.ready){ignoreClick=drag.node;setTimeout(()=>ignoreClick=null,600);finishDrag(e);return;}
    cancelPress();
    drag.node.classList.add('dragging');
    drag.ghost=el('span','','drag-label');
    document.body.append(drag.ghost);
    followDrag();
  });
  window.addEventListener('pointerup',e=>finishDrag(e,true));
  window.addEventListener('pointercancel',e=>finishDrag(e));
  window.addEventListener('blur',()=>finishDrag());
  window.addEventListener('keydown',e=>{if(e.key==='Escape')finishDrag();});
  let pan=null,panMoved=false,resizing=false;
  viewport.addEventListener('pointerdown',e=>{
    if(e.pointerType!=='mouse'||e.button!==0||e.target.closest('button,input,select'))return;
    panMoved=false;
    pan={id:e.pointerId,x:e.clientX,y:e.clientY,left:viewport.scrollLeft,top:viewport.scrollTop};
    viewport.setPointerCapture(e.pointerId);
    viewport.classList.add('panning');
  });
  viewport.addEventListener('pointermove',e=>{
    if(!pan||e.pointerId!==pan.id)return;
    if(!(e.buttons&1)){releasePan();return;}
    const dx=e.clientX-pan.x,dy=e.clientY-pan.y;
    if(Math.hypot(dx,dy)>4)panMoved=true;
    if(panMoved)autoFit=false;
    if(panMoved)viewport.scrollTo(pan.left-dx,pan.top-dy);
  });
  function releasePan(e){
    if(!pan||e?.pointerId!=null&&pan.id!==e.pointerId)return;
    const {id}=pan;pan=null;
    if(viewport.hasPointerCapture(id))viewport.releasePointerCapture(id);
    viewport.classList.remove('panning');setTimeout(()=>panMoved=false,0);
  }
  for(const type of ['pointerup','pointercancel','blur'])window.addEventListener(type,releasePan,true);
  viewport.addEventListener('lostpointercapture',releasePan);
  window.addEventListener('keydown',e=>{if(e.key==='Escape')releasePan();});
  document.addEventListener('visibilitychange',()=>{if(document.hidden){releasePan();finishDrag();}});
  function inspectorSize(size){
    board.dataset.inspector=String(size);
    const button=$('toggle');
    button.setAttribute('aria-expanded',String(size!==0));
    button.textContent=size?'⇥':'⇤';
    button.title=size?'Hide inspector':'Show inspector';
    button.setAttribute('aria-label',button.title);
    scheduleDraw();
  }
  let frame;
  inspectorSize(1);
  $('toggle').onclick=()=>inspectorSize(board.dataset.inspector==='0'?1:0);
  $('widen').onclick=()=>inspectorSize(0);

  // Pack the current page by IP. Keep the group dimensions, hidden members
  // and parent assignments. A single workspace write gives Align one undo.
  $('align').onclick=async()=>{
    if(!data||saving||layout!=='wires')return;
    const next=groups.map(g=>({...g})),points={...positions};
    const ids=data.Hosts.map(membership),rank=new Map(ids.map((id,i)=>[id,i]));
    const sequence=ids.filter(id=>!next.some(g=>g.members.includes(id)));
    const cols=Math.min(64,Math.max(2,...next.map(g=>g.columns||2),Math.floor((viewport.clientWidth/zoom-30)/146)));
    const heights=Array(cols).fill(0);
    function slot(w,h){
      let x=0,y=Infinity;
      for(let i=0;i<=cols-w;i++){
        const top=Math.max(...heights.slice(i,i+w));
        if(top<y){x=i;y=top;}
      }
      if(y>127)throw Error('Too many rows. Zoom out and try Align again.');
      heights.fill(y+h,x,x+w);return {x,y};
    }
    try{
      for(const g of next){
        const w=g.columns||2;
        const guests=g.members.filter(id=>id!==g.gateway).sort((a,b)=>(rank.get(a)??Infinity)-(rank.get(b)??Infinity));
        const rows=Math.max(g.rows||1,Math.ceil(guests.length/w));
        g.position=slot(w,rows+1+Number(!!g.gateway));
        guests.forEach((id,i)=>points[id]={x:i%w,y:Math.floor(i/w)});
      }
      const visible=new Set([...$('hosts').querySelectorAll('.lan-canopy > .lan-branch')].map(n=>membership(n.firstElementChild.host)));
      for(const id of sequence)if(visible.has(id))points[id]=slot(1,1);
      await storeGroups(next,appearances,[...sequence,...order.filter(id=>!rank.has(id))].slice(0,1024),points);
      groups=next;autoFit=true;render();viewport.scrollTo(0,0);
      $('state').textContent='Aligned · Undo to restore your layout';
    }catch(e){$('state').textContent=e.message;}
  };

  // Pin the moving group, keep unaffected rectangles, then place displaced
  // groups and standalone devices in the closest available grid cells.
  function settle(next,points,priority){
    const occupied=new Set(),pending=[];
    const fixed=(item,x,y)=>{
      if(x<0||x+item.w>64||y<0||y>127)return false;
      for(let i=x;i<x+item.w;i++)for(let j=y;j<y+item.h;j++)if(occupied.has(j*64+i))return false;
      for(let i=x;i<x+item.w;i++)for(let j=y;j<y+item.h;j++)occupied.add(j*64+i);
      item.save({x,y});return true;
    };
    const items=next.map((g,i)=>{
      const box=$('hosts').querySelector('.machine-group[data-group="'+i+'"]');
      const w=g.columns||2,h=Math.max(g.rows||1,Math.ceil((g.members.length-Number(!!g.gateway))/w))+1+Number(!!g.gateway);
      return {w,h,pos:g.position||cellOf(box),save:p=>g.position=p};
    });
    items.unshift(...items.splice(priority,1));
    for(const node of $('hosts').querySelectorAll('.lan-canopy > .lan-branch')){
      const id=membership(node.firstElementChild.host);
      items.push({w:1,h:1,pos:points[id]||cellOf(node),save:p=>points[id]=p});
    }
    for(const item of items)if(!fixed(item,item.pos.x,item.pos.y))pending.push(item);
    for(const item of pending){
      const {x,y}=item.pos;
      search:for(let d=1;d<192;d++)for(let dy=0;dy<=Math.min(d,127);dy++){
        const dx=d-dy;
        if(fixed(item,x+dx,y+dy)||fixed(item,x-dx,y+dy)||fixed(item,x+dx,y-dy)||fixed(item,x-dx,y-dy))break search;
      }
    }
  }
  const cellOf=node=>({x:Number(node.style.gridColumnStart)-1,y:Number(node.style.gridRowStart)-1});
  // Reserve pinned rectangles first, then fill only unoccupied cells.
  function place(container,columns,rows=128){
    const used=new Set(),pending=[];
    const guestWidth=parseInt(container.querySelector(':scope > .guest-group')?.style.gridColumnEnd.split(' ').pop())||0;
    const width=columns||Math.min(64,Math.max(space?space.x+space.columns+guestWidth:2,Math.floor((viewport.clientWidth/(autoFit?1:zoom)-16)/146)));
    function put(node,x,y,span,height){
      if(!columns&&space&&node.matches('.guest-group')&&x<space.x+space.columns&&x+span>space.x&&y+height>space.y&&span<=64-space.columns&&Math.max(space.x,width-space.x-space.columns)>=span)return false;
      if(x<0||y<0||columns&&(x+span>width||y+height>rows))return false;
      const cells=[];
      for(let i=x;i<x+span;i++)for(let j=y;j<y+height;j++){
        const key=j*100+i;
        if(used.has(key))return false;
        cells.push(key);
      }
      cells.forEach(k=>used.add(k));
      node.style.gridColumnStart=x+1;node.style.gridRowStart=y+1;
      return true;
    }
    for(const node of [...container.children].sort((a,b)=>Number(b.matches(".sizing"))-Number(a.matches(".sizing")))){
      const group=node.matches('.machine-group')?(node.guestLayout||groups[node.dataset.group]):null;
      const host=node.firstElementChild?.host;
      const pos=group?.position||(host&&!isGuest(host)&&positions[membership(host)]);
      const span=group?parseInt(node.style.gridColumnEnd.split(' ').pop()):1;
      const height=group?parseInt(node.style.gridRowEnd.split(' ').pop()):1;
      if(!pos||!put(node,pos.x,pos.y,span,height))pending.push({node,span,height});
    }
    let extent=space?.rows;
    for(const {node,span,height} of pending){
      if(!columns&&space&&node.matches('.lan-branch')){
        let placed=false;
        for(let y=space.y;!placed&&y<128;y++){
          for(let x=space.x;x<space.x+space.columns;x++){
            if(put(node,x,y,1,1)){extent=Math.max(extent,y-space.y+1);placed=true;break;}
          }
        }
        if(placed)continue;
      }
      search:for(let y=0;y<rows;y++)for(let x=0;x<=Math.max(0,width-span);x++){
        if(put(node,x,y,span,height))break search;
      }
    }
    return extent;
  }
  const vpnInput=$('vpn-pools');
  vpnInput.value=vpn.join(', ');
  vpnInput.oninput=()=>vpnInput.dataset.dirty='yes';
  $('vpn-save').onclick=async()=>{
    const pools=vpnInput.value.split(/[,\s]+/).filter(Boolean);
    try{
      if(pools.length>16||pools.some(s=>!/^([0-9]{1,3}\.){3}[0-9]{1,3}\/(1[6-9]|2\d|3[0-2])$/.test(s)))throw Error();
      await storeGroups(groups,appearances,order,positions,pools);
      delete vpnInput.dataset.dirty;$('vpn-status').textContent='Saved';if(data)render();
    }catch{$('vpn-status').textContent='Use a private IPv4 network address with /16 to /32. Reload if the diagram changed.';}
  };
  const ipv4=s=>s.split('.').reduce((n,v)=>n*256+Number(v),0);
  function remoteClients(ip){
    const nodes=tunnelRows();
    if(!data.Live||paused||stale)return [];
    const matched=new Set(activeTunnels().map(pairKey));
    const found=new Map();
    for(const p of data.Peers){
      if(p.Internal||!recent(p.In)||matched.has(pairKey(p)))continue;
      const pool=!p.Address.includes(':')&&vpn.some(s=>{
        const [network,bits]=s.split('/');
        return (ipv4(network)>>>(32-bits))===(ipv4(p.Address)>>>(32-bits));
      });
      if(!pool&&!(p.Local===ip&&p.Hint))continue;
      if(found.has(p.Address))continue;
      const n=card('tunnel',pool?'VPN client':'Possible VPN',p.Address,'Incoming',true,peer&&pairKey(p)===pairKey(peer),()=>choosePair(p),'vpn-'+p.Address);
      n.title=pool?'Recent traffic from the configured tunnel address pool':p.Hint+' · port hint only';
      n.route=p;n.classList.add('vpn-client');found.set(p.Address,n);
    }
    return [...nodes,...found.values()];
  }
  function groupBoxes(devices){
    const boxes=new Map();
    groups.forEach((group,i)=>{
      const outline=el('section',null,'machine-group');
      const head=el('button',null,'machine-head'),members=el('div',null,'machine-members');
      head.append(sprite(group.icon),el('strong',group.name),el('small',String(group.members.length)));
      head.title=group.name;
      head.setAttribute('aria-label',group.name+' · '+group.members.length+' devices');
      head.setAttribute('aria-haspopup','dialog');
      draggableDevice(head,null,i);
      function openGroup(){
        cancelPress();
        if(!drag&&!groupDialog.open)editGroup(i);
      }
      head.onclick=openGroup;
      head.oncontextmenu=e=>{e.preventDefault();openGroup();};
      head.onpointerdown=e=>{
        if(e.pointerType==='mouse'||!e.isPrimary||e.button!==0||e.target.closest('.device-grip'))return;
        cancelPress();
        press={x:e.clientX,y:e.clientY,id:e.pointerId,timer:setTimeout(openGroup,530)};
      };
      outline.dataset.group=String(i);
      outline.append(head);
      const slot=el('div',null,'machine-parent');
      if(group.gateway){
        slot.append(el('small','Gateway · outside this view'));
        outline.append(slot);
      }
      outline.append(members);devices.append(outline);
      const handle=el('button','◢','group-size');
      handle.title='Resize group · drag or use arrow keys';
      handle.setAttribute('aria-label','Resize '+group.name);
      outline.append(handle);
      const right=el('button','↔','group-edge edge-x'),bottom=el('button','↕','group-edge edge-y');
      right.title='Resize width';bottom.title='Resize height';
      outline.append(right,bottom);
      const size=(cols,rows)=>{
        cols=Math.min(12,Math.max(2,cols));rows=Math.min(32,Math.max(1,rows));
        members.style.gridTemplateColumns='repeat('+cols+',132px)';
        outline.style.gridColumnEnd='span '+cols;
        const capacity=Math.max(rows,Math.ceil((group.members.length-(group.gateway?1:0))/cols));
        outline.style.gridRowEnd='span '+(capacity+1+(group.gateway?1:0));
        members.style.gridTemplateRows='repeat('+capacity+',124px)';
        if(members.children.length)place(members,cols,capacity);
        if(devices.isConnected)place(devices,0);
        scheduleDraw();return {columns:cols,rows};
      };
      size(group.columns||2,group.rows||1);
      async function persist(dims){
        const next=groups.map(g=>({...g}));next[i]={...group,...dims,position:cellOf(outline)};
        const points={...positions};
        for(const branch of members.children)points[membership(branch.firstElementChild.host)]={x:Number(branch.style.gridColumnStart)-1,y:Number(branch.style.gridRowStart)-1};
        settle(next,points,i);
        try{await storeGroups(next,appearances,order,points);groups=next;}catch(e){$('state').textContent=e.message;}
        render();
      }
      handle.onkeydown=e=>{
        if(!e.key.startsWith('Arrow'))return;
        e.preventDefault();
        persist(size((group.columns||2)+(e.key==='ArrowRight')-(e.key==='ArrowLeft'),(group.rows||1)+(e.key==='ArrowDown')-(e.key==='ArrowUp')));
      };
      for(const grip of [handle,right,bottom]){
      grip.onkeydown=handle.onkeydown;
      grip.setAttribute('aria-label',grip===handle?'Resize '+group.name:grip.title+' of '+group.name);
      grip.onpointerdown=e=>{
        if(e.button!==0||saving)return;
        grip.setPointerCapture(e.pointerId);resizing=true;outline.classList.add('sizing');
        const x=e.clientX,y=e.clientY;let dims;
        grip.onpointermove=m=>{
          const cols=(group.columns||2)+(grip===bottom?0:Math.round((m.clientX-x)/(146*zoom)));
          const rows=(group.rows||1)+(grip===right?0:Math.round((m.clientY-y)/(160*zoom)));
          if(cols!==dims?.columns||rows!==dims?.rows)dims=size(cols,rows);
        };
        grip.onlostpointercapture=()=>{grip.onpointermove=null;resizing=false;outline.classList.remove('sizing');if(dims)persist(dims);else render();};
        grip.onpointercancel=()=>{dims=null;};
      };
      }
      for(const id of group.members)boxes.set(id,{members:id===group.gateway?slot:members,
        head:id===group.gateway?null:group.gateway?slot:group.route?head:null});
    });
    return boxes;
  }
  function placedInGuest(h){
    return isGuest(h)||!!(board.dataset.guest&&appearances[nameKey(h)]?.guest);
  }
  function isGuest(h){
    if(!board.dataset.guest||h.Address.includes(':'))return false;
    const [base,bits]=board.dataset.guest.split('/');
    return ipv4(h.Address) >>> (32-bits) === ipv4(base) >>> (32-bits);
  }
  // Derive this branch from the current page. Never store it as a user's group.
  function networkBranch(devices,count,cidr,guest=false){
    if(!count)return;
    const columns=Math.max(2,Math.ceil(Math.sqrt(count))),rows=Math.ceil(count/columns);
    const outline=el('section',null,'machine-group guest-group');
    const head=el('button',null,'machine-head'),members=el('div',null,'machine-members');
    if(!guest)outline.classList.add('subnet-group');
    const label=subnetLabel(cidr);
    head.type='button';
    head.dataset.key='subnet-'+cidr;
    head.title='Rename subnet · '+cidr;
    head.setAttribute('aria-label','Rename subnet '+label+(label===cidr?'':' · '+cidr));
    head.onclick=()=>nameSubnet(cidr);
    head.append(sprite('router'),el('strong',label),el('small',String(count)));
    outline.guestLayout={columns,rows};
    outline.style.gridColumnEnd='span '+columns;
    outline.style.gridRowEnd='span '+(rows+1);
    members.style.gridTemplateColumns='repeat('+columns+',132px)';
    outline.append(head,members);
    devices.append(outline);
    return {head,members};
  }
  function tree(){
    const list=$('hosts'), root=el('div',null,'lan-root');
    const top=$('grid').scrollTop,left=$('grid').scrollLeft;
    root.append(sprite('globe'),el('strong','Internet'));
    const ip=board.dataset.gateway;
    const gw=data.Hosts.find(h=>h.Address===ip);
    const gateway=card('router',gw?.Alias||appearances[gw?.AddressKey]?.name||'Gateway',ip||'Local network','',false,gw&&selected(gw),
      ()=>gw?chooseHost(gw):$('clear').click(),'gateway');
    gateway.classList.add('lan-gateway');
    const devices=el('div',null,'lan-canopy'),boxes=groupBoxes(devices),guest=networkBranch(devices,data.Hosts.filter(placedInGuest).length,board.dataset.guest,true);
    const automatic=new Map(),counts=new Map();
    // Keep the main network loose by default. Group only known prefixes,
    // and never displace a user's manually assigned group or saved position.
    const main=board.dataset.mainCidr||gw?.Subnet;
    if(bySubnet!==false){
      for(const h of data.Hosts){
        if(!bySubnet&&(!main||h.Subnet===main))continue;
        const id=membership(h);
        if(h!==gw&&h.Subnet&&!placedInGuest(h)&&!boxes.has(id)&&!positions[id]){
          counts.set(h.Subnet,1+(counts.get(h.Subnet)||0));
        }
      }
      for(const [label,count] of counts)automatic.set(label,networkBranch(devices,count,label));
    }
    for(const h of data.Hosts){
      if(h===gw) continue;
      const branch=el('div',null,'lan-branch');
      const live=h.Active && recent(h.LastSeen);
      const caption=h.Name||(!h.Manual&&h.Evidence.startsWith('Possible console · PlayStation traffic')?'PlayStation ?':'');
      const node=card(h.Icon,caption||h.Address,caption?h.Address:h.Scope,
        live?'Active':window.whTime.wall(h.LastSeen).slice(11),live,selected(h),()=>chooseHost(h),key(h.Scope,h.Address));
      node.querySelector('svg').replaceWith(deviceArt(h));
      node.title+=' · '+h.Evidence;
      if(h.Manual)node.title+=' · Manual icon';
      editable(node,h);
      const id=membership(h);
      if(!isGuest(h)&&placedInGuest(h)){
        node.classList.add('guest-pin');
        node.title+=' · Placed here manually · Main network';
        node.querySelector('.lan-signal').textContent='Main · pinned';
      }
      const group=placedInGuest(h)?guest:boxes.get(id)||(positions[id]?undefined:automatic.get(h.Subnet));
      if(!isGuest(h)&&!group?.head?.closest('.subnet-group'))draggableDevice(node,h);
      node.classList.toggle('quiet',data.Live&&Date.parse(data.AsOf)-Date.parse(h.LastSeen)>=600000);
      node.host=h;
      branch.append(node);
      branch.classList.toggle('muted',!!focus&&!selected(h)&&!data.Peers.some(p=>p.Internal&&p.Scope===h.Scope&&p.Scope===focus.Scope&&
        ((p.Local===h.Address&&p.Address===focus.Address)||(p.Address===h.Address&&p.Local===focus.Address))));
      node.groupHead=group?.head;
      if(group?.members.classList.contains('machine-parent'))group.members.replaceChildren(branch);
      else (group?.members||devices).append(branch);
    }
    function arrange(parent,ids){
      const rank=new Map(ids.map((id,i)=>[id,i]));
      const slot=n=>rank.get(membership(n.firstElementChild.host))??Infinity;
      const branches=[...parent.querySelectorAll(':scope > .lan-branch')];
      parent.append(...branches.sort((a,b)=>slot(a)-slot(b)));
    }
    arrange(devices,order);
    devices.querySelectorAll('[data-group] .machine-members').forEach(m=>arrange(m,groups[m.parentElement.dataset.group].members));
    if(!devices.children.length) devices.append(el('p','No other devices in this interval.'));
    const extent=place(devices,0);
    devices.querySelectorAll('.machine-members').forEach(m=>{
      const g=m.parentElement.guestLayout||groups[m.parentElement.dataset.group];
      place(m,g.columns||2,Math.max(g.rows||1,Math.ceil(m.children.length/(g.columns||2))));
    });
    if(space)spaceBox(devices,{...space,rows:extent});
    const tunnels=remoteClients(ip);
    let cells=2;
    for(const item of devices.children){
      const span=parseInt(item.style.gridColumnEnd.split(' ').pop())||1;
      cells=Math.max(cells,(parseInt(item.style.gridColumnStart)||1)-1+span);
    }
    canvas.style.minWidth=(cells*146+30)+'px';
    devices.style.width=(cells*146-14)+'px';
    devices.style.marginInline='auto';
    list.replaceChildren(root,gateway,devices);
    if(tunnels.length){
      const row=el('div',null,'vpn-clients');row.append(...tunnels);root.before(row);
    }
    $('grid').scrollTop=top;$('grid').scrollLeft=left;
    fitTree();
    const pages=$('pages');
    pages.replaceChildren();
    for(const [label,offset,more,update] of [['devices',hosts,data.MoreHosts,v=>hosts=v]]){
      for(const delta of [-64,64]){
        if(delta<0?!offset:!more||offset>=99968) continue;
        const b=el('button',(delta<0?'Previous ':'Next ')+label,'lan-page');
        b.onclick=()=>change(()=>{update(offset+delta);$('grid').scrollTop=0;});
        pages.append(b);
      }
    }
  }
  function draw(){
    if(layout!=='wires'||!data||board.hidden) return;
    const wires=$('wires'),bounds=wires.getBoundingClientRect(),root=$('hosts').querySelector('.lan-root');
    if(!root||!bounds.width)return;
    wires.setAttribute('viewBox','0 0 '+bounds.width+' '+bounds.height);
    wires.replaceChildren();
    const box=node=>{
      const r=node.getBoundingClientRect();
      return {x:r.left+r.width/2-bounds.left,y:r.top-bounds.top,end:r.bottom-bounds.top};
    };
    const path=(d,cls)=>wires.append(svg('path',{d,class:cls}));
    const a=box(root),g=box(root.nextElementSibling);
    const trunk='M'+a.x+' '+a.end+'V'+g.y;
    const remotes=[...$('hosts').querySelectorAll('.vpn-client')];
    const routes=new Set(remotes.map(n=>key(n.route.Scope,n.route.Local)));
    path(trunk,remotes.length?'lan-line chosen vpn-route':'lan-line');
    // Share one horizontal rail per row. Vertical runs use open channels
    // between cards. Only turn around a group if it blocks the direct route.
    const moving=new Set(),paths=new Map(),rects=new Map();
    const rect=n=>{
      if(!rects.has(n)){
        const b=n.getBoundingClientRect();
        rects.set(n,{...box(n),left:b.left-bounds.left,right:b.right-bounds.left});
      }
      return rects.get(n);
    };
    const outer=[...$('hosts').querySelectorAll('.lan-canopy > :is(.machine-group,.lan-branch)')].map(rect);
    const inner=new Map();
    function connect(parent,r,blocks,gap){
      const start='M'+parent.x+' '+parent.end;
      const bus=parent.end+Math.min(14*zoom,(r.y-parent.end)/2);
      const above=blocks.filter(b=>b.y<r.y-zoom&&b.end>bus);
      if(!above.length)return start+'V'+bus+'H'+r.x+'V'+r.y;
      let y=r.y-16*zoom,x=r.x;
      const turns=['H'+x+'V'+r.y];
      const crosses=(b,c)=>b.left-zoom<c&&c<b.right+zoom;
      // A tall group can span several rows. Move around the nearest
      // obstruction first, always ascending to a strictly higher gap.
      for(let step=0;step<above.length;step++){
        const wall=above.filter(b=>b.y<y&&b.end>y);
        const clear=c=>!wall.some(b=>b.left<Math.max(c,x)&&b.right>Math.min(c,x));
        const open=c=>clear(c)&&!above.some(b=>b.y<y&&crosses(b,c));
        if(open(parent.x)){x=parent.x;break;}
        const hit=above.filter(b=>b.y<y&&crosses(b,x)).sort((a,b)=>b.end-a.end)[0];
        if(!hit)break;
        const sides=[hit.left-gap,hit.right+gap].sort((a,b)=>Math.abs(a-parent.x)-Math.abs(b-parent.x));
        const lane=sides.find(open);
        if(lane!==undefined){x=lane;break;}
        const bend=hit.end+12*zoom;
        if(bend<y){turns.unshift('H'+x+'V'+y);y=bend;}
        x=sides[0];
        if(!above.some(b=>b.y<y&&crosses(b,x)))break;
      }
      return start+'V'+bus+'H'+x+'V'+y+turns.join('');
    }
    // Reuse the obstacle router upside down for rows above Internet.
    const remoteRects=remotes.map(node=>{
      const r=rect(node);
      return {...r,y:-r.end,end:-r.y};
    });
    for(const r of remoteRects){
      const d=connect({x:a.x,end:-a.y},r,remoteRects,6*zoom);
      wires.append(svg('path',{d,transform:'scale(1 -1)',class:'lan-line chosen vpn-uplink'}));
    }
    const tunnelPaths=[];
    function uplink(target){
      if(!paths.has(target))paths.set(target,connect(g,rect(target),outer,7*zoom));
      return paths.get(target);
    }
    for(const group of $('hosts').querySelectorAll('.machine-group')){
      if(!group.querySelector('.lan-node'))path(uplink(group)+'V'+rect(group.querySelector('.machine-head')).y,'lan-line muted');
    }
    for(const node of $('hosts').querySelectorAll('.lan-branch .lan-node')){
      const h=node.host,r=box(node),chosen=selected(h);
      const peers=data.Peers.filter(p=>p.Scope===h.Scope&&p.Local===h.Address);
      const group=node.closest('.machine-group');
      let d=uplink(group||node);
      if(group&&node.closest('.machine-parent')){
        const title=box(group.querySelector('.machine-head'));
        d+='V'+title.y+'M'+title.x+' '+title.end+'V'+r.y;
      }else if(group){
        const title=box(group.querySelector('.machine-head'));
        const parent=node.groupHead?.matches('.machine-parent')?box(node.groupHead):title;
        d+='V'+title.y+'M'+title.x+' '+title.end;
        if(parent!==title)d+='V'+parent.y+'M'+parent.x+' '+parent.end;
        if(!inner.has(group))inner.set(group,[...group.querySelectorAll('.machine-members .lan-node')].map(rect));
        d+=connect(parent,r,inner.get(group),3*zoom);
      }
      const terminates=routes.has(key(h.Scope,h.Address));
      node.classList.toggle('vpn-endpoint',terminates);
      if(terminates)tunnelPaths.push(d);
      path(d,'lan-line'+(chosen?' chosen':focus?' muted':''));
      if(!h.Active||!recent(h.LastSeen))continue;
      for(const [dir,field] of [['out','Out'],['in','In']]){
        if(!peers.some(p=>recent(p[field]))&&!(peers.length===0&&dir==='out'))continue;
        path(d,'lan-packet '+(peers.length?'lan-'+dir:'lan-active'));
        if(peers.some(p=>!p.Internal&&recent(p[field])))moving.add(dir);
      }
    }
    // Draw the shared route last so neighbouring branches cannot cover it.
    for(const d of tunnelPaths)path(d,'lan-line chosen vpn-route');
    for(const dir of moving)path(trunk,'lan-packet lan-'+dir);
  }
  function render() {
    if(drawing||!spaceMenu.hidden||pan||resizing||drag||press||groupDialog.open||subnetDialog.open||$('picker').open||document.activeElement?.dataset.key==='explore-search')return;
    if(flowPage()&&(windowEnd||drill)){renderFlows();return;}
    const active=document.activeElement;
    const previous=board.contains(active)?active.dataset.key:null;
    const offsets=[...board.querySelectorAll('*')].filter(n=>n.scrollTop||n.scrollLeft).map(n=>[n,n.scrollTop,n.scrollLeft]);
    $('align').hidden=layout!=='wires';
    alternatives();
    if(layout==='wires') tree();
    if (!detail && !snapshot) {const top=board.querySelector('.lan-inspector').scrollTop;inspect();board.querySelector('.lan-inspector').scrollTop=top;}
    decorateRankings();
    renderFlows();
    if(previous) [...board.querySelectorAll('[data-key]')].find(n=>n.dataset.key===previous)?.focus({preventScroll:true});
    draw();
    expireActivity();
    for(const [n,y,x] of offsets)if(n.isConnected){n.scrollTop=y;n.scrollLeft=x;}
  }
  const field=id=>document.getElementById('flow-'+id);
  const dns=field('dns');
  dns.value=new URLSearchParams(location.search).get('domain')||'';
  let dnsTimer,windowMinutes=1,windowEnd=null,overrideTime=false;
  const initial=new URLSearchParams(location.search);
  const rangeStart=Date.parse(initial.get('from')),rangeEnd=Date.parse(initial.get('to'));
  if(rangeEnd>rangeStart&&(rangeEnd-rangeStart)%60000===0&&rangeEnd-rangeStart<=2592000000){
    windowMinutes=(rangeEnd-rangeStart)/60000;windowEnd=rangeEnd;overrideTime=true;
  }
  const periodsBar=field('period');
  let intervalKey='',intervalData=null,intervalJob=null;
  function loadInterval(query){
    const args=new URLSearchParams(query);
    for(const k of ['layout','profile','flows','hosts','peers'])args.delete(k);
    args.set('span','window');
    const key=windowEnd?args.toString():'';
    if(key===intervalKey)return;
    intervalJob?.abort();intervalKey=key;intervalData=null;
    if(!key)return;
    const job=intervalJob=new AbortController();let retries=0;
    async function poll(){
      if(job.signal.aborted)return;
      if(document.hidden){setTimeout(poll,1000);return;}
      try{
        const response=await fetch('/api/v1/inspector?'+key,{signal:job.signal,cache:'no-store'});
        if(response.status===202){
          const state=await response.json();retries=0;
          if(!job.signal.aborted&&state.ScannedMinutes)field('count').textContent='Reading interval · '+state.ScannedMinutes+' of '+state.WindowMinutes+' minutes';
          setTimeout(poll,165);return;
        }
        if([429,503].includes(response.status)&&retries++<5){setTimeout(poll,500*retries);return;}
        if(!response.ok)throw Error();
        const value=await response.json();
        if(job.signal.aborted)return;
        intervalData=value;
      }catch{if(job.signal.aborted)return;intervalData={error:true};}
      if(data&&flowPage())renderFlows();
    }
    poll();
  }
  let drill=null,column='End',descending=true;
  const columns=document.querySelector('.flow-columns');
  columns.onclick=e=>{
    const key=e.target.dataset.column;if(!key)return;
    descending=key===column?!descending:['End','Bytes','Packets'].includes(key);
    column=key;field('order').value=key;
    if(data)renderFlows();
  };
  field('profile').addEventListener('profile-select',e=>{
    drill=e.detail;
    change(()=>{flows=0;});
  });
  function setWindow(minutes,end){
    drill=null;
    intervalJob?.abort();intervalKey='';intervalData=null;
    field('detail').replaceChildren();
    $('flows').replaceChildren();field('profile').replaceChildren();
    board.querySelector('.routes').textContent='Loading interval…';field('count').textContent='';
    overrideTime=true;
    windowMinutes=minutes;
    windowEnd=end==null?null:Math.min(end,Date.parse(data?.AsOf)||Date.now());
    change(()=>{flows=0;$('flows').scrollTop=0;});
  }
  if(periodsBar){
    whCalendar(periodsBar,(a,b)=>setWindow((Date.parse(b)-Date.parse(a))/60000,Date.parse(b)),()=>{
      selectNetwork('');focus=peer=site=null;dns.value='';field('reset').click();
      flowCountry='';showCountry();if(location.hash.startsWith('#flows?'))history.replaceState(null,'','#flows');
      setWindow(1,null);
    },true,()=>windowEnd?{end:windowEnd,start:windowEnd-windowMinutes*60000}:null);
    periodsBar.onclick=e=>{
      const m=Number(e.target.dataset.min);
      if(m)setWindow(m,m===1?null:Date.parse(fixedTime||data?.AsOf)||Date.now());
    };
    field('back').onclick=()=>setWindow(windowMinutes,(windowEnd||Date.parse(fixedTime||data?.AsOf)||Date.now())-windowMinutes*60000);
    field('forward').onclick=()=>setWindow(windowMinutes,windowEnd+windowMinutes*60000);
  }
  const flowNet=document.getElementById('flow-network');
  function selectNetwork(value){
    if(!flowNet)return;
    flowNet.dataset.value=value;
    for(const b of flowNet.children)b.setAttribute('aria-pressed',String(b.dataset.net===value));
  }
  if(flowNet)flowNet.onclick=e=>{
    if(e.target.dataset.net===undefined)return;
    selectNetwork(e.target.dataset.net);
    focus=peer=site=null;hosts=peers=0;
    setWindow(windowMinutes,windowEnd);
  };
  function flowWindow(query){
    if(!periodsBar||!flowPage())return;
    if(flowNet?.dataset.value)query.set('network',flowNet.dataset.value);
    if(overrideTime&&!windowEnd){
      query.delete('from');query.delete('to');
      if(paused&&fixedTime){query.set('from',new Date(Date.parse(fixedTime)-60000).toISOString());query.set('to',fixedTime);}
    }
    if(windowEnd){
      query.set('from',new Date(windowEnd-windowMinutes*60000).toISOString());
      query.set('to',new Date(windowEnd).toISOString());
      query.set('layout','flows');
    }
    for(const b of periodsBar.querySelectorAll('[data-min]'))b.setAttribute('aria-pressed',String(Number(b.dataset.min)===windowMinutes));
    field('forward').disabled=!windowEnd||windowEnd+1000>=Date.parse(data?.AsOf);
    field('time').textContent=windowEnd?window.whTime.when(windowEnd-windowMinutes*60000)+' – '+window.whTime.when(windowEnd):
      query.has('from')||query.has('to')?'Selected interval':'Last minute';
  }
  dns.oninput=()=>{clearTimeout(dnsTimer);dnsTimer=setTimeout(()=>change(()=>{site=null;flows=0;}),300);};
  const controls=['text','dir','proto','port','order'];
  for(const id of controls)field(id).oninput=()=>{if(id==='order'){column=field(id).value;descending=['End','Bytes','Packets'].includes(column);}if(data){$('flows').scrollTop=0;renderFlows();}};
  field('reset').onclick=()=>{const filtered=!!dns.value||!!drill;drill=null;column='End';descending=true;dns.value='';if(filtered)dns.oninput();for(const id of controls)field(id).value=id==='order'?'End':'';if(data)renderFlows();};
  function pairName(f){
    if(f.Direction==='internal'||known(f.Domain))return '';
    const p=data.Peers.find(p=>p.Scope===f.Scope&&p.Local===(f.Direction==='download'?f.To:f.From)&&p.Address===(f.Direction==='download'?f.From:f.To));
    return p?.ObservedName||'';
  }
  function remoteLabel(f,ip,historical){
    const service=window.whServices?.[ip];
    if(service)return service+' · your label';
    const saved=window.whLabels?.[ip];
    if(saved)return saved+' · label';
    const domain=known(f.Domain),hint=!historical&&pairName(f);
    if(domain)return domain==='Multiple domains'?ip+' · shared':domain;
    if(hint)return '≈ '+hint;
    return f.Provider?.replace(/ · AS registered.*/, '')||known(f.Service)||ip;
  }
  window.addEventListener('endpoint-labels',()=>{if(data&&flowPage())renderFlows();});
  let awaitingFlows=false;
  function flowLoader(message){
    const loader=el('div',message,'flow-loading');
    loader.setAttribute('role','status');
    return loader;
  }
  const countryFilter=field('country');
  function showCountry(){
    const code=flowCountry||new URLSearchParams(location.search).get('country');
    countryFilter.hidden=!code;
    if(!code)return;
    const name=window.countryShapes?.[code]?.[3];
    const place=name?name+' ('+code+')':code;
    countryFilter.firstElementChild.textContent='Country · '+place;
    countryFilter.setAttribute('aria-label','Clear country filter · '+place);
  }
  countryFilter.onclick=()=>{
    const url=new URL(location.href);
    const params=new URLSearchParams(url.hash.split('?')[1]);
    params.delete('country');params.delete('live');
    url.searchParams.delete('country');
    url.hash=params.size?'flows?'+params:'flows';
    history.replaceState(null,'',url);
    change(()=>{
      flowCountry='';flows=0;drill=null;
      field('detail').replaceChildren();
      clearForCountry();
    });
  };
  function clearForCountry(){
    showCountry();
    document.getElementById('flow-export')?.setAttribute('disabled','');
    intervalJob?.abort();intervalKey='';intervalData=null;
    awaitingFlows=true;
    const message=flowCountry?'Loading flows · '+flowCountry:'Loading flows';
    field('scope').textContent=flowCountry;
    field('profile').replaceChildren();
    field('count').textContent='';
    document.getElementById('clear-pair').hidden=true;
    board.querySelector('.routes').replaceChildren(flowLoader(message));
    $('prev').disabled=$('next').disabled=true;
    $('flows').replaceChildren(flowLoader(message));
    $('flows').scrollTop=0;
  }
  function renderFlows(){
    if(!flowPage()||awaitingFlows)return;
    const list=$('flows');
    const top=list.scrollTop;
    const term=field('text').value.trim().toLowerCase(),sort=field('order').value;
    const protocols=field('proto'),current=protocols.value;
    const choices=new Set(['TCP','UDP','ICMP','ICMPv6','SSH','HTTPS','HTTP','QUIC','DNS',current]);
    for(const f of data.Flows)if(f.ApplicationProtocol)choices.add(f.ApplicationProtocol);
    protocols.replaceChildren(new Option('All protocols',''),...[...choices].filter(Boolean).sort().map(p=>new Option(p,p)));
    protocols.value=current;
    const shown=data.Flows.filter(f=>
      (!drill||(drill.protocol?f.ApplicationProtocol:f.ProfileType)===drill.name)&&
      (!field('dir').value||f.Direction===field('dir').value)&&
      (!field('proto').value||f.Protocol===field('proto').value||f.ApplicationProtocol===field('proto').value)&&
      (!field('port').value||String(f.Port)===field('port').value)&&
      [f.From,f.To,window.whServices?.[f.From],window.whServices?.[f.To],window.whLabels?.[f.From],window.whLabels?.[f.To],f.FromName,f.ToName,f.Service,f.Domain,f.Provider,f.Evidence,f.Activity,f.ApplicationProtocol,f.Country,pairName(f),f.Protocol,f.Category,...data.Hosts.filter(h=>h.Scope===f.Scope&&(h.Address===f.From||h.Address===f.To)).map(h=>h.Name)].join(' ').toLowerCase().includes(term));
    const value=(f,k)=>k==='Service'?known(f.Domain)||known(f.Service)||'':String(f[k]??'');
    shown.sort((a,b)=>(descending?-1:1)*(['Packets','Bytes'].includes(sort)?Number(BigInt(a[sort])-BigInt(b[sort])):value(a,sort).localeCompare(value(b,sort),undefined,{numeric:true})));
    for(const b of columns.children){
      const active=b.dataset.column===sort;
      b.setAttribute('aria-pressed',String(active));b.dataset.arrow=active?(descending?' ↓':' ↑'):'';
    }
    field('scope').textContent=[focus?.Address,peer?.Address,site&&titleOf(site),flowCountry||new URLSearchParams(location.search).get('country')].filter(Boolean).join(' · ')||'All matching devices';
    field('count').textContent=shown.length+' of '+data.Flows.length+' on page '+(flows/50+1)+' · '+volume(shown.reduce((n,f)=>n+BigInt(f.Bytes),0n))+' shown';
    const narrowed=drill||term||field('dir').value||field('proto').value||field('port').value;
    const historical=windowEnd&&!narrowed;
    const profile=historical?intervalData?.Profile:data.Profile;
    const busy=historical&&!profile;
    if(historical&&intervalData?.Compact)field('count').textContent+=' · Internet summaries · packet sizes and protocol mix unavailable';
    const status=intervalData?.error?'Interval unavailable. Select the period again to retry.':'Reading the full interval…';
    if(drill){
      const clear=el('button','× '+drill.name+' · '+window.whTime.when(drill.from)+' · Clear slice','slice-clear');
      clear.onclick=()=>{drill=null;change(()=>{flows=0;});};
      field('scope').append(clear);
    }
    if(!drill)field('profile').replaceChildren(busy?el('p',status):narrowed?window.trafficProfile(profileForPage(shown),volume,'Filtered page'):window.trafficProfile(profile,volume,historical?'Selected interval':'All matching pages'));
    if(historical&&profile){
      const sum=Object.values(profile.Tracks).reduce((a,t)=>a+[...t.Download,...t.Upload].reduce((n,x)=>n+BigInt(x),0n),0n);
      field('count').prepend(profile.Records.toLocaleString()+' Internet records · '+volume(sum)+' across the interval · ');
    }
    board.querySelector('.paths small').textContent=historical?(intervalData?.Limited?'Interval · bounded rankings':'Largest pairs in interval'):'Largest pairs on this page';
    const clearPair=document.getElementById('clear-pair');
    clearPair.hidden=!peer&&!detail;
    clearPair.onclick=()=>{
      clearPair.hidden=true;
      field('detail').replaceChildren();
      if(peer)change(()=>{focus=peer=null;flows=peers=0;});
      else detail=null;
    };
    const routes=board.querySelector('.routes'),pairs=new Map();
    for(const f of (historical?intervalData?.Connections||[]:shown)){
      const endpoints=f.Direction==='download'?[f.To,f.From]:[f.From,f.To];
      const id=JSON.stringify([f.Scope,...endpoints]);
      if(!pairs.has(id))pairs.set(id,{endpoints,f,sum:0n});
      pairs.get(id).sum+=BigInt(f.Bytes);
    }
    routes.replaceChildren();
    for(const {endpoints,f,sum} of [...pairs.values()].sort((a,b)=>Number(b.sum-a.sum)).slice(0,6)){
      const item=el('button',null,'pair-card'),flag=window.countryShapes?.[f.Country];
      if(flag){
        const icon=svg('svg',{width:32,height:26}),shape=svg('path',{d:flag[2],fill:'#5ce1bd'});
        icon.append(shape);item.append(icon);routes.append(item);
        const b=shape.getBBox();icon.setAttribute('viewBox',[b.x,b.y,b.width||1,b.height||1].join(' '));
      }
      const code=/^[A-Z]{2}$/.test(f.Country)?f.Country:'—';
      const location=el('span',code,'pair-location');
      location.title=code==='—'?'No IP location available':code;
      location.setAttribute('aria-label',location.title);
      const addresses=el('strong');
      const host=data.Hosts.find(h=>h.Scope===f.Scope&&h.Address===endpoints[0]);
      const remote=remoteLabel(f,endpoints[1],historical);
      const label=ip=>(ip===f.From?f.FromName:f.ToName)||(ip===endpoints[0]?(host?.Alias||host?.Name):remote)||ip;
      addresses.append(el('span',label(endpoints[0])+' ↔'),el('span',label(endpoints[1])));item.title=endpoints.join(' ↔ ');
      item.append(addresses,location,el('b',volume(sum)));
      item.onclick=()=>{
        if(historical){
          choosePair({Local:f.From,Address:f.To,Scope:f.Scope,LastSeen:data.AsOf});return;
        }
        clearPair.hidden=false;detail=f;inspect();field('detail').scrollIntoView({block:'nearest'});
      };
      routes.append(item);
    }
    if(!pairs.size){
      if(busy&&!intervalData?.error)routes.append(flowLoader(status));
      else routes.textContent=busy?status:'No matching connections.';
    }
    const download=document.getElementById('flow-export');
    if(download){download.disabled=!shown.length;download.onclick=()=>window.whExport(shown);}
    const items=shown.map((f,i)=>{
      const b=el('button',null,'lan-flow');
      b.dataset.key=JSON.stringify([f.Scope,f.From,f.To,f.Protocol,f.Port,f.End,f.Bytes,i]);
      const port=f.Port==null?'':' · '+f.Port;
      const endpoint=ip=>{
        const local=data.Hosts.find(h=>h.Scope===f.Scope&&h.Address===ip);
        const remote=f.Direction==='upload'&&ip===f.To||f.Direction==='download'&&ip===f.From;
        return (ip===f.From?f.FromName:f.ToName)||local?.Alias||local?.Name||(remote?remoteLabel(f,ip,historical):ip);
      };
      b.title=f.From+' → '+f.To;
      b.append(el('time',window.whTime.wall(f.End).slice(windowMinutes>=360&&windowEnd?5:11).replace('T',' ')),el('strong',endpoint(f.From)+' → '+endpoint(f.To)),
        el('span',f.ApplicationProtocol===f.Protocol?f.Protocol+port:f.ApplicationProtocol+' · '+f.Protocol+port),el('span',[known(f.Domain)||(pairName(f)?'Possible · '+pairName(f):''),known(f.Service),f.Activity?.startsWith('Learn estimate · ')?'≈ '+f.Activity.split(' · ')[1]+' (estimate)':''].filter(Boolean).join(' · ')||(f.Summary?'Summary':'—')),el('b',f.Packets+' · '+volume(f.Bytes)));
      if(['CN','HK'].includes(f.Country)&&f.Direction!=='internal'){b.classList.add('cn-flag');b.querySelector('strong').prepend('⚑ '+f.Country+' · ');}
      if(f.Method && f.Method!=='Unknown')b.children[3].append(el('small',f.Confidence+' · '+f.Method,'app-confidence'));
      if(f.Country==='Unlocated'&&f.Provider)b.children[3].append(el('small',f.Provider));
      b.onclick=()=>{
        detail=f;inspect();
        const panel=field('detail');
        panel.tabIndex=-1;
        panel.focus({preventScroll:true});
        panel.scrollIntoView({block:'nearest'});
      };
      return b;
    });
    list.replaceChildren(...(items.length?items:[el('p','No matching observations. Try a wider time range or clear the selection.')]));
    list.scrollTop=top;
    $('prev').disabled=!flows;
    $('next').disabled=!data.MoreFlows || flows>=100000;
  }
  function decorateRankings(){
    if(!data)return;
    for(const label of document.querySelectorAll('#signatures .alert-device')){
      const matches=data.Hosts.filter(h=>h.Scope===label.dataset.clientScope&&h.Address===label.dataset.clientIp);
      const name=matches.length===1&&matches[0].Name;
      label.textContent=name&&name!==label.dataset.clientIp?'Current label · '+name:'';
    }
    for(const label of document.querySelectorAll('#Devices .rank > :first-child')){
      if(!label.dataset.raw)label.dataset.raw=label.textContent;
      const h=data.Hosts.find(h=>h.Scope+' · '+h.Address===label.dataset.raw);
      label.textContent=h?.Name?h.Name+' · '+h.Address:label.dataset.raw;
    }
  }
  function state() {
    board.classList.toggle('still',paused || !motion || stale || document.hidden);
    if (!data || stale) return;
    $('state').textContent=(paused?'Paused':data.Live?'Live observations':'History')+' · '+stamp(data.AsOf).slice(11)+
      (data.InternetSummary?' · Internet summaries · LAN-only links may be missing':'')+
      (data.MoreHosts || data.MorePeers?' · scroll for more':'');
  }
  async function refresh(force=false) {
    if (!visible() || !force && (paused||running||document.hidden)) return;
    if(!force&&flowPage()&&(windowEnd||drill))return;
    const generation=++revision;
    running?.abort();
    running=new AbortController();
    const query=new URLSearchParams();
    for (const [name,value] of new URLSearchParams(location.search)) {
      if (value && ['scope','client','country','domain','service','protocol','direction','q','category','from','to'].includes(name))
        query.set(name,value);
    }
    query.set('dataset',board.dataset.dataset);
    query.set('layout',layout);
    if(!flowPage()&&windowEnd&&board.dataset.shared){
      query.delete('from');query.delete('to');
    }
    if(flowPage() ? !windowEnd : layout==='services')query.set('profile','1');
    if(flowPage()&&!windowEnd)query.set('layout','wires');
    if(site){if(site.Domain)query.set('domain',site.Domain);if(site.Service)query.set('service',site.Service);}
    if(flowPage()&&flowCountry)query.set('country',flowCountry);
    if(flowPage()&&!site){query.delete('domain');if(dns.value.trim())query.set('domain',dns.value.trim().toLowerCase());}
    if (focus) {query.set('focus',focus.Address);query.set('zone',focus.Scope);}
    if (peer) query.set('peer',peer.Address);

    if (hosts) query.set('hosts',hosts);
    if (peers) query.set('peers',peers);
    if (flows) query.set('flows',flows);
    if (paused && fixedTime) {
      query.set('to',fixedTime);
      if (!query.has('from')) query.set('from',new Date(Date.parse(fixedTime)-60000).toISOString());
    }
    try {
      flowWindow(query);
      if(flowPage()){
        if(drill){
          query.set('from',new Date(drill.from).toISOString());
          query.set('to',new Date(drill.to).toISOString());
          query.set('layout','flows');query.delete('profile');
        }else loadInterval(query);
      }
      const response=await fetch('/api/v1/local?'+query,{signal:running.signal,cache:'no-store'});
      const result=await response.json();
      if(response.ok&&query.get('layout')!=='flows')await syncGroups();
      if (generation!==revision || !visible()) return;
      if (!response.ok) throw new Error(result.message||'Unable to refresh local observations.');

      if(query.get('layout')==='flows')result.Hosts=data?.Hosts||[];
      result.Hosts.sort((a,b)=>a.Address.localeCompare(b.Address,'en',{numeric:true}));
      result.Hosts.forEach(labelHost);
      data=result;received=performance.now();stale=false;
      if (focus) focus=data.Hosts.find(selected)||focus;
      if(peer){
      const match=data.Peers.find(p=>pairKey(p)===pairKey(peer));
      peer=match?{...match,tunnelID:peer.tunnelID}:{...peer,In:null,Out:null,missing:true};
    }
      state();
      if(awaitingFlows&&flowPage()){awaitingFlows=false;renderFlows();}
      else if(force||!scrolling())render();
    } catch (error) {
      if (generation!==revision || error.name==='AbortError') return;
      if(awaitingFlows)intervalJob?.abort();
      if(flowPage()&&periodsBar){
        field('time').textContent='Unable to load · Try a shorter interval';
        $('flows').replaceChildren();field('profile').replaceChildren();
        board.querySelector('.routes').replaceChildren();field('count').textContent='';
      }
      stale=true;
      $('state').textContent='Update failed · '+error.message;
      state();
      if (data&&!flowPage()) render();
    } finally { if (generation===revision) running=null; }
  }
  function pause(value) {
    paused=value;
    fixedTime=value && data?.Live?data.AsOf:null;
    if (value&&!awaitingFlows){revision++;running?.abort();running=null;}
    state();
    if(data && visible()) render();
  }
  const trend=document.querySelector('#history-card')||document.querySelector('#live-overview');
  if(trend)trend.before(board);
  let hourSelection=false,flowCountry='';
  function route() {
    clearTimeout(dnsTimer);
    cancelHistory();
    const target=document.getElementById(location.hash.slice(1).split('?')[0]);
    const section=target?.closest('main > .evidence')?.id;
    const group={recordings:'investigate',evidence:'investigate',usage:'analytics'};
    const page=(section==='usage'||location.hash==='#analytics')?'analytics':flowPage()?'flows':visible()?'overview':(group[section]||section||'analytics');
    document.getElementById('flows').hidden=!flowPage();
    detail=null;
    field('detail').replaceChildren();
    const sections={flows:['local'],overview:['local','live-overview','', 'history-card'],analytics:['usage'],alerts:['alerts'],investigate:['investigate','evidence','recordings']};
    for(const panel of document.querySelectorAll('main > .evidence, #live-overview, #local, main > footer, #history-card')){
      panel.hidden=!(sections[page]||sections.analytics).includes(panel.id);
    }
    document.body.dataset.page=page;
    if(!flowPage()){drill=null;intervalJob?.abort();intervalKey='';intervalData=null;}
    for(const link of document.querySelectorAll('.main-nav a')){
      if(link.hash==='#'+(page==='overview'&&location.hash==='#analytics'?'analytics':page)) link.setAttribute('aria-current','page');
      else link.removeAttribute('aria-current');
    }
    const priorCountry=flowCountry;
    if(hourSelection){flowCountry='';site=null;dns.value='';windowEnd=null;windowMinutes=1;overrideTime=false;hourSelection=false;}
    if(flowPage()&&board.dataset.shared&&!overrideTime&&!initial.has('from')&&!initial.has('to')){
      windowMinutes=60;windowEnd=Date.now();overrideTime=true;
    }
    if(location.hash.startsWith('#flows?')){
      const params=new URLSearchParams(location.hash.slice(7));
      const start=Date.parse(params.get('from')),end=Date.parse(params.get('to'));
      const liveCountry=params.get('live')==='1'&&params.has('country');
      if(liveCountry||end>start&&end-start<=2592000000){
        selectNetwork(params.get('network')||'');hourSelection=true;flowCountry=params.get('country')||'';
        windowMinutes=liveCountry?1:Math.ceil((end-start)/60000);windowEnd=liveCountry?null:end;overrideTime=true;
        focus=peer=drill=null;
        if(params.get('client')&&params.get('scope')){
          focus={Scope:params.get('scope'),Address:params.get('client')};
          awaitingFlows=true;
        }
        site=params.has('domain')||params.has('service')?{Domain:params.get('domain')||'',Service:params.get('service')||''}:null;
        hosts=flows=peers=0;dns.value=site?.Domain||'';
        for(const id of controls)field(id).value=id==='order'?'End':'';
      }
    }
    if(flowPage())showCountry();
    if(flowPage()&&(flowCountry||priorCountry||awaitingFlows))clearForCountry();
    else awaitingFlows=false;
    if(visible()) refresh(true);
    else {revision++;running?.abort();running=null;}
    if(flowPage()||location.hash==='#analytics')window.scrollTo(0,0);
    else if(['#flows','#overview','#local','#settings','#alerts','#investigate','#analytics',''].includes(location.hash)) window.scrollTo(0,0);
    else if(target) target.scrollIntoView({block:'start'});
  }
  $('clear').onclick=()=>change(()=>{focus=peer=site=null;exploreTerm=expanded='';explorePage=linkPage=0;hosts=peers=flows=0; $('grid').scrollTop=$('flows').scrollTop=0;});
  $('motion').onclick=()=>{
    motion=!motion;
    try{localStorage.setItem('lan-motion',motion?'on':'off');}catch{}
    syncMotion();
    state();
  };
  function syncMotion(){
    $('motion').title=motion?'Turn motion off':'Turn motion on';
    $('motion').setAttribute('aria-pressed',String(motion));
  }
  syncMotion();
  $('next').onclick=()=>change(()=>{flows+=50;$('flows').scrollTop=0;});
  $('prev').onclick=()=>change(()=>{flows=Math.max(0,flows-50);$('flows').scrollTop=0;});
  function scheduleDraw(){cancelAnimationFrame(frame);frame=requestAnimationFrame(draw);}

  new ResizeObserver(scheduleDraw).observe($('wires'));
  document.addEventListener('visibilitychange',state);
  window.addEventListener('hashchange',route);
  window.addEventListener('wh-settings',e=>{if(e.detail==='monitoring')syncGroups();});

  window.localBoard={fixed:()=>flowPage()&&!!windowEnd,scrolling,decorateRankings,visible,refresh:async manual=>{if(manual){lastSync=0;fixedTime=null;}await refresh(manual);if(manual&&paused)fixedTime=data?.AsOf;},pause};
  route();
})();
