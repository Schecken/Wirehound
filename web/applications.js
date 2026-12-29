// All consent stays inside the dashboard. Escape, backdrop and navigation cancel.
function whConfirm(message){
  return new Promise(resolve=>{
    const prompt=document.createElement('dialog'),title=document.createElement('h2');
    const outside=/internet|HTTPS requests|codeload\.github/i.test(message);
    const lookup=message.startsWith('Look up ');
    prompt.className='wh-confirm'+(outside?' exposure':'');
    title.textContent=outside?'⚠ Internet access':/Remove|Clear/.test(message)?'Confirm removal':'Confirm change';
    prompt.setAttribute('aria-label',title.textContent);
    const body=document.createElement('p');body.textContent=message;
    const actions=document.createElement('div'),cancel=document.createElement('button'),ok=document.createElement('button');
    cancel.textContent='Cancel';ok.textContent=lookup?'Look up once':outside?'Allow':'Continue';
    const dismiss=()=>prompt.close();
    cancel.onclick=dismiss;ok.onclick=()=>prompt.close('ok');
    prompt.onclick=e=>{if(e.target===prompt){
      const b=prompt.getBoundingClientRect();
      if(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom)dismiss();
    }};
    window.addEventListener('hashchange',dismiss);
    prompt.onclose=()=>{window.removeEventListener('hashchange',dismiss);prompt.remove();resolve(prompt.returnValue==='ok');};
    actions.append(cancel,ok);prompt.append(title,body,actions);
    document.body.append(prompt);prompt.showModal();cancel.focus();
  });
}
(() => {
  const node=(tag,text,cls)=>{
    const n=document.createElement(tag);
    if(text!==undefined)n.textContent=text;
    if(cls)n.className=cls;
    return n;
  };
  const normal=s=>s.toLowerCase().replace(/[^a-z0-9]/g,'');
  const marks=window.applicationMarks||{};
  const paths={
    streaming:'M3 4h10v8H3zM6 5v6l5-3z', music:'M6 3h7v8h-2V6H8v6H6V3M3 10h4v3H3zM9 9h4v3H9z',
    gaming:'M3 5h10v2h1v6h-3v-2H5v2H2V7h1zM4 7v2h3V7zM9 7v2h3V7z',
    home:'M2 8l6-6 6 6h-2v5H9V9H7v4H4V8z',
    chat:'M2 3h12v8H9l-4 3v-3H2zM4 6v2h8V6z',
    cloud:'M2 8h2V6h2V4h5v2h2v2h1v4H2z',
    security:'M3 3h10v7h-2v2H9v2H7v-2H5v-2H3zM7 5v5h2V5z',
    globe:'M6 2h4v2h3v2h1v4h-1v2h-3v2H6v-2H3v-2H2V6h1V4h3zM5 5v2h6V5zM5 9v2h6V9z',
    network:'M6 2h4v4H6zM7 6h2v2h5v3h-2V9H4v2H2V8h5zM1 11h4v3H1zM11 11h4v3h-4z',
    download:'M7 2h2v5h3l-4 5-4-5h3zM3 12h10v2H3z',
    video:'M2 4h8v8H2zM10 7l4-3v8l-4-3z',
    mail:'M2 4h12v8H2zM3 5l5 4 5-4v2l-5 4-5-4z'
  };
  const generic={...window.applicationCategories,dns:'network',quic:'network',http:'globe',https:'security',tls:'security',wireguard:'security',openvpn:'security',imap:'mail',mail:'mail',ssh:'security',ntp:'network',udp:'network',tcp:'network'};
  const maskCache=new Map();
  function art(key){
    if(maskCache.has(key))return maskCache.get(key);
    const [hex,encoded]=marks[key];
    const raw=atob(encoded);let path='';
    for(let i=0;i<256;i++){
      if(raw.charCodeAt(i>>3)&(1<<(i%8)))path+='M'+(i%16)+' '+Math.floor(i/16)+'h1v1h-1z';
    }
    const color='#'+hex.match(/../g).map(v=>Math.round(parseInt(v,16)*.61).toString(16).padStart(2,'0')).join('');
    const value=[color,path];maskCache.set(key,value);return value;
  }
  // Pixel monograms are deliberately distinct from verified brand marks.
  const font='2bef 6bae 3923 6b6e 79a7 79a4 396b 5bed 7497 126a 5bad 4927 5fed 5f6d 2b6a 6ba4 2b7b 6bad 388e 7492 5b6f 5b6a 5bfd 5aad 5a92 72a7'.split(' ');
  function monogram(s){
    const chars=normal(s).replace(/[^a-z]/g,'').slice(0,2);let d='';
    for(const [j,ch] of [...chars].entries()){
      const bits=parseInt(font[ch.charCodeAt(0)-97],16);
      for(let i=0;i<15;i++)if(bits&(1<<(14-i)))d+='M'+((chars.length===1?5:1)+8*j+2*(i%3))+' '+(3+2*Math.floor(i/3))+'h2v2h-2z';
    }
    return d||paths.network;
  }
  window.applicationArt=(service,override)=>{
    const key=normal(override||service);
    if(Object.hasOwn(marks,key))return art(key);
    const glyph=override?key:generic[normal(service.split(' · ')[0])];
    if(glyph&&Object.hasOwn(paths,glyph))return ['#30546c',paths[glyph]];
    if(!service)return null;
    return ['#354966',monogram(service)];
  };
  const pane=document.getElementById('application-intelligence');
  const learnPane=document.getElementById('activity-learning');
  if(!learnPane)return;
  const $=id=>document.getElementById('ai-'+id);
  const csrf=document.getElementById('updates').dataset.csrf;
  {
    let busy=false,auto=false;
    const report=text=>$('result').textContent=text;
    const request=async(action='',body)=>{
      if(busy)return;
      busy=true;
      try{
        const headers={'X-Wirehound-CSRF':csrf,'X-Wirehound-Source':action};
        const res=await fetch('/api/v1/learn',{method:action?'POST':'GET',headers,body});
        if(!res.ok){report((await res.json()).message);return;}
        if(action==='learn-export'){
          const link=node('a');link.href=URL.createObjectURL(await res.blob());link.download='wirehound-activity.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);return;
        }
        const data=await res.json();
        auto=data.Automatic;
        if($('auto')){
          $('auto').disabled=false;
          $('auto').textContent=auto?'Pause learning':'Learn every 30 min';
          $('auto').setAttribute('aria-pressed',String(auto));
        }
        report([auto?'Automatic · Every 30 minutes':'Automatic learning off',data.Status].filter(Boolean).join(' · '));
      const model=data.Learn;
      $('state').textContent=auto?'Active · every 30 min':model?'Active · training paused':data.Retained?'Paused':'Off';
      const leaves=model?.Leaves||[];
      const hits=leaves.reduce((n,l)=>n+l.Correct,0),checks=leaves.reduce((n,l)=>n+l.Checked,0);
      $('download').disabled=!model;
      $('forget').disabled=!model&&!data.Retained&&!auto;
      const types=[...new Set(leaves.map(l=>l.Category))];
      $('model').textContent=model?'Can suggest '+types.join(', ')+'.':data.Retained?'Waiting for a consistent pattern.':'Off · Train here or import a trusted model.';
      const metrics=[['Examples saved · '+data.RetentionDays+' days',data.Retained.toLocaleString()],['Patterns in use',String(leaves.length)],['Suggestions checked later',checks?hits+'/'+checks+' checks matched':'Waiting for checks']];
      $('progress').replaceChildren(...metrics.map(([label,value])=>{
        const card=node('article');card.append(node('small',label),node('strong',value));return card;
      }));
      }catch{report('Could not read learning settings. Reopen to retry.');}
      finally{busy=false;}
    };
    request();
    if($('auto'))$('auto').onclick=()=>request(auto?'learn-off':'learn-on');
  if($('train'))$('train').onclick=async()=>{
    if(await whConfirm('Train on recent local interface traffic and enable the model if it passes checks? This builds on saved evidence.')){
      report('Checking patterns against later observations…');request('learn-train');
    }
  };
  $('download').onclick=()=>request('learn-export');
  $('forget').onclick=async()=>{if(await whConfirm('Clear all training history, remove the model, and stop automatic learning?'))request('learn-remove');};
  $('choose-upload').onclick=()=>$('upload').click();
  $('upload').onchange=async e=>{
    const f=e.target.files[0];e.target.value='';if(!f)return;
    if(f.size>32768){report('Choose an activity model up to 32 KiB.');return;}
    if(await whConfirm('Import this model and clear local training history? Only import models you trust.'))request('learn-import',f);
  };

  }
  if(!pane)return;
  const report=text=>$('feedback').textContent=text;
  let busy=false;
  const request=async(action,body)=>{
    if(busy)return;
    busy=true;
    try{
      const headers={'X-Wirehound-CSRF':csrf,'X-Wirehound-Source':action};
      if(action==='internet-once')headers['X-Wirehound-Confirm']='github-once';
      const res=await fetch('/api/v1/applications',{method:action?'POST':'GET',headers,body});
      if(!res.ok){report((await res.json()).message);return;}
      if(action==='export'){
        const link=node('a');link.href=URL.createObjectURL(await res.blob());link.download='wirehound-applications.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);return;
      }
      const data=await res.json();
      if(action==='test'){report([data.Source,data.Rule.Domain,data.Rule.Service,data.Rule.Category].filter(Boolean).join(' · '));return;}
      $('summary').textContent=data.Services.toLocaleString()+' services · '+data.Domains.toLocaleString()+' domain rules · '+data.Providers+' providers · '+(data.Bytes/1048576).toFixed(2)+' MiB · '+data.Version+' · '+data.Feed+(data.LastAnswer?' · Last DNS answer '+new Date(data.LastAnswer*1000).toLocaleString():data.Feed==='DNS companion'?' · Waiting for answers':'');
      $('rollback').disabled=!data.CanRollback;
      $('rules').replaceChildren();
      for(const r of data.Custom){
        const row=node('div',undefined,'ai-row'),edit=node('button',r.Domain+' → '+r.Service),del=node('button','Remove');
        edit.onclick=()=>{for(const k of ['Domain','Service','Category','Icon'])$(k).value=r[k];};
        del.onclick=async()=>{if(await whConfirm('Remove the local rule for '+r.Domain+'?'))request('delete',JSON.stringify(r));};
        row.append(edit,del);$('rules').append(row);
      }
      $('history').textContent=(data.History||[]).join('  /  ');
      if(action)report('Current database verified. Labels apply to new observations.');
    }catch{report('Request failed. Refresh Settings to check the current version.');}
    finally{busy=false;}
  };
  request('');
  $('editor').onsubmit=e=>{
    e.preventDefault();const rule=Object.fromEntries(new FormData(e.target));
    request('save',JSON.stringify(rule));
  };
  $('test').onclick=()=>request('test',JSON.stringify($('Domain').value));
  $('export').onclick=()=>request('export');
  $('choose-import').onclick=()=>$('import').click();
  $('import').onchange=async e=>{
    const f=e.target.files[0];e.target.value='';if(!f)return;
    if(f.size>6291456){report('Choose a file up to 6 MiB.');return;}
    if(await whConfirm('Replace the application catalog and local rules with '+f.name+'? The previous version will be available for rollback.'))request('import',f);
  };
  $('rollback').onclick=async()=>{if(await whConfirm('Restore the previous catalog and local rules?'))request('rollback');};
  $('online').onclick=async()=>{if(await whConfirm('This contacts codeload.github.com over the internet once to download the V2Fly community list. GitHub will see your public IP. No observed destinations are sent. Replace the catalog and keep your local rules?'))request('internet-once');};
  const opts=$('Icon');
  for(const name of [...Object.keys(paths),...Object.keys(marks).sort()]){
    const opt=node('option',name);opt.value=name;opts.append(opt);
  }
  window.assignApplication=domain=>{
    $('Domain').value=domain;
    $('Service').value='';$('Category').value='';$('Icon').value='';
    if(!window.whSettings?.go('ai-editor'))location.hash='ai-editor';
    requestAnimationFrame(()=>{$('Service').focus({preventScroll:true});$('editor').scrollIntoView({block:'center'});});
  };
})();
