// On-demand privacy views. Estimates stay separate from named contacts.
// All reference material is embedded. Policy addresses are text, never fetched.
(()=>{
'use strict';
const catalogue=new Map([
  ['AdColony',['AdColony','Mobile advertising','www.digitalturbine.com/legal']],
  ['Adjust',['Adjust GmbH','Campaign and install attribution','www.adjust.com/terms/privacy-policy/']],
  ['Adobe',['Adobe Experience Cloud','Audience and ad measurement','www.adobe.com/privacy/experience-cloud.html']],
  ['Alibaba',['Alibaba Group · Taobao','Analytics','privacy.alibabagroup.com/']],
  ['Amazon',['Amazon Ads','Advertising and measurement','advertising.amazon.com/legal/privacy-notice']],
  ['Amplitude',['Amplitude, Inc.','Product analytics','amplitude.com/privacy']],
  ['Apple',['Apple Advertising','Advertising on Apple services','www.apple.com/legal/privacy/data/en/apple-advertising/']],
  ['AppLovin',['AppLovin Corporation','Mobile advertising and monetisation','legal.applovin.com/privacy/']],
  ['AppsFlyer',['AppsFlyer Ltd.','Campaign and install attribution','www.appsflyer.com/legal/services-privacy-policy/']],
  ['Baidu',['Baidu','Advertising and audience analytics','privacy.baidu.com/']],
  ['CCTV',['CCTV.com','Advertising','www.cctv.com/special/guanyunew/PAGE1381887126760260/index.shtml']],
  ['Chartboost',['Chartboost','Mobile advertising and ad measurement','docs.chartboost.com/en/legal/privacy-policy/']],
  ['Criteo',['Criteo','Advertising','www.criteo.com/privacy/']],
  ['Google',['Google','Ads, publisher services, and analytics','policies.google.com/technologies/partner-sites']],
  ['Index Exchange',['Index Exchange','Advertising marketplace','www.indexexchange.com/privacy/']],
  ['InMobi',['InMobi Advertising','Mobile advertising','advertising.inmobi.com/privacy-policy']],
  ['Liftoff',['Liftoff','Mobile advertising','liftoff.ai/privacy-policy/']],
  ['Mail.ru',['Mail.ru','Advertising and analytics','help.mail.ru/legal/terms/common/privacy/']],
  ['Media.net',['Media.net','Advertising','www.media.net/privacy-policy/']],
  ['Meta',['Meta','Advertising and measurement','privacycenter.instagram.com/policy/']],
  ['Microsoft',['Microsoft Advertising','Advertising marketplace','www.microsoft.com/en-us/privacy/privacystatement']],
  ['Moloco',['Moloco, Inc.','Advertising','www.moloco.com/terms-and-policies/advertising-privacy-notice']],
  ['Mozilla',['Mozilla','Sponsored placements','www.mozilla.org/en-US/privacy/firefox/']],
  ['NetEase',['NetEase, Inc.','Analytics · Company profile only','ir.netease.com/node/5811']],
  ['Ogury',['Ogury','Mobile advertising','privacy.ogury.com/']],
  ['OpenX',['OpenX','Advertising marketplace','www.openx.com/privacy-center/openx-ad-exchange-privacy-policy/']],
  ['Outbrain',['Teads · Outbrain','Advertising','www.outbrain.com/privacy/privacy-center/']],
  ['PubMatic',['PubMatic','Advertising marketplace','pubmatic.com/legal/privacy-policy/']],
  ['Samsung',['Samsung Ads','Advertising across devices','www.samsung.com/us/account/privacy-policy/']],
  ['Sina',['Sina','Advertising and analytics','corp.sina.com.cn/eng/sina_priv_eng.htm']],
  ['Snap',['Snap','Advertising','values.snap.com/privacy/ads-privacy']],
  ['Spotify',['Spotify','Ad measurement','www.spotify.com/legal/privacy-policy/']],
  ['Taboola',['Taboola','Advertising','policies.taboola.com/privacy-policy/']],
  ['Tencent',['Tencent','Advertising and analytics','privacy.tencent.com/advertisement-en.htm']],
  ['The Trade Desk',['The Trade Desk','Advertising platform','www.thetradedesk.com/legal/privacy']],
  ['TikTok',['TikTok','Site and campaign measurement','www.tiktok.com/legal/page/row/privacy-policy/en']],
  ['Umeng',['Umeng+','Product analytics','www.umeng.com/page/policy']],
  ['Unity',['Unity Technologies','In-app advertising and game analytics','unity.com/legal/game-player-and-app-user-privacy-policy']],
  ['Vungle',['Liftoff · Vungle Exchange','Mobile advertising','liftoff.ai/privacy-policy/']],
  ['X',['X','Advertising','x.com/en/privacy']],
  ['Xiaomi',['Xiaomi','Mobile advertising and analytics','trust.mi.com/docs/miui-privacy-white-paper-global/4/13/']],
  ['Yahoo',['Yahoo','Advertising','legal.yahoo.com/us/en/yahoo/privacy/advertising/']],
  ['Yandex',['Yandex','Advertising and analytics','yandex.com/legal/confidential/en/']],
  ['Zhihu',['Zhihu','Analytics','www.zhihu.com/term/privacy']],
]);
const utc=n=>new Date(n*1000).toISOString().slice(0,10);
const clock=n=>new Date(n*1000).toISOString().slice(11,19);
const types=fields=>fields.map(f=>f==='Coordinates'?'Coordinate pair':f).join(' · ');
const timeRange=(a,b)=>clock(a)+(a===b?'':' – '+clock(b))+' UTC';
const evidence=p=>p.destinations.filter(({v})=>v.Up>0);
const names=items=>[...new Set(items)];
const recipients=day=>day?.Providers||[];

// Combine like estimates only. Several low-confidence observations do not
// make a moderate one. Validate each sample before adding any of its rows.
function estimateRows({sample,missing,named,up,down}){
  const count=n=>Number.isSafeInteger(n)&&n>=0;
  if(!sample||typeof sample.Limited!=='boolean'||!count(sample.Unnamed)||!sample.Unnamed||
     !count(missing)||sample.Unnamed>missing||!count(named)||!count(up)||!count(down))return;
  const rows=sample.Rows,seen=new Set();
  if(!Array.isArray(rows)||rows.length>16||rows.length&&!named)return;
  let remaining=sample.Unnamed;
  for(const r of rows){
    if(!r||typeof r.Provider!=='string'||!r.Provider.trim()||r.Provider.length>64||
       !['low','moderate'].includes(r.Confidence)||
       !count(r.Upload)||!count(r.Download)||!(r.Upload+r.Download))return;
    const key=r.Confidence+':'+r.Provider;
    remaining-=r.Upload+r.Download;
    up-=r.Upload;
    down-=r.Download;
    if(seen.has(key)||remaining<0||up<0||down<0)return;
    seen.add(key);
  }
  return rows;
}
window.whProbableProviders=({parent,el,records,partial,format=bytes,deviceButton})=>{
  let unnamed=0,estimated=0;
  const entries=new Map();
  for(const record of records){
    const {sample,missing,device}=record;
    const rows=estimateRows(record);
    if(!rows){if(missing||sample)partial=true;continue;}
    if(sample.Limited)partial=true;
    unnamed+=sample.Unnamed;
    if(!Number.isSafeInteger(unnamed))return;
    for(const r of rows){
      const key=r.Confidence+':'+r.Provider;
      const e=entries.get(key)||{name:r.Provider,level:r.Confidence,sent:0,received:0,devices:[]};
      e.sent+=r.Upload;e.received+=r.Download;
      estimated+=r.Upload+r.Download;
      if(deviceButton)e.devices.push({device,sent:r.Upload,received:r.Download});
      entries.set(key,e);
    }
  }
  if(!unnamed)return;
  const card=el('div',null,'probable-providers'),head=el('div',null,'probable-title');
  head.append(el('h3','Probable providers'));
  if(estimated)head.append(el('strong',format(estimated)+' estimated'));
  const scope=(partial?'Partial sample · ':'')+format(unnamed)+' of unnamed traffic on web ports'+
    (estimated&&estimated<unnamed?' · '+format(unnamed-estimated)+' without an estimate':'');
  card.append(head,el('small',scope));
  card.append(el('small',estimated?'These bytes stay unnamed and are excluded from ad matches.':'No provider estimate available for this sample.'));
  const total=e=>e.sent+e.received;
  const ranked=[...entries.values()].sort((a,b)=>total(b)-total(a)||a.name.localeCompare(b.name)||b.level.localeCompare(a.level));
  const extra=el('details');
  if(ranked.length>3)extra.append(el('summary',(ranked.length-3)+' more estimate'+(ranked.length===4?'':'s')));
  for(const [i,e] of ranked.entries()){
    const item=el(deviceButton?'details':'div',null,'probable-row');
    const line=el(deviceButton?'summary':'div'),key=el('span',null,'probable-key');
    const confidence=e.level==='low'?'Low confidence':'Moderate confidence';
    key.append(el('b',e.name),el('span',confidence,'probable-level '+e.level));
    const amounts=el('small',null,'probable-amounts');
    amounts.append(el('span','↑ '+format(e.sent)+' sent'),el('span','↓ '+format(e.received)+' received'));
    line.append(key,el('strong',format(total(e))),amounts);
    item.append(line);
    if(deviceButton){
      amounts.append(el('span',e.devices.length+(e.devices.length===1?' device':' devices')));
      for(const d of e.devices.sort((a,b)=>total(b)-total(a)))item.append(deviceButton(d));
    }
    (i<3?card:extra).append(item);
  }
  if(ranked.length>3)card.append(extra);
  const why=el('details',null,'probable-help');
  why.append(el('summary','How confidence works'),
    el('small','Same device, same server IP, port, and protocol in one five-minute window. Conflicting providers rule out that address.'),
    el('small','Low · Directly named traffic in one minute.'),
    el('small','Moderate · Same provider in two or more separate minutes.'),
    el('small','Sites can share a server. Estimates can’t confirm a hostname or tell you what was sent.'));
  card.append(why);
  parent.append(card);
};

// A provider's five-minute periods include all its named traffic. Require
// direct evidence too, but never assign all those periods to a sample host.
window.whPrivacyAlerts=(providers,day,prior=[])=>{
  const sensitive=[],quiet=[],shared=[],spikes=[];
  for(const p of providers){
    const direct=new Set(),identities=new Set(),seen=new Map();
    for(const {d,v} of p.destinations){
      if(v.Custom||!v.Domain||!(v.Up>0)||!['HTTP Host','TLS SNI','QUIC SNI'].includes(v.Method))continue;
      direct.add(d);
      if(v.Method!=='HTTP Host'||!v.Fields?.length)continue;
      const fields=v.Fields.filter(f=>['Coordinates','Advertising ID','Vendor ID','Analytics client ID'].includes(f));
      if(!fields.length)continue;
      if(!seen.has(d))seen.set(d,new Map());
      const domains=seen.get(d);
      domains.set(v.Domain,names([...(domains.get(v.Domain)||[]),...fields]));
    }
    for(const [d,domains] of seen)for(const [host,fields] of domains){
      const location=fields.includes('Coordinates');
      sensitive.push({kind:'fields',p,d,title:'Sensitive fields may be present',
        detail:types(fields)+' · '+host+' · HTTP field patterns only',
        action:location?'Check location access for apps used that day.':'Review ad personalisation and app tracking permissions.'});
    }
    for(const {d,periods} of p.devices){
      if(!direct.has(d)||d.Limited||day.Partial)continue;
      if(Number.isInteger(periods)&&periods>=6&&periods<=288){
        if(d.Identity)identities.add(d.Identity);
        const total=d.Up+d.Down;
        if(d.Last-d.First>=3600&&Number.isSafeInteger(total)&&total>0&&total<=1000000){
          quiet.push({kind:'quiet',p,d,title:'Recurring on a low-traffic device',
            detail:periods+' five-minute windows · '+bytes(total)+' total device traffic',
            action:'Check background refresh. Low traffic doesn’t prove inactivity.'});
        }
      }
      // Only the single-device history view supplies prior reports. A missing
      // provider or split contributes no baseline. Ignore incomplete days.
      if(!prior.length||p.devices.length!==1||!d.Identity||!Number.isSafeInteger(p.sent))continue;
      const uploads=new Map();
      for(const past of prior){
        const gap=(day.Day-past.Day)/86400;
        if(!Number.isInteger(gap)||gap<1||gap>30||!past.Comparable||past.Limited)continue;
        const v=recipients(past).find(r=>r.Name===p.name);
        if(Number.isSafeInteger(v?.Sent)&&v.Sent>0&&v.Sent<=v.Total)uploads.set(past.Day,v.Sent);
      }
      const values=[...uploads.values()].sort((a,b)=>a-b);
      if(values.length<3)continue;
      const mid=Math.floor(values.length/2);
      const median=Math.ceil((values[mid]+values[Math.floor((values.length-1)/2)])/2);
      if(p.sent>=3*median&&p.sent-median>=100000){
        spikes.push({kind:'upload',p,d,title:'Unusual upload volume',
          detail:bytes(p.sent)+' sent · median '+bytes(median)+' on '+values.length+' earlier days with uploads',
          action:'Check app use and analytics settings. Counts include overhead.'});
      }
    }
    if(identities.size>=2)shared.push({kind:'shared',p,title:'Recurring across devices',
      detail:identities.size+' device identities · 6+ five-minute windows each',
      action:'Check for common apps or sites. Cross-device tracking is unconfirmed.'});
  }
  return [...sensitive,...spikes,...quiet,...shared];
};

window.whPrivacyViews=({el,box,button,note,label,adDirection})=>{
  let active;
  function stop(){active?.abort();active=null;}
  function alerts(parent,providers,day,openProvider,prior){
    const items=window.whPrivacyAlerts(providers,day,prior).filter(a=>prior?a.kind==='upload':a.kind!=='upload');
    if(!items.length)return;
    const wrap=box('privacy-alerts');
    wrap.append(el('h3',prior?'Upload alerts':'Privacy alerts'));
    let offset=0;
    function more(){
      for(const {p,d,title,detail,action} of items.slice(offset,offset+3)){
        const item=button('',()=>openProvider(p));
        item.className='privacy-alert';
        item.append(el('b',title),el('strong',p.name+(d?' · '+label(d):'')+' ›'),el('small',detail),el('span',action,'action-callout'));
        wrap.append(item);
      }
      offset+=3;
      if(offset<items.length){
        const next=button('More alerts · '+(items.length-offset),()=>{next.remove();more();});
        wrap.append(next);
      }
    }
    more();
    parent.append(wrap);
  }
  function reference(parent,p){
    const builtins=p.destinations.filter(({v})=>!v.Custom);
    const info=builtins.length?catalogue.get(p.name):null;
    const context=box('recipient-info');
    if(info){
      const [company,purpose,policy]=info;
      const disclosure=el('details');
      disclosure.append(el('summary',company+' · Provider information'));
      disclosure.append(el('p',purpose+'. This describes the service. It cannot tell you what this request contained.'));
      if(builtins.length!==p.destinations.length)disclosure.append(note('This reference covers built-in matches only.'));
      disclosure.append(el('small','Provider reference · December 2026 · Copy to visit separately'),el('code','https://'+policy));
      context.append(disclosure);
    }else if(p.destinations.length){
      context.append(note(builtins.length?'No verified provider reference in the local catalogue.':'Custom match · Provider details come from your list.'));
    }
    const sent=evidence(p);
    if(p.fields.length){
      const advice=[];
      if(p.fields.includes('Coordinates'))advice.push('Check which apps had location access at the time.');
      if(p.fields.includes('Advertising ID')||p.fields.includes('Vendor ID')||p.fields.includes('Analytics client ID'))advice.push('Review ad tracking permissions on the device.');
      if(!advice.length)advice.push('Review analytics and personalisation choices in the apps you used.');
      context.append(el('p',advice.join(' ')+' Repeat the activity with one app open and compare the next report.','recipient-action action-callout'));
    }else if(sent.length&&sent.every(({v})=>['DNS','Pi-hole DNS'].includes(v.Method))){
      context.append(el('p','Only DNS links in the sampled destinations with uploads. Look for a directly observed hostname before attributing the request.','action-callout'));
    }
    if(context.childNodes.length)parent.append(context);
  }

  // Rank devices with visible evidence first. Never treat missing names as
  // a risk score, or label an upload as a request solely from its size.
  function overview(parent,list,providers,selectDevice){
    const records=[];
    for(const d of list){
      const seen=providers.filter(p=>p.devices.some(entry=>entry.d===d));
      if(!seen.length)continue;
      const fields=names((d.AdDestinations||[]).flatMap(v=>v.Fields||[]));
      const values=seen.map(p=>p.devices.find(entry=>entry.d===d));
      const sent=values.some(v=>v.sent==null)?null:values.reduce((n,v)=>n+v.sent,0);
      records.push({d,seen,fields,sent});
    }
    if(!records.length)return;
    records.sort((a,b)=>b.fields.length-a.fields.length||(b.sent??-1)-(a.sent??-1)||b.seen.length-a.seen.length);
    const wrap=box('privacy-insights');
    wrap.append(el('h3','Device activity'),note('Select a device to compare providers over time.'));
    for(const [i,{d,seen,fields,sent}] of records.entries()){
      const item=button('',()=>selectDevice(d));
      item.className='privacy-device';
      const left=box();
      const title=label(d),ip=title===d.IP?'':' · '+d.IP;
      left.append(el('b',title),el('small',d.Scope+ip+' · '+seen.length+(seen.length===1?' provider':' providers')));
      const detail=el('small',fields.length?types(fields.slice(0,3))+(fields.length>3?' +'+(fields.length-3):''):seen.slice(0,3).map(p=>p.name).join(' · ')+(seen.length>3?' +'+(seen.length-3):''));
      if(fields.length)detail.className='visible-type';
      left.append(detail);
      item.append(left,el('strong',sent==null?'Split unknown':bytes(sent)+' sent'),el('span','›'));
      item.hidden=i>=3;
      wrap.append(item);
    }
    if(records.length>3){
      const more=button('All '+records.length+' devices',()=>{
        for(const item of wrap.querySelectorAll('.privacy-device'))item.hidden=false;
        more.remove();
      });
      wrap.append(more);
    }
    parent.append(wrap);
  }

  function timeline(parent,key,d,day,providers,openProvider,view){
    const wrap=box('privacy-insights');
    const header=box('privacy-title'),ranges=box('switches'),content=box('privacy-history');
    header.append(el('h3','Provider history'),ranges);
    wrap.append(header,content);parent.append(wrap);
    if(!d.Identity || !/^[0-9a-f]{64}$/.test(key)){
      content.append(note('No reliable device match across days. An address alone can change hands.'));
      return;
    }
    // Compare a whole recorded day only with a matching denominator.
    const measured=view.outside&&!view.legacy;
    const current={Day:day.Day,Named:measured?view.named:d.Resolved,Total:measured?view.total:d.Up+d.Down,
      Limited:day.Partial||d.Limited||!!view.legacy,
      Providers:providers.map(p=>({Name:p.name,Total:p.total,Sent:p.sent,Fields:p.fields}))};
    const token=document.getElementById('daily-plan')?.dataset.token;
    const options=token?[7,30]:[7];
    for(const n of options)ranges.append(button(n+' days',()=>load(n),n===7));
    if(options.length===1)ranges.replaceChildren(el('small','7 days'));
    content.setAttribute('aria-live','polite');
    async function load(n){
      stop();
      const job=active=new AbortController();
      const headers={'X-Wirehound-Device':key,'X-Wirehound-Day':utc(day.Day)};
      if(n===30)headers['X-Wirehound-CSRF']=token;
      for(const [i,b] of [...ranges.querySelectorAll('button')].entries())b.setAttribute('aria-pressed',options[i]===n);
      content.replaceChildren(note('Comparing local reports…'));
      try{
        const r=await fetch('/api/v1/privacy-history?days='+n,{cache:'no-store',signal:job.signal,headers});
        if(!r.ok)throw Error();
        const prior=await r.json();
        if(job!==active||!wrap.isConnected)return;
        present(prior,n);
      }catch{
        if(job!==active||!wrap.isConnected)return;
        content.replaceChildren(note('History unavailable. The daily totals below are still usable.'),button('Retry comparison',()=>load(n)));
      }
    }
    function present(prior,n){
      content.replaceChildren();
      const comparable=prior.filter(v=>v.Comparable&&!v.Limited);
      const previous=new Map();
      for(const v of prior)for(const p of recipients(v)){
        if(!previous.has(p.Name))previous.set(p.Name,[]);
        previous.get(p.Name).push([v,p]);
      }
      const qualified=comparable.length>=3&&!current.Limited;
      const fresh=providers.filter(p=>!previous.has(p.name));
      const repeated=providers.length-fresh.length;
      const changes=[];
      for(const p of providers){
        const earlier=names((previous.get(p.name)||[]).flatMap(([,v])=>v.Fields||[]));
        if(!earlier.length)continue;
        const extra=p.fields.filter(f=>!earlier.includes(f));
        if(extra.length)changes.push([p.name,extra]);
      }
      const back=repeated+' seen before';
      const intro=!current.Named?'No names to compare for this day.':
        !providers.length?'No matching provider in this day’s named traffic.':
        !prior.length?'Waiting for earlier named traffic from this device.':
        qualified?back+' · '+fresh.length+' not seen on '+comparable.length+' comparable days':
        back+' · '+(current.Limited?'Partial report':'Only '+comparable.length+' comparable '+(comparable.length===1?'day':'days'));
      content.append(el('b',intro,'history-intro'));
      if(qualified)alerts(content,providers,day,openProvider,prior);
      if(qualified&&fresh.length){
        const why=box('privacy-change');
        why.append(el('small','First seen in this sample'));
        for(const p of fresh)why.append(button(p.name+' ›',()=>openProvider(p)));
        why.append(el('p','Check recent installs and site visits. A change in hostname visibility can also reveal an existing provider.','action-callout'));
        content.append(why);
      }
      for(const [name,extra] of changes){
        const line=box('privacy-change');
        line.append(button(name+' ›',()=>openProvider(providers.find(p=>p.name===name))),el('span','Additional visible types · '+types(extra)));
        content.append(line);
      }
      if(changes.length)content.append(note('Compared with earlier readable requests. A change in visibility can reveal more types.'));
      const days=new Map(prior.map(v=>[v.Day,v]));
      if(current.Named)days.set(day.Day,current);
      const strip=box('privacy-strip'),slot=box('history-day');
      const peak=Math.max(1,...[...days.values()].map(d=>recipients(d).length));
      if(n===30)strip.classList.add('month');
      for(let i=n-1;i>=0;i--){
        const stamp=day.Day-i*86400,v=days.get(stamp);
        const count=recipients(v).length,unknown=!v||v.Limited&&!count;
        const title=utc(stamp)+' UTC · '+(!v?'No matched report':unknown?'Incomplete sample':count+(v.Limited?'+':'')+(count===1?' provider':' providers'));
        const cell=button('',()=>show(stamp,cell),i===0);
        cell.setAttribute('aria-label',title);cell.title=title;
        cell.append(el('small',utc(stamp).slice(-2)));
        if(unknown)cell.append(el('span','—'));
        else{
          const bar=el('progress');bar.max=peak;bar.value=count;
          cell.append(bar,el('b',String(count)+(v.Limited?'+':'')));
        }
        strip.append(cell);
      }
      content.append(strip,slot);
      function show(stamp,cell){
        for(const b of strip.children)b.setAttribute('aria-pressed',b===cell);
        const v=days.get(stamp),date=utc(stamp)+' UTC';
        slot.replaceChildren();
        if(!v){slot.append(note(date+' · No named report for the same device.'));return;}
        slot.append(el('small',date+' · '+bytes(v.Named)+' with names out of '+bytes(v.Total)+(v.Limited?' · Partial list':'')));
        if(v===current)return;
        if(!recipients(v).length){
          slot.append(note(v.Limited?'Incomplete sample.':'No listed providers matched the observed names.'));
        }
        for(const p of recipients(v)){
          const line=box('history-provider');
          line.append(el('b',p.Name),el('small',adDirection({total:p.Total,sent:p.Sent})));
          if(p.First)line.append(el('small','Destination sample · '+timeRange(p.First,p.Last)));
          if(p.Fields?.length)line.append(el('small',types(p.Fields),'visible-type'));
          slot.append(line);
        }
      }
      show(day.Day,strip.lastChild);
      const seen=providers.filter(p=>previous.has(p.name));
      if(seen.length){
        const details=el('details');
        details.append(el('summary','Returning providers · '+seen.length));
        for(const p of seen){
          const entries=previous.get(p.name),last=entries[0][0],first=entries.at(-1)[0];
          const line=box('history-provider');
          const days=entries.length+1;
          line.append(button(p.name+' ›',()=>openProvider(p)),el('small',days+' observed days · First '+utc(first.Day)+' · Previous '+utc(last.Day)));
          details.append(line);
        }
        content.append(details);
      }
      const help=el('details');
      help.append(el('summary','How to read this'),note('Select a UTC day to see recipients. A dash means no matching evidence. A plus means a partial list. A zero covers named traffic only.'),
        note('New comparisons need three earlier days with network activity spanning 20 hours and 12 active hours on this device. Gaps, list edits, or changing visibility can explain a new match.'));
      if(n===30)help.append(note('Older saved days include up to six leading providers per device, without request fields. Earlier reports may lack this detail.'));
      content.append(help);
    }
    load(7);
  }
  return {overview,alerts,reference,timeline,stop};
};
})();
