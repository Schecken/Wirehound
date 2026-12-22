// The board supplies already-scoped one-second totals. No independent polling.
(() => {
  const ns='http://www.w3.org/2000/svg';
  let protocols=false,shared=false,expanded=false;
  const node=(tag,text,cls)=>{
    const el=document.createElement(tag);
    if(text!=null)el.textContent=text;
    if(cls)el.className=cls;
    return el;
  };
  const svg=(tag,attrs)=>{
    const el=document.createElementNS(ns,tag);
    for(const [key,value] of Object.entries(attrs))el.setAttribute(key,value);
    return el;
  };
  const sum=a=>a.reduce((x,y)=>x+y,0n);
  const max=a=>a.reduce((x,y)=>x>y?x:y,0n);
  function rate(bytes,step=1){
    const bits=bytes*8n/BigInt(step);
    for(const [scale,unit] of [[1000000000n,'Gbps'],[1000000n,'Mbps'],[1000n,'Kbps']]){
      if(bits>=scale)return (Number(bits)/Number(scale)).toFixed(1)+' '+unit;
    }
    return bits+' bps';
  }
  function analyse([name,t]){
    const down=t.Download.map(BigInt),up=t.Upload.map(BigInt);
    const bins=down.map((v,i)=>v+up[i]),total=sum(bins),peak=max(bins);
    let bursts=0,high=0,running=false;
    for(const n of bins){
      const active=n>0n&&n*10n>=peak;
      if(active){high++;if(!running)bursts++;}
      running=active;
    }
    const shape=bins.length<5?'Short sample':high>=bins.length*.75?'Sustained':bursts===1?'One burst':bursts+' bursts';
    return {name,down,up,bins,peak,total,shape,high,packets:BigInt(t.Packets)};
  }
  window.trafficProfile=(profile,volume,scope='All matching pages')=>{
    const panel=node('section',null,'traffic-profile');
    const heading=node('div',null,'profile-heading'),title=node('h3','Traffic profile');
    panel.append(heading);heading.append(title);
    if(!profile||!profile.Records){
      panel.append(node('small',profile?'No Internet observations in this window.':'Choose a recent time range with a full second of retained detail to compare activity.'));
      return panel;
    }
    const step=profile.BinSeconds||1;
    const source=protocols&&profile.Protocols?profile.Protocols:profile.Tracks;
    const tracks=Object.entries(source).map(analyse).filter(t=>t.total>0n).sort((a,b)=>Number(b.total-a.total));
    const peak=max(tracks.map(t=>t.peak)),count=profile.Seconds;
    const time=i=>window.whTime.wall(Date.parse(profile.Start)+i*step*1000).slice(step>=360?5:11).replace('T',' ');
    const toggle=node('div',null,'profile-controls');
    const chart=node('div'),guide=node('small','Mint ↓ download   ·   Violet ↑ upload   ·   Peaks combine both   ·   Tap to inspect');
    const readout=node('output',null,'profile-readout');
    const buttons=['Shape','Bandwidth'].map((name,index)=>{
      const b=node('button',name);
      b.type='button';b.title=index?'Same scale for every lane':'Scale each lane to its own peak';
      b.onclick=()=>{shared=!!index;paint();};
      toggle.append(b);return b;
    });
    if(profile.Protocols){
      const by=node('div',null,'profile-controls');
      for(const name of ['Activity','Protocols']){
        const b=node('button',name);
        b.type='button';b.setAttribute('aria-pressed',String((name==='Protocols')===protocols));
        b.onclick=()=>{protocols=name==='Protocols';panel.replaceWith(window.trafficProfile(profile,volume,scope));};
        by.append(b);
      }
      heading.append(by);
    }
    heading.append(toggle);
    const scale=node('small');
    panel.append(node('small',scope+' · '+time(0)+' – '+time(count)+' '+window.whTime.zone+' · '+(step===1?count+'s':step+'s per bar')),guide,chart,readout,scale);
    const more=node('button',null,'profile-more');
    more.type='button';more.hidden=tracks.length<=4;
    more.onclick=()=>{expanded=!expanded;paint();};
    panel.append(more);
    if(profile.Summarized)panel.append(node('small','Includes minute summaries by window end. Fine timing unavailable.'));
    function paint(){
      buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(shared===!!i)));
      scale.textContent=(shared?'Shared peak '+(profile.Summarized?volume(peak):rate(peak,step)):'Each row fits its own peak')+(protocols?' · ? = port hint':'')+' · By flow end. Bursts group consecutive bars at ≥10% of row peak. Gaps mean no recorded bytes.';
      more.textContent=expanded?'Show top four':'Show all '+tracks.length+' types';
      more.setAttribute('aria-expanded',String(expanded));
      chart.replaceChildren();readout.textContent='';
      for(const t of tracks.slice(0,expanded?tracks.length:4)){
        const lane=node('div',null,'profile-lane'),caption=node('div'),stats=node('div',null,'profile-numbers');
        caption.append(node('strong',t.name),node('small',(profile.Summarized?'Recorded':t.shape)+' · '+t.high+'/'+count+' bars'));
        stats.append(node('b',profile.Summarized?volume(t.peak)+' largest bar':rate(t.peak,step)+(step>1?' peak avg':' peak')),node('small',volume(t.total)+' · '+(t.packets?volume(t.total/t.packets)+'/pkt':'size unknown')));
        const plot=svg('svg',{viewBox:'0 0 '+count*6+' 52',preserveAspectRatio:'none',role:'img',tabindex:0,'aria-label':t.name+' · '+(profile.Summarized?volume(t.peak):rate(t.peak,step))+' peak. Arrow keys inspect bars.'});
        const ceiling=shared?peak:t.peak;
        for(const y of [1,13,26,39,51])plot.append(svg('rect',{x:0,y,width:count*6,height:1,fill:'#263a4c'}));
        t.bins.forEach((n,i)=>{
          if(!n)return;
          const height=Math.max(1,Number(n*50n/ceiling)),up=Number(t.up[i]*BigInt(height)/n);
          if(height>up)plot.append(svg('rect',{x:i*6,y:51-height,width:5,height:height-up,fill:'#5ce1bd'}));
          if(up)plot.append(svg('rect',{x:i*6,y:51-up,width:5,height:up,fill:'#b29bf9'}));
        });
        const cursor=svg('rect',{x:0,y:0,width:6,height:52,fill:'#ffbf73',opacity:0});
        plot.append(cursor);
        let index=t.bins.indexOf(t.peak);
        const show=i=>{
          index=Math.min(count-1,Math.max(0,i));
          chart.querySelectorAll('svg>rect:last-child').forEach(e=>e.setAttribute('opacity',0));
          cursor.setAttribute('x',index*6);cursor.setAttribute('opacity',.55);
          readout.textContent=time(index)+' · '+t.name+' · '+(t.bins[index]?(profile.Summarized?'':rate(t.bins[index],step)+' · ')+'↓ '+volume(t.down[index])+' ↑ '+volume(t.up[index]):'No recorded bytes');
        };
        plot.onpointerdown=plot.onpointermove=e=>{const r=plot.getBoundingClientRect();show(Math.floor((e.clientX-r.left)*count/r.width));};
        const select=()=>{
          if(!panel.closest('#flow-profile'))return;
          const from=Date.parse(profile.Start)+index*step*1000;
          panel.dispatchEvent(new CustomEvent('profile-select',{bubbles:true,detail:{from,to:from+step*1000,protocol:!!(protocols&&profile.Protocols),name:t.name}}));
        };
        plot.onclick=e=>{const r=plot.getBoundingClientRect();show(Math.floor((e.clientX-r.left)*count/r.width));select();};
        plot.onkeydown=e=>{if(e.key==='Enter'){select();return;}if(['ArrowLeft','ArrowRight'].includes(e.key)){e.preventDefault();show(index+(e.key==='ArrowRight'?1:-1));}};
        lane.append(caption,plot,stats);chart.append(lane);
      }
    }
    paint();return panel;
  };
})();
