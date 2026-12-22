// Display preferences are private to this browser. API boundaries stay UTC.
(() => {
  const picker=document.querySelector('#display-zone');
  const system=Intl.DateTimeFormat().resolvedOptions().timeZone;
  const zones=new Set(['UTC',system,...(Intl.supportedValuesOf?.('timeZone')||[])]);
  let choice='';
  try{const saved=localStorage.getItem('wh-zone');if(zones.has(saved))choice=saved;}catch{}
  const zone=choice||system;
  const full=new Intl.DateTimeFormat('sv-SE',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
  const brief=new Intl.DateTimeFormat(undefined,{timeZone:zone,month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
  const wall=t=>full.format(new Date(t)).replace(' ','T');
  function instant(value){
    if(!value)return '';
    const target=Date.parse(value+'Z');
    let t=target;
    for(let i=0;i<4;i++){
      const difference=target-Date.parse(wall(t)+'Z');
      if(!difference)return new Date(t).toISOString();
      t+=difference;
    }
    return null; // A skipped local hour at the daylight saving transition.
  }
  window.whTime={zone,wall,instant,stamp:t=>wall(t).replace('T',' ')+' '+zone,when:t=>brief.format(new Date(t))};
  const label=document.querySelector('#flow-zone');
  if(label)label.title=zone;
  if(!picker)return;
  picker.add(new Option('System · '+system,''));
  for(const name of zones)picker.add(new Option(name.replaceAll('_',' '),name));
  picker.value=choice;
  picker.onchange=()=>{
    try{localStorage.setItem('wh-zone',picker.value);location.reload();}
    catch{picker.value=choice;document.querySelector('#zone-note').textContent='Enable browser storage to save the time zone.';}
  };
})();

// Shared calendar. Keep input in the selected display zone and API bounds in UTC.
window.whCalendar = (bar, apply, clear, bounded=false, chosen=null) => {
  const dialog=document.getElementById('range-picker');
  if(!bar||!dialog)return;
  const button=document.createElement('button');
  button.className='calendar';button.type='button';
  button.title='Choose date and time';button.setAttribute('aria-label',button.title);
  button.innerHTML='<svg aria-hidden="true" width="18" height="18" viewBox="0 0 16 16" fill="currentColor"><path fill-rule="evenodd" d="M1 2h3V0h2v2h4V0h2v2h3v13H1zm2 4v7h10V6zm2 2h2v2H5zm4 0h2v2H9z"/></svg>';
  button.onclick=e=>{
    e.stopPropagation();
    const form=dialog.querySelector('form'),{start,end}=form.elements,output=form.querySelector('output');
    const url=new URLSearchParams(location.search);
    const initial=chosen?.();
    const until=initial?.end||Date.parse(url.get('to'))||Date.now();
    const from=initial?.start||Date.parse(url.get('from'))||until-3600000;
    start.step=end.step=bounded?'60':'1';
    start.value=whTime.wall(from).slice(0,bounded?16:19);
    end.value=whTime.wall(until).slice(0,bounded?16:19);
    dialog.querySelector('p').textContent=whTime.zone+(bounded?' · Up to 7 days':' · End time excluded');
    output.textContent='';
    form.onsubmit=ev=>{
      ev.preventDefault();
      const a=whTime.instant(start.value),b=whTime.instant(end.value);
      const duration=Date.parse(b)-Date.parse(a);
      if(!a||!b||!(duration>0)){output.textContent='Choose valid times with the end after the start.';return;}
      if(bounded&&(duration>604800000||duration%60000||Date.parse(b)>Date.now()+1000)){
        output.textContent='Choose 1 minute to 7 days ending no later than now.';return;
      }
      dialog.close();apply(a,b);
    };
    form.querySelector('button[type=button]').onclick=()=>dialog.close();
    dialog.showModal();
  };
  bar.append(button);
  if(clear){
    const reset=document.createElement('button');
    reset.type='button';reset.className='range-clear';reset.textContent='Clear';
    reset.onclick=e=>{e.stopPropagation();clear();};bar.append(reset);
  }
};
