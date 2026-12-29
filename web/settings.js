// Keep the server-rendered forms, their permission gates and any edits intact.
// Without scripts the same sections remain ordinary in-page destinations.
(()=>{
  const by=id=>document.getElementById(id);
  const root=by('settings');
  if(!root)return;
  const dialog=document.createElement('dialog');
  dialog.id='settings-dialog';
  dialog.setAttribute('aria-label','Settings');
  root.before(dialog);
  dialog.append(root);

  const compact=matchMedia('(max-width: 700px)');
  const links=[...root.querySelectorAll('[data-settings-category]')];
  const panes=root.querySelectorAll('[data-settings-pane]');
  const heading=by('settings-heading'),scroll=root.querySelector('.settings-scroll');
  const back=by('settings-back'),close=by('settings-close');
  const general=by('preferences');
  let origin,active='general',visit=0;

  const appearance=by('settings-appearance');
  function theme(){
    dialog.classList.toggle('day',appearance.value==='day');
  }
  try{if(localStorage.getItem('wh-settings-appearance')==='day')appearance.value='day';}catch{}
  theme();
  appearance.onchange=()=>{
    theme();
    try{localStorage.setItem('wh-settings-appearance',appearance.value);}catch{}
  };

  function destination(hash){
    const id=hash.slice(1).split('?')[0];
    const node=by(id);
    if(!node||!root.contains(node))return;
    if(node===root)return root;
    // This anchor retains the shared update token and also wraps the plugin UI.
    if(id==='updates')return by('feed-plans');
    return node.closest('[data-settings-pane]')?node:undefined;
  }

  // Index only known settings that this session received. Never search saved
  // values, operator drafts, diagnostics, device names or traffic records.
  const menu=root.querySelector('.setting-jumps');
  const field=document.createElement('div'),search=document.createElement('input');
  const clear=document.createElement('button'),results=document.createElement('div');
  const count=document.createElement('div');
  field.className='settings-search-field';
  search.id='settings-search';
  search.type='search';
  search.placeholder='Search settings';
  search.setAttribute('aria-label',search.placeholder);
  search.autocomplete='off';
  search.autocapitalize='off';
  search.spellcheck=false;
  search.maxLength=80;
  clear.type='button';
  clear.setAttribute('aria-label','Clear search');
  clear.textContent='×';
  clear.hidden=true;
  field.append(search,clear);
  results.id='settings-results';
  results.hidden=true;
  search.setAttribute('aria-controls',results.id);
  count.id='settings-match-count';
  count.setAttribute('role','status');
  menu.prepend(field,count,results);

  const words=text=>(text.toLowerCase().match(/[a-z0-9]+/g)||[]).filter(word=>word!=='and');
  const topics=[
    ...links.map(a=>[a.hash.slice(1),a.textContent]),
    ['settings-appearance','Settings appearance','theme day night light dark'],
    ['display-zone','Time zone','timezone clock utc'],
    ['settings-access','Dashboard access','role permissions session'],
    ['capture-detail','Traffic visibility','capture packets'],
    ['lan-vpn-pools','VPN clients','addresses range pools'],
    ['activity-learning','Wirehound Learn','learning local model training'],
    ['behavior-status','Device activity','behavioural behavioral changes upload'],
    ['edit-watch','Country watch','unfriendly countries'],
    ['watch-muted','IP & domain allowlist','country exceptions'],
    ['ad-fields','Check readable ad requests','field types location advertising id'],
    ['ad-repeat','Repeated ad contact','alerts'],
    ['ad-open','Ads & analytics providers','services domains trackers'],
    ['watched-services','Watched services','watch labels endpoint ip domain'],
    ['custom-rules','Custom privacy rules','policy checks upload threshold'],
    ['rule-check','Check recent activity','run preview'],
    ['daily-plan','Daily summaries','save reports days retention archive browse'],
    ['backup-health','Storage & backups','disk space free recovery restore'],
    ['storage-stats','Live history','database disk usage'],
    ['storage-help','Storage and encryption','chart detail encrypted'],
    ['daily-settings','Daily report','devices health'],
    ['budget-settings','Traffic budgets','limits'],
    ['transfer-settings','Transfer settings','export import'],
    ['plugin-guide','Plugin guide','applications ndpi athar suricata pi hole'],
    ['plugins','Plugin manager','install packages enable disable'],
    ['application-intelligence','Application intelligence','names domains icons'],
    ['notify-switch','Local notifications','webhook ntfy'],
    ['deliveries','Delivery history','retries'],
    ['feed-plans','Internet updates','schedule weekly daily automatic'],
    ['detection-data','Detection data','spamhaus drop offline'],
    ['directory','Signed intelligence directory','publisher'],
    ['plugin-rules','Suricata packet rules','signatures'],
    ['ids-setup','Intrusion detection','ids suricata eve'],
    ['host-tools','Capabilities','tools support'],
    ['settings-about','Wirehound version','profile data source']
  ];
  function filter(){
    const query=search.value.trim(),terms=words(query);
    clear.hidden=!search.value;
    for(const link of links)link.hidden=!!query;
    results.hidden=!query;
    results.replaceChildren();
    if(terms.length)for(const [id,title,aliases=''] of topics){
      const node=destination('#'+id);
      if(!node||node.matches(':disabled')||node.closest('[hidden]:not([data-settings-pane])'))continue;
      const pane=node.closest('[data-settings-pane]');
      const category=links.find(a=>a.dataset.settingsCategory===pane.dataset.settingsPane)?.textContent;
      if(!category)continue;
      const keys=words(title+' '+aliases),section=words(category);
      const here=t=>keys.some(key=>key.startsWith(t));
      if(!terms.some(here)||!terms.every(t=>here(t)||section.some(key=>key.startsWith(t))))continue;
      const a=document.createElement('a'),label=document.createElement('span');
      a.href='#'+id;
      label.textContent=title;
      if(title!==category){
        const detail=document.createElement('small');
        detail.textContent=category;
        label.append(detail);
      }
      a.append(label);
      results.append(a);
    }
    const n=results.childElementCount;
    count.textContent=!query?'':n?n+' result'+(n===1?'':'s'):'No matching settings for this session.';
    menu.scrollTop=0;
  }
  function resetSearch(){
    if(search.value){search.value='';filter();}
  }
  function focusMatch(node){
    const target=node.matches('[data-settings-pane]')?heading:
      node.closest('summary')||node.querySelector(':scope > summary, :scope > :is(h2,h3):first-child, :scope > .section-title:first-child > :is(h2,h3)')||node;
    // Static results should be announced without adding permanent tab stops.
    if(target.tabIndex<0&&!target.hasAttribute('tabindex')){
      target.tabIndex=-1;
      target.addEventListener('blur',()=>target.removeAttribute('tabindex'),{once:true});
    }
    target.focus({preventScroll:true});
  }
  search.oninput=filter;
  clear.onclick=()=>{resetSearch();search.focus();};
  // A setting can become available after its saved state arrives.
  const availability=new MutationObserver(()=>{
    if(!search.value)return;
    const focused=results.contains(document.activeElement)&&document.activeElement.hash;
    filter();
    if(focused)([...results.children].find(a=>a.hash===focused)||search).focus();
  });
  for(const [id] of topics){
    const node=destination('#'+id);
    if(node?.matches('input,button,select'))availability.observe(node,{attributes:true,attributeFilter:['disabled','hidden']});
  }
  menu.addEventListener('keydown',e=>{
    if(e.isComposing||!search.value)return;
    if(e.key==='Escape'){
      e.preventDefault();
      clear.click();
    }else if(e.key==='Enter'&&e.target===search){
      e.preventDefault();
      results.firstElementChild?.click();
    }else if(e.key==='ArrowDown'||e.key==='ArrowUp'){
      e.preventDefault();
      const next=e.key==='ArrowDown';
      const current=results.contains(e.target)?e.target:null;
      const link=current?(next?current.nextElementSibling:current.previousElementSibling):
        (next?results.firstElementChild:results.lastElementChild);
      (link||search).focus();
    }
  });
  const announce=()=>window.dispatchEvent(new CustomEvent('wh-settings',{
    detail:dialog.open&&!root.classList.contains('settings-menu')?active:''
  }));
  function select(node,menu=false){
    visit++;
    resetSearch();
    const pane=node.closest('[data-settings-pane]')||general;
    active=pane.dataset.settingsPane;
    const selected=links.find(a=>a.dataset.settingsCategory===active);
    root.classList.toggle('settings-menu',menu&&compact.matches);
    for(const el of panes)el.hidden=el.dataset.settingsPane!==active;
    for(const a of links){
      if(a===selected)a.setAttribute('aria-current','page');
      else a.removeAttribute('aria-current');
    }
    heading.textContent=selected.textContent;
    if(!dialog.open)dialog.showModal();
    scroll.scrollTop=0;
    if(root.classList.contains('settings-menu')){
      selected.focus({preventScroll:true});
      selected.scrollIntoView({block:'nearest'});
    }else{
      for(let p=node;p&&p!==pane;p=p.parentElement)if(p.tagName==='DETAILS')p.open=true;
      (compact.matches?back:selected).focus({preventScroll:true});
      if(!compact.matches)selected.scrollIntoView({block:'nearest'});
      if(node!==root&&node!==pane&&node.id!=='feed-plans'){
        (node.closest('.setting-row')||node).scrollIntoView({block:'start',behavior:'instant'});
      }
    }
    announce();
  }

  function open(hash,node,from,owned){
    if(!origin){
      origin={hash:from,page:document.body.dataset.page,focus:document.activeElement,owned,
        x:scrollX,y:scrollY,dialogs:new Set(document.querySelectorAll('dialog[open]'))};
      document.body.dataset.page='settings';
    }
    // One history entry for the whole visit, even when switching categories.
    const state=origin.owned?{whSettingsFrom:origin.hash}:null;
    if(owned&&location.hash!==hash)history.pushState(state,'',hash);
    else history.replaceState(state,'',hash);
    select(node,node===root);
  }
  function go(id){
    const hash='#'+id,node=destination(hash);
    if(!node)return false;
    open(hash,node,location.hash,!origin);
    return true;
  }
  // A panel request already in progress still belongs to the view underneath.
  // An editor opened asynchronously, however, belongs to just one settings visit.
  window.whSettings={go,backgroundHash:()=>origin?.hash??location.hash,get visit(){return visit;}};
  document.addEventListener('click',event=>{
    const a=event.target.closest('a[href^="#"]');
    if(!a||event.defaultPrevented||event.button||event.metaKey||event.ctrlKey||event.altKey||event.shiftKey)return;
    const match=results.contains(a)&&destination(a.hash);
    if(go(a.hash.slice(1))){
      event.preventDefault();
      if(match)focusMatch(match);
    }
  });

  function finish(){
    const before=origin;
    if(!before)return;
    visit++;
    resetSearch();
    origin=null;
    // A report or confirmation can also live directly under body.
    for(const d of [...document.querySelectorAll('dialog[open]')].reverse()){
      if(d!==dialog&&!before.dialogs.has(d))d.close('cancel');
    }
    if(dialog.open)dialog.close();
    if(before.page)document.body.dataset.page=before.page;
    else delete document.body.dataset.page;
    if(location.hash===before.hash){
      before.focus?.focus({preventScroll:true});
      window.scrollTo(before.x,before.y);
    }
    announce();
  }
  function dismiss(){
    if(!origin)return;
    if(destination(location.hash)){
      if(origin.owned&&history.state?.whSettingsFrom===origin.hash){
        history.back();
        return;
      }
      history.replaceState(null,'',origin.hash||location.pathname+location.search);
    }
    finish();
  }
  back.onclick=()=>{
    history.replaceState(history.state,'','#settings');
    select(root.querySelector('[data-settings-pane="'+active+'"]'),true);
  };
  close.onclick=dismiss;
  dialog.addEventListener('cancel',e=>{e.preventDefault();dismiss();});
  dialog.addEventListener('close',()=>{if(!dialog.open&&origin)dismiss();});
  compact.addEventListener('change',()=>{
    if(!dialog.open)return;
    if(!compact.matches)root.classList.remove('settings-menu');
    if(!document.activeElement?.getClientRects().length){
      (compact.matches?back:links.find(a=>a.dataset.settingsCategory===active)).focus({preventScroll:true});
    }
    announce();
  });

  // Load the background route first on a direct link or a settings reload.
  const initial=location.hash,first=destination(initial),parent=history.state?.whSettingsFrom;
  if(first){
    const owned=typeof parent==='string'&&(!parent||parent.startsWith('#'))&&!destination(parent);
    const from=owned?parent:'#overview';
    history.replaceState(history.state,'',from||location.pathname+location.search);
    document.addEventListener('DOMContentLoaded',()=>{
      history.replaceState(history.state,'',initial);
      open(initial,first,from,owned);
    },{once:true});
  }
  window.addEventListener('hashchange',event=>{
    const node=destination(location.hash);
    if(node){
      // A settings-only transition must not reset filters or restart an investigation.
      event.stopImmediatePropagation();
      open(location.hash,node,new URL(event.oldURL).hash,typeof history.state?.whSettingsFrom==='string');
    }else if(origin){
      if(location.hash===origin.hash)event.stopImmediatePropagation();
      finish();
    }
  });
})();
