// Offline synthetic UTC observations, run with node tools/privacy_alerts_test.cjs.
'use strict';
const assert=require('node:assert/strict');
global.window={};
global.bytes=n=>n+' B';
require('../web/privacy.js');
const day={Day:1800000000};
const d={Identity:'a',First:day.Day+5,Last:day.Day+3605,Up:400000,Down:600000};
const v={Method:'HTTP Host',Up:500,Domain:'tracker.example',Fields:['Coordinates','Vendor ID']};
const provider={name:'Example',sent:d.Up,destinations:[{d,v},{d,v}],devices:[{d,periods:6}]};
const alerts=(p=provider,t=day,prior)=>window.whPrivacyAlerts([p],t,prior);
const kinds=(...args)=>alerts(...args).map(a=>a.kind);
assert.deepEqual(kinds(),['fields','quiet']);
assert.match(alerts()[0].detail,/Coordinate pair · Vendor ID · tracker.example/);
assert.deepEqual(kinds(provider,{...day,Partial:true}),['fields']);
for(const field of ['Publisher ID','Measurement ID','Event name','Analytics client ID']){
  const p={...provider,destinations:[{d,v:{...v,Fields:[field]}}]};
  assert.equal(kinds(p).includes('fields'),field==='Analytics client ID');
}
for(const change of [{Custom:true},{Up:0},{Method:'DNS'},{Method:'Pi-hole DNS'},{Method:'Recorded'}]){
  assert.deepEqual(kinds({...provider,destinations:[{d,v:{...v,...change}}]}),[]);
}
assert.deepEqual(kinds({...provider,destinations:[{d,v:{...v,Method:'TLS SNI'}}]}),['quiet']);
function pair(identity,periods){
  const second={...d,Identity:identity,Down:600001};
  return {...provider,devices:[...provider.devices,{d:second,periods}],
    destinations:[...provider.destinations,{d:second,v:{...v,Fields:[]}}]};
}
assert.deepEqual(kinds(pair('a',6)),['fields','quiet']);
assert.deepEqual(kinds(pair('b',5)),['fields','quiet']);
assert.deepEqual(kinds(pair('b',6)),['fields','quiet','shared']);
assert.deepEqual(kinds(pair('',6)),['fields','quiet']);
const prior=[40000,100000,120000].map((Sent,i)=>({Day:day.Day-86400*(i+1),Comparable:true,
  Providers:[{Name:'Example',Total:180000,Sent}]}));
const spike=(past,p=provider)=>kinds(p,day,past).includes('upload');
assert.ok(spike(prior));
for(const change of [{Limited:true},{Comparable:false},{Providers:[]},{Day:prior[1].Day},
  {Day:day.Day},{Day:day.Day-31*86400},{Providers:[{Name:'Example',Total:12}]}]){
  assert.ok(!spike([{...prior[0],...change},...prior.slice(1)]));
}
assert.ok(!spike(prior,{...provider,sent:299999}));
assert.ok(!spike(prior,{...provider,sent:null}));
assert.ok(!spike(prior.map(t=>({...t,Providers:[{Name:'Example',Total:10000,Sent:1}]})),{...provider,sent:100000}));
// Opening an alert must use the existing provider object and never switch to
// a different recipient simply because the provider list is sorted.
const box=className=>({className,children:[],append(...nodes){this.children.push(...nodes);}});
const root=box();
let selected;
const views=window.whPrivacyViews({el:(tag,text)=>({tag,text}),box,
  button:(text,onclick)=>({...box(),text,onclick}),label:()=> 'Work phone'});
views.alerts(root,[provider],day,p=>{selected=p;});
const [,first,second]=root.children[0].children;
assert.equal(first.className,'privacy-alert');
assert.match(first.children[1].text,/Example · Work phone/);
first.onclick();
assert.equal(selected,provider);
assert.match(second.children[0].text,/Recurring/);
views.alerts(root,[provider],day,p=>{selected=p;},prior);
assert.equal(root.children[1].children.length,2);
assert.match(root.children[1].children[1].children[0].text,/Unusual upload/);
console.log('PASS privacy alerts, evidence boundaries, upload comparisons and provider navigation');
