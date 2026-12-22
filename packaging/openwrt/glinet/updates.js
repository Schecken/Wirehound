// Included by the private build inside the SDK4 view closure.
function updateCall(args) {
  return request('update', args).then(function(r) {
    if (!r || r.error) throw Error(r && r.error || 'unavailable');
    return r;
  });
}
function readBytes(blob) {
  return blob.arrayBuffer().then(function(data) {
    return String.fromCharCode.apply(null, new Uint8Array(data));
  });
}
function importError(e) {
  var messages = {
    signature:'Signature not trusted. Use a file from your private feed.',
    digest:'The file does not match the signed checksum. No update was installed.',
    architecture:'This update is for a different router architecture.',
    version:'Only a newer version can be installed.',
    space:'Not enough free temporary storage.',
    preflight:'Package checks failed. Check storage and compatibility.',
    busy:'Wirehound is busy. Retry after the current operation.',
    size:'The update is incomplete or too large.',
    invalid:'Choose a Wirehound .whupdate file.',
    expired:'This upload expired. Select the file again.'
  };
  return messages[e.message] || 'Could not confirm the update. Refresh and check the installed version.';
}
var privateUpdates = {
  data: function() {
    return {info:null, busy:false, progress:0, note:'Reading version…', candidate:null};
  },
  created: function() {
    var vm=this;
    updateCall({step:'info'}).then(function(r){
      vm.info=r; vm.note='';
    }).catch(function(){vm.note='Private import is unavailable on this firmware.';});
  },
  methods: {
    choose: async function(event) {
      var input=event.target, file=input.files[0];
      input.value='';
      if(!file || this.busy) return;
      this.busy=true; this.note='Checking signature…';
      try {
        if(file.size>16777216+4096) throw Error('size');
        var header=/^WH1\n([A-Za-z0-9+/=]+)\n([A-Za-z0-9+/=]+)\n/.exec(await readBytes(file.slice(0,4096)));
        if(!header) throw Error('invalid');
        var meta=await updateCall({step:'begin',index:header[1],signature:header[2]});
        var body=file.slice(header[0].length);
        if(meta.size!==body.size || !meta.digest) throw Error('size');
        this.candidate={meta:meta,body:body};
        this.note='Signed by your key · '+meta.version+' · '+(meta.size/1048576).toFixed(1)+' MiB. Installing restarts Wirehound.';
      } catch(e) { this.note=importError(e); }
      this.busy=false;
    },
    cancel: async function() {
      var item=this.candidate;
      this.candidate=null; this.note=''; this.busy=true;
      try { await updateCall({step:'cancel',digest:item.meta.digest}); }
      catch(e) { this.note=importError(e); }
      this.busy=false;
    },
    install: async function() {
      if(this.busy || !this.candidate) return;
      var item=this.candidate, offset=0, digest=item.meta.digest;
      this.busy=true; this.note='Transferring to router…';
      try {
        while(offset<item.body.size) {
          var bytes=await readBytes(item.body.slice(offset,offset+24576));
          var reply=await updateCall({step:'chunk',offset:offset,data:btoa(bytes),digest:digest});
          if(reply.offset!==offset+bytes.length) throw Error('size');
          offset=reply.offset;
          this.progress=Math.round(100*offset/item.body.size);
        }
        this.note='Verifying and installing… Keep the router powered on.';
        var result=await updateCall({step:'install',digest:digest});
        if(!result.updated) throw Error('install');
        this.info.version=item.meta.version;
        this.note='Updated. Reload the Admin Panel to use this version.';
      } catch(e) {
        this.note=importError(e);
        if(offset<item.body.size) await updateCall({step:'cancel',digest:digest}).catch(function(){});
      }
      this.progress=0; this.candidate=null; this.busy=false;
    }
  },
  render: function(h) {
    var vm=this, controls=[], info=vm.info;
    if(info && !vm.candidate) {
      controls.push(h('input',{ref:'file',style:{display:'none'},attrs:{type:'file',accept:'.whupdate'},on:{change:vm.choose}}));
      controls.push(h('button',{attrs:{type:'button',disabled:vm.busy},on:{click:function(){vm.$refs.file.click();}}},['Import update']));
    } else if(vm.candidate && !vm.busy) {
      controls.push(h('button',{attrs:{type:'button'},on:{click:vm.cancel}},['Cancel']));
      controls.push(h('button',{class:'wh-save',attrs:{type:'button'},on:{click:vm.install}},['Install update']));
    }
    return h('div',{class:'wh-box'},[h('div',{class:'wh-row'},[
      h('div',{class:'wh-grow',style:{overflowWrap:'anywhere'}},[
        h('strong',['Private updates'+(info?' · '+info.version:'')]),
        h('p',['Import a signed file from this device. No internet connection required.']),
        info?h('small',[info.arch+' · Key '+info.key]):null,
        vm.note?h('p',{attrs:{role:'status'}},[vm.note]):null,
        vm.progress?h('progress',{attrs:{max:100,value:vm.progress,'aria-label':'Upload progress'}}):null
      ])
    ].concat(controls))]);
  }
};
