// GL SDK4 OUI supplies Vue 2 and its authenticated RPC transport.
module.exports = (function () {
  'use strict';
  var css = [
    '.wh4{max-width:940px;margin:20px auto;padding:0 14px;color:var(--text-regular,#203147);font-size:14px;line-height:1.55;text-align:left}',
    '.wh4 *{box-sizing:border-box}.wh4 h2,.wh4 p{margin:0}.wh4 h2{font-size:21px;font-weight:650}',
    '.wh4 .wh-hero,.wh4 .wh-row,.wh4 .wh-foot{display:flex;align-items:center;gap:14px;padding:20px;flex-wrap:wrap}',
    '.wh4 .wh-hero{background:#102334;color:#ecf6ff;border-radius:12px}.wh4 .wh-hero img{image-rendering:pixelated}',
    '.wh4 .wh-hero p{color:#b1c7d7}.wh4 .wh-grow{flex:1;min-width:160px}',
    '.wh4 .wh-tag{font:600 13px monospace;border-radius:5px;padding:6px 10px;color:#bfd1df;background:#223b51}',
    '.wh4 .wh-on{background:#103f43;color:#68e7c8}.wh4 .wh-box{margin:16px 0;border:1px solid var(--divider,#dce4ea);border-radius:12px}',
    '.wh4 .wh-row+.wh-row{border-top:1px solid var(--divider,#dce4ea)}.wh4 .wh-row p{opacity:.8;margin-top:4px;max-width:48em}',
    '.wh4 button,.wh4 a,.wh4 input,.wh4 select{min-height:40px;padding:8px 14px;border:1px solid #94a7b5;border-radius:7px;background:transparent;color:inherit;font:inherit}',
    '.wh4 button,.wh4 a{cursor:pointer;font-weight:600;text-decoration:none;display:inline-flex;align-items:center;justify-content:center}',
    '.wh4 button:disabled{opacity:.48;cursor:default}.wh4 .wh-save{background:#007b72;color:white;border-color:#007b72}',
    '.wh4 .wh-toggle{min-width:96px;gap:8px}.wh4 .wh-toggle[aria-checked=true]{color:#126456;background:#bcf5e5;border-color:#50b89f}',
    '.wh4 select option{background:#fff;color:#152836}.wh4 input{width:116px;font-family:monospace}.wh4 .wh-foot{padding:0;justify-content:flex-end}',
    '.wh4 .wh-notice{padding:12px;background:#fff2d9;color:#734919;border-radius:8px;margin-bottom:14px}',
    '@media(max-width:560px){.wh4 .wh-row,.wh4 .wh-hero{padding:15px}.wh4 .wh-row .wh-grow{flex-basis:100%}.wh4 .wh-row select,.wh4 .wh-row input{width:100%}.wh4 .wh-foot button{flex:1}.wh4 .wh-foot p{flex-basis:100%}}'
  ].join('');
  function request(method, args) {
    if (typeof window.$rpcRequest !== 'function') return Promise.reject(new Error('Unsupported panel'));
    return window.$rpcRequest('call', ['sid', 'wirehound', method, args || {}]);
  }
  var privateUpdates = null;
  function privateAddress(ip) {
    return typeof ip === 'string' && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) &&
      ip.split('.').length === 4 && ip.split('.').every(function(v) {
        return /^(0|[1-9]\d{0,2})$/.test(v) && Number(v) <= 255;
      });
  }
  return {
    name: 'wirehound',
    data: function() {
      return { advanced:null, password:'', confirm:'', saved: null, enabled: false, access: 'loopback', port: '8787', busy: false, note: '', warning: '' };
    },
    created: function() { this.sync(false); },
    methods: {
      options: function(save) {
        var vm=this;
        vm.busy=true;vm.warning='';vm.note='';
        Promise.resolve().then(function(){return request(save?'apply':'status',save?{settings:true,save:true,volume:vm.advanced.volume,hook:vm.advanced.hook}:{settings:true});}).then(function(o){
          if(!o || o.error || (save && o.result!=='ok'))throw Error();
          if(save){vm.note='Options saved. Check monitoring and enable notifications in Wirehound.';vm.advanced=null;vm.saved=o;}
          else {if(typeof o.volume!=='string'||typeof o.hook!=='string')throw Error();vm.advanced=o;}
        }).catch(function(){vm.warning='Could not read or save options. Refresh the panel and check your settings.';}).then(function(){vm.busy=false;});
      },
      sync: function(save) {
        var vm = this;
        if (vm.busy) return;
        if (save && (!/^\d{4,5}$/.test(vm.port) || +vm.port < 1024 || +vm.port > 65535)) {
          vm.warning = 'Choose a port between 1024 and 65535.'; return;
        }
        if(save && vm.access==='password'){
          if(location.protocol!=='https:'){vm.warning='Open the GL.iNet Admin Panel over HTTPS to set a password.';return;}
          if(vm.saved.access!=='password'||vm.password||vm.confirm){
            if(Array.from(vm.password).length<12 || new Blob([vm.password]).size>128){vm.warning='Use at least 12 characters and at most 128 bytes.';return;}
            if(vm.password!==vm.confirm){vm.warning='Passwords do not match.';return;}
          }
        }
        vm.busy = true;
        vm.note = save ? 'Applying settings…' : 'Checking Wirehound…';
        vm.warning = '';
        Promise.resolve().then(function() {
          var payload = save ? {enabled:vm.enabled, access:vm.access, port:+vm.port} : {};
          if(save && vm.access==='password' && vm.password)payload.password=vm.password;
          vm.password=vm.confirm='';
          return request(save ? 'apply' : 'status',payload);
        }).then(function(r) {
          if (!r || r.error || typeof r.enabled !== 'boolean' || typeof r.running !== 'boolean' ||
              ['loopback','http','password'].indexOf(r.access) < 0 || !Number.isInteger(r.port) || r.port < 1024 || r.port > 65535) throw Error();
          vm.saved = r;
          vm.port = String(r.port); vm.enabled = r.enabled; vm.access = r.access;
          vm.warning = ({invalid:'Enter a valid password and try again.',restored:'Could not start with those settings. Previous settings restored.',
            failed:'Start and recovery failed. Check service status before retrying.',
            busy:'Another change is pending. Refresh before trying again.'})[r.result] || '';
          vm.note = save && !vm.warning ? 'Settings saved' : '';
        }).catch(function() {
          vm.saved = null; vm.note = '';
          vm.warning = 'Could not confirm Wirehound status. Refresh and check that this firmware supports the GL SDK4 panel.';
        }).then(function() { vm.busy = false; });
      }
    },
    render: function(h) {
      var vm = this, r = vm.saved, locked = vm.busy || !r;
      function row(title, detail, control) {
        return h('div',{class:'wh-row'},[
          h('div',{class:'wh-grow'},[h('strong',[title]),h('p',[detail])]),control
        ]);
      }
      function button(text, action, disabled, style) {
        return h('button',{class:style,attrs:{type:'button',disabled:disabled},on:{click:action}},[text]);
      }
      var url = r && r.running && r.access !== 'loopback' && privateAddress(r.ip) ? (r.access==='password'?'https://':'http://')+r.ip+':'+r.port+'/' : '';
      var status = !r ? 'Not checked' : r.running ? 'Running' : r.enabled ? 'Waiting for LAN' : 'Off';
      return h('div',{class:'wh4'},[
        h('style',[css]),
        h('div',{class:'wh-hero'},[
          h('img',{attrs:{src:'/wirehound/hound.svg',alt:'',width:52,height:52}}),
          h('div',{class:'wh-grow'},[h('h2',['Wirehound']),h('p',['Local network monitor'])]),
          h('span',{class:'wh-tag'+(r && r.running?' wh-on':'')},['■ '+status]),
          url ? h('a',{attrs:{href:url,target:'_blank',rel:'noopener noreferrer'}},['Open dashboard ↗']) : null
        ]),
        h('div',{class:'wh-box'},[
          row('Monitor the main LAN','Run now and after restart. Applying changes briefly restarts monitoring.',
            h('button',{class:'wh-toggle',attrs:{type:'button',role:'switch','aria-label':'Monitor the main LAN','aria-checked':String(vm.enabled),disabled:locked},
              on:{click:function(){vm.enabled=!vm.enabled;}}},[vm.enabled?'■ On':'□ Off'])),
          row('Dashboard access',vm.access==='http'?'Anyone on your main LAN can use the dashboard without a code. HTTP is unencrypted.':vm.access==='password'?'Sign in over HTTPS. Your browser will warn about the local certificate. Check the fingerprint below before signing in.':'Only accessible on the router or via an SSH tunnel.',
            h('select',{attrs:{'aria-label':'Dashboard access',disabled:locked},on:{change:function(e){vm.access=e.target.value;vm.password=vm.confirm='';}}},
              ['loopback','http','password'].map(function(key){return h('option',{attrs:{value:key},domProps:{selected:key===vm.access}},[key==='password'?'Password · HTTPS':key==='http'?'Trusted LAN · HTTP':'Router only']);}))),
          vm.access==='password'?['password','confirm'].map(function(field,i){
            var name=i?'Confirm password':'Dashboard password';
            return row(name,i?'Repeat the new password.':(r && r.access==='password'?'Leave both fields empty to keep your password. ':'')+'Use 12 or more characters. Use a different password from the router.',
              h('input',{style:{width:'min(100%,260px)'},attrs:{'aria-label':name,type:'password',autocomplete:'new-password',disabled:locked,maxlength:128},domProps:{value:vm[field]},on:{input:function(e){vm[field]=e.target.value;}}}));
          }):null,
          r && r.fingerprint ? row('Certificate fingerprint','SHA-256 · Changes when monitoring restarts.',h('code',{style:{overflowWrap:'anywhere',maxWidth:'100%'}},[r.fingerprint])) : null,
          row('Dashboard port','Use an unused port from 1024 to 65535.',
            h('input',{attrs:{'aria-label':'Dashboard port',type:'text',inputmode:'numeric',maxlength:5,disabled:locked},domProps:{value:vm.port},on:{input:function(e){vm.port=e.target.value;}}})),
          row('Storage and alerts','Use RAM or a private USB drive. Add a local alert destination. Acceleration can hide traffic.',
            button(vm.advanced?'Close':'Options',function(){if(vm.advanced)vm.advanced=null;else vm.options(false);},locked)),
          vm.advanced ? row('History location','Changing location opens a separate history. RAM clears on reboot. USB needs ext4 or f2fs and 768 MiB free. Stop monitoring before removing it. Unlock LUKS before startup. In a Linux VM encryption added 6% elapsed time with AES acceleration and 29% without it. CPU time rose 12% and 75% respectively.',
            h('select',{attrs:{'aria-label':'History location',disabled:locked},on:{change:function(e){vm.advanced.volume=e.target.value;}}},
              [''].concat(Array.isArray(vm.advanced.drives)?vm.advanced.drives:[]).concat(vm.advanced.volume?[vm.advanced.volume]:[]).filter(function(x,i,a){return a.indexOf(x)===i;}).map(function(key){return h('option',{attrs:{value:key},domProps:{selected:key===vm.advanced.volume}},[key.indexOf('luks:')===0?'Encrypted LUKS · '+key.slice(5):key||'RAM']);}))) : null,
          vm.advanced ? row('Private webhook','Optional. Use a private IP, trusted certificate and path. Leave blank to remove. Turn delivery on in Wirehound after each restart.',
            h('input',{attrs:{'aria-label':'Private webhook',placeholder:'https://10.0.0.2/alerts',maxlength:200,disabled:locked},domProps:{value:vm.advanced.hook},on:{input:function(e){vm.advanced.hook=e.target.value;}}})) : null,
          vm.advanced ? row('Save options','Restarts Wirehound. Existing history stays where it is.',button('Save options',function(){vm.options(true);},locked,'wh-save')) : null
        ]),
        vm.warning ? h('p',{class:'wh-notice',attrs:{role:'alert'}},[vm.warning]) : null,
        h('div',{class:'wh-foot'},[
          h('p',{class:'wh-grow',attrs:{role:'status'}},[vm.note]),
          button('Refresh',function(){vm.sync(false);},vm.busy),
          button('Apply',function(){vm.sync(true);},locked,'wh-save')
        ]),
        privateUpdates && r ? h(privateUpdates) : null
      ]);
    }
  };
})();
