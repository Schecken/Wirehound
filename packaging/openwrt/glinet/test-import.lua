-- Host Lua in an isolated namespace, real import helper and opkg under chroot.
local mime = require("mime.core")
ngx = {decode_base64=mime.unb64}
local open, popen, remove = io.open, io.popen, os.remove
io.open = function(name,mode) return open("."..name,mode) end
os.remove = function(name) return remove("."..name) end
io.popen = function(cmd,mode)
    assert(cmd:match("^/usr/libexec/wirehound%-import %a+$"))
    return popen("chroot . "..cmd,mode)
end
local rpc = dofile("usr/lib/oui-httpd/rpc/wirehound")
-- Optionally substitute only the GL panel transport with a local test pipe.
if os.getenv("WH_TEST_BRIDGE") == "yes" then
    io.stdout:setvbuf("no")
    for line in io.lines() do
        local args = {}
        for key, value in line:gmatch("(%w+)=([^ ]+)") do
            if key == "offset" then args[key] = tonumber(value)
            else args[key] = value end
        end
        local result = rpc.update(args)
        local fields = {}
        for k,v in pairs(result) do fields[#fields+1] = k.."="..tostring(v) end
        print(table.concat(fields," "))
    end
    return
end
local function start(path, bad)
    local f=assert(open(path,"rb"))
    assert(f:read("*l")=="WH1")
    local index,sig=f:read("*l"),f:read("*l")
    if bad then index=mime.b64(mime.unb64(index).." ") end
    local r=rpc.update({step="begin",index=index,signature=sig})
    if r.error then f:close() end
    return r,f
end
local nextFile = "next/wirehound-gl_1.0.0~rc12-2_x86_64.whupdate"
local info=rpc.update({step="info"})
assert(info.arch=="x86_64" and info.key,info.error)
assert(start("other/wirehound-gl_1.0.0~rc12-2_arm_cortex-a7.whupdate").error=="architecture")
assert(start(nextFile,true).error=="signature")
assert(start("feed/wirehound-gl_1.0.0~rc12-1_x86_64.whupdate").error=="version")
local r,f=start(nextFile)
assert(r.digest,r.error)
assert(rpc.update({step="chunk",digest=r.digest,offset=100,data="YQ=="}).error=="size")
assert(rpc.update({step="cancel",digest=r.digest}).cancelled)
f:close()
print("PASS wrong architecture, changed manifest, replay, wrong offset and cancel")
for _,tamper in ipairs({true,false}) do
    local meta,file=start(nextFile)
    assert(meta.digest,meta.error)
    local n=0
    while n<meta.size do
        local b=assert(file:read(24576))
        if tamper and n==0 then b="Z"..b:sub(2) end
        local result=rpc.update({step="chunk",digest=meta.digest,offset=n,data=mime.b64(b)})
        n=n+#b
        assert(result.offset==n,result.error)
    end
    file:close()
    local res=rpc.update({step="install",digest=meta.digest})
    if tamper then assert(res.error=="digest",res.error)
    else assert(res.updated,res.error) end
end
assert(rpc.update({step="info"}).version=="1.0.0~rc12-2")
print("PASS tampered payload rejected and verified update installed")
