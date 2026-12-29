-- Run from the repository root with Lua 5.1.
local commands = {}
io.popen = function(cmd)
    commands[#commands+1] = cmd
    return {read = function() return "1 1 http 8787 192.168.8.1 ok\n" end, close = function() end}
end
local rpc = dofile("packaging/openwrt/glinet/rpc.lua")
assert(rpc.status().running)
assert(commands[1] == "/usr/libexec/wirehound-panel status")
for _,port in ipairs({-10,0,80,65536,1024.5,"8787",false,{}}) do
    assert(rpc.apply({port=port,enabled=true,access="http"}).error == "invalid")
end
assert(rpc.apply({port=8787,enabled=1,access="http"}).error == "invalid")
assert(rpc.apply({port=8787,enabled=false,access="wan"}).error == "invalid")
assert(rpc.apply({port=8787,enabled=true,access="password",password="short"}).error=="invalid")
assert(rpc.apply({port=8787,enabled=true,access="http",password="not accepted here"}).error=="invalid")
assert(#commands == 1)
local success = rpc.apply({enabled=true,access="http",port=8787})
assert(success.enabled and success.ip == "192.168.8.1")
assert(commands[2] == "/usr/libexec/wirehound-panel apply 1 http 8787")
print("PASS GL SDK4 RPC arguments and response")
for _,url in ipairs({"http://10.0.0.1/","https://8.8.8.8/","https://192.168.1.300/a","https://10.0.0.1/;bad","https://10.0.0.1:99999/"})do
 assert(rpc.options({save=true,volume="",hook=url}).error=="invalid")
end
assert(rpc.options({save=true,volume="luks:../sd",hook=""}).error=="invalid")
assert(rpc.options({save=true,volume="luks:",hook=""}).error=="invalid")
assert(rpc.options({save=true,volume="luks:disk",hook=""}).result=="ok")
assert(rpc.options({save=true,volume="../sd",hook=""}).error=="invalid")
assert(rpc.options({save=true,volume="sda1",hook="https://10.0.0.2/alerts"}).result=="ok")

assert(rpc.apply({settings=true,save=true,volume="../",hook=""}).error=="invalid")
io.popen=function() return {lines=function() return function() return nil end end,read=function() return "" end,close=function() end} end
local o=rpc.status({settings=true})
assert(o.hook=="" and o.volume=="" and #o.drives==0)
