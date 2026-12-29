-- GL SDK4 OUI dispatches these calls in the existing admin session.
-- Do not register this object for anonymous users or proxy generic commands.
local M = {}

local function run(args, password)
    local cmd = "/usr/libexec/wirehound-panel " .. args
    local line
    if password then
        -- Only the status reply touches disk. Pipe the password over stdin.
        local tmp = io.popen("umask 077; mktemp /tmp/whreply.XXXXXXXX", "r")
        if not tmp then return {error="unavailable"} end
        local path = tmp:read("*l")
        tmp:close()
        if not path or not path:match("^/tmp/whreply%.%w+$") then return {error="unavailable"} end
        local p = io.popen(cmd .. " set >" .. path, "w")
        if p then p:write(password) p:close() end
        local reply = io.open(path, "r")
        if reply then line = reply:read(128) reply:close() end
        os.remove(path)
    else
        local p = io.popen(cmd, "r")
        if p then line = p:read(128) p:close() end
    end
    if not line then return {error="unavailable"} end
    local enabled, running, access, port, ip, result = line:match(
        "^([01]) ([01]) (%a+) (%d+) ([%d.]+) (%a+)%s*$")
    if not enabled then return {error = "unavailable"} end
    local fingerprint
    if access == "password" and running == "1" then
        local file = io.open("/tmp/wirehound-run/access", "r")
        if file then
            fingerprint = (file:read(128) or ""):match("^Fingerprint (%x+)\n")
            file:close()
        end
    end
    return {fingerprint = fingerprint, enabled = enabled == "1", running = running == "1",
            access = access, port = tonumber(port), ip = ip, result = result}
end

-- No browser-supplied paths or shell punctuation. Endpoints must be private HTTPS.
local function valid_hook(s)
    if s == "" then return true end
    if type(s) ~= "string" or #s > 200 then return false end
    local a,b,c,d,port,path = s:match("^https://(%d+)%.(%d+)%.(%d+)%.(%d+)(:?%d*)(/[%w_./%-]*)$")
    if not a then return false end
    for _,v in ipairs({a,b,c,d}) do
        if #v > 3 or tonumber(v)>255 or tostring(tonumber(v))~=v then return false end
    end
    if port~="" then
        local n=tonumber(port:sub(2))
        if not n or n<1 or n>65535 then return false end
    end
    return a=="10" or a=="192" and b=="168" or a=="172" and tonumber(b)>=16 and tonumber(b)<=31
end

local function valid_volume(v)
    return type(v)=="string" and #v<=64 and (v:match("^[%w_%-]+$") or v:match("^luks:[%w_%-]+$"))
end

function M.options(a)
    if a and a.save then
        if (a.volume~="" and not valid_volume(a.volume)) or not valid_hook(a.hook) then return {error="invalid"} end
        return run("options "..(a.volume=="" and "@ram" or a.volume).." "..(a.hook=="" and "@off" or a.hook))
    end
    local p=io.popen("/usr/libexec/wirehound-volume @list; echo .; uci -q get wirehound.main.volume || echo; uci -q get wirehound.main.webhook || echo","r")
    if not p then return {error="unavailable"} end
    local drives={}
    for line in p:lines() do
        if line=="." then break end
        if #drives<16 and valid_volume(line) then table.insert(drives,line) end
    end
    local volume=p:read("*l") or ""
    local hook=p:read("*l") or ""
    p:close()
    return {volume=volume,hook=hook,drives=drives}
end

function M.status(a)
    if type(a) == "table" and a.settings == true then return M.options({}) end
    return run("status")
end

function M.apply(a)
    if type(a) == "table" and a.settings == true and a.save == true then return M.options(a) end
    if type(a) ~= "table" or type(a.enabled) ~= "boolean"
        or (a.access ~= "loopback" and a.access ~= "http" and a.access ~= "password")
        or type(a.port) ~= "number" or not (a.port >= 1024 and a.port <= 65535)
        or a.port ~= math.floor(a.port) then
        return {error = "invalid"}
    end
    if a.password ~= nil and (a.access ~= "password" or type(a.password) ~= "string"
        or #a.password < 12 or #a.password > 128) then return {error="invalid"} end
    return run(string.format("apply %d %s %d", a.enabled and 1 or 0, a.access, a.port), a.password)
end


-- All paths and helper verbs are fixed. The imported bytes are never passed
-- to a shell or interpreted as an archive by the web server.
local dir = "/tmp/wirehound-import/"
local function helper(verb)
    local p = io.popen("/usr/libexec/wirehound-import " .. verb, "r")
    if not p then return "unavailable" end
    local line = p:read("*l")
    p:close()
    return line or "unavailable"
end

local function read(name)
    local f = io.open(dir .. name, "rb")
    if not f then return "" end
    local text = f:read(100)
    f:close()
    return text or ""
end

local function write(name, bytes)
    local f = assert(io.open(dir .. name, "wb"))
    assert(f:write(bytes))
    assert(f:close())
end

local function decode(value, limit)
    if type(value) ~= "string" or #value > limit or #value == 0 then return nil end
    return ngx.decode_base64(value)
end

local function process(a)
    if a.step == "info" then
        local v, arch, id = helper("info"):match("^info (%S+) (%S+) (%x+)$")
        if not id then return {error="unavailable"} end
        return {version=v, arch=arch, key=id}
    end
    if a.step == "begin" then
        local index, sig = decode(a.index, 3072), decode(a.signature, 768)
        if not index or not sig then return {error="invalid"} end
        write("Packages", index)
        write("Packages.sig", sig)
        local result = helper("begin")
        local v, arch, size, digest = result:match("^ready (%S+) (%S+) (%d+) (%x+)$")
        if not digest then return {error=result} end
        return {version=v, arch=arch, size=tonumber(size), digest=digest}
    end
    local digest, size = read("active"):match("^(%x+) (%d+)$")
    if not digest or digest ~= a.digest then return {error="expired"} end
    if a.step == "cancel" then
        os.remove(dir .. "active")
        os.remove(dir .. "wirehound-gl.ipk")
        return {cancelled=true}
    end
    if a.step == "chunk" then
        local bytes = decode(a.data, 32768)
        if not bytes or #bytes == 0 then return {error="invalid"} end
        local f = assert(io.open(dir .. "wirehound-gl.ipk", "ab"))
        local offset = f:seek("end")
        if offset ~= a.offset or offset + #bytes > tonumber(size) then
            f:close()
            return {error="size"}
        end
        assert(f:write(bytes))
        assert(f:close())
        return {offset=offset+#bytes}
    end
    if a.step == "install" then
        local result = helper("install")
        if result == "updated" then return {updated=true} end
        return {error=result}
    end
    return {error="invalid"}
end

function M.update(a)
    if type(a) ~= "table" or not ngx or not ngx.decode_base64 then return {error="unavailable"} end
    local lock = helper("lock")
    if lock ~= "locked" then return {error=lock} end
    local ok, result = pcall(process, a)
    helper("unlock")
    if not ok then return {error="unavailable"} end
    return result
end

return M
