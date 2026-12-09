-- Isolated bootstrap environment. The CLI supplies only a pinned, recognized input.
-- Native standard libraries are intentional: symbolic wrappers change the key.
local hostPrint, hostSetfenv, hostType, hostNext = print, setfenv, type, next
local hostGetmetatable, hostRawequal = getmetatable, rawequal
local hostTypeof = typeof
local safe = {
    assert=assert, error=error, pcall=pcall, xpcall=xpcall, type=type, typeof=typeof,
    tostring=tostring, tonumber=tonumber, select=select, next=next, pairs=pairs,
    ipairs=ipairs, rawget=rawget, rawset=rawset, rawequal=rawequal, rawlen=rawlen,
    setmetatable=setmetatable, getmetatable=getmetatable, newproxy=newproxy,
    unpack=unpack, print=print, warn=print, math=math, string=string, table=table,
    bit32=bit32, buffer=buffer, vector=vector, coroutine=coroutine, utf8=utf8,
    debug=debug, os={clock=os.clock, time=os.time, difftime=os.difftime, date=os.date},
    getfenv=getfenv, setfenv=setfenv,
}
safe._G, safe._ENV = safe, safe
local modelFactory = assert(loadstring(__MODEL_SOURCE, "=FlowModel"))
local dateFactory = assert(loadstring(__DATE_SOURCE, "=FlowDateTime"))
hostSetfenv(modelFactory, safe)
hostSetfenv(dateFactory, safe)
local models = modelFactory(dateFactory())
for name, lib in models do
    if name ~= "UNSUPPORTED" and name ~= "typeOf" then safe[name] = lib end
end

-- Roblox Vector3 has native vector equality AND methods absent from the CLI's
-- vector type. Keep native float32 storage behind this bootstrap-only adapter.
local vectorValues = setmetatable({}, {__mode="k"})
local metaName = "The metatable is locked"
local function v3(x, y, z)
    local raw = vector.create(x or 0, y or 0, z or 0)
    local value = newproxy(true)
    local mt = hostGetmetatable(value)
    vectorValues[value] = raw
    mt.__metatable = metaName
    mt.__index = function(_, key)
        if key == "X" or key == "x" then return raw.x end
        if key == "Y" or key == "y" then return raw.y end
        if key == "Z" or key == "z" then return raw.z end
        if key == "Magnitude" then return vector.magnitude(raw) end
        if key == "Dot" then
            return function(a, b) return vector.dot(vectorValues[a], vectorValues[b]) end
        end
        if key == "Cross" then
            return function(a, b)
                local c = vector.cross(vectorValues[a], vectorValues[b])
                return v3(c.x, c.y, c.z)
            end
        end
        error("Unsupported bootstrap Vector3 member: "..tostring(key), 2)
    end
    mt.__add = function(a, b)
        local r = vectorValues[a] + vectorValues[b]
        return v3(r.x, r.y, r.z)
    end
    mt.__eq = function(a, b) return vectorValues[a] == vectorValues[b] end
    return value
end
safe.Vector3 = {new=v3, zero=v3(0,0,0), one=v3(1,1,1)}
safe.type = function(value)
    if vectorValues[value] then return "vector" end
    return hostType(value)
end
safe.rawequal = function(a, b)
    if vectorValues[a] and vectorValues[b] then return vectorValues[a] == vectorValues[b] end
    return hostRawequal(a, b)
end

local types = setmetatable({}, {__mode="k"})
local runService, gameValue, keyA = newproxy(true), newproxy(true), newproxy(true)
types[runService], types[gameValue], types[keyA] = "Instance", "Instance", "EnumItem"
local runMt, gameMt, enumMt = hostGetmetatable(runService), hostGetmetatable(gameValue), hostGetmetatable(keyA)
runMt.__index = function(_, key)
    if key == "ClassName" then return "RunService" end
    error(tostring(key).." is not a valid member of RunService", 2)
end
local getService = function(_, name)
    if name == "RunService" then return runService end
    error("Unsupported bootstrap service: "..tostring(name), 2)
end
gameMt.__index = function(_, key)
    if key == "ClassName" then return "DataModel" end
    if key == "GetService" then return getService end
    error(tostring(key).." is not a valid member of DataModel", 2)
end
enumMt.__index = function(_, key)
    if key == "Value" then return 97 end
    if key == "Name" then return "A" end
    error("Unsupported bootstrap Enum member: "..tostring(key), 2)
end
runMt.__metatable, gameMt.__metatable, enumMt.__metatable = metaName, metaName, metaName
safe.game, safe.Enum = gameValue, {KeyCode={A=keyA}}
safe.getmetatable = function(value)
    if vectorValues[value] or hostType(value) == "vector" then return metaName end
    return hostGetmetatable(value)
end
safe.typeof = function(value)
    if vectorValues[value] then return "Vector3" end
    local named = types[value] or models.typeOf(value)
    if named then return named end
    local kind = hostTypeof(value)
    return kind == "vector" and "Vector3" or kind
end

-- Capture a typed graph; table identity, sparse keys and binary strings survive.
-- Never run a table's metamethods while inspecting it.
local function hex(s)
    return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end
local function quote(s)
    return '"'..s:gsub('[%z\1-\31\\"]', function(c)
        return string.format("\\u%04x", string.byte(c))
    end)..'"'
end
local arrays = setmetatable({}, {__mode="k"})
local function json(value)
    local kind = hostType(value)
    if kind == "string" then return quote(value) end
    if kind == "number" or kind == "boolean" then return tostring(value) end
    local parts = {}
    if arrays[value] or #value > 0 then
        for i=1,#value do parts[i] = json(value[i]) end
        return "["..table.concat(parts, ",").."]"
    end
    for k,v in hostNext,value do parts[#parts+1] = quote(k)..":"..json(v) end
    return "{"..table.concat(parts, ",").."}"
end
local captured = false
safe.__flow_capture = function(proto, state)
    assert(not captured, "duplicate Flow VM capture")
    captured = true
    local ids, pending, nodes = {}, {}, {}
    arrays[nodes] = true
    local bytes = 0
    local function encode(value)
        local kind = hostType(value)
        if kind == "table" then
            local id = ids[value]
            if not id then
                id = #pending+1
                assert(id <= 4096, "Flow VM graph table limit")
                ids[value], pending[id] = id, value
            end
            return {ref=id}
        end
        if kind == "number" then
            if value ~= value then return {kind="number", value="NaN"} end
            if math.abs(value) == math.huge then return {kind="number", value=tostring(value)} end
            return value
        end
        if kind == "boolean" then return value end
        if kind == "string" or kind == "buffer" then
            local raw = kind == "buffer" and buffer.tostring(value) or value
            bytes += #raw
            assert(bytes <= 4*1024*1024, "Flow VM graph byte limit")
            return {kind=kind, bytes=#raw, hex=hex(raw)}
        end
        -- Functions/userdata are evidence only; never call them to serialize.
        return {kind=kind}
    end
    local roots = {prototype=encode(proto), state=encode(state)}
    local cursor, entries = 1, 0
    while cursor <= #pending do
        local node = {id=cursor, entries={}}
        arrays[node.entries] = true
        for k,v in hostNext,pending[cursor] do
            entries += 1
            assert(entries <= 100000, "Flow VM graph entry limit")
            node.entries[#node.entries+1] = {key=encode(k), value=encode(v)}
        end
        nodes[cursor], cursor = node, cursor+1
    end
    hostPrint("__FLOWVM_GRAPH__"..json({format_version=1, roots=roots, nodes=nodes}))
end

local guest = assert(loadstring(__GUEST_SOURCE, "=FlowVM"))
local handler = function(e) return tostring(e).."\n"..debug.traceback() end
-- Remove the host environment from reachable Luau stack frames.
for _,fn in {runMt.__index, gameMt.__index, enumMt.__index, getService,
    safe.typeof, safe.getmetatable, safe.type, safe.rawequal, safe.__flow_capture,
    v3, hex, quote, json, handler, guest} do hostSetfenv(fn, safe) end
hostSetfenv(0, safe)
hostSetfenv(1, safe)
local ok, result = xpcall(guest, handler)
hostPrint("__FLOWVM_STATUS__", ok, captured, result)
