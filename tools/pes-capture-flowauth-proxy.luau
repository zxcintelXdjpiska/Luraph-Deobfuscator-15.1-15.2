-- Run before the loader. The first downloaded source and subsequent
-- loadstring calls through proxyEnv are saved in the executor workspace.
local realLoadstring = loadstring
local baseEnv = getfenv()
local write = writefile
local exists = isfile
local protect = pcall
local report = warn
local setEnvironment = setfenv
local pack = table.pack
local unpackValues = table.unpack
local valueType = type
local firstArgument = select
local stringify = tostring
local idx = 0
local proxyEnv

local function captureLoadstring(...)
    local chunk = firstArgument(1, ...)
    if valueType(chunk) == "string" then
        local filename
        repeat
            filename = "loadstring" .. stringify(idx) .. ".txt"
            idx += 1
        until valueType(exists) ~= "function" or not exists(filename)

        local ok, reason = protect(write, filename, chunk)
        if ok then
            report("[capture] saved " .. filename)
        else
            report("[capture] could not save " .. filename .. ": " .. stringify(reason))
        end
    end

    local result = pack(realLoadstring(...))
    if valueType(result[1]) == "function" then
        setEnvironment(result[1], proxyEnv)
    end
    return unpackValues(result, 1, result.n)
end

proxyEnv = setmetatable({}, {
    __index = function(_, key)
        if key == "loadstring" then
            return captureLoadstring
        end
        return baseEnv[key]
    end,
    __newindex = function(_, key, value)
        baseEnv[key] = value
    end,
})

local source = game:HttpGet("https://flowauth.net/v1/loaders/e2b3d9f2142ed654c07d394042140cfd.lua")
local loader, reason = captureLoadstring(source, "=FlowAuthLoader")
if not loader then
    error(reason, 0)
end
return loader()
