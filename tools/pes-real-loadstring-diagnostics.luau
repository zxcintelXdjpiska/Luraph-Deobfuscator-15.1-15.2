-- Run in a clean REAL session before installing a loadstring capture.
-- Tests local wrappers; does not replace the global compiler.
local compiler = loadstring
local createCClosure = newcclosure
local protect = pcall
local pack = table.pack
local unpackValues = table.unpack
local lines = {}

local function record(message)
    lines[#lines + 1] = message
    print(message)
end

local function summarize(values)
    local items = {}
    for index = 1, values.n do
        local value = values[index]
        if type(value) == "string" then
            items[index] = string.format("%q", value)
        elseif type(value) == "boolean" or type(value) == "number" then
            items[index] = tostring(value)
        else
            items[index] = type(value)
        end
    end
    return "count=" .. tostring(values.n) .. " [" .. table.concat(items, ", ") .. "]"
end

local implementations = {
    { name = "original", fn = compiler },
    {
        name = "Lua varargs",
        fn = function(...)
            return compiler(...)
        end,
    },
}

if type(createCClosure) == "function" then
    for _, specification in {
        {
            name = "newcclosure named argument",
            fn = function(chunk, ...)
                return compiler(chunk, ...)
            end,
        },
        {
            name = "newcclosure varargs",
            fn = function(...)
                return compiler(...)
            end,
        },
    } do
        local ok, wrapped = protect(createCClosure, specification.fn)
        if ok and type(wrapped) == "function" then
            implementations[#implementations + 1] = { name = specification.name, fn = wrapped }
        else
            record(specification.name .. " creation failed: " .. tostring(wrapped))
        end
    end
else
    record("newcclosure is unavailable in this session")
end

local cases = {
    { name = "no arguments", arguments = { n = 0 } },
    { name = "explicit nil", arguments = { n = 1 } },
    { name = "table", arguments = { {}, n = 1 } },
    { name = "boolean", arguments = { false, n = 1 } },
    { name = "valid source", arguments = { "return 7", "=RealCaptureProbe", n = 2 } },
    { name = "syntax error", arguments = { "local =", "=RealCaptureProbe", n = 2 } },
}

record("REAL loadstring compatibility diagnostic")
for _, case in cases do
    record("CASE " .. case.name)
    for _, implementation in implementations do
        record("CALL " .. implementation.name)
        local result = pack(protect(implementation.fn, unpackValues(case.arguments, 1, case.arguments.n)))
        record("RESULT " .. implementation.name .. " " .. summarize(result))
    end
end

if type(writefile) == "function" then
    local ok, reason = protect(writefile, "real-loadstring-diagnostics.txt", table.concat(lines, "\n") .. "\n")
    record(ok and "Saved real-loadstring-diagnostics.txt" or "Could not save diagnostic: " .. tostring(reason))
end
