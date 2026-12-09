-- Install once in a clean executor session, before the loader.
-- Preserves argument count. Compatibility with a loader's checks is unverified.
local original = loadstring
local index = 0
local write = writefile
local protect = pcall
local valueType = type
local firstArgument = select
local stringify = tostring

getgenv().loadstring = newcclosure(function(...)
    local chunk = firstArgument(1, ...)
    if valueType(chunk) == "string" then
        local filename = "loadstring" .. stringify(index) .. ".txt"
        index += 1
        -- A failed dump must not prevent the original compiler from running.
        protect(write, filename, chunk)
    end
    return original(...)
end)
