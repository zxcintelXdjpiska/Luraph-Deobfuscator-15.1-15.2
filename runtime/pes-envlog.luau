--!nocheck
--[[
        envlog.luau - dynamic deobfuscation runtime (fake Roblox/executor environment).

        The Luraph VM cannot be read statically in any useful way (its bytecode is
        encrypted and its interpreter is split into hundreds of flattened state
        machine fragments), but everything the protected script *does* has to go
        through the environment it runs in. This runtime executes the script against
        a fake Roblox environment made of logging proxies and reconstructs readable
        Luau from the observed operations.

        harness.build_harness prepends locals before this file, e.g.:
                __SOURCE  : string  - the protected script
                __CONFIG  : table   - options (see CFG below)
]]

local CFG = __CONFIG or {}
local SPIN = nil   -- dispatch counter shared with the injected VM guard
WD_STARTED, WD_TRIPPED = nil, nil   -- wall-clock watchdog state (see checkBudget)
local MAX_STMTS = CFG.max_stmts or 250000
local MAX_BLOCK = CFG.max_block or 25000
local MAX_WAITS = CFG.max_waits or 50
local MAX_DEPTH = CFG.max_depth or 24
local TIME_BUDGET = CFG.time_budget or 30

-- untouched references to the real globals
local R = {
        type = type, typeof = typeof, tostring = tostring, tonumber = tonumber,
        pairs = pairs, ipairs = ipairs, next = next, select = select,
        rawget = rawget, rawset = rawset, rawequal = rawequal, rawlen = rawlen,
        setmetatable = setmetatable, getmetatable = getmetatable,
        pcall = pcall, xpcall = xpcall, error = error,
        getfenv = __RAW.getfenv, setfenv = __RAW.setfenv, loadstring = __RAW.loadstring,
        newproxy = newproxy, print = print, clock = os.clock,
        unpack = table.unpack, insert = table.insert, concat = table.concat,
        remove = table.remove, fmt = string.format, rep = string.rep,
        gsub = string.gsub, match = string.match, byte = string.byte,
        sub = string.sub, find = string.find, sort = table.sort,
        floor = math.floor, huge = math.huge, max = math.max,
        -- real (non-emulated) coroutine driver for the runtime's own heartbeat
        realSpawn = coroutine.wrap,
        -- Optional embedding boundaries. Never exposed in the script globals.
        hostBridge = CFG.native_host ~= false and __RAW.nativeBridge or nil,
        hostResume = CFG.native_host ~= false and __RAW.rootResume or nil,
        hostHook = CFG.native_host ~= false and __RAW.nativeHook or nil,
        hostFlush = CFG.native_host ~= false and __RAW.nativeFlush or nil,
        nativeSetfenv = CFG.native_host ~= false and __RAW.nativeSetfenv or nil,
        currentThread = CFG.native_host ~= false and __RAW.guestThread or coroutine.running,
}
-- real JSON for HttpService (CFG.real_json): a pure-Luau HttpService-style
-- impl. Proxy answers poison scripts that parse server responses field by
-- field; with the flag set, JSONEncode/JSONDecode run this impl instead.
-- Lives on R (no extra top-level local: the chunk is at Luau's 200-local limit)
R.json = (function()
        local JSONESC = {['"'] = '\\"', ['\\'] = '\\\\', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t', ['\b'] = '\\b', ['\f'] = '\\f'}
        local function encodeString(s)
                return '"' .. string.gsub(s, '[%c"\\]', function(c)
                        return JSONESC[c] or string.format("\\u%04x", string.byte(c))
                end) .. '"'
        end
        local function encode(v, seen)
                local t = type(v)
                if v == nil then return "null" end
                if t == "boolean" then return v and "true" or "false" end
                if t == "number" then
                        if v ~= v or v == math.huge or v == -math.huge then return "null" end
                        if v == math.floor(v) and math.abs(v) < 2 ^ 53 then
                                return string.format("%d", v)
                        end
                        return tostring(v)
                end
                if t == "string" then return encodeString(v) end
                if t == "table" then
                        if seen[v] then error("cannot encode recursive table", 2) end
                        seen[v] = true
                        local n = 0
                        local isArr = true
                        for k in pairs(v) do
                                if type(k) ~= "number" or k % 1 ~= 0 or k < 1 then
                                        isArr = false
                                else
                                        n = n + 1
                                end
                        end
                        local parts = {}
                        if isArr and n > 0 then
                                for i = 1, n do
                                        parts[i] = encode(v[i], seen)
                                end
                                seen[v] = nil
                                return "[" .. table.concat(parts, ",") .. "]"
                        end
                        local keys = {}
                        for k in pairs(v) do
                                if type(k) == "string" or type(k) == "number" then
                                        keys[#keys + 1] = k
                                end
                        end
                        table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
                        for i, k in ipairs(keys) do
                                parts[i] = encodeString(tostring(k)) .. ":" .. encode(v[k], seen)
                        end
                        seen[v] = nil
                        return "{" .. table.concat(parts, ",") .. "}"
                end
                error("cannot encode value of type " .. t, 2)
        end
        local function decode(s, pos)
                pos = pos or 1
                local function skipWs(p)
                        while p <= #s do
                                local c = string.sub(s, p, p)
                                if c == " " or c == "\t" or c == "\n" or c == "\r" then p = p + 1 else break end
                        end
                        return p
                end
                local parseValue
                local function parseString(p)
                        p = p + 1
                        local buf = {}
                        while p <= #s do
                                local c = string.sub(s, p, p)
                                if c == '"' then
                                        return table.concat(buf), p + 1
                                elseif c == "\\" then
                                        local e = string.sub(s, p + 1, p + 1)
                                        if e == "u" then
                                                local hex = string.sub(s, p + 2, p + 5)
                                                local code = tonumber(hex, 16)
                                                p = p + 6
                                                if code < 0x80 then
                                                        buf[#buf + 1] = string.char(code)
                                                elseif code < 0x800 then
                                                        buf[#buf + 1] = string.char(0xC0 + math.floor(code / 64), 0x80 + code % 64)
                                                else
                                                        buf[#buf + 1] = string.char(0xE0 + math.floor(code / 4096),
                                                                0x80 + math.floor(code / 64) % 64, 0x80 + code % 64)
                                                end
                                        else
                                                local map = { n = "\n", t = "\t", r = "\r", b = "\b", f = "\f", ['"'] = '"', ["\\"] = "\\", ["/"] = "/" }
                                                buf[#buf + 1] = map[e] or e
                                                p = p + 2
                                        end
                                else
                                        buf[#buf + 1] = c
                                        p = p + 1
                                end
                        end
                        error("unterminated string", 0)
                end
                parseValue = function(p)
                        p = skipWs(p)
                        local c = string.sub(s, p, p)
                        if c == '"' then
                                return parseString(p)
                        elseif c == "{" then
                                local obj = {}
                                p = skipWs(p + 1)
                                if string.sub(s, p, p) == "}" then return obj, p + 1 end
                                while true do
                                        p = skipWs(p)
                                        local k
                                        k, p = parseString(p)
                                        p = skipWs(p)
                                        if string.sub(s, p, p) ~= ":" then error("expected :", 0) end
                                        local v
                                        v, p = parseValue(p + 1)
                                        obj[k] = v
                                        p = skipWs(p)
                                        local d = string.sub(s, p, p)
                                        if d == "," then p = p + 1
                                        elseif d == "}" then return obj, p + 1
                                        else error("expected , or }", 0) end
                                end
                        elseif c == "[" then
                                local arr = {}
                                p = skipWs(p + 1)
                                if string.sub(s, p, p) == "]" then return arr, p + 1 end
                                while true do
                                        local v
                                        v, p = parseValue(p)
                                        arr[#arr + 1] = v
                                        p = skipWs(p)
                                        local d = string.sub(s, p, p)
                                        if d == "," then p = p + 1
                                        elseif d == "]" then return arr, p + 1
                                        else error("expected , or ]", 0) end
                                end
                        elseif string.sub(s, p, p + 3) == "true" then
                                return true, p + 4
                        elseif string.sub(s, p, p + 4) == "false" then
                                return false, p + 5
                        elseif string.sub(s, p, p + 3) == "null" then
                                return nil, p + 4
                        else
                                local num = string.match(s, "^%-?%d+%.?%d*[eE]?%+?%-?%d*", p)
                                if not num or num == "" then
                                        num = string.match(s, "^%-?%d+", p)
                                end
                                if num and num ~= "" then
                                        return tonumber(num), p + #num
                                end
                                error("unexpected character at " .. p .. ": " .. string.sub(s, p, p + 10), 0)
                        end
                end
                return parseValue(pos)
        end
        local function jd(s)
                if type(s) == "buffer" then s = buffer.tostring(s) end
                return decode(tostring(s))
        end
        return { encode = function(v) return encode(v, {}) end, decode = jd }
end)()
local REAL_G = R.getfenv(0)
local HARNESS_SRC0 = debug.info(1, "s")

-- Sandbox note: this file runs as the body of a function the driver builds
-- around it (see harness.build_harness) and that function's environment is a
-- stdlib-only shield (no loadstring, no getfenv/setfenv, no _G). That shields
-- every frame a script can reach by climbing the Lua stack with getfenv(2+)
-- -- the runner coroutine body and any metamethod callback we call into --
-- whose environment would otherwise be the real globals. __SOURCE/__CONFIG/
-- __MARK/etc. are parameters of that wrapper, so they are upvalues here and
-- invisible to getfenv (which only hands out environment tables). A wrapper
-- on E.getfenv itself would be simpler, but it would add a frame on every VM
-- call, which Luraph notices through the position in its stack-overflow
-- probe's error message.

-- Per-run protocol nonce (the driver passes `__MARK` to the wrapper): every
-- \0-protocol marker printed below carries it. The analyzed script never
-- learns the nonce, so it cannot forge "\0PROTOS", "\0ENVLOG-END" etc. --
-- not through a leaked real print, and not through crafted error strings
-- embedded in the report (the drivers parse only nonce-tagged lines).
local MARK = "\0" .. (__MARK or "")

-- Protocol constants shared with the drivers (length_hash keys, see srcKey and
-- the loadstring chunk gate below). The defaults here are overwritten from
-- protocol.json by the harness builders on every run; keep them identical to
-- it (test/protocol_test.py verifies, and standalone Studio runs rely on the
-- baked-in values).
local PROTO = { hash_mult = 31, hash_mod = 2147483648, hash_stride = 4096, chunk_min = 4096 }

-- native mode: the harness runs inside Roblox itself (Studio). Pure engine
-- objects then get a real twin, so values the engine computes (Path2D curve
-- math, datatype arithmetic, ...) are bit-exact. Output is collected and
-- returned by the chunk instead of printed.
local NATIVE = CFG.native and R.typeof(REAL_G.game) == "Instance"
local OUTBUF = {}
if NATIVE then
        R.print = function(...)
                local t = table.pack(...)
                for i = 1, t.n do t[i] = R.tostring(t[i]) end
                R.insert(OUTBUF, R.concat(t, "\t", 1, t.n))
                -- debug traces can be huge: keep only the tail (print_tail lines)
                if CFG.print_tail and #OUTBUF > 2 * CFG.print_tail then
                        OUTBUF = table.move(OUTBUF, #OUTBUF - CFG.print_tail + 1, #OUTBUF, 1, {})
                end
        end
end
local START = R.clock()

-- sentinels used to unwind the script
local LOOP = R.setmetatable({}, { __tostring = function() return "<envlog: loop truncated>" end })
local ABORT = R.setmetatable({}, { __tostring = function() return "<envlog: budget exhausted>" end })
local TAMPER = R.setmetatable({}, { __tostring = function() return "<envlog: anti-tamper suppressed>" end })
local ABORT_REASON = nil
local tamperCount = 0
local TRIGGER, noteTrigger = nil, nil

---------------------------------------------------------------------------
-- output model
--   block = { lines = { stmt... }, waits = {...} }
--   stmt  = { text = "tokenised text" }
--         | { call = "tokenised call", res = proxy }
--         | { header = "tokenised", block = block }
--   Proxies are embedded in text as \1<id>\2, captured functions as \3<id>\4
--   so names can be decided after the run (only values that are actually used
--   get a local).
---------------------------------------------------------------------------
local ROOT = { lines = {}, waits = {} }
local STACK = { ROOT }
local stmtCount = 0

-- proto attribution (for folding repeated helpers, see fold.py): every
-- statement records which script functions (Luraph protos) were on the Lua
-- stack when it was emitted, outermost first, as "pid:invocation,...".
-- pf: closure -> proto (filled where Luraph makes closures), pid: proto -> id,
-- plast: id -> number of its latest entry (tells invocations apart)
local CHAIN = { pf = nil, pid = nil, plast = nil }
function CHAIN.get()
        local pf, pid, plast = CHAIN.pf, CHAIN.pid, CHAIN.plast
        local parts = {}
        local chainIds = {}
        local lvl = 3
        local inner = nil
        while true do
                local f = debug.info(lvl, "f")
                if f == nil then break end
                local proto = pf[f]
                local id = proto and pid[proto]
                if id then
                        if id == 1 and #parts > 0 then inner = parts[1] end
                        R.insert(parts, 1, id .. ":" .. R.tostring(plast[id]))
                        R.insert(chainIds, 1, id)
                end
                lvl += 1
        end
        -- the function the first proto (the VM root) called last: the script's
        -- main function when Luraph's bootstrap and the script share one VM
        -- (not a bootstrap probe helper: after it ran, the root itself emits more)
        CHAIN.seen = CHAIN.seen or {}
        if inner and parts[1] == "1:" .. R.tostring(plast[1]) then
                local c = R.tonumber(R.match(inner, "^(%d+):"))
                CHAIN.rootCallee = c
                CHAIN.seen[c] = CHAIN.seen[c] or "ok"
        elseif #parts == 1 and R.match(parts[1], "^1:") then
                for c in R.next, CHAIN.seen do CHAIN.seen[c] = "probe" end
        elseif #parts > 1 and not R.match(parts[1], "^1:") and not CHAIN.rootCallee then
                local c = R.tonumber(R.match(parts[1], "^(%d+):"))
                if c then
                        CHAIN.rootCallee = c
                        CHAIN.seen[c] = "ok"
                end
        end
        CHAIN.hits = CHAIN.hits or {}
        CHAIN.edges = CHAIN.edges or {}
        CHAIN.chains = CHAIN.chains or {}
        for _, id in R.ipairs(chainIds) do CHAIN.hits[id] = (CHAIN.hits[id] or 0) + 1 end
        for i = 1, #chainIds - 1 do
                local edge = R.tostring(chainIds[i]) .. ":" .. R.tostring(chainIds[i + 1])
                CHAIN.edges[edge] = (CHAIN.edges[edge] or 0) + 1
        end
        local chainKey = R.concat(parts, ",")
        if chainKey ~= "" then CHAIN.chains[chainKey] = (CHAIN.chains[chainKey] or 0) + 1 end
        return R.concat(parts, ",")
end

local function curBlock()
        return STACK[#STACK]
end

local abortHits = 0
-- Wall-clock watchdog for the run section. A polymorph that spins in pure VM code
-- never reaches emit()/checkBudget(), so a deadline inside the traced script is
-- useless; the run section is driven from outside by `__RUN`'s wrapper (see the
-- end of this file), which calls this to hand the stuck thread an abort.
-- The thread can only act on the abort at a yield point, so the wrapper stops
-- waiting afterwards and the partially collected trace is what gets reported.
R.wdTrip = function(co)
        ABORT_REASON = ABORT_REASON
                or "the script stopped reacting to the environment (wall-clock watchdog)"
        if coroutine.status(co) == "suspended" then
                local ok, res = coroutine.resume(co, ABORT)
                if ok and coroutine.status(co) == "suspended" then
                        -- it yielded instead of unwinding: keep it suspended so
                        -- its trace is not lost, the wrapper simply stops.
                        return false
                end
        end
        return true
end
R.watchdog = function(co)
        local deadline = R.clock() + TIME_BUDGET
        while R.clock() < deadline do
                if coroutine.status(co) ~= "suspended" then return false end
                coroutine.yield()
        end
        if coroutine.status(co) ~= "suspended" then return false end
        ABORT_REASON = ABORT_REASON
                or "the script stopped reacting to the environment (wall-clock watchdog)"
        WD_TRIPPED = true
        -- hand the script's thread an abort; it surfaces as a normal yield/error
        coroutine.resume(co, ABORT)
        return true
end
local function checkBudget()
        if CHAIN.unlimited then return end
        if ABORT_REASON then
                -- the script's pcall swallowed the abort and it kept going (a loop
                -- around pcall): leave its thread by yielding (runInBlock / the main
                -- runner treat an ABORT yield as the abort)
                abortHits += 1
                if abortHits > 1 and (__RAW.nativeYieldable or coroutine.isyieldable)() then coroutine.yield(ABORT) end
                R.error(ABORT, 0)
        end
        if stmtCount > MAX_STMTS then
                ABORT_REASON = "statement limit reached"
                R.error(ABORT, 0)
        end
        local now = R.clock()
        if now - START > TIME_BUDGET then
                ABORT_REASON = "time budget exhausted"
                R.error(ABORT, 0)
        end
        if WD_TRIPPED then
                if (__RAW.nativeYieldable or coroutine.isyieldable)() then coroutine.yield(ABORT) end
                R.error(ABORT, 0)
        end
        -- heartbeat: emitted from the run loop and from statement emission, so a
        -- run without one for a while is stuck in code that never records
        -- (a spinning VM loop or a tamper pause)
        if CFG.heartbeat then
                R.heartbeatTick(now)
                if CFG._hbVerdict then R.error(ABORT, 0) end
        end
end

local function emit(stmt)
        checkBudget()
        if CHAIN.syncGenv and not CHAIN.syncing then CHAIN.syncGenv() end
        local b = curBlock()
        if b.stopped then
                b.stopped += 1
                if b.stopped > 200 then
                        ABORT_REASON = "a stopped loop kept running (its error was caught by the script)"
                        R.error(ABORT, 0)
                end
                R.error(LOOP, 0)
        end
        stmtCount += 1
        if CHAIN.pf then stmt.chain = CHAIN.get() end
        R.insert(b.lines, stmt)
        -- flat per-thread tape (see onWait): the loop detector must see through
        -- blocks that never closed (a `for` over a stand-in object left by `break`)
        for i = #STACK, 1, -1 do
                local rb = STACK[i]
                if rb.isRoot or i == 1 then
                        rb.tape = rb.tape or {}
                        R.insert(rb.tape, { stmt = stmt, block = b })
                        break
                end
        end
        if #b.lines > MAX_BLOCK then
                R.insert(b.lines, { text = "-- [envlog] block truncated after " .. MAX_BLOCK .. " statements" })
                b.stopped = 0
                R.error(LOOP, 0)
        end
        return stmt
end

local function comment(s)
        return emit({ text = "-- " .. s })
end

---------------------------------------------------------------------------
-- proxies
---------------------------------------------------------------------------
local INFO = R.setmetatable({}, { __mode = "k" })
local BYID = {}
local nextId = 0
local PMT = {} -- shared metamethods, copied into each proxy's own metatable
local isMethodName, methodFn
local METHODP_REF

local function isP(v)
        return R.type(v) == "userdata" and INFO[v] ~= nil
end

local function newP(info)
        nextId += 1
        info.id = nextId
        info.children = {}
        info.props = {}
        local p = R.newproxy(true)
        local mt = R.getmetatable(p)
        if info.tname == "SharedTable" then info.sharedMetatable = mt end
        for k, f in PMT do
                mt[k] = f
        end
        INFO[p] = info
        BYID[nextId] = p
        return p
end

local function tok(p)
        return "\1" .. INFO[p].id .. "\2"
end

local function isIdent(s)
        return R.type(s) == "string" and R.match(s, "^[%a_][%w_]*$") ~= nil and not ({
                ["and"] = 1, ["break"] = 1, ["do"] = 1, ["else"] = 1, ["elseif"] = 1, ["end"] = 1,
                ["false"] = 1, ["for"] = 1, ["function"] = 1, ["if"] = 1, ["in"] = 1, ["local"] = 1,
                ["nil"] = 1, ["not"] = 1, ["or"] = 1, ["repeat"] = 1, ["return"] = 1, ["then"] = 1,
                ["true"] = 1, ["until"] = 1, ["while"] = 1, ["continue"] = 1,
        })[s]
end

local function quote(s)
        local out = R.gsub(s, '[%c"\\\128-\255]', function(c)
                if c == "\n" then return "\\n" end
                if c == "\t" then return "\\t" end
                if c == "\r" then return "\\r" end
                if c == '"' then return '\\"' end
                if c == "\\" then return "\\\\" end
                local b = R.byte(c)
                -- escape EVERYTHING non-printable as decimal: binary blobs
                -- (e.g. _bsdata0) must survive the UTF-8 stdout pipe losslessly
                return "\\" .. b
        end)
        return '"' .. out .. '"'
end

local function fmtNumber(n)
        if n ~= n then return "0/0" end
        if n == R.huge then return "math.huge" end
        if n == -R.huge then return "-math.huge" end
        if n == R.floor(n) and n > -1e15 and n < 1e15 then
                return R.fmt("%d", n)
        end
        local s = R.fmt("%.14g", n)
        if R.tonumber(s) ~= n then s = R.fmt("%.17g", n) end
        return s
end

local fmt -- forward
local genvTable -- forward
local GENVNAME = R.setmetatable({}, { __mode = "k" }) -- getgenv()-style table -> label
local captureFunction -- forward
local FNAME = R.setmetatable({}, { __mode = "k" }) -- native-looking function -> source text
local CFUNCS = R.setmetatable({}, { __mode = "k" }) -- functions that must pass as C closures
local CNAME = R.setmetatable({}, { __mode = "k" }) -- their debug.info "n" names
local THREADP = R.setmetatable({}, { __mode = "k" }) -- spawned thread -> proxy used when printing it

-- getfenv(cfunction) returns the calling thread's globals in Roblox, but our
-- stand-ins for C functions are Lua closures whose environment is the harness.
-- So each one is handed out as a trampoline without globals whose environment
-- is set to the script's globals once they exist (same source as the harness,
-- so stack views still collapse it).
local MKTRAMP = R.loadstring("local impl = ... return function(...) return impl(...) end", "=" .. HARNESS_SRC0)
local TRAMPS = {}
local TRAMP_ENV = nil
local function tramp(impl, name)
        if R.hostBridge then return R.hostBridge(impl, name) end
        local t = MKTRAMP(impl)
        if TRAMP_ENV then R.setfenv(t, TRAMP_ENV) else R.insert(TRAMPS, t) end
        return t
end

local function keySuffix(k)
        if isIdent(k) then
                return "." .. k
        end
        return "[" .. fmt(k) .. "]"
end

local ENV -- forward

function fmt(v, depth, seen)
        local t = R.type(v)
        if t == "nil" then return "nil" end
        if t == "boolean" then return R.tostring(v) end
        if t == "number" then return fmtNumber(v) end
        if t == "string" then return quote(v) end
        if t == "userdata" then
                if INFO[v] then return tok(v) end
                return "nil --[[userdata]]"
        end
        if t == "function" then
                if FNAME[v] then return FNAME[v] end
                if METHODP_REF and METHODP_REF[v] then return tok(METHODP_REF[v]) end
                return captureFunction(v)
        end
        if t == "table" then
                if v == ENV then return "getfenv()" end
                if GENVNAME[v] then return GENVNAME[v] end
                depth = depth or 0
                seen = seen or {}
                if seen[v] then return "{ --[[cycle]] }" end
                if depth > 6 then return "{ --[[...]] }" end
                seen[v] = true
                local parts = {}
                local n = 0
                for i = 1, 1e9 do
                        local x = R.rawget(v, i)
                        if x == nil then break end
                        n = i
                        R.insert(parts, fmt(x, depth + 1, seen))
                end
                local keys = {}
                for k in R.next, v do
                        if not (R.type(k) == "number" and k >= 1 and k <= n and k % 1 == 0) then
                                R.insert(keys, k)
                        end
                end
                -- hash order is lost; use the order people write: title first, callbacks last
                local function rank(k)
                        local x = R.rawget(v, k)
                        if R.type(x) == "function" then return 4 end
                        if k == "Title" or k == "Name" or k == "Text" then return 1 end
                        if k == "Desc" or k == "Description" or k == "Content" then return 2 end
                        return 3
                end
                R.sort(keys, function(a, b)
                        local ta, tb = R.type(a), R.type(b)
                        if ta ~= tb then return ta < tb end
                        if ta == "string" then
                                local ra, rb = rank(a), rank(b)
                                if ra ~= rb then return ra < rb end
                                return a < b
                        end
                        if ta == "number" then return a < b end
                        return false
                end)
                for _, k in keys do
                        local key = isIdent(k) and k or ("[" .. fmt(k, depth + 1, seen) .. "]")
                        local x = R.rawget(v, k)
                        -- UI library callbacks also get a run with `false` (see captureFunction)
                        if k == "Callback" and R.type(x) == "function" then CFG._cbtry = true end
                        R.insert(parts, key .. " = " .. fmt(x, depth + 1, seen))
                        CFG._cbtry = nil
                end
                seen[v] = nil
                if #parts == 0 then return "{}" end
                local flat = "{ " .. R.concat(parts, ", ") .. " }"
                if #flat <= 100 and not R.find(flat, "\3", 1, true) then return flat end
                local ind = R.rep("\t", depth + 1)
                return "{\n" .. ind .. R.concat(parts, ",\n" .. ind) .. "\n" .. R.rep("\t", depth) .. "}"
        end
        if t == "vector" then
                return "Vector3.new(" .. fmtNumber(v.x) .. ", " .. fmtNumber(v.y) .. ", " .. fmtNumber(v.z) .. ")"
        end
        if t == "buffer" then return "buffer.create(" .. buffer.len(v) .. ")" end
        if t == "thread" and THREADP[v] then return tok(THREADP[v]) end
        return "nil --[[" .. t .. "]]"
end

local function fmtArgs(...)
        local n = R.select("#", ...)
        local parts = {}
        for i = 1, n do
                parts[i] = fmt((R.select(i, ...)))
        end
        return R.concat(parts, ", ")
end

-- proxy constructors ------------------------------------------------------
local function globalP(name, tname)
        return newP({ kind = "name", name = name, tname = tname or "Instance" })
end

local function exprP(text, tname, hint)
        return newP({ kind = "expr", text = text, tname = tname or "Instance", hint = hint })
end

---------------------------------------------------------------------------
-- Roblox API data (gen_roblox.py): enums with values and, per class, which
-- names are methods, events and properties
---------------------------------------------------------------------------
local API = { enums = {}, classes = {} }
do
        local src = __ROBLOX or { enums = "", classes = "" }
        for ename, items in string.gmatch(src.enums, "([%w_]+):([^;]*)") do
                local e = { name = ename, items = {}, byName = {}, byValue = {} }
                for iname, v in string.gmatch(items, "([%w_]+)=(%-?%d+)") do
                        local item = { Name = iname, Value = R.tonumber(v) }
                        R.insert(e.items, item)
                        e.byName[iname] = item
                        if e.byValue[item.Value] == nil then e.byValue[item.Value] = item end
                end
                API.enums[ename] = e
        end
        for cname, super, fns, evs, props in string.gmatch(src.classes, "([%w_]+)<([%w_]*)|([^|]*)|([^|]*)|([^;]*)") do
                local c = { super = super ~= "" and super or nil, m = {}, e = {}, p = {} }
                for x in string.gmatch(fns, "[^,]+") do c.m[x] = true end
                for x in string.gmatch(evs, "[^,]+") do c.e[x] = true end
                for x in string.gmatch(props, "[^,]+") do
                        local name, vt = R.match(x, "^([^:]+):?(.*)$")
                        c.p[name] = vt ~= "" and vt or true
                end
                API.classes[cname] = c
        end
end

local function memberKind(cls, k)
        local guard = 0
        while cls and guard < 32 do
                guard += 1
                local c = API.classes[cls]
                if not c then return nil end
                if c.m[k] then return "method" end
                if c.e[k] then return "event" end
                if c.p[k] then return "prop" end
                cls = c.super
        end
        return nil
end

-- value type of a property ("float", "Vector3", ...) or nil
local function propType(cls, k)
        local guard = 0
        while cls and guard < 32 do
                guard += 1
                local c = API.classes[cls]
                if not c then return nil end
                local v = c.p[k]
                if v then return v ~= true and v or nil end
                cls = c.super
        end
        return nil
end

-- Unknown values must still behave like their type: Luau refuses to compare
-- a userdata with a number before looking at metamethods, so numeric
-- properties and datatype components are plain numbers (plausible defaults).
local NUMERIC_T = { float = true, double = true, int = true, int64 = true, int32 = true, int16 = true, number = true }
local NUM_DEFAULT = { Health = 100, MaxHealth = 100, WalkSpeed = 16, JumpPower = 50, JumpHeight = 7.2,
	HipHeight = 2, Gravity = 196.2, FieldOfView = 70, MaxSlopeAngle = 89, TimePosition = 0, Volume = 0.5,
	TimeLength = 1, Speed = 1, Brightness = 1, Range = 16, Size = 1, Shiny = 20 }
local DT_MEMBERS = {
        Vector3 = { X = "n", Y = "n", Z = "n", Magnitude = "n", Unit = "Vector3" },
        Vector2 = { X = "n", Y = "n", Magnitude = "n", Unit = "Vector2" },
        CFrame = { X = "n", Y = "n", Z = "n", Position = "Vector3", p = "Vector3", LookVector = "Vector3",
                RightVector = "Vector3", UpVector = "Vector3", XVector = "Vector3", YVector = "Vector3", ZVector = "Vector3",
                Rotation = "CFrame" },
        UDim2 = { X = "UDim", Y = "UDim", Width = "UDim", Height = "UDim" },
        UDim = { Scale = "n", Offset = "n" },
        Color3 = { R = "n", G = "n", B = "n" },
        NumberRange = { Min = "n", Max = "n" },
        Rect = { Width = "n", Height = "n", Min = "Vector2", Max = "Vector2" },
}

-- class of well-known properties / child names
local PROP_CLASS = {
        LocalPlayer = "Player", Character = "Model", CurrentCamera = "Camera", PlayerGui = "PlayerGui",
        Backpack = "Backpack", PrimaryPart = "Part", HumanoidRootPart = "Part", Head = "Part", Torso = "Part",
        UpperTorso = "MeshPart", LowerTorso = "MeshPart", PlayerScripts = "PlayerScripts", Terrain = "Terrain",
        leaderstats = "Folder", Animator = "Animator",
}

local function childClass(pi, key)
        if R.type(key) ~= "string" then return nil end
        if PROP_CLASS[key] then return PROP_CLASS[key] end
        if pi.className and memberKind(pi.className, key) == "prop" then return nil end
        if API.classes[key] and not API.enums[key] then return key end
        return nil
end

local function indexP(parent, key)
        local pi = INFO[parent]
        local c = pi.children[key]
        if c then return c end
        c = newP({ kind = "index", parent = parent, key = key,
                tname = pi.childT or "Instance",
                hint = R.type(key) == "string" and key or nil, ns = pi.ns,
                className = pi.tname == "Instance" and childClass(pi, key) or nil })
        pi.children[key] = c
        return c
end

-- Enum / EnumType / EnumItem objects with the real names and values
local enumRoot -- set once E.Enum exists
local function enumType(name)
        local c = INFO[enumRoot].children[name]
        if c then return c end
        c = indexP(enumRoot, name)
        INFO[c].tname = "Enum"
        INFO[c].enumName = name
        INFO[c].className = nil
        return c
end
local function enumItem(ename, iname)
        local et = enumType(ename)
        local c = INFO[et].children[iname]
        if c then return c end
        local item = API.enums[ename].byName[iname]
        c = indexP(et, iname)
        local info = INFO[c]
        info.tname = "EnumItem"
        info.enumName = ename
        info.className = nil
        info.props.Name = iname
        info.props.Value = item.Value
        info.props.EnumType = et
        return c
end

---------------------------------------------------------------------------
-- native twins (NATIVE only): proxy -> real engine value. Only pure objects
-- get one (datatypes, GUI instances, Path2D); services, remotes and the rest
-- of the game stay fake, so the script cannot reach the real place.
---------------------------------------------------------------------------
local REALV = R.setmetatable({}, { __mode = "k" })
-- raised by a datatypes.luau model for what it doesn't cover (stay symbolic)
CHAIN.DT_UNSUPPORTED = __ROBLOX and __ROBLOX.datatypes and __ROBLOX.datatypes.UNSUPPORTED
local NOREAL = R.setmetatable({}, { __tostring = function() return "<envlog: no native twin>" end })

local function unwrap(v, depth)
        if isP(v) then
                local r = REALV[v]
                if r ~= nil then return r end
                if INFO[v] and INFO[v].tname == "EnumItem" then return v end
                R.error(NOREAL, 0)
        elseif R.type(v) == "table" and depth < 3 then
                local t = {}
                for k, x in R.pairs(v) do t[unwrap(k, depth + 1)] = unwrap(x, depth + 1) end
                return t
        elseif R.type(v) == "function" or R.type(v) == "thread" then
                R.error(NOREAL, 0) -- never hand script functions to the engine
        end
        return v
end
-- packed args -> packed real args, or nil if something has no twin
local function unwrapArgs(args)
        local ok, out = R.pcall(function()
                local o = { n = args.n }
                for i = 1, args.n do o[i] = unwrap(args[i], 0) end
                return o
        end)
        if ok then return out end
        if out ~= NOREAL then R.error(out, 0) end
        return nil
end
-- is `v` (proxy or plain value) available as a real value?
local function realOf(v)
        if isP(v) then return REALV[v], REALV[v] ~= nil end
        if R.type(v) == "table" or R.type(v) == "function" then return nil, false end
        return v, true
end

local PLAIN_T = { number = true, string = true, boolean = true, ["nil"] = true, vector = true }
local function nativeClass(inst)
        return inst:IsA("GuiBase") or inst:IsA("UIBase")
end
-- turn a real engine value into what the script should see; `text` is the
-- source expression that produced it. Returns (value, true) or (nil, false)
-- when the value cannot be represented (the caller falls back to a proxy).
local function wrapReal(r, text, hint, depth)
        if isP(r) then return r, true end
        local t = R.type(r)
        if PLAIN_T[t] then return r, true end
        local tt = R.typeof(r)
        if tt == "userdata" and not NATIVE then tt = __ROBLOX.datatypes.typeOf(r) or tt end
        if tt == "EnumItem" then
                local ename = R.tostring(r.EnumType)
                if API.enums[ename] and API.enums[ename].byName[r.Name] then return enumItem(ename, r.Name), true end
                return nil, false
        end
        if tt == "Instance" or tt == "RBXScriptSignal" or tt == "RBXScriptConnection" or t == "function" or t == "thread" then
                return nil, false
        end
        if t == "table" then
                if (depth or 0) > 2 then return nil, false end
                local out = {}
                for k, x in R.pairs(r) do
                        local w, ok = wrapReal(x, text .. "[" .. fmt(k) .. "]", hint, (depth or 0) + 1)
                        if not ok then return nil, false end
                        out[k] = w
                end
                return out, true
        end
        local p = exprP(text, tt, hint)
        REALV[p] = r
        return p, true
end
-- give a freshly made datatype proxy its twin: lib[k](...) or lib[k]
-- (offline: a datatypes.luau model value, when that type has a model)
local function attachReal(p, libName, k, call, ...)
        local lib
        if NATIVE then
                lib = REAL_G[libName]
        else
                lib = __ROBLOX and __ROBLOX.datatypes and __ROBLOX.datatypes[libName]
                if R.type(lib) ~= "table" then return end
        end
        if lib == nil then return end
        local u = unwrapArgs(table.pack(...))
        if not u then return end
        local ok, r = R.pcall(function()
                local f = lib[k]
                if call then return f(R.unpack(u, 1, u.n)) end
                return f
        end)
        if ok and r ~= nil and R.type(r) ~= "table" then REALV[p] = r end
        if not ok and r ~= CHAIN.DT_UNSUPPORTED then R.error(r, 0) end
end

---------------------------------------------------------------------------
-- Path2D replay cache: a Studio run records what the engine answered for
-- every Path2D method call; offline runs replay those answers (__P2D).
---------------------------------------------------------------------------
local P2D_LOG = {}
local P2D_MISS = false -- offline run needed a Path2D answer nobody recorded
local function p2dKey(name, args)
        local parts = { name }
        for i = 1, args.n do
                local a = args[i]
                parts[#parts + 1] = R.type(a) == "number" and R.fmt("%.17g", a) or R.tostring(R.typeof(a))
        end
        return R.concat(parts, "|")
end
local function p2dEncode(v)
        local t = R.typeof(v)
        if t == "number" then return R.fmt("n:%.17g", v) end
        if t == "UDim2" then return R.fmt("u:%.17g,%.17g,%.17g,%.17g", v.X.Scale, v.X.Offset, v.Y.Scale, v.Y.Offset) end
        if t == "Vector2" then return R.fmt("v:%.17g,%.17g", v.X, v.Y) end
        if t == "nil" then return "z:" end
        return nil
end
local function p2dDecode(str, text)
        local kind, rest = R.match(str, "^(%a):(.*)$")
        if kind == "n" then return R.tonumber(rest) end
        if kind == "z" then return nil end
        local nums = {}
        for x in string.gmatch(rest, "[^,]+") do nums[#nums + 1] = R.tonumber(x) end
        if kind == "u" then
                local p = exprP(text, "UDim2", "position")
                local xs = exprP(text .. ".X", "UDim", "X")
                INFO[xs].props.Scale, INFO[xs].props.Offset = nums[1], nums[2]
                local ys = exprP(text .. ".Y", "UDim", "Y")
                INFO[ys].props.Scale, INFO[ys].props.Offset = nums[3], nums[4]
                INFO[p].props.X, INFO[p].props.Y = xs, ys
                INFO[p].props.Width, INFO[p].props.Height = xs, ys
                return p
        end
        if kind == "v" then
                local p = exprP(text, "Vector2", "vector")
                INFO[p].props.X, INFO[p].props.Y = nums[1], nums[2]
                INFO[p].props.Magnitude = math.sqrt(nums[1] * nums[1] + nums[2] * nums[2])
                return p
        end
        if kind == "r" then
                local p = exprP(text, "Rect", "rect")
                local mn = exprP(text .. ".Min", "Vector2", "Min")
                INFO[mn].props.X, INFO[mn].props.Y = nums[1], nums[2]
                local mx = exprP(text .. ".Max", "Vector2", "Max")
                INFO[mx].props.X, INFO[mx].props.Y = nums[3], nums[4]
                INFO[p].props.Min, INFO[p].props.Max = mn, mx
                INFO[p].props.Width, INFO[p].props.Height = nums[3] - nums[1], nums[4] - nums[2]
                return p
        end
        return nil
end

-- a call whose result gets a local only if the result is used later
local function callP(text, hint, tname, force)
        if CFG.__superz_calls then
                local n = #CFG.__superz_calls
                CFG.__superz_calls[n + 1] = text
                if n >= 400 then table.remove(CFG.__superz_calls, 1) end
        end
        local p = newP({ kind = "call", tname = tname or "Instance", hint = hint })
        local st = emit({ call = text, res = p })
        INFO[p].stmt = st
        if force then INFO[p].forceVar = true end
        return p
end

---------------------------------------------------------------------------
-- callback capture
---------------------------------------------------------------------------
local FUNCS = {} -- function -> fid
local FREC = {} -- fid -> { params, block }
local nextFid = 0
local captureDepth = 0
local paramCounter = {}

local function paramName(base)
        paramCounter[base] = (paramCounter[base] or 0) + 1
        local n = paramCounter[base]
        return n == 1 and base or (base .. n)
end

local popTo -- forward

local lastThread = nil
local DEFERRED = {}

-- Callbacks (task.spawn, event handlers, ...) run in a thread of their own, as
-- they do in Roblox; Luraph checks this by closing a thread it captured with
-- coroutine.running() inside a spawned function.
local function runInBlock(block, fn, ...)
        block.isRoot = true
        R.insert(STACK, block)
        local level = #STACK
        captureDepth += 1
        local th = R.type(fn) == "thread" and fn or coroutine.create(fn)
        lastThread = th
        local managedHttp = CFG.junkie_http and (R.currentThread() == DEFERRED.runner
                or (DEFERRED.httpThreads and DEFERRED.httpThreads[R.currentThread()]))
        if managedHttp then
                DEFERRED.httpThreads = DEFERRED.httpThreads or {}
                DEFERRED.httpThreads[th] = true
        end
        local res = table.pack(coroutine.resume(th, ...))
        -- Keep each managed callback's stack alive while the host fetches. The
        -- marker bubbles to the script runner; resuming unwinds the same path.
        while managedHttp and res[1] and R.type(res[2]) == "string"
                and R.sub(res[2], 1, 9) == "__LRMRES " and coroutine.status(th) == "suspended" do
                coroutine.yield(res[2])
                res = table.pack(coroutine.resume(th))
        end
        if managedHttp then DEFERRED.httpThreads[th] = nil end
        -- A nested spawn may update lastThread while this callback runs. The
        -- caller of captureFunction must receive this invocation's thread.
        lastThread = th
        if res[1] and res[2] == ABORT and coroutine.status(th) == "suspended" then res = { false, ABORT, n = 2 } end
        captureDepth -= 1
        popTo(level - 1)
        if not res[1] then
                local err = res[2]
                if err == ABORT then
                        R.insert(block.lines, { text = "-- [envlog] trace budget ran out here: " .. R.tostring(ABORT_REASON) })
                        R.error(ABORT, 0)
                elseif err == TAMPER then
                        if CFG.debug_tamper then R.print("[tamper-in-block]", debug.traceback()) end
                        R.insert(block.lines, { text = "-- [envlog] Luraph integrity-check thread (anti-tamper) suppressed here" })
                elseif err ~= LOOP then
                        R.insert(block.lines, { text = "-- [envlog] error: " .. R.gsub(R.tostring(err), "\n", " ") })
                end
        end
        return res
end

-- Runs `fn` with fresh parameter proxies and returns a token standing for
-- `function(params) <recorded body> end`.
function CHAIN.queueDeferred(item)
        DEFERRED.sequence = (DEFERRED.sequence or 0) + 1
        item.sequence = DEFERRED.sequence
        R.insert(DEFERRED, item)
end
-- event handlers: recorded after the main script, never while it runs (Luraph
-- connects tamper responses to signals that must not fire, e.g.
-- game.DescendantRemoving; running those early looks like tampering)
local HANDLERS = {}

function captureFunction(fn, names, args, defer)
        -- A function passed to an executor hook is data, not an invocation.
        -- Exploring it here can mutate the live VM's shared registers/upvalues.
        if defer == "reference" then return FNAME[fn] or "function(...) end" end
        local fid = FUNCS[fn]
        -- Reuse a rendering reference only. A real invocation (including an
        -- empty argument pack) always gets a fresh thread and capture block.
        if fid and not defer and not args then return "\3" .. fid .. "\4" end
        nextFid += 1
        fid = nextFid
        FUNCS[fn] = fid
        local rec = { params = {}, block = { lines = {}, waits = {} } }
        FREC[fid] = rec
        if captureDepth >= MAX_DEPTH then
                R.insert(rec.block.lines, { text = "-- [envlog] nesting too deep" })
                return "\3" .. fid .. "\4"
        end
        local callArgs = {}
        if args then
                callArgs = args
                rec.params = { "..." }
        else
                names = names or { "...", "..." }
                local vararg = names[1] == "..."
                for i, nm in names do
                        local pn = vararg and paramName("arg") or paramName(nm)
                        rec.params[i] = pn
                        callArgs[i] = newP({ kind = "name", gen = true, name = pn, tname = "Instance" })
                end
        end
        if defer == "signal" then
                R.insert(rec.block.lines, { text = "-- observed callback effects are recorded at the event's firing point" })
                return "\3" .. fid .. "\4"
        end
        if defer == "handler" then
                R.insert(HANDLERS, { rec = rec, fn = fn, args = callArgs, n = args and args.n or #callArgs })
                return "\3" .. fid .. "\4"
        end
        if defer then
                -- task.delay / task.defer: the thread exists now but only runs after the
                -- main script, and only if nothing cancelled it in the meantime
                local th = coroutine.create(fn)
                lastThread = th
                CHAIN.queueDeferred({ rec = rec, thread = th, args = callArgs, n = args and args.n or #callArgs,
                        due = (CHAIN.clockOff or 0) + defer })
                return "\3" .. fid .. "\4"
        end
        local tryAlt = CFG._cbtry and not args
        CFG._cbtry = nil
        local res = runInBlock(rec.block, fn, R.unpack(callArgs, 1, args and args.n or #callArgs))
        -- a UI callback (Toggle etc.) ran with a truthy stand-in; run it again with
        -- `false` so the "off" path is recorded too. Kept only if that run finishes
        -- cleanly (sliders, dropdowns ... fail on a boolean and are left as they were).
        if tryAlt and res[1] and #callArgs >= 1 then
                local alt = { lines = {}, waits = {} }
                local r2 = runInBlock(alt, fn, false, R.unpack(callArgs, 2, #callArgs))
                local clean = r2[1]
                for _, s in alt.lines do
                        if s.text and R.find(s.text, "-- [envlog]", 1, true) then clean = false end
                end
                if clean then
                        rec.alt = alt
                        local pn = "state" -- each callback is its own scope
                        INFO[callArgs[1]].name = pn
                        rec.params[1] = pn
                end
        end
        return "\3" .. fid .. "\4"
end

local function runHandlers()
        DEFERRED.running = true
        local i = 1
        while i <= #HANDLERS do
                local h = HANDLERS[i]
                i += 1
                popTo(1)
                local ok, err = R.pcall(runInBlock, h.rec.block, h.fn, R.unpack(h.args, 1, h.n))
                if not ok and err == ABORT then return end
        end
end

local function runDeferred(untilTime)
        local wasRunning, wasPumping = DEFERRED.running, DEFERRED.pumping
        DEFERRED.running = true
        DEFERRED.pumping = untilTime ~= nil
        while #DEFERRED > 0 do
                table.sort(DEFERRED, function(a, b)
                        return a.due < b.due or (a.due == b.due and a.sequence < b.sequence)
                end)
                if untilTime and DEFERRED[1].due > untilTime then break end
                local d = R.remove(DEFERRED, 1)
                if coroutine.status(d.thread) == "suspended" then
                        if untilTime then CHAIN.clockOff = math.max(CHAIN.clockOff or 0, d.due) end
                        local ok, err = R.pcall(runInBlock, d.rec.block, d.thread, R.unpack(d.args, 1, d.n))
                        if not ok and err == ABORT then
                                DEFERRED.running, DEFERRED.pumping = wasRunning, wasPumping
                                R.error(ABORT, 0)
                        end
                else
                        R.insert(d.rec.block.lines, { text = "-- [envlog] cancelled before it ran" })
                end
        end
        DEFERRED.running, DEFERRED.pumping = wasRunning, wasPumping
end

---------------------------------------------------------------------------
-- open-ended blocks (for ... in pairs(proxy) do)
---------------------------------------------------------------------------
function popTo(level)
        while #STACK > level do
                local b = STACK[#STACK]
                STACK[#STACK] = nil
                if b.onClose then b.onClose() end
        end
end

local function iterProxy(p, how)
        local state = 0
        local kp, vp
        return function()
                state += 1
                if state == 1 then
                        local b = { lines = {}, waits = {} }
                        kp = newP({ kind = "name", gen = true, name = paramName(how == "ipairs" and "i" or "k"), tname = "number" })
                        vp = newP({ kind = "name", gen = true, name = paramName("v"), tname = "Instance" })
                        local header = "for " .. tok(kp) .. ", " .. tok(vp) .. " in " ..
                                (how and (how .. "(" .. tok(p) .. ")") or tok(p)) .. " do"
                        emit({ header = header, block = b })
                        R.insert(STACK, b)
                        b.level = #STACK
                        return kp, vp
                end
                -- second call: the loop body ran once, close the block
                for i = #STACK, 1, -1 do
                        if STACK[i].level == i and STACK[i].header == nil then
                                -- find our block
                        end
                end
                popTo(#STACK - 1)
                return nil
        end
end

---------------------------------------------------------------------------
-- loop detection for wait()
---------------------------------------------------------------------------
local function onWait()
        local b = curBlock()
        local w = b.waits
        R.insert(w, { line = #b.lines, id = nextId, fid = nextFid })
        local n = #w
        -- Repeated observable statements do not establish an infinite loop:
        -- a finite counter or another scheduled task can end identical waits.
        if n > MAX_WAITS then
                ABORT_REASON = "wait limit reached (" .. MAX_WAITS .. " waits in one block)"
                R.insert(b.lines, { text = "-- [envlog] stopped after " .. MAX_WAITS .. " waits" })
                R.error(ABORT, 0)
        end
end

---------------------------------------------------------------------------
-- known API behaviour
---------------------------------------------------------------------------
local DATATYPES = {
        Vector3 = 1, Vector2 = 1, Vector3int16 = 1, Vector2int16 = 1, CFrame = 1, Color3 = 1,
        UDim = 1, UDim2 = 1, BrickColor = 1, TweenInfo = 1, NumberRange = 1, NumberSequence = 1,
        NumberSequenceKeypoint = 1, ColorSequence = 1, ColorSequenceKeypoint = 1, Ray = 1,
        Rect = 1, Region3 = 1, Region3int16 = 1, PhysicalProperties = 1, Font = 1,
        DateTime = 1, Axes = 1, Faces = 1, PathWaypoint = 1, SharedTable = 1, OverlapParams = 1,
        RaycastParams = 1, CatalogSearchParams = 1, DockWidgetPluginGuiInfo = 1, Path2DControlPoint = 1,
        Content = 1, SecurityCapabilities = 1, FloatCurveKey = 1, RotationCurveKey = 1, ValueCurveKey = 1,
        CFrameCurveKey = 1, UniqueId = 1,
}

local SIGNAL_PARAMS = {
        PlayerAdded = { "player" }, PlayerRemoving = { "player" },
        CharacterAdded = { "character" }, CharacterRemoving = { "character" }, CharacterAppearanceLoaded = { "character" },
        Touched = { "hit" }, TouchEnded = { "hit" },
        InputBegan = { "input", "gameProcessed" }, InputEnded = { "input", "gameProcessed" },
        InputChanged = { "input", "gameProcessed" },
        Heartbeat = { "deltaTime" }, RenderStepped = { "deltaTime" }, PreSimulation = { "deltaTime" },
        PostSimulation = { "deltaTime" }, PreRender = { "deltaTime" }, Stepped = { "time", "deltaTime" },
        ChildAdded = { "child" }, ChildRemoved = { "child" },
        DescendantAdded = { "descendant" }, DescendantRemoving = { "descendant" },
        Changed = { "value" }, HealthChanged = { "health" }, Chatted = { "message" },
        FocusLost = { "enterPressed", "inputObject" }, Triggered = { "player" },
        PromptTriggered = { "prompt", "player" }, PromptButtonHoldBegan = { "prompt", "player" },
        Idled = { "idleTime" }, MouseButton1Click = {}, MouseButton1Down = { "x", "y" },
        Activated = { "inputObject", "clickCount" }, Died = {}, Event = { "..." },
        OnClientEvent = { "..." }, OnClientInvoke = { "..." }, OnInvoke = { "..." },
        AncestryChanged = { "child", "parent" }, AttributeChanged = { "attribute" },
        StateChanged = { "old", "new" }, MoveToFinished = { "reached" }, Completed = { "playbackState" },
}

local CLASS_HINT = {
        GetChildren = "children", GetDescendants = "descendants", GetPlayers = "players",
        GetTouchingParts = "parts", GetPartsInPart = "parts", GetPartBoundsInBox = "parts",
        GetPartBoundsInRadius = "parts", GetTagged = "tagged", GetAttributes = "attributes",
        GetPlayingAnimationTracks = "tracks", GetConnectedParts = "parts", GetJoints = "joints",
        GetChildrenOfClass = "children",
}
-- names for results of other well-known methods (rendering only)
for k, v in {
        JSONEncode = "json", JSONDecode = "data", HttpGet = "response", HttpGetAsync = "response",
        GetAsync = "response", PostAsync = "response", RequestAsync = "response",
        Inverse = "inverse", ToWorldSpace = "cframe", ToObjectSpace = "cframe",
        Raycast = "raycastResult", GetMouse = "mouse", LoadAnimation = "track",
        InvokeServer = "response", Clone = "clone",
        GetPropertyChangedSignal = "changedSignal", GetAttribute = "attribute",
        GenerateGUID = "guid", UrlEncode = "encoded", Notify = "notification",
} do
        CLASS_HINT[k] = v
end
-- UI library objects: Window:Tab() -> Tab, Tab:Toggle() -> Toggle
for _, n in { "Window", "Tab", "Section", "Toggle", "Button", "Slider", "Dropdown", "Input",
        "Keybind", "Colorpicker", "Paragraph", "Dialog", "Label", "Textbox", "Divider", "Popup",
        "Code", "Group", "Page", "Category", "Checkbox", "ColorPicker", "TextBox" } do
        CLASS_HINT[n] = n
end

local serviceCache = {}
local GAMEP -- the game proxy (set once it exists)
local WORKSPACEP -- the workspace proxy
local urls = {}
local remotes = {}

local function methodName(info)
        if info.kind == "index" and R.type(info.key) == "string" then return info.key end
        return nil
end

local function remember(list, v)
        if not list[v] then
                list[v] = true
                R.insert(list, v)
        end
end

-- invoked for every call of a proxy
-- A small model of the instance tree for objects the script creates itself,
-- so FindFirstChild/GetChildren/Destroy behave like Roblox for them.
local function instName(p)
        local v = INFO[p].props.Name
        if R.type(v) == "string" then return v end
        return INFO[p].className or "Instance"
end
local function kidsOf(p)
        local info = INFO[p]
        info.kids = info.kids or {}
        return info.kids
end
local function setParent(child, parent)
        local ci = INFO[child]
        local old = ci.props.Parent
        if old == parent then return end
        local nodes = {}
        local function collect(p)
                R.insert(nodes, p)
                for _, c in kidsOf(p) do collect(c) end
        end
        collect(child)
        local function throughAncestors(start, event, node)
                local cur = start
                while isP(cur) do
                        CHAIN.fireEvent(cur, event, node)
                        cur = INFO[cur].props.Parent
                end
        end
        if isP(old) then
                for _, node in nodes do throughAncestors(old, "DescendantRemoving", node) end
                local list = kidsOf(old)
                for i = #list, 1, -1 do
                        if list[i] == child then R.remove(list, i) end
                end
        end
        ci.props.Parent = parent
        if isP(old) then CHAIN.fireEvent(old, "ChildRemoved", child) end
        if isP(parent) then R.insert(kidsOf(parent), child); CHAIN.fireEvent(parent, "ChildAdded", child) end
        for _, node in nodes do
                CHAIN.fireEvent(node, "AncestryChanged", node, INFO[node].props.Parent)
                if isP(parent) then throughAncestors(parent, "DescendantAdded", node) end
        end
        local rc = REALV[child]
        if rc ~= nil and R.typeof(rc) == "Instance" then
                local rp = isP(parent) and REALV[parent] or nil
                R.pcall(function() rc.Parent = (R.typeof(rp) == "Instance") and rp or nil end)
        end
end
local function findKid(p, name, recursive)
        for _, c in kidsOf(p) do
                if instName(c) == name then return c end
        end
        if recursive then
                for _, c in kidsOf(p) do
                        local r = findKid(c, name, true)
                        if r then return r end
                end
        end
        return nil
end
local function descendants(p, out)
        for _, c in kidsOf(p) do
                R.insert(out, c)
                descendants(c, out)
        end
        return out
end
local function destroyInst(p)
        local info = INFO[p]
        if info.destroyed then return end
        info.destroyed = true
        CHAIN.fireEvent(p, "Destroying")
        for _, c in table.clone(kidsOf(p)) do destroyInst(c) end
        if isP(info.props.Parent) then setParent(p, nil); CHAIN.propertyChanged(p, "Parent", nil) end
        info.props.Parent = nil
        info.destroyed = true
        for _, signal in info.signals or {} do
                local si = INFO[signal]
                for _, connection in si.connections or {} do INFO[connection].props.Connected = false end
                table.clear(si.connections)
                table.clear(si.waiters)
        end
        local r = REALV[p]
        if r ~= nil and R.typeof(r) == "Instance" then R.pcall(r.Destroy, r) end
end
function CHAIN.isClassA(cls, want)
        local c = cls
        local guard = 0
        while c and guard < 32 do
                guard += 1
                if c == want then return true end
                c = API.classes[c] and API.classes[c].super
        end
        return want == "Instance" or want == "Object"
end
-- Real local signals: registering a callback must not execute it speculatively.
function CHAIN.signal(owner, event, text)
        local oi = INFO[owner]
        oi.signals = oi.signals or {}
        local existing = oi.signals[event]
        local signal = exprP(text, "RBXScriptSignal", event)
        local si = INFO[signal]
        si.owner, si.event, si.connections, si.waiters = owner, event, {}, {}
        si.sigKey = oi.id .. "." .. event
        -- Roblox returns fresh userdata on every property read: equal signals
        -- compare equal with == but are distinct under rawequal. All wrappers
        -- still address the same subscriptions and suspended waiters.
        if existing then
                si.connections, si.waiters = INFO[existing].connections, INFO[existing].waiters
        else
                oi.signals[event] = signal
        end
        return signal
end
function CHAIN.fireSignal(signal, ...)
        local si = INFO[signal]
        if not si then return end
        for _, connection in table.clone(si.connections or {}) do
                local ci = INFO[connection]
                if ci and ci.props.Connected then
                        if ci.once then ci.props.Connected = false end
                        local ok, err = R.pcall(ci.callback, ...)
                        if not ok then
                                if err == ABORT then R.error(err, 0) end
                                comment("signal callback error: " .. R.tostring(err):gsub("[\r\n]", " "))
                        end
                end
        end
        local waiters = table.clone(si.waiters or {})
        if si.waiters then table.clear(si.waiters) end
        for _, thread in waiters or {} do
                if coroutine.status(thread) == "suspended" then
                        local ok, err = coroutine.resume(thread, ...)
                        if not ok then comment("signal waiter error: " .. R.tostring(err):gsub("[\r\n]", " ")) end
                end
        end
end
function CHAIN.fireEvent(owner, event, ...)
        local oi = INFO[owner]
        local signal = oi and oi.signals and oi.signals[event]
        if signal then CHAIN.fireSignal(signal, ...) end
end
function CHAIN.propertyChanged(owner, key, value)
        CHAIN.fireEvent(owner, "Prop" .. key)
        if CHAIN.isClassA(INFO[owner].className, "ValueBase") then
                if key == "Value" then CHAIN.fireEvent(owner, "Changed", value) end
        else
                CHAIN.fireEvent(owner, "Changed", key)
        end
end
function CHAIN.validateProperty(p, key, value)
        local info = INFO[p]
        if info.tname ~= "Instance" then return value end
        local vt = propType(info.className, key)
        local member = memberKind(info.className, key)
        if member == "event" or member == "method" then return nil, key .. " is not a writable property" end
        if key == "ClassName" then return nil, "ClassName is a read only property" end
        if not vt then return value end
        local vi = isP(value) and INFO[value]
        local actual = vi and vi.tname or (R.type(value) == "vector" and "Vector3" or R.typeof(value))
        if vt == "bool" or vt == "boolean" then
                if R.type(value) ~= "boolean" then return nil, "Unable to cast value to bool" end
        elseif NUMERIC_T[vt] then
                if R.type(value) ~= "number" then return nil, "Unable to cast value to " .. vt end
                if vt == "int" or vt == "int64" or vt == "int32" or vt == "int16" then
                        if value ~= value then return nil, "Unable to cast NaN to " .. vt end
                        value = info.className == "IntValue" and key == "Value" and math.round(value)
                                or (value < 0 and math.ceil(value) or math.floor(value))
                        if vt == "int64" then value = math.clamp(value, -9223372036854775808, 9223372036854774784)
                        else value = math.clamp(value, -2147483648, 2147483647) end
                end
        elseif vt == "string" or vt == "Content" or vt == "ContentId" or vt == "ProtectedString" or vt == "BinaryString" or vt == "SharedString" then
                if R.type(value) == "number" then value = R.tostring(value) end
                if R.type(value) ~= "string" then return nil, "Unable to cast value to string" end
        elseif vt == "Instance" or vt == "Object" or API.classes[vt] then
                if value ~= nil and (not vi or vi.tname ~= "Instance" or not CHAIN.isClassA(vi.className, vt)) then
                        return nil, "Unable to cast value to Object"
                end
        elseif vt == "Font" and key == "FontFace" then
                -- The compact API dump drops ValueType.Category. FontFace
                -- uses the Font datatype; the separate Font property is an enum.
                if actual ~= "Font" then return nil, "Unable to cast value to Font" end
        elseif API.enums[vt:gsub("^Enum%.", "")] then
                local enumName = vt:gsub("^Enum%.", "")
                local enum = API.enums[enumName]
                if R.type(value) == "string" and enum.byName[value] then value = enumItem(enumName, value)
                elseif R.type(value) == "number" and enum.byValue[value] then value = enumItem(enumName, enum.byValue[value].Name) end
                vi = isP(value) and INFO[value]
                if not vi or vi.tname ~= "EnumItem" or vi.enumName ~= vt:gsub("^Enum%.", "") then
                        return nil, "Unable to assign property " .. key .. ". " .. vt .. " expected"
                end
        elseif DATATYPES[vt] or DT_MEMBERS[vt] then
                if not (value == nil and key == "CustomPhysicalProperties") and actual ~= vt then
                        return nil, "Unable to cast value to " .. vt
                end
        end
        if key == "Size" and CHAIN.isClassA(info.className, "BasePart") then
                value = vector.create(math.clamp(value.X, 0.001, 2048), math.clamp(value.Y, 0.001, 2048), math.clamp(value.Z, 0.001, 2048))
        end
        return value
end
function CHAIN.copyTeleportData(value)
        local active, entries = {}, 0
        local function copy(v, depth)
                if R.type(v) ~= "table" or isP(v) then return v end
                if active[v] then R.error("tables cannot be cyclic", 0) end
                if depth > 32 then R.error("teleport data nesting limit reached", 0) end
                active[v] = true
                local out = {}
                -- Engine storage snapshots values without retaining guest metatables.
                for k, child in R.next, v do
                        entries += 1
                        if entries > 10000 then R.error("teleport data entry limit reached", 0) end
                        if R.type(k) ~= "string" and R.type(k) ~= "number" then
                                R.error("teleport data keys must be strings or numbers", 0)
                        end
                        out[k] = copy(child, depth + 1)
                end
                active[v] = nil
                return out
        end
        return copy(value, 0)
end
function CHAIN.cloneInst(root, text)
        local ri = INFO[root]
        if not ri or ri.props.Archivable == false then return nil end
        local cmap = {}
        local function rec(src, newPar)
                local si = INFO[src]
                local cp
                if src == root then
                        cp = callP(text, "clone")
                else
                        cp = newP({ kind = "expr", text = tok(newPar) .. ":FindFirstChild(" .. quote(R.tostring(si.props.Name or si.className or "Child")) .. ")", tname = "Instance", hint = si.className or "clone" })
                end
                cmap[src] = cp
                local ci = INFO[cp]
                ci.created = true
                ci.className = si.className
                ci.kids = {}
                ci.modelScale = si.modelScale
                if si.teleportData ~= nil then ci.teleportData = CHAIN.copyTeleportData(si.teleportData) end
                if si.attrs then ci.attrs = table.clone(si.attrs) end
                for k, v in R.pairs(si.props) do
                        if k ~= "Parent" then ci.props[k] = v end
                end
                if newPar then setParent(cp, newPar) end
                for _, child in kidsOf(src) do
                        local chi = INFO[child]
                        if chi and chi.props.Archivable ~= false then
                                rec(child, cp)
                        end
                end
                return cp
        end
        local top = rec(root, nil)
        for _, cp in R.pairs(cmap) do
                local ci = INFO[cp]
                for k, v in R.pairs(ci.props) do
                        if cmap[v] ~= nil then ci.props[k] = cmap[v] end
                end
        end
        return top
end
function CHAIN.attParentWorldCF(p)
        local par = INFO[p] and INFO[p].props.Parent
        if isP(par) then
                local pi = INFO[par]
                if pi.className == "Attachment" or pi.className == "Bone" then
                        return par.WorldCFrame
                end
                if pi.props.CFrame then return pi.props.CFrame end
        end
        return ENV.CFrame.new()
end
function CHAIN.attWorldCF(p)
        local parent = CHAIN.attParentWorldCF(p)
        local localcf = INFO[p].props.CFrame or ENV.CFrame.new()
        local rp = isP(parent) and REALV[parent] or nil
        local rl = isP(localcf) and REALV[localcf] or nil
        if CFG.ptrace then R.print("[attWorld]", R.typeof(parent), rp ~= nil, R.typeof(localcf), rl ~= nil) end
        if rp ~= nil and rl ~= nil then
                local ok, value = R.pcall(function() return rp * rl end)
                if CFG.ptrace then R.print("[attWorld.mul]", ok, ok and R.typeof(value) or R.tostring(value)) end
                if ok then
                        local wrapped, good = wrapReal(value, tok(p) .. ".WorldCFrame", "worldCFrame")
                        if CFG.ptrace then R.print("[attWorld.wrap]", good, wrapped and R.typeof(wrapped)) end
                        if good then return wrapped end
                end
        end
        return parent * localcf
end
function CHAIN.attAxes(axis, secondary)
        local function unit(v, fallback)
                return vector.magnitude(v) > 1e-12 and vector.normalize(v) or fallback
        end
        axis = unit(axis, vector.create(1, 0, 0))
        local up = vector.cross(axis, vector.cross(secondary, axis))
        if vector.magnitude(up) <= 1e-12 then
                local helper = math.abs(axis.Y) < 0.999 and vector.create(0, 1, 0) or vector.create(0, 0, 1)
                up = vector.cross(axis, vector.cross(helper, axis))
        end
        up = unit(up, vector.create(0, 1, 0))
        local back = unit(vector.cross(axis, up), vector.create(0, 0, 1))
        return axis, unit(vector.cross(back, axis), up), back
end
function CHAIN.setAttCF(p, cf)
        local props = INFO[p].props
        local axis, secondary, back = CHAIN.attAxes(cf.RightVector, cf.UpVector)
        props.CFrame = ENV.CFrame.fromMatrix(cf.Position, axis, secondary, back)
        props.Position = cf.Position
        props.Axis, props.SecondaryAxis = axis, secondary
        INFO[p].cframeSet = true
end
function CHAIN.attComputed(p, k)
        local cf = INFO[p].props.CFrame or ENV.CFrame.identity
        if k == "Axis" then return cf.RightVector end
        if k == "SecondaryAxis" then return cf.UpVector end
        if k == "WorldCFrame" then return CHAIN.attWorldCF(p) end
        if k == "WorldPosition" then return CHAIN.attWorldCF(p).Position end
        if k == "WorldAxis" then return CHAIN.attWorldCF(p).RightVector end
        if k == "WorldSecondaryAxis" then return CHAIN.attWorldCF(p).UpVector end
        if k == "Orientation" or k == "Rotation" or k == "WorldOrientation" or k == "WorldRotation" then
                if k == "WorldOrientation" or k == "WorldRotation" then cf = CHAIN.attWorldCF(p) end
                local x, y, z
                if k == "Rotation" or k == "WorldRotation" then x, y, z = cf:ToEulerAnglesXYZ()
                else x, y, z = cf:ToOrientation() end
                return vector.create(math.deg(x), math.deg(y), math.deg(z))
        end
        return nil
end
CHAIN.attKeys = { "CFrame", "Position", "Axis", "SecondaryAxis", "Orientation", "Rotation",
        "WorldCFrame", "WorldPosition", "WorldAxis", "WorldSecondaryAxis", "WorldOrientation", "WorldRotation" }
CHAIN.spatialKeys = { "CFrame", "Position", "Orientation", "Rotation" }
function CHAIN.observe(p, key)
        local info = INFO[p]
        if info.className == "Attachment" or info.className == "Bone" then
                if table.find(CHAIN.attKeys, key) then return CHAIN.attComputed(p, key) or info.props[key] end
        elseif CHAIN.isClassA(info.className, "BasePart") and (key == "Orientation" or key == "Rotation") then
                return p[key]
        end
        return info.props[key]
end
function CHAIN.snapshot(p, key)
        local snapshot, seen = {}, {}
        local function capture(owner, keys)
                seen[owner] = seen[owner] or {}
                for _, name in keys do
                        if not seen[owner][name] then
                                seen[owner][name] = true
                                R.insert(snapshot, { owner = owner, key = name, old = CHAIN.observe(owner, name) })
                        end
                end
        end
        capture(p, { key })
        if key == "Parent" or table.find(CHAIN.attKeys, key) then
                local info = INFO[p]
                if info.className == "Attachment" or info.className == "Bone" then capture(p, CHAIN.attKeys)
                elseif CHAIN.isClassA(info.className, "BasePart") and key ~= "Parent" then capture(p, CHAIN.spatialKeys) end
                for _, child in descendants(p, {}) do
                        local ci = INFO[child]
                        if ci.className == "Attachment" or ci.className == "Bone" then capture(child, CHAIN.attKeys) end
                end
        end
        return snapshot
end
function CHAIN.modelBounds(self)
        local f32 = CHAIN.p2d.f32
        local minX, minY, minZ = math.huge, math.huge, math.huge
        local maxX, maxY, maxZ = -math.huge, -math.huge, -math.huge
        local found = false
        for _, d in descendants(self, {}) do
                local di = INFO[d]
                if di and CHAIN.isClassA(di.className, "BasePart") then
                        found = true
                        local cf = di.props.CFrame or ENV.CFrame.identity
                        local sz = di.props.Size or vector.create(4, 1.2, 2)
                        local hx, hy, hz = sz.X * 0.5, sz.Y * 0.5, sz.Z * 0.5
                        for sx = -1, 1, 2 do
                                for sy = -1, 1, 2 do
                                        for szs = -1, 1, 2 do
                                                local wp = cf * vector.create(sx * hx, sy * hy, szs * hz)
                                                if wp.X < minX then minX = wp.X end
                                                if wp.Y < minY then minY = wp.Y end
                                                if wp.Z < minZ then minZ = wp.Z end
                                                if wp.X > maxX then maxX = wp.X end
                                                if wp.Y > maxY then maxY = wp.Y end
                                                if wp.Z > maxZ then maxZ = wp.Z end
                                        end
                                end
                        end
                end
        end
        if not found then return ENV.CFrame.identity, vector.create(0, 0, 0) end
        local ext = vector.create(f32(maxX - minX), f32(maxY - minY), f32(maxZ - minZ))
        local ctr = vector.create(f32((minX + maxX) * 0.5), f32((minY + maxY) * 0.5), f32((minZ + maxZ) * 0.5))
        local pp = INFO[self].props.PrimaryPart
        local rot = (isP(pp) and INFO[pp].props.CFrame and INFO[pp].props.CFrame.Rotation) or ENV.CFrame.identity
        return rot + ctr, ext
end
function CHAIN.guiScale(p)
        local sc = 1
        local cur = p
        while isP(cur) do
                for _, c in kidsOf(cur) do
                        if INFO[c] and INFO[c].className == "UIScale" then
                                sc = sc * (R.tonumber(INFO[c].props.Scale) or 1)
                        end
                end
                cur = INFO[cur].props.Parent
        end
        return sc
end
function CHAIN.guiUnscaledSize(p)
        if not isP(p) or not INFO[p] or INFO[p].className == "ScreenGui" then return 0, 0 end
        local pw, ph = CHAIN.guiUnscaledSize(INFO[p].props.Parent)
        local sz = INFO[p].props.Size
        if isP(sz) and REALV[sz] then
                local r = REALV[sz]
                return r.X.Scale * pw + r.X.Offset, r.Y.Scale * ph + r.Y.Offset
        end
        return 0, 0
end
local RUNSERVICE_BOOL = { IsStudio = false, IsServer = false, IsClient = true, IsRunning = true,
        IsRunMode = false, IsEdit = false }

local NO_NATIVE_METHOD = { Clone = 1, Destroy = 1, Remove = 1, GetChildren = 1, GetDescendants = 1,
        FindFirstChild = 1, WaitForChild = 1, FindFirstChildOfClass = 1, FindFirstChildWhichIsA = 1,
        FindFirstAncestor = 1, FindFirstAncestorOfClass = 1, FindFirstAncestorWhichIsA = 1, FindFirstDescendant = 1,
        ClearAllChildren = 1, IsA = 1, Connect = 1, Once = 1, Wait = 1, GetPropertyChangedSignal = 1,
        GetAttributeChangedSignal = 1, IsDescendantOf = 1, IsAncestorOf = 1, GetFullName = 1,
        SetAttribute = 1, GetAttribute = 1, GetAttributes = 1, GetMass = 1, GetPivot = 1, PivotTo = 1,
        GetBoundingBox = 1, GetExtentsSize = 1, GetScale = 1, ScaleTo = 1 }
---------------------------------------------------------------------------
-- Offline Path2D model (bit-exact float32 reproduction of the engine; see
-- research/path2d/README.md). Used when no recorded answer exists.
--   points: pixel = f32(f32(scale*W) + offset) in the parent Frame's size;
--   segment i: P0, [P0+right_i], [P3+left_{i+1}], P3 (handles that are 0 px
--   are left out: cubic / quadratic / linear); power basis, Horner in f32.
--   GetLength: per segment, adaptive bisection in t: chord a, half chords
--   b = |p0-pm| + |pm-p1|; b - a < 1e-5 -> b, else recurse; summed as a
--   tree; segment lengths summed in order.
--   ArcLength variants: s = f32(t*L), segment by cumulative lengths (first
--   with s <= end), local u = s'/len for lines. Curves: CHAIN.p2d.arcU.
---------------------------------------------------------------------------
do
        local FB = buffer.create(4)
        local function f32(x)
                buffer.writef32(FB, 0, x)
                return buffer.readf32(FB, 0)
        end
        local M = {}
        CHAIN.p2d = M
        M.f32 = f32

        local function num(x)
                if R.type(x) == "number" then return x end
                return 0
        end
        -- UDim2 proxy -> {sx, ox, sy, oy}
        function M.udim2(p)
                if not isP(p) then return nil end
                local inf = INFO[p]
                local c = inf.ctor
                if c and c.ns == "UDim2" then
                        local a = c.args
                        if c.fn == "new" then
                                if isP(a[1]) or isP(a[2]) then
                                        local x, y = INFO[a[1]] and INFO[a[1]].ctor, INFO[a[2]] and INFO[a[2]].ctor
                                        return { x and num(x.args[1]) or 0, x and num(x.args[2]) or 0, y and num(y.args[1]) or 0,
                                                y and num(y.args[2]) or 0 }
                                end
                                return { num(a[1]), num(a[2]), num(a[3]), num(a[4]) }
                        elseif c.fn == "fromScale" then
                                return { num(a[1]), 0, num(a[2]), 0 }
                        elseif c.fn == "fromOffset" then
                                return { 0, num(a[1]), 0, num(a[2]) }
                        end
                        return nil
                end
                local X, Y = inf.props and inf.props.X, inf.props and inf.props.Y
                if isP(X) and isP(Y) then
                        local xp, yp = INFO[X].props, INFO[Y].props
                        return { num(xp.Scale), num(xp.Offset), num(yp.Scale), num(yp.Offset) }
                end
                return nil
        end
        -- the Frame a Path2D sits in: absolute size from offset-only sizes
        function M.frameSize(path)
                local parent = INFO[path].props and INFO[path].props.Parent
                if not isP(parent) then return nil end
                local sz = INFO[parent].props and INFO[parent].props.Size
                local u = sz and M.udim2(sz)
                if not u then return nil end
                if u[1] ~= 0 or u[3] ~= 0 then return nil end -- would need the viewport size
                return u[2], u[4]
        end
        local function resolve(u, W, H)
                return f32(f32(u[1] * W) + u[2]), f32(f32(u[3] * H) + u[4])
        end
        -- control point proxies -> list of segments {x0,y0, x1,y1, ...} (pixels)
        function M.segments(cps, W, H)
                local pts = {}
                for i, cp in R.ipairs(cps) do
                        local c = isP(cp) and INFO[cp].ctor
                        if not c or c.ns ~= "Path2DControlPoint" then return nil end
                        local zero = { 0, 0, 0, 0 }
                        local pos = c.args.n >= 1 and M.udim2(c.args[1]) or zero
                        local left = c.args.n >= 2 and M.udim2(c.args[2]) or zero
                        local right = c.args.n >= 3 and M.udim2(c.args[3]) or zero
                        if not pos or not left or not right then return nil end
                        local px, py = resolve(pos, W, H)
                        local lx, ly = resolve(left, W, H)
                        local rx, ry = resolve(right, W, H)
                        pts[i] = { px, py, lx, ly, rx, ry }
                end
                local segs = {}
                for i = 1, #pts - 1 do
                        local a, b = pts[i], pts[i + 1]
                        local s = { a[1], a[2] }
                        if a[5] ~= 0 or a[6] ~= 0 then
                                R.insert(s, f32(a[1] + a[5])); R.insert(s, f32(a[2] + a[6]))
                        end
                        if b[3] ~= 0 or b[4] ~= 0 then
                                R.insert(s, f32(b[1] + b[3])); R.insert(s, f32(b[2] + b[4]))
                        end
                        R.insert(s, b[1]); R.insert(s, b[2])
                        segs[i] = M.coeffs(s)
                end
                return segs
        end
        -- power basis coefficients (f32, same association as the engine)
        function M.coeffs(s)
                local n = #s // 2
                local x0, y0 = s[1], s[2]
                local c = { n = n, x0 = x0, y0 = y0 }
                if n == 2 then
                        c.c1x, c.c1y = f32(s[3] - x0), f32(s[4] - y0)
                elseif n == 3 then
                        local x1, y1, x2, y2 = s[3], s[4], s[5], s[6]
                        c.c1x, c.c1y = f32(f32(x1 - x0) * 2), f32(f32(y1 - y0) * 2)
                        c.c2x, c.c2y = f32(f32(x0 - f32(x1 * 2)) + x2), f32(f32(y0 - f32(y1 * 2)) + y2)
                else
                        local x1, y1, x2, y2, x3, y3 = s[3], s[4], s[5], s[6], s[7], s[8]
                        c.c1x, c.c1y = f32(f32(x1 - x0) * 3), f32(f32(y1 - y0) * 3)
                        c.c2x = f32(f32(f32(x0 - f32(x1 * 2)) + x2) * 3)
                        c.c2y = f32(f32(f32(y0 - f32(y1 * 2)) + y2) * 3)
                        c.c3x = f32(f32(f32(x3 - x0) + f32(x1 * 3)) - f32(x2 * 3))
                        c.c3y = f32(f32(f32(y3 - y0) + f32(y1 * 3)) - f32(y2 * 3))
                end
                return c
        end
        function M.eval(c, u)
                if c.n == 2 then
                        return f32(c.x0 + f32(c.c1x * u)), f32(c.y0 + f32(c.c1y * u))
                elseif c.n == 3 then
                        return f32(c.x0 + f32(f32(c.c1x + f32(c.c2x * u)) * u)), f32(c.y0 + f32(f32(c.c1y + f32(c.c2y * u)) * u))
                end
                local ix, iy = f32(c.c2x + f32(c.c3x * u)), f32(c.c2y + f32(c.c3y * u))
                return f32(c.x0 + f32(f32(c.c1x + f32(ix * u)) * u)), f32(c.y0 + f32(f32(c.c1y + f32(iy * u)) * u))
        end
        function M.tangent(c, u)
                if c.n == 2 then return c.c1x, c.c1y end
                if c.n == 3 then
                        local k = f32(u * 2)
                        return f32(c.c1x + f32(c.c2x * k)), f32(c.c1y + f32(c.c2y * k))
                end
                local k = f32(3 * u)
                return f32(c.c1x + f32(u * f32(f32(c.c2x * 2) + f32(c.c3x * k)))),
                        f32(c.c1y + f32(u * f32(f32(c.c2y * 2) + f32(c.c3y * k))))
        end
        local function dist(ax, ay, bx, by)
                local dx, dy = f32(bx - ax), f32(by - ay)
                return f32(math.sqrt(f32(f32(dx * dx) + f32(dy * dy))))
        end
        M.dist = dist
        local TOL = f32(1e-5)
        -- B(u) - P0 (the length routine leaves out the P0 term: other rounding)
        function M.eval0(c, u)
                if c.n == 2 then
                        return f32(c.c1x * u), f32(c.c1y * u)
                elseif c.n == 3 then
                        return f32(f32(c.c1x + f32(c.c2x * u)) * u), f32(f32(c.c1y + f32(c.c2y * u)) * u)
                end
                local ix, iy = f32(c.c2x + f32(c.c3x * u)), f32(c.c2y + f32(c.c3y * u))
                return f32(f32(c.c1x + f32(ix * u)) * u), f32(f32(c.c1y + f32(iy * u)) * u)
        end
        function M.seglen(c)
                local function rec(t0, t1, x0, y0, x1, y1, depth)
                        local tm = f32(f32(t0 + t1) * 0.5)
                        local xm, ym = M.eval0(c, tm)
                        local a = dist(x0, y0, x1, y1)
                        local b = f32(dist(x0, y0, xm, ym) + dist(xm, ym, x1, y1))
                        if depth >= 30 or f32(b - a) < TOL then return b end
                        return f32(rec(t0, tm, x0, y0, xm, ym, depth + 1) + rec(tm, t1, xm, ym, x1, y1, depth + 1))
                end
                local x0, y0 = M.eval0(c, 0)
                local x1, y1 = M.eval0(c, 1)
                return rec(0, 1, x0, y0, x1, y1, 0)
        end
        -- arc length s (pixels, from the segment start) -> u: the engine integrates
        -- du/ds = 1/|B'(u)| with 32 classic RK4 steps (k = h/|B'|), in f32, with
        -- its own derivative form (2*c2 and 3*c3 precomputed)
        local SIXTH = f32(1 / 6)
        function M.arcU(c, s)
                local d2x, d2y = f32(c.c2x * 2), f32(c.c2y * 2)
                local d3x, d3y
                if c.n == 4 then d3x, d3y = f32(c.c3x * 3), f32(c.c3y * 3) end
                local function inv(u)
                        local dx, dy
                        if c.n == 3 then
                                dx, dy = f32(c.c1x + f32(d2x * u)), f32(c.c1y + f32(d2y * u))
                        else
                                dx = f32(c.c1x + f32(u * f32(d2x + f32(u * d3x))))
                                dy = f32(c.c1y + f32(u * f32(d2y + f32(u * d3y))))
                        end
                        return math.sqrt(f32(f32(dx * dx) + f32(dy * dy)))
                end
                local h = f32(s / 32)
                local u = 0
                for _ = 1, 32 do
                        local k1 = f32(h / f32(inv(u)))
                        local k2 = f32(h / f32(inv(f32(u + f32(k1 * 0.5)))))
                        local k3 = f32(h / f32(inv(f32(u + f32(k2 * 0.5)))))
                        local k4 = f32(h / f32(inv(f32(u + k3))))
                        u = f32(u + f32(f32(f32(k1 + f32(2 * f32(k2 + k3))) + k4) * SIXTH))
                end
                return u
        end
        function M.length(segs)
                local t = 0
                for _, c in R.ipairs(segs) do
                        c.len = c.len or M.seglen(c)
                        t = f32(t + c.len)
                end
                return t
        end
        -- t in [0,1] -> segment, local u (GetPositionOnCurve / GetTangentOnCurve)
        function M.locate(segs, t)
                t = f32(t)
                if t < 0 then t = 0 elseif t > 1 then t = 1 end
                local n = #segs
                local x = f32(t * n)
                local k = math.min(math.floor(x), n - 1)
                return segs[k + 1], f32(x - k)
        end
        -- arc-length fraction -> segment, local u (nil when the curve model is unknown)
        function M.locateArc(segs, t)
                t = f32(t)
                if t < 0 then t = 0 elseif t > 1 then t = 1 end
                local L = M.length(segs)
                local s = f32(t * L)
                -- the engine walks the segments subtracting each length from s
                for _, c in R.ipairs(segs) do
                        if s <= c.len then
                                if c.n == 2 then return c, f32(s / c.len) end
                                return c, M.arcU(c, s)
                        end
                        s = f32(s - c.len)
                end
                return segs[1], 0
        end
        -- the engine's answer as a replay-cache record (p2dEncode format), or nil
        function M.answer(path, name, t)
                local inf = INFO[path]
                local segs = inf.p2dSegs
                if not segs then return nil end
                local W, H = inf.p2dW, inf.p2dH
                if name == "GetLength" then
                        return R.fmt("n:%.17g", M.length(segs))
                elseif name == "GetBoundingRect" then
                        return "r:0,0,0,0"
                end
                if R.type(t) ~= "number" then return nil end
                local c, u
                if name == "GetPositionOnCurve" or name == "GetTangentOnCurve" then
                        c, u = M.locate(segs, t)
                elseif name == "GetPositionOnCurveArcLength" or name == "GetTangentOnCurveArcLength" then
                        c, u = M.locateArc(segs, t)
                end
                if not c then return nil end
                if R.find(name, "Position", 1, true) then
                        local x, y = M.eval(c, u)
                        return R.fmt("u:%.17g,0,%.17g,0", f32(x / W), f32(y / H))
                end
                local x, y = M.tangent(c, u)
                return R.fmt("v:%.17g,%.17g", x, y)
        end
end

local function onCall(p, ...)
        checkBudget()
        local info = INFO[p]
        if CFG.ptrace then
                local a2 = R.select(2, ...)
                R.print("[call]", info.name or info.hint or info.key, R.select("#", ...), R.type(a2) == "string" and a2 or "")
        end
        local n = R.select("#", ...)
        local first = ...
        local name = methodName(info)
        local isMethod = info.kind == "index" and n >= 1 and first == info.parent and isP(first)
        local calleeText
        local args
        if isMethod then
                calleeText = tok(info.parent) .. ":" .. (isIdent(name) and name or "__call")
                args = table.pack(R.select(2, ...))
        else
                calleeText = tok(p)
                args = table.pack(...)
        end
        local a1 = args[1]
        -- Deprecated aliases share the event implementation, while the
        -- emitted call and argument diagnostics retain the spelling used.
        local parentInfo = info.parent and INFO[info.parent]
        if parentInfo and parentInfo.tname == "RBXScriptSignal" then
                if name == "connect" then name = "Connect"
                elseif name == "wait" then name = "Wait" end
        elseif parentInfo and parentInfo.tname == "RBXScriptConnection" and name == "disconnect" then
                name = "Disconnect"
        elseif parentInfo and parentInfo.tname == "Instance" then
                if name == "getService" then name = "GetService"
                elseif name == "findService" then name = "FindService" end
        end

        -- --cfg falsy=a,b: calls of these names return false (explore other branches)
        if CFG.falsy and R.type(name) == "string" and R.find("," .. CFG.falsy .. ",", "," .. name .. ",", 1, true) then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ") --> false" })
                return false
        end

        -- datatype constructors are pure: keep them inline
        if info.ns and DATATYPES[info.ns] then
                local dp = exprP(calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")", info.ns)
                -- constructor arguments (the offline Path2D model reads UDim2 / control points)
                INFO[dp].ctor = { ns = info.ns, fn = name, args = args }
                return dp
        end

        -- event connections: record the handler body
        if name == "Connect" or name == "Once" or name == "ConnectParallel" then
                local sig = INFO[info.parent]
                local sigName = sig and methodName(sig)
                if sig and sig.owner then
                        if R.type(a1) ~= "function" then R.error("invalid argument #1 to 'Connect' (function expected)", 0) end
                        local names = SIGNAL_PARAMS[sig.event] or { "..." }
                        if sig.event:sub(1, 4) == "Prop" or sig.event:sub(1, 4) == "Attr" then names = {} end
                        local fnTok = captureFunction(a1, names, nil, "signal")
                        local connection = callP(calleeText .. "(" .. fnTok .. ")", "connection", "RBXScriptConnection")
                        local ci = INFO[connection]
                        ci.props.Connected, ci.callback, ci.once = true, a1, name == "Once"
                        R.insert(sig.connections, connection)
                        return connection
                end
                if CFG.input_text ~= nil then
                        -- simulate user input: text boxes hold this text when handlers run
                        for _, bp in R.pairs(BYID) do
                                local bi = INFO[bp]
                                if bi.created and bi.className == "TextBox" and bi.props.Text ~= CFG.input_text then
                                        bi.props.Text = CFG.input_text
                                        local rb = REALV[bp]
                                        if rb ~= nil then R.pcall(function() rb.Text = CFG.input_text end) end
                                end
                        end
                end
                local fnTok = R.type(a1) == "function" and captureFunction(a1, SIGNAL_PARAMS[sigName] or { "..." }, nil, "handler") or fmt(a1)
                local conn = callP(calleeText .. "(" .. fnTok .. ")", "connection", "RBXScriptConnection")
                INFO[conn].props.Connected = true
                return conn
        end
        if name == "Wait" and isMethod then
                local sig = INFO[info.parent]
                local sp = SIGNAL_PARAMS[sig and (sig.event or methodName(sig))]
                if sp and (sp[1] == "deltaTime" or sp[2] == "deltaTime") then
                        emit({ text = calleeText .. "()" })
                        onWait()
                        local due = (CHAIN.clockOff or 0) + 1 / 60
                        local values = sp[2] == "deltaTime" and table.pack(R.clock() + due, 1 / 60)
                                or table.pack(1 / 60)
                        local thread = R.currentThread()
                        -- Frame waiters share task.wait's queue, so resuming a
                        -- frame never loses a managed callback's HTTP state.
                        if (not DEFERRED.running or DEFERRED.pumping) and thread and thread ~= DEFERRED.runner
                                and coroutine.isyieldable() then
                                if captureDepth > 0 then
                                        CHAIN.queueDeferred({ rec = { params = {}, block = curBlock() }, thread = thread,
                                                args = values, n = values.n, due = due })
                                end
                                return coroutine.yield()
                        end
                        if thread == DEFERRED.runner then runDeferred(due) end
                        CHAIN.clockOff = math.max(CHAIN.clockOff or 0, due)
                        return R.unpack(values, 1, values.n)
                end
                if sig and sig.owner and R.currentThread() ~= DEFERRED.runner and coroutine.isyieldable() then
                        R.insert(sig.waiters, R.currentThread())
                        emit({ text = calleeText .. "()" })
                        return coroutine.yield()
                end
                if not DEFERRED.running and DEFERRED.runner and R.currentThread() ~= DEFERRED.runner and coroutine.isyieldable() then
                        coroutine.yield()
                end
                callP(calleeText .. "()", "result")
                local r = BYID[nextId]
                onWait() -- a yield: lets the loop detector see signal-driven loops
                return r
        end

        if name == "GetService" or name == "FindService" then
                local svc = a1
                if R.type(svc) == "string" and serviceCache[svc] then
                        return serviceCache[svc]
                end
                -- unknown names: Roblox errors (GetService) / returns nil (FindService);
                -- Script42 checks GetService("RunsServices") and spins if it succeeds
                if R.type(svc) == "string" and not API.classes[svc] then
                        if name == "FindService" then return nil end
                        R.error(R.fmt("'%s' is not a valid Service name", svc), 0)
                end
                local r = callP(calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")", R.type(svc) == "string" and svc or "service", "Instance", true)
                if R.type(svc) == "string" and API.classes[svc] then
                        INFO[r].className = svc
                        INFO[r].props.Name = svc
                        INFO[r].props.ClassName = svc
                        INFO[r].props.Parent = GAMEP
                end
                if R.type(svc) == "string" then serviceCache[svc] = r end
                return r
        end

        -- secrets don't exist on a client (Script42's key system matches this message)
        if name == "GetSecret" and isMethod then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ") -- errors" })
                R.error("Can't find secret with given key", 0)
        end

        -- teleport settings are a real key/value store (Script42 reads back what it set)
        if (name == "SetTeleportSetting" or name == "GetTeleportSetting") and isMethod then
                local store = INFO[info.parent].tpSettings or {}
                INFO[info.parent].tpSettings = store
                if name == "SetTeleportSetting" then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        if args[1] ~= nil then store[args[1]] = args[2] end
                        return
                end
                if args[1] ~= nil then return store[args[1]] end
                return nil
        end

        local self = isMethod and info.parent or nil
        local sinfo = self and INFO[self]
        if sinfo and sinfo.className == "TeleportOptions" and (name == "SetTeleportData" or name == "GetTeleportData") then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                if name == "SetTeleportData" then
                        sinfo.teleportData = CHAIN.copyTeleportData(a1)
                        return
                end
                return CHAIN.copyTeleportData(sinfo.teleportData)
        end
        if sinfo and sinfo.className == "HapticService" and (name == "SetMotor" or name == "GetMotor") then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                for index, enum in R.ipairs({ "UserInputType", "VibrationMotor" }) do
                        local item = isP(args[index]) and INFO[args[index]]
                        if not item or item.tname ~= "EnumItem" or item.enumName ~= enum then
                                R.error("invalid argument #" .. index .. " (Enum." .. enum .. " expected)", 0)
                        end
                end
                local motors = sinfo.motors
                local input = motors and motors[a1]
                if name == "GetMotor" then
                        if input and input[args[2]] ~= nil then return input[args[2]] end
                        return
                end
                if R.type(args[3]) ~= "number" then R.error("invalid argument #3 (number expected)", 0) end
                if not motors then motors = {}; sinfo.motors = motors end
                if not input then input = {}; motors[a1] = input end
                -- Motor intensities pass through the engine's single-precision storage.
                input[args[2]] = CHAIN.p2d.f32(args[3])
                return
        end
        if sinfo and sinfo.className == "MemStorageService"
                and (name == "SetItem" or name == "GetItem" or name == "HasItem" or name == "RemoveItem") then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                if R.type(a1) ~= "string" then R.error("invalid argument #1 (string expected)", 0) end
                local store = sinfo.memItems or {}
                if name == "SetItem" or name == "GetItem" then
                        local value = args[2]
                        if value == nil then value = "" end
                        if R.type(value) ~= "string" then R.error("invalid argument #2 (string expected)", 0) end
                        if name == "GetItem" then
                                local stored = store[a1]
                                if stored ~= nil then return stored end
                                return value
                        end
                        sinfo.memItems = store
                        store[a1] = value
                        return
                end
                local present = store[a1] ~= nil
                if name == "RemoveItem" then store[a1] = nil end
                return present
        end
        if sinfo and sinfo.tname == "Instance" and (name == "GetPropertyChangedSignal" or name == "GetAttributeChangedSignal") then
                if R.type(a1) ~= "string" then R.error("invalid argument #1 (string expected)", 0) end
                local event = (name == "GetPropertyChangedSignal" and "Prop" or "Attr") .. a1
                return CHAIN.signal(self, event, calleeText .. "(" .. fmt(a1) .. ")")
        end
        if sinfo and sinfo.className == "BindableEvent" and name == "Fire" then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                CHAIN.fireEvent(self, "Event", R.unpack(args, 1, args.n))
                return
        end
        if sinfo and sinfo.tname == "RBXScriptConnection" and name == "Disconnect" then
                emit({ text = calleeText .. "()" })
                sinfo.props.Connected = false
                return
        end
        if sinfo and sinfo.tname == "Enum" and sinfo.enumName then
                local e = API.enums[sinfo.enumName]
                if name == "GetEnumItems" then
                        local list = {}
                        for _, it in e.items do R.insert(list, enumItem(sinfo.enumName, it.Name)) end
                        return list
                elseif name == "FromName" then
                        return (R.type(a1) == "string" and e.byName[a1]) and enumItem(sinfo.enumName, a1) or nil
                elseif name == "FromValue" then
                        local it = e.byValue[a1]
                        return it and enumItem(sinfo.enumName, it.Name) or nil
                end
        end
        if sinfo and sinfo.tname == "EnumItem" and name == "IsA" then
                return a1 == sinfo.enumName
        end
        if self and RUNSERVICE_BOOL[name] ~= nil then
                return RUNSERVICE_BOOL[name]
        end
        if sinfo and (sinfo.created or sinfo.kids) then
                if (sinfo.className == "Attachment" or sinfo.className == "Bone")
                        and (name == "GetAxis" or name == "GetSecondaryAxis" or name == "SetAxis" or name == "SetSecondaryAxis") then
                        if name == "GetAxis" then return self.Axis end
                        if name == "GetSecondaryAxis" then return self.SecondaryAxis end
                        if name == "SetAxis" then self.Axis = a1 else self.SecondaryAxis = a1 end
                        return
                elseif name == "GetChildren" then
                        emit({ text = calleeText .. "()" })
                        return table.clone(kidsOf(self))
                elseif name == "GetDescendants" then
                        emit({ text = calleeText .. "()" })
                        return descendants(self, {})
                elseif (name == "FindFirstChild" or name == "WaitForChild") and R.type(a1) == "string" then
                        local found = findKid(self, a1, name == "FindFirstChild" and args[2] == true)
                        if found or sinfo.created then
                                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                                return found
                        end
                elseif name == "Destroy" then
                        emit({ text = calleeText .. "()" })
                        destroyInst(self)
                        return
                elseif name == "ClearAllChildren" then
                        emit({ text = calleeText .. "()" })
                        for _, c in table.clone(kidsOf(self)) do destroyInst(c) end
                        return
                elseif name == "IsA" and sinfo.className then
                        return CHAIN.isClassA(sinfo.className, a1)
                elseif name == "IsDescendantOf" and isP(a1) and INFO[a1] then
                        local cur = sinfo.props.Parent
                        while isP(cur) do
                                if cur == a1 then return true end
                                cur = INFO[cur].props.Parent
                        end
                        return false
                elseif name == "IsAncestorOf" and isP(a1) and INFO[a1] then
                        local cur = INFO[a1].props.Parent
                        while isP(cur) do
                                if cur == self then return true end
                                cur = INFO[cur].props.Parent
                        end
                        return false
                elseif name == "SetAttribute" and sinfo.created and R.type(a1) == "string" then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        sinfo.attrs = sinfo.attrs or {}
                        local previous = sinfo.attrs[a1]
                        sinfo.attrs[a1] = args[2]
                        if previous ~= args[2] then
                                CHAIN.fireEvent(self, "Attr" .. a1)
                                CHAIN.fireEvent(self, "AttributeChanged", a1)
                        end
                        return
                elseif name == "GetAttribute" and sinfo.created and R.type(a1) == "string" then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        if sinfo.attrs then return sinfo.attrs[a1] end
                        return nil
                elseif name == "GetAttributes" and sinfo.created then
                        emit({ text = calleeText .. "()" })
                        return sinfo.attrs and table.clone(sinfo.attrs) or {}
                elseif name == "Clone" and sinfo.created then
                        return CHAIN.cloneInst(self, calleeText .. "()")
                elseif name == "GetMass" and sinfo.created and CHAIN.isClassA(sinfo.className, "BasePart") then
                        emit({ text = calleeText .. "()" })
                        return self.Mass
                elseif name == "GetPivot" and sinfo.created and (CHAIN.isClassA(sinfo.className, "BasePart") or sinfo.className == "Model") then
                        emit({ text = calleeText .. "()" })
                        if sinfo.className == "Model" then
                                local pp = sinfo.props.PrimaryPart
                                if isP(pp) then
                                        return (INFO[pp].props.CFrame or ENV.CFrame.identity) * (INFO[pp].props.PivotOffset or ENV.CFrame.identity)
                                end
                                local bcf = CHAIN.modelBounds(self)
                                return bcf
                        end
                        return (sinfo.props.CFrame or ENV.CFrame.identity) * (sinfo.props.PivotOffset or ENV.CFrame.identity)
                elseif name == "PivotTo" and sinfo.created and isP(a1) and (CHAIN.isClassA(sinfo.className, "BasePart") or sinfo.className == "Model") then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        if sinfo.className == "Model" then
                                local pp = sinfo.props.PrimaryPart
                                local oldPivot
                                if isP(pp) then
                                        oldPivot = (INFO[pp].props.CFrame or ENV.CFrame.identity) * (INFO[pp].props.PivotOffset or ENV.CFrame.identity)
                                else
                                        oldPivot = CHAIN.modelBounds(self)
                                end
                                local delta = a1 * oldPivot:Inverse()
                                for _, d in descendants(self, {}) do
                                        local di = INFO[d]
                                        if di and CHAIN.isClassA(di.className, "BasePart") then
                                                local ncf = delta * (di.props.CFrame or ENV.CFrame.identity)
                                                di.props.CFrame = ncf
                                                di.props.Position = ncf.Position
                                        end
                                end
                                return
                        end
                        local po = sinfo.props.PivotOffset or ENV.CFrame.identity
                        local ncf = a1 * po:Inverse()
                        sinfo.props.CFrame = ncf
                        sinfo.props.Position = ncf.Position
                        return
                elseif name == "GetBoundingBox" and sinfo.created and sinfo.className == "Model" then
                        emit({ text = calleeText .. "()" })
                        return CHAIN.modelBounds(self)
                elseif name == "GetExtentsSize" and sinfo.created and sinfo.className == "Model" then
                        emit({ text = calleeText .. "()" })
                        local _, ext = CHAIN.modelBounds(self)
                        return ext
                elseif name == "GetScale" and sinfo.created and sinfo.className == "Model" then
                        emit({ text = calleeText .. "()" })
                        return sinfo.modelScale or 1
                elseif name == "ScaleTo" and sinfo.created and sinfo.className == "Model" and R.type(a1) == "number" then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        local f32 = CHAIN.p2d.f32
                        local oldScale = sinfo.modelScale or 1
                        local newScale = f32(a1)
                        local ratio = f32(newScale / oldScale)
                        local pp = sinfo.props.PrimaryPart
                        local pivotCF
                        if isP(pp) then
                                pivotCF = (INFO[pp].props.CFrame or ENV.CFrame.identity) * (INFO[pp].props.PivotOffset or ENV.CFrame.identity)
                        else
                                pivotCF = CHAIN.modelBounds(self)
                        end
                        local ppos = pivotCF.Position
                        for _, d in descendants(self, {}) do
                                local di = INFO[d]
                                if di and CHAIN.isClassA(di.className, "BasePart") then
                                        local sz = di.props.Size or vector.create(4, 1.2, 2)
                                        di.props.Size = sz * ratio
                                        local cf = di.props.CFrame or ENV.CFrame.identity
                                        local np = ppos + (cf.Position - ppos) * ratio
                                        di.props.CFrame = (cf - cf.Position) + np
                                        di.props.Position = np
                                end
                        end
                        sinfo.modelScale = newScale
                        return
                end
        end
        if sinfo and sinfo.className == "GuiService" then
                if name == "IsTenFootInterface" then
                        emit({ text = calleeText .. "()" })
                        return false
                elseif name == "GetGuiInset" then
                        emit({ text = calleeText .. "()" })
                        -- The offline viewport has no platform chrome. Both
                        -- results still have the API's concrete Vector2 type.
                        return ENV.Vector2.new(0, 0), ENV.Vector2.new(0, 0)
                end
        end
        if sinfo and sinfo.className == "Lighting" and name == "GetMoonPhase" then
                emit({ text = calleeText .. "()" })
                return 0.75
        end
        if sinfo and sinfo.className == "UserInputService" and name == "GetConnectedGamepads" then
                emit({ text = calleeText .. "()" })
                return {}
        end
        if sinfo and sinfo.className == "TweenService" and name == "GetValue" then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                local f32 = CHAIN.p2d.f32
                local x = f32(R.tonumber(a1) or 0)
                if x <= 0 then return 0 end
                if x >= 1 then return 1 end
                local es = isP(args[2]) and INFO[args[2]].props.Name or args[2]
                local ed = isP(args[3]) and INFO[args[3]].props.Name or args[3]
                local function base(t)
                        if es == "Linear" then return t end
                        if es == "Cubic" then return f32(f32(t * t) * t) end
                        if es == "Quart" then local t2 = f32(t * t) return f32(t2 * t2) end
                        if es == "Quint" then local t2 = f32(t * t) return f32(f32(t2 * t2) * t) end
                        return f32(t * t)
                end
                if ed == "In" then return base(x) end
                if ed == "InOut" then
                        if x < 0.5 then return f32(0.5 * base(f32(x * 2))) end
                        return f32(1 - f32(0.5 * base(f32(2 - f32(x * 2)))))
                end
                return f32(1 - base(f32(1 - x)))
        end
        if sinfo and sinfo.className == "TextService" and name == "GetTextSize" then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                local txt = R.tostring(a1 or "")
                local fs = R.tonumber(args[2]) or 14
                local fnm = isP(args[3]) and INFO[args[3]].props.Name or R.tostring(args[3] or "Code")
                local fsz = args[4]
                local maxW = (isP(fsz) and REALV[fsz] and REALV[fsz].X) or 4096
                local mono = (fnm == "Code" or fnm == "Arcade" or fnm == "RobotoMono")
                local baseW = math.max(1, math.floor(fs * 0.6 + 0.5))
                local function charW(ch)
                        if mono then return baseW end
                        if ch == "i" or ch == "l" or ch == "I" or ch == "." or ch == " " then return math.max(1, math.floor(fs * 0.3)) end
                        if ch == "W" or ch == "M" then return math.max(baseW + 2, math.floor(fs * 0.85)) end
                        return baseW
                end
                local function strW(s)
                        local w = 0
                        for i = 1, #s do w += charW(R.sub(s, i, i)) end
                        return w
                end
                local maxLineW, numLines = 0, 0
                for line in string.gmatch(txt .. "\n", "([^\n]*)\n") do
                        local curW = 0
                        local firstWord = true
                        for word in string.gmatch(line, "%S+") do
                                local ww = strW(word)
                                local spw = firstWord and 0 or charW(" ")
                                if not firstWord and curW + spw + ww > maxW then
                                        if curW > maxLineW then maxLineW = curW end
                                        numLines += 1
                                        curW = ww
                                else
                                        curW += spw + ww
                                end
                                firstWord = false
                        end
                        if curW > maxLineW then maxLineW = curW end
                        numLines += 1
                end
                if numLines == 0 then numLines = 1 end
                return ENV.Vector2.new(maxLineW, numLines * fs)
        end
        if name == "IsA" and sinfo and sinfo.className then
                return CHAIN.isClassA(sinfo.className, a1)
        end
        if name == "IsDescendantOf" and sinfo and isP(a1) and INFO[a1] then
                local cur = sinfo.props.Parent
                while isP(cur) do
                        if cur == a1 then return true end
                        cur = INFO[cur] and INFO[cur].props.Parent or nil
                end
                return false
        end
        if name == "IsAncestorOf" and sinfo and isP(a1) and INFO[a1] then
                local cur = INFO[a1].props.Parent
                while isP(cur) do
                        if cur == self then return true end
                        cur = INFO[cur] and INFO[cur].props.Parent or nil
                end
                return false
        end
        if name == "IsA" or name == "IsDescendantOf" or name == "IsAncestorOf" then
                return true
        end
        if name == "GetLogHistory" then
                -- nothing was printed: a stand-in entry makes HTTP-spy checks
                -- (`entry.message:lower():find("http")`) fire
                return {}
        end

        -- CFG.real_json: real HttpService JSON (see R.json above); a failed
        -- call falls through to the proxy answer
        if CFG.real_json and (name == "JSONEncode" or name == "JSONDecode") then
                local ok, out
                if name == "JSONEncode" then
                        ok, out = R.pcall(R.json.encode, args[1])
                else
                        ok, out = R.pcall(R.json.decode, a1)
                end
                if ok then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        return out
                end
        end
        -- CFG.http_map: canned HTTP answers, keyed "METHOD <url>" or "<url>";
        -- values { status = 200, body = "...", headers = {} } (headers optional).
        -- A key ending in '*' matches any url with that prefix (requests whose
        -- query carries a per-run nonce can still be answered)
        -- the urls.__lrm_plant list serves here too (HttpGet-based protocol
        -- rounds): full-URL prefix matched, any host, tamper-proof. After a
        -- live-fetch suspension the loop re-scans, so plant hits supersede.
        if R.type(a1) == "string"
                and (name == "HttpGet" or name == "HttpGetAsync" or name == "GetAsync" or name == "RequestAsync") then
                if CFG.junkie_http and CHAIN.isJunkieUrl(a1) and name ~= "RequestAsync" then
                        local response = CHAIN.junkieRequest({ Url = a1, Method = "GET" }, nil,
                                calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")")
                        if not response.Success then R.error("HTTP " .. R.tostring(response.StatusCode) .. ": " .. response.StatusMessage, 2) end
                        return response.Body
                end
                local liveTries = 0
                while true do
                        local list = urls.__lrm_plant
                        if R.type(list) == "table" then
                                local served
                                for i = 1, #list do
                                        local plant = list[i]
                                        if R.type(plant) == "table" and R.type(plant.body) == "string" then
                                                local u = plant.url
                                                if u == nil or (R.type(u) == "string" and R.sub(a1, 1, #u) == u) then
                                                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                                                        comment(calleeText .. " -> canned via urls[" .. i .. "] ("
                                                                .. R.tostring(#plant.body) .. " bytes, .." .. R.sub(a1, -10) .. ")")
                                                        served = true
                                                        if name == "HttpGet" then return plant.body end
                                                        return { Success = true, StatusCode = 200,
                                                                Headers = plant.headers or {}, Body = plant.body }
                                                end
                                        end
                                end
                                _ = served
                        end
                        if CFG.http_map then
                                local hit = CFG.http_map["GET " .. a1] or CFG.http_map[a1]
                                if hit == nil then
                                        for k, v in R.next, CFG.http_map do
                                                if R.type(k) == "string" and #k > 1 and R.sub(k, #k, #k) == "*" then
                                                        local pfx = R.sub(k, 1, #k - 1)
                                                        if R.sub(a1, 1, #pfx) == pfx or ("GET " .. a1):sub(1, #pfx) == pfx then
                                                                hit = v
                                                                break
                                                        end
                                                end
                                        end
                                end
                                if hit then
                                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                                        comment(calleeText .. " -> canned " .. R.tostring(hit.status or 200)
                                                .. " (" .. R.tostring(#R.tostring(hit.body or "")) .. " bytes)")
                                        if name == "HttpGet" then return hit.body end
                                        return { Success = true, StatusCode = hit.status or 200,
                                                Headers = hit.headers or {}, Body = hit.body }
                                end
                        end
                        -- live-fetch suspension for Luarmor endpoints: suspend
                        -- the run, the serve driver fetches + plants, resume
                        -- re-scans the plant list above
                        if R.find(a1, "luarmor", 1, true)
                                and CFG.serve and not CFG.junkie_http and SERVE_PAD and coroutine.isyieldable()
                                and liveTries < 4 then
                                liveTries += 1
                                R.print(MARK .. "NEEDFETCH " .. a1)
                                R.print(SERVE_PAD)
                                coroutine.yield("__LRMRES " .. a1)
                        else
                                break
                        end
                end
        end
                -- [SUPERZ] real GUID for HttpService (envlog default answers a proxy)
        if name == "GenerateGUID" and isMethod then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ") -- [SUPERZ] real" })
                local v1, v2, v3 = math.random(0, 2147483647), math.random(0, 2147483647), math.random(0, 2147483647)
                return string.format("%08x-%04x-4%03x-%04x-%04x%08x",
                        v1 % 4294967296,
                        v1 % 65536,
                        v2 % 4096,
                        (v3 % 16384) + 0x8000,
                        v2 % 65536, v3 % 4294967296)
        end
        -- [SUPERZ] real JSON for HttpService (envlog default answers a proxy)
        if (name == "JSONEncode" or name == "JSONDecode") and isMethod then
                local j = CFG.__superz_json
                local ok, out
                if name == "JSONEncode" then
                        ok, out = R.pcall(j.encode, args[1])
                else
                        ok, out = R.pcall(j.decode, a1 or args[1])
                end
                if ok then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ") -- [SUPERZ] real" })
                        return out
                end
        end
        -- [SUPERZ] RbxAnalyticsService:GetClientId() -> stable device GUID
        if name == "GetClientId" and isMethod then
                emit({ text = calleeText .. "()" })
                return CFG.execution_context and CFG.execution_context.clientId or "6c1f8a20-4e2b-4c9d-9f3a-71b2d5e0a4c7"
        end
        if (name == "ComputeStringHash" or name == "ComputeBufferHash") and isMethod and R.sha256 then
                emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                local msg = a1
                if R.type(msg) == "buffer" then msg = buffer.tostring(msg) end
                local hex = R.sha256(R.tostring(msg or ""))
                local raw = R.gsub(hex, "..", function(cc) return string.char(R.tonumber(cc, 16)) end)
                if name == "ComputeBufferHash" then return buffer.fromstring(raw) end
                return raw
        end
        -- [SUPERZ] canned HttpGet responses (FlowAuth payload fetch)
        if (name == "HttpGet" or name == "HttpGetAsync" or name == "GetAsync") and R.type(a1) == "string" then
                remember(urls, a1)
                local szcanned = CFG.__superz_canned
                local hit = szcanned and (szcanned["GET " .. a1] or szcanned[a1])
                if hit then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ") -- [SUPERZ] canned" })
                        return hit.body
                end
        end

if name == "HttpGet" or name == "HttpGetAsync" or name == "HttpPost" or name == "HttpPostAsync"
                or name == "GetAsync" or name == "PostAsync" or name == "RequestAsync" then
                if R.type(a1) == "string" then remember(urls, a1) end
                return CHAIN.missingHttp(calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")", a1)
        end

        if name == "FireServer" or name == "InvokeServer" or name == "Fire" or name == "Invoke" then
                remember(remotes, info.parent)
        end

        -- offline: replay recorded Path2D answers
        if not NATIVE and sinfo and sinfo.className == "Path2D" and name == "SetControlPoints" then
                -- the offline model needs the curve (and the parent Frame's size now)
                sinfo.p2dSegs = nil
                sinfo.p2dPoints = R.type(a1) == "table" and not isP(a1) and table.clone(a1) or nil
                sinfo.p2dSet = true
                local W, H = CHAIN.p2d.frameSize(self)
                if CFG.p2d_debug then
                        local par = sinfo.props and sinfo.props.Parent
                        local sz = isP(par) and INFO[par].props and INFO[par].props.Size
                        R.print("P2DDBG W,H", W, H, "a1", R.type(a1), isP(a1), "parent", isP(par), "size", isP(sz),
                                isP(sz) and R.tostring(INFO[sz].ctor and INFO[sz].ctor.fn), isP(sz) and INFO[sz].text)
                end
                if W and R.type(a1) == "table" and not isP(a1) then
                        local ok, segs = R.pcall(CHAIN.p2d.segments, a1, W, H)
                        if CFG.p2d_debug then R.print("P2DDBG segments", ok, R.tostring(segs)) end
                        if ok and segs and #segs > 0 then
                                sinfo.p2dSegs, sinfo.p2dW, sinfo.p2dH = segs, W, H
                        end
                end
        end
        -- engine answers that need no curve (Studio): the point list (a fresh
        -- table each call), the fixed maximum, and curve queries on a Path2D
        -- without a parent raise an error
        if not NATIVE and sinfo and sinfo.className == "Path2D" and sinfo.created then
                if name == "GetMaxControlPoints" then
                        emit({ text = calleeText .. "()" })
                        return 100
                elseif name == "GetControlPoints" and (sinfo.p2dPoints or not sinfo.p2dSet) then
                        emit({ text = calleeText .. "()" })
                        return table.clone(sinfo.p2dPoints or {})
                elseif (name == "GetLength" or name == "GetBoundingRect" or (R.type(name) == "string"
                        and R.find(name, "OnCurve", 1, true))) and not isP(sinfo.props.Parent) then
                        emit({ text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")" })
                        R.error("Attempting to use Path2D with invalid parent", 0)
                end
        end
        if not NATIVE and sinfo and sinfo.className == "Path2D" and R.type(name) == "string" and (name == "GetLength" or name == "GetBoundingRect" or R.find(name, "OnCurve", 1, true)) then
                local rec = __P2D and __P2D[p2dKey(name, args)]
                if rec and CFG.p2d_check then
                        -- --cfg p2d_check=true: compare the offline model with recorded answers
                        local ok, r = R.pcall(CHAIN.p2d.answer, self, name, args[1])
                        R.print(MARK .. "P2DCHECK " .. p2dKey(name, args) .. "\t" .. R.tostring(rec) .. "\t" .. R.tostring(ok and r)
                                .. "\t" .. ((ok and r == rec) and "same" or "DIFF"))
                end
                if not rec and not CFG.p2d_nomodel then
                        local ok, r = R.pcall(CHAIN.p2d.answer, self, name, args[1])
                        if ok and r then
                                rec = r
                                R.insert(P2D_LOG, p2dKey(name, args) .. "\t" .. r .. "\tmodel")
                        end
                end
                if not rec then P2D_MISS = true end
                if rec then
                        local text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")"
                        local vals = {}
                        local n = 0
                        for field in string.gmatch(rec, "[^\t]+") do
                                n += 1
                                vals[n] = p2dDecode(field, text)
                        end
                        if n == 1 and isP(vals[1]) then
                                local cp = callP(text, R.match(name, "^Get(%u%w*)$") or "result", INFO[vals[1]].tname)
                                INFO[cp].props = INFO[vals[1]].props
                                return cp
                        end
                        emit({ text = text })
                        return R.unpack(vals, 1, n)
                end
        end

        -- engine objects with a native twin (offline: a datatype model): run the real method
        if self and REALV[self] ~= nil and R.type(name) == "string" and not NO_NATIVE_METHOD[name] then
                local r = REALV[self]
                local isInst = R.typeof(r) == "Instance"
                local u = unwrapArgs(args)
                if u then
                        local res = table.pack(R.pcall(function() return r[name](r, R.unpack(u, 1, u.n)) end))
                        if not res[1] then
                                if not isInst and res[2] ~= CHAIN.DT_UNSUPPORTED then R.error(res[2], 0) end
                        else
                                local text = calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")"
                                local hint0 = R.match(name, "^Get(%u%w*)$") or "result"
                                hint0 = R.gsub(hint0, "^%u", string.lower)
                                if isInst and r.ClassName == "Path2D" then
                                        local enc = {}
                                        for i = 2, res.n do enc[#enc + 1] = p2dEncode(res[i]) or "?" end
                                        R.insert(P2D_LOG, p2dKey(name, args) .. "\t" .. R.concat(enc, "\t"))
                                end
                                local outv, good = {}, true
                                for i = 2, res.n do
                                        local w, ok = wrapReal(res[i], text, hint0)
                                        if not ok then good = false break end
                                        outv[i - 1] = w
                                end
                                if good then
                                        -- datatype methods are pure: the result is an expression, no statement
                                        if not isInst then return R.unpack(outv, 1, res.n - 1) end
                                        if res.n == 2 and isP(outv[1]) then
                                                -- keep a local for datatype results
                                                local cp = callP(text, hint0, INFO[outv[1]].tname)
                                                REALV[cp] = res[2]
                                                return cp
                                        end
                                        emit({ text = text })
                                        return R.unpack(outv, 1, res.n - 1)
                                end
                        end
                end
        end

        local hint
        if name == "FindFirstChild" or name == "WaitForChild" or name == "FindFirstChildOfClass"
                or name == "FindFirstChildWhichIsA" or name == "FindFirstAncestor" or name == "FindFirstAncestorOfClass"
                or name == "FindFirstAncestorWhichIsA" or name == "FindFirstDescendant" then
                hint = R.type(a1) == "string" and a1 or "child"
        elseif name == "new" and info.parent and INFO[info.parent].kind == "name" and INFO[info.parent].name == "Instance" then
                hint = R.type(a1) == "string" and a1 or "instance"
        elseif name and CLASS_HINT[name] then
                hint = CLASS_HINT[name]
        elseif name == "Clone" then
                hint = "clone"
        elseif name == "Create" and isMethod and INFO[info.parent].className == "TweenService" then
                hint = "tween"
        elseif name then
                hint = R.match(name, "^Get(%u%w*)$") or R.match(name, "^Find(%u%w*)$")
                local made = R.match(name, "^Create(%u%w*)$") or R.match(name, "^New(%u%w*)$")
                        or R.match(name, "^Add(%u%w*)$") or R.match(name, "^Make(%u%w*)$")
                if hint then
                        hint = R.gsub(hint, "^%u", string.lower)
                else
                        hint = made or "result" -- CreateWindow -> Window
                end
        else
                hint = "result"
        end
        return callP(calleeText .. "(" .. fmtArgs(R.unpack(args, 1, args.n)) .. ")", hint)
end

-- values that are certainly not numbers/strings in Roblox: arithmetic on
-- them raises the same error the engine would (Luraph relies on that)
local OPAQUE = { EnumItem = 1, Enum = 1, Enums = 1, RBXScriptSignal = 1, RBXScriptConnection = 1 }
local function opaqueType(v)
        if not isP(v) then return nil end
        local info = INFO[v]
        if OPAQUE[info.tname] then return info.tname end
        if info.created or (info.className and info.kind ~= "call" or info.kind == "name" and info.className) then
                return "Instance"
        end
        return nil
end
local function luaTypeName(v)
        return opaqueType(v) or R.typeof(v)
end
local function arithError(opname, a, b)
        if opaqueType(a) or opaqueType(b) then
                R.error(R.fmt("attempt to perform arithmetic (%s) on %s and %s", opname, luaTypeName(a), luaTypeName(b)), 3)
        end
end
local ARITH = {
        ["+"] = function(a, b) return a + b end, ["-"] = function(a, b) return a - b end,
        ["*"] = function(a, b) return a * b end, ["/"] = function(a, b) return a / b end,
        ["//"] = function(a, b) return a // b end, ["%"] = function(a, b) return a % b end,
        ["^"] = function(a, b) return a ^ b end,
}
local OPNAMES = { ["+"] = "add", ["-"] = "sub", ["*"] = "mul", ["/"] = "div", ["//"] = "idiv", ["%"] = "mod", ["^"] = "pow" }
local function binop(op, tname)
        return function(a, b)
                arithError(OPNAMES[op], a, b)
                local ra, oka = realOf(a)
                local rb, okb = realOf(b)
                if oka and okb then
                        -- (offline both twins are models: anything they refuse stays symbolic)
                        local ok, r = R.pcall(ARITH[op], ra, rb)
                        if not ok and NATIVE then R.error(r, 2) end
                        if ok then
                                local w, good = wrapReal(r, "(" .. fmt(a) .. " " .. op .. " " .. fmt(b) .. ")", nil)
                                if good then return w end
                        end
                end
                return exprP("(" .. fmt(a) .. " " .. op .. " " .. fmt(b) .. ")", tname or (isP(a) and INFO[a].tname) or (isP(b) and INFO[b].tname) or "number")
        end
end

-- Methods (inst:FindFirstChild, signal:Connect, ...) are real functions in
-- Roblox; Luraph inspects some with debug.info, so hand out native-looking
-- functions that route to the call logger.
local METHOD_PREFIX = { "Get", "Find", "Wait", "Is", "Clone", "Destroy", "Connect", "Once", "Fire", "Invoke",
        "Set", "Clear", "Remove", "Add", "Load", "Play", "Stop", "Pause", "Resume", "Adjust", "Move", "Pivot",
        "Apply", "Take", "Kick", "Teleport", "Emit", "Create", "Raycast", "Blockcast", "Spherecast", "Shapecast",
        "Http", "Request", "JSON", "Generate", "Compute", "Change", "Equip", "Unequip", "Preload", "Bind", "Unbind",
        "Disconnect", "Activate", "Deactivate", "Update", "Serialize", "Break", "Reset", "Scale", "To", "Lerp",
        "Navigate", "Render", "Open", "Close", "Enable", "Disable", "Insert", "Show", "Hide", "Tween", "Capture",
        "Post", "Publish", "Subscribe", "Increment", "Decrement", "Save", "Read", "Write", "Check", "Can", "Has",
        "Prompt", "Send", "Kill", "Spawn", "Transform", "Invert", "Reverse", "Clamp", "Sample", "Evaluate",
        "Batch", "Sync", "Query", "Register", "Unregister", "Rebuild", "Refresh", "Cancel", "Dump", "Test", "From", "Expand" }
local METHOD_EXACT = { connect = 1, wait = 1, disconnect = 1, Wait = 1, Connect = 1, Once = 1, ConnectParallel = 1,
        Disconnect = 1, Destroy = 1, Clone = 1, Remove = 1, ClearAllChildren = 1, Kick = 1, Play = 1, Stop = 1,
        findFirstChild = 1, children = 1, getChildren = 1, clone = 1, destroy = 1, remove = 1, isA = 1,
        getService = 1, findService = 1 }
local methodCache = R.setmetatable({}, { __mode = "k" })
local METHODP = R.setmetatable({}, { __mode = "k" }) -- method function -> index proxy
METHODP_REF = METHODP
function isMethodName(k)
        if R.type(k) ~= "string" then return false end
        if METHOD_EXACT[k] then return true end
        for _, pre in METHOD_PREFIX do
                if R.sub(k, 1, #pre) == pre and R.match(R.sub(k, #pre + 1, #pre + 1), "^%u$") then
                        return true
                end
        end
        return false
end
-- In Roblox a method is one C function shared by every object of a type
-- (workspace.FindFirstChild == game.FindFirstChild); Luraph compares them.
local SHARED_METHODS = {}
local SIGNAL_T = { RBXScriptSignal = true, RBXScriptConnection = true }
function methodFn(p, k)
        local want = INFO[p].tname
        if SIGNAL_T[want] then
                -- Roblox builds a new closure on every index of a signal/connection
                -- method (s.Connect ~= s.Connect) and checks self like a C function
                local ip = indexP(p, k)
                local f = function(...)
                        local self = ...
                        if R.select("#", ...) == 0 then
                                R.error(R.fmt("missing argument #1 to '%s' (%s expected)", k, want), 0)
                        end
                        if not (isP(self) and INFO[self].tname == want) then
                                R.error(R.fmt("invalid argument #1 to '%s' (%s expected, got %s)", k, want, luaTypeName(self)), 0)
                        end
                        return PMT.__call(indexP(self, k), ...)
                end
                if R.hostBridge then f = R.hostBridge(f, k) end
                CFUNCS[f] = true
                CNAME[f] = k
                METHODP[f] = ip
                return f
        end
        local ck = R.tostring(INFO[p].tname) .. "|" .. R.tostring(k)
        local f = SHARED_METHODS[ck]
        if f then return f end
        local ip = indexP(p, k)
        f = function(...)
                local self = ...
		if not (isP(self) and (want == nil or INFO[self].tname == want)) then
			R.error("Expected ':' not '.' calling member function " .. k, 0)
		end
                return PMT.__call(indexP(self, k), ...)
        end
        if R.hostBridge then f = R.hostBridge(f, k) end
        CFUNCS[f] = true
        CNAME[f] = k
        METHODP[f] = ip
        SHARED_METHODS[ck] = f
        return f
end

local SIGNAL_MEMBERS = {
        RBXScriptSignal = { Connect = "method", connect = "method", ConnectParallel = "method", Once = "method", Wait = "method", wait = "method" },
        RBXScriptConnection = { Connected = "prop", Disconnect = "method", disconnect = "method" },
}
PMT.__index = function(p, k)
        local info = INFO[p]
        if CFG.execution_context then
                local context = CFG.execution_context
                if p == GAMEP then
                        if k == "GameId" then return context.gameId end
                        if k == "PlaceId" then return context.placeId end
                        if k == "JobId" then return context.jobId end
                elseif info.key == "LocalPlayer" and info.parent == serviceCache.Players then
                        if k == "UserId" then return context.userId end
                        if k == "Name" then return context.userName end
                        if k == "DisplayName" then return context.displayName end
                end
        end
        if k == "CreatorType" then return CFG.__superz_creator_type or "User" end
        if k == "GameId" then return CFG.__superz_game_id or 0 end
        if k == "PlaceId" then return CFG.place_id or CFG.__superz_place_id or 0 end
        if k == "CreatorId" then return CFG.__superz_creator_id or 0 end
        if CFG.trace or CFG.ptrace then R.print("[index]", info.name or info.hint, k) end
        if k == "Parent" and (info.nilParent or info.created) then return info.props.Parent end
        -- unknown objects: a Parent chain ends at workspace -> game -> nil after a
        -- few levels, like a real hierarchy (scripts walk up until workspace/nil)
        if k == "Parent" and info.props.Parent == nil and info.tname == "Instance" and p ~= WORKSPACEP then
                local depth, q = 0, p
                while q and INFO[q] and INFO[q].key == "Parent" do
                        depth += 1
                        q = INFO[q].parent
                end
                if depth >= 3 then return WORKSPACEP end
        end
        if SIGNAL_MEMBERS[info.tname] then
                local m = SIGNAL_MEMBERS[info.tname][k]
                if m == "method" then return methodFn(p, k) end
                if m == nil then
                        R.error(R.fmt("%s is not a valid member of %s", R.tostring(k), info.tname), 0)
                end
        end
        if info.created and (info.className == "Attachment" or info.className == "Bone") then
                local computed = CHAIN.attComputed(p, k)
                if computed ~= nil then return computed end
        end
        if info.created and CHAIN.isClassA(info.className, "BasePart") and (k == "Orientation" or k == "Rotation") then
                local cf = info.props.CFrame or ENV.CFrame.identity
                local x, y, z
                if k == "Rotation" then x, y, z = cf:ToEulerAnglesXYZ()
                else x, y, z = cf:ToOrientation() end
                return vector.create(math.deg(x), math.deg(y), math.deg(z))
        end
        local v = info.props[k]
        if v ~= nil then return v end
        if (info.tname == "RaycastParams" or info.tname == "OverlapParams") and k == "IncludeInstances" then
                return nil
        end
        if info.created then
                if CHAIN.isClassA(info.className, "BasePart") then
                        if k == "CurrentPhysicalProperties" then
                                return info.props.CustomPhysicalProperties or ENV.PhysicalProperties.new(0.7, 0.3, 0.5, 1, 1)
                        elseif k == "Mass" then
                                local f32 = CHAIN.p2d.f32
                                local sz = info.props.Size or vector.create(4, 1.2, 2)
                                local cpp = info.props.CustomPhysicalProperties or ENV.PhysicalProperties.new(0.7, 0.3, 0.5, 1, 1)
                                return f32(f32(f32(sz.X * sz.Y) * sz.Z) * cpp.Density)
                        end
                elseif info.className == "Attachment" or info.className == "Bone" then
                        if k == "WorldCFrame" then
                                return CHAIN.attWorldCF(p)
                        elseif k == "WorldPosition" then
                                return CHAIN.attWorldCF(p).Position
                        end
                elseif CHAIN.isClassA(info.className, "GuiObject") then
                        if k == "AbsoluteSize" then
                                local w, h = CHAIN.guiUnscaledSize(p)
                                local sc = CHAIN.guiScale(p)
                                return ENV.Vector2.new(w * sc, h * sc)
                        elseif k == "AbsolutePosition" then
                                local par = info.props.Parent
                                local px, py, pw, ph = 0, 0, 0, 0
                                if isP(par) and INFO[par].className ~= "ScreenGui" then
                                        local pap = par.AbsolutePosition
                                        px, py = pap.X, pap.Y
                                        pw, ph = CHAIN.guiUnscaledSize(par)
                                end
                                local sc = CHAIN.guiScale(p)
                                local layout = nil
                                if isP(par) then
                                        for _, c in kidsOf(par) do
                                                if INFO[c] and INFO[c].className == "UIListLayout" then layout = c; break end
                                        end
                                end
                                if layout then
                                        local li = INFO[layout]
                                        local pad = li.props.Padding
                                        local padPx = (isP(pad) and REALV[pad] and (REALV[pad].Offset * sc)) or 0
                                        local horiz = isP(li.props.FillDirection) and INFO[li.props.FillDirection].props.Name == "Horizontal"
                                        local items = {}
                                        for idx, c in kidsOf(par) do
                                                if INFO[c] and CHAIN.isClassA(INFO[c].className, "GuiObject") then
                                                        R.insert(items, { c = c, lo = R.tonumber(INFO[c].props.LayoutOrder) or 0, idx = idx })
                                                end
                                        end
                                        table.sort(items, function(a, b) if a.lo ~= b.lo then return a.lo < b.lo end return a.idx < b.idx end)
                                        local off = 0
                                        for _, it in items do
                                                if it.c == p then break end
                                                local asz = it.c.AbsoluteSize
                                                off = off + (horiz and asz.X or asz.Y) + padPx
                                        end
                                        return ENV.Vector2.new(horiz and (px + off) or px, horiz and py or (py + off))
                                end
                                local pos = info.props.Position
                                local ox, oy = 0, 0
                                if isP(pos) and REALV[pos] then
                                        local r = REALV[pos]
                                        ox, oy = (r.X.Scale * pw + r.X.Offset) * sc, (r.Y.Scale * ph + r.Y.Offset) * sc
                                end
                                return ENV.Vector2.new(px + ox, py + oy)
                        end
                elseif info.className == "UIListLayout" and k == "AbsoluteContentSize" then
                        local par = info.props.Parent
                        if not isP(par) then return ENV.Vector2.new(0, 0) end
                        local sc = CHAIN.guiScale(par)
                        local pad = info.props.Padding
                        local padPx = (isP(pad) and REALV[pad] and (REALV[pad].Offset * sc)) or 0
                        local horiz = isP(info.props.FillDirection) and INFO[info.props.FillDirection].props.Name == "Horizontal"
                        local totalMain, maxCross, count = 0, 0, 0
                        for _, c in kidsOf(par) do
                                if INFO[c] and CHAIN.isClassA(INFO[c].className, "GuiObject") then
                                        count += 1
                                        local asz = c.AbsoluteSize
                                        if horiz then
                                                totalMain += asz.X
                                                if asz.Y > maxCross then maxCross = asz.Y end
                                        else
                                                totalMain += asz.Y
                                                if asz.X > maxCross then maxCross = asz.X end
                                        end
                                end
                        end
                        if count > 1 then totalMain += (count - 1) * padPx end
                        return horiz and ENV.Vector2.new(totalMain, maxCross) or ENV.Vector2.new(maxCross, totalMain)
                elseif info.className == "ObjectValue" and k == "Value" then
                        return nil
                end
        end
        local rv = REALV[p]
        if rv ~= nil and R.type(k) == "string" then
                local isInst = R.typeof(rv) == "Instance"
                local ok, x = R.pcall(function() return rv[k] end)
                if not ok then
                        if not isInst and x ~= CHAIN.DT_UNSUPPORTED then R.error(x, 2) end
                elseif x == nil and info.tname == "TweenInfo" then
                        if k == "EasingStyle" then return enumItem("EasingStyle", "Quad") end
                        if k == "EasingDirection" then return enumItem("EasingDirection", "Out") end
                elseif R.type(x) ~= "function" then
                        local w, good = wrapReal(x, tok(p) .. keySuffix(k), k)
                        if good then return w end
                end
        end
        if info.genv then
                return nil
        end
        if info.tname == "Enums" and R.type(k) == "string" and API.enums[k] then
                return enumType(k)
        end
        if info.tname == "Enum" and info.enumName then
                local e = API.enums[info.enumName]
                if e and e.byName[k] then return enumItem(info.enumName, k) end
                if k == "GetEnumItems" or k == "FromName" or k == "FromValue" then return methodFn(p, k) end
        end
        if info.tname == "EnumItem" and k == "IsA" then
                return methodFn(p, k)
        end
        -- Faces / Axes: boolean members from the constructor's NormalId / Axis items
        -- (Script42 checks Faces.new(Front, Left).Front and spins on a wrong answer)
        if (info.tname == "Faces" or info.tname == "Axes") and info.ctor and R.type(k) == "string" then
                local axisOf = { Right = "X", Left = "X", Top = "Y", Bottom = "Y", Back = "Z", Front = "Z" }
                local isFaces = info.tname == "Faces"
                local want = isFaces and (axisOf[k] and k) or (axisOf[k] or ((k == "X" or k == "Y" or k == "Z") and k))
                if want then
                        local a = info.ctor.args
                        for i = 1, a.n do
                                local ai = isP(a[i]) and INFO[a[i]]
                                if ai and ai.tname == "EnumItem" then
                                        local n = ai.props.Name
                                        if isFaces then
                                                if ai.enumName == "NormalId" and n == want then return true end
                                        elseif (ai.enumName == "NormalId" and axisOf[n] == want) or (ai.enumName == "Axis" and n == want) then
                                                return true
                                        end
                                end
                        end
                        return false
                end
        end
        local dm = DT_MEMBERS[info.tname]
        if dm and R.type(k) == "string" and dm[k] and REALV[p] == nil then
                if dm[k] == "n" then return 0 end
                local c = indexP(p, k)
                INFO[c].tname = dm[k]
                INFO[c].className = nil
                return c
        end
        local cls = info.className
        if cls and API.classes[cls] and R.type(k) == "string" then
                local kind = memberKind(cls, k)
                if kind == "method" then return methodFn(p, k) end
                if kind == "event" then
                        return CHAIN.signal(p, k, tok(p) .. keySuffix(k))
                end
                if kind == "prop" then
                        local vt = propType(cls, k)
                        if vt and NUMERIC_T[vt] then return NUM_DEFAULT[k] or 0 end
                        if info.created and vt == "bool" then return false end
                        if vt == "string" then
                                if k == "Name" or (cls == "Player" and k == "DisplayName") then return instName(p) end
                                if k == "ClassName" or k == "className" then return cls end
                                return ""
                        end
                        local c = indexP(p, k)
                        if vt and DT_MEMBERS[vt] then
                                INFO[c].tname = vt
                                INFO[c].className = nil
                        elseif vt == "bool" then
                                INFO[c].tname = "boolean"
                                INFO[c].className = nil
                        end
                        return c
                end
        end
        if isMethodName(k) and info.tname ~= "table" then
                return methodFn(p, k)
        end
        if info.created and cls and API.classes[cls] and R.type(k) == "string" then
                for _, child in kidsOf(p) do
                        if instName(child) == k then return child end
                end
                R.error(R.fmt('%s is not a valid member of %s "%s"', k, cls, instName(p)), 0)
        end
        return indexP(p, k)
end
PMT.__newindex = function(p, k, v)
        local info = INFO[p]
        if CFG.ptrace then R.print("[newindex]", info.name or info.hint, k, R.typeof(v)) end
        if k == "Parent" and info.destroyed then
                comment("rejected Parent assignment: destroyed instance is parent-locked")
                R.error(R.fmt("The Parent property of %s is locked, current parent: NULL, new parent %s",
                        instName(p), isP(v) and instName(v) or "NULL"), 0)
        end
        local requested = v
        local valid, validationError = CHAIN.validateProperty(p, k, v)
        if validationError then
                comment("rejected assignment " .. tok(p) .. keySuffix(k) .. " = " .. fmt(v) .. ": " .. validationError)
                R.error(validationError, 0)
        end
        v = valid
        if k == "Parent" and v ~= nil then
                local cur = v
                while isP(cur) do
                        if cur == p then
                                comment("rejected Parent assignment: ancestry cycle")
                                R.error("Attempt to set parent to itself or to one of its descendants", 0)
                        end
                        cur = INFO[cur].props.Parent
                end
        end
        local snapshot = info.tname == "Instance" and CHAIN.snapshot(p, k) or {}
        local rv = REALV[p]
        if not NATIVE and rv ~= nil and info.tname ~= "Instance" then
                local message = info.tname .. " is read only"
                comment("rejected assignment " .. tok(p) .. keySuffix(k) .. " = " .. fmt(v) .. ": " .. message)
                R.error(message, 0)
        end
        if NATIVE and rv ~= nil and k ~= "Parent" and R.type(k) == "string" then
                local u = unwrapArgs(table.pack(v))
                if u then
                        local ok, err = R.pcall(function() rv[k] = u[1] end)
                        if not ok then
                                comment("rejected native assignment " .. tok(p) .. keySuffix(k) .. ": " .. R.tostring(err):gsub("[\r\n]", " "))
                                R.error(err, 2)
                        end
                end
        end
        if k == "Parent" and (v == nil or isP(v)) then
                setParent(p, v)
        elseif (info.tname == "RaycastParams" or info.tname == "OverlapParams") and (k == "ExcludeInstances" or k == "IncludeInstances") then
                if v == nil then
                        info.props[k] = (k == "ExcludeInstances") and table.freeze({}) or nil
                elseif R.type(v) == "table" then
                        info.props[k] = table.freeze(table.clone(v))
                end
        elseif info.created and CHAIN.isClassA(info.className, "BasePart") then
                if k == "CFrame" and isP(v) then
                        info.props.CFrame = v
                        info.props.Position = v.Position
                        info.cframeSet = true
                elseif k == "Position" and R.type(v) == "vector" then
                        info.props.Position = v
                        local cf = info.props.CFrame
                        info.props.CFrame = (info.cframeSet and isP(cf) and REALV[cf] ~= nil)
                                and ((cf - cf.Position) + v) or ENV.CFrame.new(v.X, v.Y, v.Z)
                        info.cframeSet = true
                elseif (k == "Orientation" or k == "Rotation") and R.type(v) == "vector" then
                        local constructor = k == "Rotation" and ENV.CFrame.Angles or ENV.CFrame.fromOrientation
                        local cf = info.props.CFrame or ENV.CFrame.identity
                        info.props.CFrame = constructor(math.rad(v.X), math.rad(v.Y), math.rad(v.Z)) + cf.Position
                        info.props.Position = cf.Position
                        info.cframeSet = true
                else
                        info.props[k] = v
                end
        elseif info.created and (info.className == "Attachment" or info.className == "Bone") then
                if k == "CFrame" and isP(v) then
                        CHAIN.setAttCF(p, v)
                elseif k == "Position" and R.type(v) == "vector" then
                        local cf = info.props.CFrame or ENV.CFrame.identity
                        CHAIN.setAttCF(p, cf.Rotation + v)
                elseif (k == "Axis" or k == "SecondaryAxis" or k == "WorldAxis" or k == "WorldSecondaryAxis") and R.type(v) == "vector" then
                        local cf = info.props.CFrame or ENV.CFrame.identity
                        if k == "WorldAxis" or k == "WorldSecondaryAxis" then
                                v = CHAIN.attParentWorldCF(p):VectorToObjectSpace(v)
                        end
                        local axis, secondary, back = CHAIN.attAxes(
                                (k == "Axis" or k == "WorldAxis") and v or cf.RightVector,
                                (k == "SecondaryAxis" or k == "WorldSecondaryAxis") and v or cf.UpVector)
                        CHAIN.setAttCF(p, ENV.CFrame.fromMatrix(cf.Position, axis, secondary, back))
                elseif k == "WorldCFrame" and isP(v) then
                        local lcf = CHAIN.attParentWorldCF(p):Inverse() * v
                        CHAIN.setAttCF(p, lcf)
                elseif k == "WorldPosition" and R.type(v) == "vector" then
                        local lpos = CHAIN.attParentWorldCF(p):PointToObjectSpace(v)
                        local cf = info.props.CFrame or ENV.CFrame.identity
                        CHAIN.setAttCF(p, cf.Rotation + lpos)
                elseif (k == "Orientation" or k == "Rotation" or k == "WorldOrientation" or k == "WorldRotation") and R.type(v) == "vector" then
                        local constructor = (k == "Rotation" or k == "WorldRotation") and ENV.CFrame.Angles or ENV.CFrame.fromOrientation
                        local rotation = constructor(math.rad(v.X), math.rad(v.Y), math.rad(v.Z))
                        if k == "WorldOrientation" or k == "WorldRotation" then
                                rotation = CHAIN.attParentWorldCF(p).Rotation:ToObjectSpace(rotation)
                        end
                        CHAIN.setAttCF(p, rotation + (info.props.Position or vector.create(0, 0, 0)))
                else
                        info.props[k] = v
                end
        else
                info.props[k] = v
        end
        emit({ text = tok(p) .. keySuffix(k) .. " = " .. fmt(requested) })
        local changes = {}
        for _, entry in snapshot do
                local value = CHAIN.observe(entry.owner, entry.key)
                if entry.old ~= value then R.insert(changes, { entry.owner, entry.key, value }) end
        end
        for _, entry in changes do CHAIN.propertyChanged(entry[1], entry[2], entry[3]) end
end
PMT.__call = onCall
PMT.__tostring = function(p)
        if REALV[p] ~= nil then return R.tostring(REALV[p]) end
        return "<" .. (INFO[p].hint or "proxy") .. ">"
end
PMT.__concat = function(a, b)
        if opaqueType(a) or opaqueType(b) then
                R.error(R.fmt("attempt to concatenate %s with %s", luaTypeName(a), luaTypeName(b)), 2)
        end
        local function __sz_rval(x)
                local t = type(x)
                if (t == "table" or t == "userdata") and REALV[x] ~= nil then return REALV[x] end
                return x
        end
        local __ra, __rb = __sz_rval(a), __sz_rval(b)
        local __ta, __tb = R.type(__ra), R.type(__rb)
        if (__ta == "string" or __ta == "number") and (__tb == "string" or __tb == "number") then
                return __ra .. __rb
        end
        if CFG.__superz_logglobal then
                local function __sz_desc(x)
                        local rv = "-"
                        local xt = type(x)
                        if (xt == "table" or xt == "userdata") and REALV[x] ~= nil then rv = R.tostring(REALV[x]):sub(1, 40) end
                        local inf = ((xt == "table" or xt == "userdata") and INFO[x]) or nil
                        local kind = inf and R.tostring(inf.kind) or "?"
                        local txt = inf and R.tostring(inf.text or inf.name or inf.hint or "?"):sub(1, 60) or R.tostring(x):sub(1, 40)
                        return xt .. "/" .. kind .. "/" .. txt .. "/realv=" .. rv
                end
                R.print("\1SUPERZCONCATOP\1" .. __sz_desc(a) .. " || " .. __sz_desc(b))
        end
        return exprP(fmt(a) .. " .. " .. fmt(b), "string")
end
PMT.__add = binop("+")
PMT.__sub = binop("-")
PMT.__mul = binop("*")
PMT.__div = binop("/")
PMT.__idiv = binop("//")
PMT.__mod = binop("%")
PMT.__pow = binop("^")
PMT.__unm = function(a)
        if opaqueType(a) then
                R.error(R.fmt("attempt to perform arithmetic (unm) on %s", luaTypeName(a)), 2)
        end
        if REALV[a] ~= nil then
                local ok, r = R.pcall(function() return -REALV[a] end)
                if not ok and NATIVE then R.error(r, 2) end
                if ok then
                        local w, good = wrapReal(r, "(-" .. fmt(a) .. ")", nil)
                        if good then return w end
                end
        end
        return exprP("(-" .. fmt(a) .. ")", INFO[a].tname)
end
PMT.__len = function(p)
        return 1
end
PMT.__eq = function(a, b)
        if CFG.ptrace then R.print("[eq]", INFO[a] and (INFO[a].name or INFO[a].hint), INFO[b] and (INFO[b].name or INFO[b].hint)) end
        local ra, rb = REALV[a], REALV[b]
        if ra ~= nil and rb ~= nil then return ra == rb end
        local ia, ib = INFO[a], INFO[b]
        if ia and ib and ia.sigKey and ia.sigKey == ib.sigKey then return true end
        return R.rawequal(a, b)
end
local assumedCmp = 0    -- opaque-value comparisons answered by policy (see __lt/__le)
PMT.__lt = function(a, b)
        assumedCmp += 1
        comment("condition: " .. fmt(a) .. " < " .. fmt(b) .. "  (assumed true)")
        return true
end
PMT.__le = function(a, b)
        assumedCmp += 1
        comment("condition: " .. fmt(a) .. " <= " .. fmt(b) .. "  (assumed false)")
        return false
end
PMT.__iter = function(p)
        return iterProxy(p, nil)
end
if R.hostBridge then
        for k, f in R.pairs(PMT) do
                if R.type(f) == "function" then PMT[k] = R.hostBridge(f, k) end
        end
end
PMT.__metatable = "The metatable is locked"

---------------------------------------------------------------------------
-- the fake environment
---------------------------------------------------------------------------
local function anyProxy(...)
        for i = 1, R.select("#", ...) do
                if isP((R.select(i, ...))) then return true end
        end
        return false
end

-- wraps a library so calls involving proxies become expressions
local function wrapLib(libName, lib, tname)
        local out = {}
        for k, f in R.pairs(lib) do
                if R.type(f) == "function" then
                        local label = libName .. "." .. k
                        out[k] = function(...)
                                if anyProxy(...) then
                                        return exprP(label .. "(" .. fmtArgs(...) .. ")", tname)
                                end
                                return f(...)
                        end
                else
                        out[k] = f
                end
        end
        return out
end

-- getgenv()/_G/shared are plain tables in executors (scripts rawget/rawset
-- and iterate them), so they are real tables here too. First assignments of
-- a key are logged through a metatable that getmetatable() does not reveal.
function genvTable(label)
        local t = {}
        GENVNAME[t] = label
        local shadow = {}
        CHAIN.genvShadow = CHAIN.genvShadow or {}
        CHAIN.genvShadow[t] = shadow
        return R.setmetatable(t, {
                __newindex = function(self, k, v)
                        emit({ text = label .. keySuffix(k) .. " = " .. fmt(v) })
                        R.rawset(self, k, v)
                        shadow[k] = v
                end,
        })
end
-- writes to keys that already exist bypass __newindex: before the next
-- statement is emitted, log every value that changed since (nothing
-- observable happened in between, so the order is kept)
CHAIN.syncGenv = function()
        CHAIN.syncing = true
        for t, shadow in R.next, CHAIN.genvShadow do
                local label = GENVNAME[t]
                for k, v in R.next, t do
                        if not R.rawequal(shadow[k], v) then
                                shadow[k] = v
                                emit({ text = label .. keySuffix(k) .. " = " .. fmt(v) })
                        end
                end
                for k in R.next, shadow do
                        if R.rawget(t, k) == nil then
                                shadow[k] = nil
                                emit({ text = label .. keySuffix(k) .. " = nil" })
                        end
                end
        end
        CHAIN.syncing = false
end

ENV = {}
local E = ENV
local RandomMT = {}
local RANDOM_STATE -- Random object -> generator state (set below)
local GENV = genvTable("getgenv()")
local collected = {}

-- plain Lua libraries
E.string = wrapLib("string", string, "string")
E.math = wrapLib("math", math, "number")
E.table = table
E.bit32 = bit32
E.coroutine = coroutine
-- Unicode NFC/NFD (tables generated by gen_unicode.py). Luraph feeds random
-- Hangul/Latin strings to utf8.nfcnormalize/nfdnormalize and checks results.
local UNorm = (function()
        local U = __UNICODE or { decomp = "", ccc = "", comp = "" }
        local decomp, ccc, comp = {}, {}, {}
        for k, v in string.gmatch(U.decomp, "(%x+):([%x,]+)") do
                local list = {}
                for x in string.gmatch(v, "%x+") do R.insert(list, R.tonumber(x, 16)) end
                decomp[R.tonumber(k, 16)] = list
        end
        for k, v in string.gmatch(U.ccc, "(%x+):(%x+)") do
                ccc[R.tonumber(k, 16)] = R.tonumber(v, 16)
        end
        for a, b, c in string.gmatch(U.comp, "(%x+),(%x+):(%x+)") do
                comp[R.tonumber(a, 16) * 0x110000 + R.tonumber(b, 16)] = R.tonumber(c, 16)
        end
        local SBase, LBase, VBase, TBase = 0xAC00, 0x1100, 0x1161, 0x11A7
        local LCount, VCount, TCount = 19, 21, 28
        local NCount = VCount * TCount
        local SCount = LCount * NCount

        local function decompose(s)
                local out = {}
                for _, cp in utf8.codes(s) do
                        local si = cp - SBase
                        if si >= 0 and si < SCount then
                                R.insert(out, LBase + si // NCount)
                                R.insert(out, VBase + (si % NCount) // TCount)
                                local t = si % TCount
                                if t ~= 0 then R.insert(out, TBase + t) end
                        elseif decomp[cp] then
                                for _, x in decomp[cp] do R.insert(out, x) end
                        else
                                R.insert(out, cp)
                        end
                end
                -- canonical ordering: stable sort of each run of combining marks
                local i = 1
                while i <= #out do
                        if (ccc[out[i]] or 0) > 0 then
                                local j = i
                                while j + 1 <= #out and (ccc[out[j + 1]] or 0) > 0 do j += 1 end
                                for a = i + 1, j do
                                        local x = out[a]
                                        local cx = ccc[x]
                                        local b = a - 1
                                        while b >= i and ccc[out[b]] > cx do
                                                out[b + 1] = out[b]
                                                b -= 1
                                        end
                                        out[b + 1] = x
                                end
                                i = j + 1
                        else
                                i += 1
                        end
                end
                return out
        end

        local function compose(cps)
                local out = {}
                local starter = nil -- index into out
                local lastClass = -1
                for _, cp in cps do
                        local c = ccc[cp] or 0
                        local done = false
                        if starter then
                                local s = out[starter]
                                -- Hangul L+V and LV+T
                                local li, vi = s - LBase, cp - VBase
                                if li >= 0 and li < LCount and vi >= 0 and vi < VCount and starter == #out then
                                        out[starter] = SBase + (li * VCount + vi) * TCount
                                        done = true
                                else
                                        local si, ti = s - SBase, cp - TBase
                                        if si >= 0 and si < SCount and si % TCount == 0 and ti > 0 and ti < TCount and starter == #out then
                                                out[starter] = s + ti
                                                done = true
                                        end
                                end
                                if not done and (lastClass < c or (lastClass == 0 and starter == #out)) then
                                        local p = comp[s * 0x110000 + cp]
                                        if p and (starter == #out or lastClass < c) then
                                                out[starter] = p
                                                done = true
                                        end
                                end
                        end
                        if not done then
                                R.insert(out, cp)
                                if c == 0 then
                                        starter = #out
                                        lastClass = 0
                                else
                                        lastClass = c
                                end
                        end
                end
                return out
        end

        local function pack(cps)
                local parts = {}
                for i, cp in cps do parts[i] = utf8.char(cp) end
                return R.concat(parts)
        end
        return {
                nfd = function(s) return pack(decompose(s)) end,
                nfc = function(s) return pack(compose(decompose(s))) end,
        }
end)()

-- Roblox's utf8 library has three functions the standalone runtime lacks;
-- Luraph fingerprints the key set of this table
E.utf8 = (function()
        local t = {}
        for k, v in R.pairs(utf8) do t[k] = v end
        t.graphemes = function(s, i, j)
                if __UNICODE and __UNICODE.graphemes then return __UNICODE.graphemes(s, i, j) end
                local list = {}
                for p, c in utf8.codes(s) do R.insert(list, { p, p + #utf8.char(c) - 1 }) end
                local n = 0
                return function()
                        n += 1
                        local g = list[n]
                        if g then return g[1], g[2] end
                end
        end
        t.nfcnormalize = function(s) return UNorm.nfc(s) end
        t.nfdnormalize = function(s) return UNorm.nfd(s) end
        return t
end)()
E.vector = vector
E.os = { clock = function() return R.clock() + (CHAIN.clockOff or 0) end, time = os.time, date = os.date, difftime = os.difftime }
CNAME[E.os.clock] = "clock"
E.debug = debug
E.buffer = (function()
        local b = {}
        -- exactly Roblox's buffer library (a newer local Luau has extra functions,
        -- and Luraph fingerprints library contents)
        local ROBLOX_BUFFER = {}
        for n in string.gmatch("copy,create,fill,fromstring,len,readbits,readf32,readf64,readi16,readi32,readi8,"
                .. "readstring,readu16,readu32,readu8,tostring,writebits,writef32,writef64,writei16,writei32,writei8,"
                .. "writestring,writeu16,writeu32,writeu8", "[^,]+") do ROBLOX_BUFFER[n] = true end
        for k, f in R.pairs(buffer) do
                if ROBLOX_BUFFER[k] then b[k] = f end
        end
        -- Luraph's tamper response scribbles single bytes (value & 255) over its
        -- bytecode buffer at random offsets and then spins forever. The legitimate
        -- decoder writes full 32-bit words sequentially, so small scattered writes
        -- are logged together with the bytes they overwrite. Once the pattern is
        -- certain, every logged write is undone and the thread running the routine
        -- is killed, leaving the bytecode intact for the rest of the script.
        local lastOff = -1
        local undo = {}
        for _, nm in { "writei8", "writeu8" } do
                local orig = buffer[nm]
                b[nm] = function(buf, off, v)
                        if R.type(v) == "number" and (v >= 256 or v < -128) and buffer.len(buf) > 4096 then
                                tamperCount += 1
                                if not TRIGGER then noteTrigger() end
                                if (CFG.oplog or CFG.inline_probe) and E.__OPDUMP then E.__OPDUMP() end
                                -- Report success but keep the bytecode intact.
                                -- Returning nil here made the script believe the write
                                -- failed and retry forever: control never reached
                                -- checkBudget() again, so no watchdog, heartbeat or
                                -- spin verdict could ever fire.
                                if CFG.tamper_ignore then return 0 end
                                R.error(TAMPER, 0)
                        end
                        return orig(buf, off, v)
                end
        end
        for _, nm in { "writei16", "writeu16" } do
                local orig = buffer[nm]
                b[nm] = function(buf, off, v)
                        if R.type(v) == "number" and (v >= 65536 or v < -32768) and buffer.len(buf) > 4096 then
                                tamperCount += 1
                                if not TRIGGER then noteTrigger() end
                                if (CFG.oplog or CFG.inline_probe) and E.__OPDUMP then E.__OPDUMP() end
                                if CFG.tamper_ignore then return 0 end
                                R.error(TAMPER, 0)
                        end
                        return orig(buf, off, v)
                end
        end
        for _, nm in { "writei32", "writeu32" } do
                local orig = buffer[nm]
                b[nm] = function(buf, off, v)
                        local currentPid = E.__ENT and E.__ENT[E.__ENT.n % 64]
                        if CFG.tamper_ignore and tamperCount > 0 and currentPid ~= nil and currentPid == CHAIN.triggerRoutine
                                and buffer.len(buf) > 4096 then
                                -- Same reasoning as the byte writes: a dropped
                                -- write reads as a failed write and the tamper
                                -- routine retries forever.
                                return 0
                        end
                        if tamperCount > 0 and v >= 0 and v < 256 and off ~= lastOff + 4 and buffer.len(buf) > 4096 then
                                -- the routine survived our error (caught by the script): keep it harmless
                                R.error(TAMPER, 0)
                        end
                        if v >= 0 and v < 256 and off ~= lastOff + 4 and buffer.len(buf) > 4096 and off + 4 <= buffer.len(buf) then
                                R.insert(undo, { buf, off, buffer.readu32(buf, off) })
                                if #undo >= (CFG.tamper_limit or 64) then
                                        for i = #undo, 1, -1 do
                                                local u = undo[i]
                                                buffer.writeu32(u[1], u[2], u[3])
                                        end
                                        table.clear(undo)
                                        tamperCount += 1
                                        if not TRIGGER then noteTrigger() end
                                        if (CFG.oplog or CFG.inline_probe) and E.__OPDUMP then E.__OPDUMP() end
                                        R.error(TAMPER, 0)
                                end
                        elseif #undo > 0 and off == lastOff + 4 then
                                table.clear(undo)
                        end
                        lastOff = off
                        return orig(buf, off, v)
                end
        end
        if not CFG.dump_strings then return b end
        b.readstring = function(buf, off, len)
                local s = buffer.readstring(buf, off, len)
                R.insert(collected, s)
                return s
        end
        b.tostring = function(buf)
                local s = buffer.tostring(buf)
                R.insert(collected, s)
                return s
        end
        return b
end)()

for _, k in { "assert", "error", "next", "rawget", "rawset", "rawequal", "rawlen", "select", "setmetatable",
        "getmetatable", "unpack", "newproxy", "gcinfo", "_VERSION" } do
        E[k] = REAL_G[k]
end
-- Stand-alone Luau has no debug.getmetatable/getrawmetatable. Track tables
-- whose metatable the analyzed script installs so executor-style raw access
-- can still bypass an `__metatable = "locked"` guard accurately.
CHAIN.rawMetatables = R.setmetatable({}, { __mode = "k" })
CHAIN.publicMetatables = R.setmetatable({}, { __mode = "k" })
function CHAIN.installMetatable(value, mt)
        local installed = mt
        if R.type(mt) == "table" and R.rawget(mt, "__metatable") ~= nil then
                installed = {}
                for key, item in R.pairs(mt) do
                        if key ~= "__metatable" then installed[key] = item end
                end
                CHAIN.publicMetatables[value] = R.rawget(mt, "__metatable")
        else
                CHAIN.publicMetatables[value] = nil
        end
        CHAIN.rawMetatables[value] = mt
        return R.setmetatable(value, installed)
end
E.setmetatable = function(value, mt)
        return CHAIN.installMetatable(value, mt)
end

-- Wrappers forward `...` untouched: Luraph calls them with missing or bad
-- arguments and compares the resulting errors with the real functions'.
E.type = function(...)
        local v = ...
        if isP(v) then
                local t = INFO[v].tname
                if t == "string" or t == "number" or t == "table" or t == "boolean" then return t end
                return "userdata"
        end
        return R.type(...)
end
E.typeof = function(...)
        local v = ...
        if CFG.ptrace then R.print("[typeof]", isP(v) and (INFO[v].name or INFO[v].hint) or R.typeof(v)) end
        if isP(v) then
                local t = INFO[v].tname
                if t == "table" then return "table" end
                return t or "Instance"
        end
        if RANDOM_STATE and RANDOM_STATE[v] then return "Random" end
        local t = R.typeof(...)
        if t == "vector" then return "Vector3" end -- Vector3 is the native vector type
        return t
end
E.tostring = function(...)
        local v = ...
        if CFG.ptrace then R.print("[tostring]", isP(v) and (INFO[v].name or INFO[v].hint) or R.typeof(v)) end
        if isP(v) then
                local info = INFO[v]
                if info.tname == "EnumItem" then return "Enum." .. info.enumName .. "." .. info.props.Name end
                if info.tname == "Enum" then return info.enumName end
                if info.tname == "Enums" then return "Enums" end
                if REALV[v] ~= nil then return R.tostring(REALV[v]) end
                -- tostring(instance) is its Name
                if R.type(info.props.Name) == "string" and (info.className or opaqueType(v) == "Instance") then return info.props.Name end
                if CFG.__superz_logglobal then
                        local iks = {}
                        for ik2, iv2 in pairs(info) do
                                iks[#iks + 1] = tostring(ik2) .. "=" .. tostring(iv2):sub(1, 70)
                        end
                        R.print("\1SUPERZTOSTRING\1" .. table.concat(iks, " | "))
                end
                return exprP("tostring(" .. tok(v) .. ")", "string")
        end
        return R.tostring(...)
end
E.tonumber = function(...)
        local v = ...
        if isP(v) then return exprP("tonumber(" .. tok(v) .. ")", "number") end
        return R.tonumber(...)
end
-- next() called directly on a stand-in object: it behaves as an empty table
E.next = function(...)
        local t = ...
        if isP(t) then
                if R.select("#", ...) < 1 then R.error("missing argument #1 to 'next' (table expected)", 0) end
                return nil
        end
        return R.next(...)
end
E.pairs = function(...)
        local t = ...
        if isP(t) then return iterProxy(t, "pairs"), t, nil end
        local f, s0, c0 = R.pairs(...)
        if f == R.next then f = E.next end
        return f, s0, c0
end
E.ipairs = function(...)
        local t = ...
        if isP(t) then return iterProxy(t, "ipairs"), t, 0 end
        return R.ipairs(...)
end
-- The real pcall/xpcall: Luraph looks at the call stack from inside a
-- protected call (debug.info(3, "f") must be the xpcall it holds), so these
-- cannot be wrapped. Our stop signals may therefore be swallowed by a script
-- pcall; they are re-raised on the next opportunity instead (see STICKY).
E.pcall = R.pcall
E.ypcall = R.pcall -- Roblox's deprecated alias (same function)
E.xpcall = R.xpcall
-- the real getfenv: the script runs in a thread whose globals are ENV (see the
-- runner below), so getfenv(0)/getfenv() already return ENV. A Lua wrapper here
-- would add a stack frame on every VM call, which Luraph notices through the
-- position in its stack-overflow probe's error message.
E.getfenv = R.getfenv
E.setfenv = function(x, env)
        if R.type(x) == "number" then
                return R.setfenv(x == 0 and 0 or x + 1, env)
        end
        -- a C function's environment cannot be changed; Luraph tests exactly this
        if CFUNCS[x] or isP(x) or (R.type(x) == "function" and debug.info(x, "s") == HARNESS_SRC0) then
                R.error("'setfenv' cannot change environment of given object", 0)
        end
        return R.setfenv(x, env)
end
if R.nativeSetfenv then E.setfenv = R.nativeSetfenv(CFUNCS, HARNESS_SRC0) end
E.print = function(...)
        emit({ text = "print(" .. fmtArgs(...) .. ")" })
end
E.warn = function(...)
        emit({ text = "warn(" .. fmtArgs(...) .. ")" })
end
-- Layered scripts loadstring further VM chunks. Big ones are reported to the
-- driver, which instruments them like the main script and passes the result
-- back in __CHUNKS for the next run (keyed by length and a cheap hash).
local NEWCHUNKS = {}
local function srcKey(src)
        local h = 0
        for i = 1, #src, PROTO.hash_stride do
                local bytes = { R.byte(src, i, math.min(i + PROTO.hash_stride - 1, #src)) }
                for _, b in bytes do h = (h * PROTO.hash_mult + b) % PROTO.hash_mod end
        end
        return #src .. "_" .. h
end
E.loadstring = function(src, chunkname)
        if isP(src) then
                return exprP("loadstring(" .. tok(src) .. ")", "function")
        end
        local patched = nil
        if R.type(src) == "string" and #src >= PROTO.chunk_min then
                local key = srcKey(src)
                patched = __CHUNKS and __CHUNKS[key]
                if not patched and not NEWCHUNKS[key] then
                        NEWCHUNKS[key] = src
                        R.insert(NEWCHUNKS, key)
                end
                -- spin watchdog (see E.__SPIN): a chunk the driver never saw (the run
                -- that would report it hung) gets its dispatch heads patched here
                if CFG.spin and not (patched and R.find(patched, "__SPIN.n", 1, true)) then
                        -- [SUPERZ] two dispatch-head shapes: while-form and
                        -- repeat-form (Luraph v15 builds differ)
                        local tick = "__SPIN.n=__SPIN.n+1;if __SPIN.n>=__SPIN.step then __SPIN.f()end;"
                        patched = R.gsub(patched or src, "while true do [%w_, ]-=[%a_][%w_]*%[[%a_][%w_]*%];", "%0" .. tick)
                        patched = R.gsub(patched, "repeat local [%a_][%w_]*=%([%a_][%w_]*%[[%a_][%w_]*%]%);", "%0" .. tick)
                        -- shape-agnostic coverage for builds whose loop head has no
                        -- subscript fetch (`while true do local a,b;if k<=5 then`)
                        patched = R.gsub(patched, "while true do ([^;%s])", "while true do " .. tick .. "%1")
                        -- Resolve the private watchdog once. Global journal
                        -- getters must not create host threads per VM opcode.
                        patched = "local __SPIN=__SPIN;" .. patched
                end
        end
        local f, err = R.loadstring(patched or src, chunkname)
        if not f then return nil, err end
        R.setfenv(f, ENV)
        comment("loadstring() of " .. #src .. " bytes: " .. quote(R.sub(src, 1, 200)))
        return f
end
E.require = function(m)
        local target = isP(m) and CHAIN.exprOf(m) or fmt(m)
        return CHAIN.missingModule("require(" .. fmt(m) .. ")", target)
end

-- task scheduling: run everything immediately, recording the body
local function spawnLike(label, fn, ...)
        if R.type(fn) == "function" then
                local args = table.pack(...)
                lastThread = nil
                local okc, tokf = R.pcall(captureFunction, fn, nil, args)
                if not okc then
                        -- the budget ran out inside the new thread: keep what it recorded
                        local fid = FUNCS[fn]
                        if fid then
                                local p = newP({ kind = "call", tname = "thread", hint = "thread" })
                                local st = { call = label .. "(" .. fid .. ")", res = p }
                                INFO[p].stmt = st
                                R.insert(curBlock().lines, st)
                        end
                        R.error(tokf, 0)
                end
                local th = lastThread
                local p = callP(label .. "(" .. tokf .. (args.n > 0 and (", " .. fmtArgs(...)) or "") .. ")", "thread", "thread")
                if th then
                        THREADP[th] = p
                        return th
                end
                return p
        end
        return callP(label .. "(" .. fmtArgs(fn, ...) .. ")", "thread", "thread")
end
local function doWait(label, t)
        local ret1 = (R.type(t) == "number" and t) or 0.03
        local due = (CHAIN.clockOff or 0) + math.max(0, ret1)
        local ret2 = CFG.time_pin and ((CFG.time_pin or 0) + (CFG.clock_pin or 0.125) + due) or (R.clock() + due)
        local th = R.currentThread()
        if (not DEFERRED.running or DEFERRED.pumping) and th and th ~= DEFERRED.runner and coroutine.isyieldable() then
                if captureDepth > 0 then
                        emit({ text = label .. "(" .. (t ~= nil and fmt(t) or "") .. ")" })
                        onWait()
                        CHAIN.queueDeferred({ rec = { params = {}, block = curBlock() }, thread = th,
                                args = { ret1, ret2, n = 2 }, n = 2, due = due })
                end
                return coroutine.yield(ret1, ret2)
        end
        emit({ text = label .. "(" .. (t ~= nil and fmt(t) or "") .. ")" })
        onWait()
        if th == DEFERRED.runner then runDeferred(due) end
        CHAIN.clockOff = math.max(CHAIN.clockOff or 0, due)
        return ret1, ret2
end
-- Errors are raised exactly like luaL_typeerror in a C function would
-- (no position prefix); Luraph calls these with bad arguments on purpose.
local function typeName(n, ...)
        if R.select("#", ...) < n then return "no value" end
        return R.typeof((R.select(n, ...)))
end
local function argError(n, fname, expected, ...)
        R.error(R.fmt("invalid argument #%d to '%s' (%s expected, got %s)", n, fname, expected, typeName(n, ...)), 0)
end
local function checkRoutine(n, fname, ...)
        local v = R.select(n, ...)
        local t = R.type(v)
        if R.select("#", ...) < n or (t ~= "function" and t ~= "thread") then
                argError(n, fname, "function or thread", ...)
        end
        return v
end
local function checkNumber(n, fname, ...)
        local v = R.select(n, ...)
        if R.select("#", ...) >= n and v ~= nil and R.type(v) ~= "number" then
                if R.tonumber(v) then return R.tonumber(v) end
                argError(n, fname, "number", ...)
        end
        return v
end

local function scheduleLater(label, delayArg, due, fn, ...)
        if R.type(fn) == "thread" then
                -- resuming an existing thread later: record it and resume it at the end
                local th = fn
                local args = table.pack(...)
                CHAIN.queueDeferred({ rec = { params = {}, block = { lines = {}, waits = {} } }, thread = th,
                        args = args, n = args.n, due = (CHAIN.clockOff or 0) + due })
                emit({ text = label .. "(" .. (delayArg and (fmt(delayArg) .. ", ") or "") .. fmt(th) .. ")" })
                return th
        end
        local args = table.pack(...)
        lastThread = nil
        local tokf = captureFunction(fn, nil, args, due)
        local th = lastThread
        local p = callP(label .. "(" .. (delayArg ~= nil and (fmt(delayArg) .. ", ") or "") .. tokf
                .. (args.n > 0 and (", " .. fmtArgs(...)) or "") .. ")", "thread", "thread")
        if th then THREADP[th] = p; return th end
        return p
end

E.task = {
        spawn = function(...)
                local fn = checkRoutine(1, "spawn", ...)
                if R.type(fn) == "thread" then
                        emit({ text = "task.spawn(" .. fmt(fn) .. ")" })
                        coroutine.resume(fn, R.select(2, ...))
                        return fn
                end
                return spawnLike("task.spawn", ...)
        end,
        defer = function(...)
                checkRoutine(1, "defer", ...)
                return scheduleLater("task.defer", nil, 0, ...)
        end,
        delay = function(...)
                local t = checkNumber(1, "delay", ...)
                checkRoutine(2, "delay", ...)
                return scheduleLater("task.delay", t or 0, math.max(0, t or 0), R.select(2, ...))
        end,
        wait = function(...)
                local t = checkNumber(1, "wait", ...)
                -- Unlike legacy wait(), task.wait returns only elapsed time.
                local elapsed = doWait("task.wait", t)
                return elapsed
        end,
        cancel = function(...)
                local th = R.select(1, ...)
                if R.select("#", ...) < 1 or R.type(th) ~= "thread" then
                        argError(1, "cancel", "thread", ...)
                end
                emit({ text = "task.cancel(" .. fmt(th) .. ")" })
                if coroutine.status(th) == "suspended" then coroutine.close(th) end
        end,
        synchronize = function() end,
        desynchronize = function() end,
}
E.wait = function(t) return doWait("wait", t) end
E.spawn = function(fn) return spawnLike("spawn", fn) end
E.delay = function(t, fn)
        return E.task.delay(t, fn)
end
if CFG.time_pin then
        -- reproducible runs: scripts whose signatures/handshakes embed a clock
        -- nonce (os.time/tick/os.clock) produce byte-identical output, so a
        -- canned response encrypted for one run decrypts in the next
        local tp = CFG.time_pin
        E.os.time = function() return tp end
        E.os.date = function(fmt, t) return os.date(fmt, tp) end
        local cp = CFG.clock_pin or 0.125
        E.os.clock = function() return cp end
        E.tick = function() return tp + cp end
        E.time = E.os.time
        E.elapsedTime = E.os.clock
        -- deterministic math.random (Park-Miller, seeded from the pin)
        do
                local st = (math.floor(tp) % 2147483646) + 1
                E.math.random = function(a, b)
                        st = (st * 48271) % 2147483647
                        local v = st - 1
                        if not a then return v / 2147483646 end
                        if not b then return 1 + v % a end
                        return a + v % (b - a + 1)
                end
        end
        -- deterministic memory counters: signatures embed gcinfo() /
        -- collectgarbage("count") values (process memory in bytes has a
        -- stable top byte and jittering low bytes -- exactly the fingerprint
        -- of a nonce that survives the server but not a replay)
        do
                local kb = CFG.gc_pin or 10000
                E.gcinfo = function() return kb end
                E.collectgarbage = function(opt)
                        if opt == "count" then return kb end
                        if opt == "mem" or opt == nil then return kb end
                        return 0
                end
        end
else
        E.tick = function() return R.clock() + (CHAIN.clockOff or 0) + 1.7e9 end
        E.time = function() return R.clock() + (CHAIN.clockOff or 0) end
        E.elapsedTime = E.time
end
E.getgenv = function() return GENV end
-- getrenv(): Roblox's own globals (libraries, game, datatypes), no executor
-- functions; one table, built on first use (Script42 reads getrenv().math.random)
do
        local renv
        E.getrenv = function()
                if renv then return renv end
                renv = {}
                for n in string.gmatch("assert,error,getmetatable,setmetatable,ipairs,pairs,next,pcall,xpcall,print,"
                        .. "select,tonumber,tostring,type,typeof,unpack,rawequal,rawget,rawset,rawlen,gcinfo,newproxy,"
                        .. "collectgarbage,getfenv,setfenv,require,_G,_VERSION,string,math,table,os,debug,bit32,coroutine,"
                        .. "utf8,buffer,vector,game,Game,workspace,Workspace,script,plugin,shared,settings,UserSettings,"
                        .. "tick,time,wait,delay,spawn,elapsedTime,ElapsedTime,warn,task,Enum,Instance,stats,Stats,version,"
                        .. "Random,Vector3", "[^,]+") do
                        renv[n] = R.rawget(E, n)
                end
                for n in DATATYPES do renv[n] = R.rawget(E, n) end
                return renv
        end
end
E._G = genvTable("_G")
E.shared = genvTable("shared")

-- [SUPERZ] FlowAuth support: verified SHA-256 + base64 + _bsdata0 handoff preseed
do
        local sha256fn = (function()
-- SHA-256 in pure Luau (bit32), returns lowercase hex digest.
-- Standalone test mode: compares against known vectors when run directly.

local function sha256(msg)
    local band, bxor, bnot, rrotate, rshift =
        bit32.band, bit32.bxor, bit32.bnot, bit32.rrotate, bit32.rshift
    local K = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    }
    local H = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    }
    local len = #msg
    local bits = len * 8
    local hi = math.floor(bits / 4294967296)
    local lo = bits - hi * 4294967296
    local withone = len + 1
    local zeros = (55 - len) % 64
    local total = withone + zeros + 8
    local w = table.create and table.create(64) or {}

    local function getbyte(i)
        if i <= len then return string.byte(msg, i) end
        if i == withone then return 0x80 end
        if i <= total - 8 then return 0 end
        local j = i - (total - 8) -- 1..8, big-endian 64-bit bit length
        if j <= 4 then
            return band(math.floor(hi / 256 ^ (4 - j)) % 256, 0xFF)
        end
        return band(math.floor(lo / 256 ^ (8 - j)) % 256, 0xFF)
    end

    for base = 0, total - 1, 64 do
        for j = 0, 15 do
            local o = base + j * 4
            w[j + 1] = getbyte(o + 1) * 16777216 + getbyte(o + 2) * 65536
                + getbyte(o + 3) * 256 + getbyte(o + 4)
        end
        for j = 17, 64 do
            local a, b = w[j - 15], w[j - 2]
            local s0 = bxor(rrotate(a, 7), rrotate(a, 18), rshift(a, 3))
            local s1 = bxor(rrotate(b, 17), rrotate(b, 19), rshift(b, 10))
            w[j] = (w[j - 16] + s0 + w[j - 7] + s1) % 4294967296
        end
        local a, b, c, d, e, f, g, h =
            H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8]
        for j = 1, 64 do
            local S1 = bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local t1 = (h + S1 + ch + K[j] + w[j]) % 4294967296
            local S0 = bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))
            local maj = bxor(band(a, b), band(a, c), band(b, c))
            local t2 = (S0 + maj) % 4294967296
            h, g, f = g, f, e
            e = (d + t1) % 4294967296
            d, c, b = c, b, a
            a = (t1 + t2) % 4294967296
        end
        H[1] = (H[1] + a) % 4294967296
        H[2] = (H[2] + b) % 4294967296
        H[3] = (H[3] + c) % 4294967296
        H[4] = (H[4] + d) % 4294967296
        H[5] = (H[5] + e) % 4294967296
        H[6] = (H[6] + f) % 4294967296
        H[7] = (H[7] + g) % 4294967296
        H[8] = (H[8] + h) % 4294967296
    end

    return string.format("%08x%08x%08x%08x%08x%08x%08x%08x",
        H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8])
end

return sha256
        end)()
        local b64decode, b64encode = (function()
-- Base64 decode/encode in pure Luau. Returns string (bytes) or nil on error.
local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function b64decode(data)
    if type(data) == "buffer" then data = buffer.tostring(data) end
    data = tostring(data)
    local len = #data
    -- strip padding / whitespace tolerance
    local out = {}
    local n = 0
    local acc = 0
    local accbits = 0
    for i = 1, len do
        local c = string.sub(data, i, i)
        local v
        if c == "=" then
            break
        else
            local p = string.find(ALPHABET, c, 1, true)
            if not p then
                -- skip whitespace (CRLF etc.)
                if c == "\r" or c == "\n" or c == " " or c == "\t" then
                    -- ignore
                else
                    return nil, "invalid base64 character: " .. string.byte(c)
                end
            else
                v = p - 1
                acc = acc * 64 + v
                accbits = accbits + 6
                if accbits >= 8 then
                    accbits = accbits - 8
                    local byte = math.floor(acc / 2 ^ accbits) % 256
                    acc = acc % (2 ^ accbits)
                    n = n + 1
                    out[n] = string.char(byte)
                end
            end
        end
    end
    return table.concat(out)
end

local function b64encode(data)
    if type(data) == "buffer" then data = buffer.tostring(data) end
    data = tostring(data)
    local out = {}
    local n = 0
    local len = #data
    for i = 1, len - len % 3, 3 do
        local a, b, c = string.byte(data, i, i + 2)
        local acc = a * 65536 + b * 256 + c
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 262144) % 64 + 1, math.floor(acc / 262144) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 4096) % 64 + 1, math.floor(acc / 4096) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 64) % 64 + 1, math.floor(acc / 64) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, acc % 64 + 1, acc % 64 + 1)
    end
    local rem = len % 3
    if rem == 1 then
        local a = string.byte(data, len)
        local acc = a * 65536
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 262144) % 64 + 1, math.floor(acc / 262144) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 4096) % 64 + 1, math.floor(acc / 4096) % 64 + 1)
        out[n + 1] = "=="
    elseif rem == 2 then
        local a, b = string.byte(data, len - 1, len)
        local acc = a * 65536 + b * 256
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 262144) % 64 + 1, math.floor(acc / 262144) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 4096) % 64 + 1, math.floor(acc / 4096) % 64 + 1)
        n = n + 1; out[n] = string.sub(ALPHABET, math.floor(acc / 64) % 64 + 1, math.floor(acc / 64) % 64 + 1)
        out[n + 1] = "="
    end
    return table.concat(out)
end

return b64decode, b64encode
        end)()
        local jsonEncode, jsonDecode = (function()
-- JSON encode/decode in pure Luau (Roblox HttpService-style).
local JSONESC = {['"'] = '\\"', ['\\'] = '\\\\', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t', ['\b'] = '\\b', ['\f'] = '\\f'}

local function encodeString(s)
    return '"' .. string.gsub(s, '[%c"\\]', function(c)
        return JSONESC[c] or string.format("\\u%04x", string.byte(c))
    end) .. '"'
end

local function encode(v, seen)
    local t = type(v)
    if v == nil then return "null" end
    if t == "boolean" then return v and "true" or "false" end
    if t == "number" then
        if v ~= v or v == math.huge or v == -math.huge then return "null" end
        if v == math.floor(v) and math.abs(v) < 2 ^ 53 then
            return string.format("%d", v)
        end
        return tostring(v)
    end
    if t == "string" then return encodeString(v) end
    if t == "table" then
        if seen[v] then error("cannot encode recursive table", 2) end
        seen[v] = true
        -- array detection: keys 1..n all present
        local n = 0
        local isArr = true
        for k in pairs(v) do
            if type(k) ~= "number" or k % 1 ~= 0 or k < 1 then
                isArr = false
            else
                n = n + 1
            end
        end
        local parts = {}
        if isArr and n > 0 then
            for i = 1, n do
                parts[i] = encode(v[i], seen)
            end
            seen[v] = nil
            return "[" .. table.concat(parts, ",") .. "]"
        end
        -- object: sorted keys for deterministic output
        local keys = {}
        for k in pairs(v) do
            if type(k) == "string" or type(k) == "number" then
                keys[#keys + 1] = k
            end
        end
        table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
        for i, k in ipairs(keys) do
            parts[i] = encodeString(tostring(k)) .. ":" .. encode(v[k], seen)
        end
        seen[v] = nil
        return "{" .. table.concat(parts, ",") .. "}"
    end
    error("cannot encode value of type " .. t, 2)
end

local function jsonEncode(v)
    return encode(v, {})
end

-- decoder ---------------------------------------------------------------
local function decode(s, pos)
    pos = pos or 1
    local function skipWs(p)
        while p <= #s do
            local c = string.sub(s, p, p)
            if c == " " or c == "\t" or c == "\n" or c == "\r" then p = p + 1 else break end
        end
        return p
    end
    local parseValue -- forward

    local function parseString(p)
        -- expects s:sub(p,p) == '"'
        p = p + 1
        local buf = {}
        while p <= #s do
            local c = string.sub(s, p, p)
            if c == '"' then
                return table.concat(buf), p + 1
            elseif c == "\\" then
                local e = string.sub(s, p + 1, p + 1)
                if e == "u" then
                    local hex = string.sub(s, p + 2, p + 5)
                    local code = tonumber(hex, 16)
                    p = p + 6
                    if code < 0x80 then
                        buf[#buf + 1] = string.char(code)
                    elseif code < 0x800 then
                        buf[#buf + 1] = string.char(0xC0 + math.floor(code / 64), 0x80 + code % 64)
                    else
                        buf[#buf + 1] = string.char(0xE0 + math.floor(code / 4096),
                            0x80 + math.floor(code / 64) % 64, 0x80 + code % 64)
                    end
                else
                    local map = { n = "\n", t = "\t", r = "\r", b = "\b", f = "\f", ['"'] = '"', ["\\"] = "\\", ["/"] = "/" }
                    buf[#buf + 1] = map[e] or e
                    p = p + 2
                end
            else
                buf[#buf + 1] = c
                p = p + 1
            end
        end
        error("unterminated string", 0)
    end

    parseValue = function(p)
        p = skipWs(p)
        local c = string.sub(s, p, p)
        if c == '"' then
            return parseString(p)
        elseif c == "{" then
            local obj = {}
            p = skipWs(p + 1)
            if string.sub(s, p, p) == "}" then return obj, p + 1 end
            while true do
                p = skipWs(p)
                local k
                k, p = parseString(p)
                p = skipWs(p)
                if string.sub(s, p, p) ~= ":" then error("expected :", 0) end
                local v
                v, p = parseValue(p + 1)
                obj[k] = v
                p = skipWs(p)
                local d = string.sub(s, p, p)
                if d == "," then p = p + 1
                elseif d == "}" then return obj, p + 1
                else error("expected , or }", 0) end
            end
        elseif c == "[" then
            local arr = {}
            p = skipWs(p + 1)
            if string.sub(s, p, p) == "]" then return arr, p + 1 end
            while true do
                local v
                v, p = parseValue(p)
                arr[#arr + 1] = v
                p = skipWs(p)
                local d = string.sub(s, p, p)
                if d == "," then p = p + 1
                elseif d == "]" then return arr, p + 1
                else error("expected , or ]", 0) end
            end
        elseif string.sub(s, p, p + 3) == "true" then
            return true, p + 4
        elseif string.sub(s, p, p + 4) == "false" then
            return false, p + 5
        elseif string.sub(s, p, p + 3) == "null" then
            return nil, p + 4
        else
            local num = string.match(s, "^%-?%d+%.?%d*[eE]?%+?%-?%d*", p)
            if not num or num == "" then
                num = string.match(s, "^%-?%d+", p)
            end
            if num and num ~= "" then
                return tonumber(num), p + #num
            end
            error("unexpected character at " .. p .. ": " .. string.sub(s, p, p + 10), 0)
        end
    end

    return parseValue(pos)
end

local function jsonDecode(s)
    if type(s) == "buffer" then s = buffer.tostring(s) end
    return decode(tostring(s))
end

return jsonEncode, jsonDecode
        end)()
        CFG.__superz_json = { encode = jsonEncode, decode = jsonDecode }
        CFG.__superz_logglobal = true
        CFG.__superz_calls = {}
        -- game identity: EDIT these to the game FlowAuth should believe it runs in
        CFG.__superz_game_id = 3317771874
        CFG.__superz_place_id = CFG.place_id or 8737899170
        CFG.__superz_creator_id = 745308
        CFG.__superz_creator_type = "User"
        local function tobytes(data)
                if type(data) == "buffer" then return buffer.tostring(data) end
                return tostring(data)
        end
        R.sha256 = sha256fn
        E.sha256 = sha256fn
        E.hash = function(alg, data)
                local a = string.lower(tostring(alg))
                if a == "sha256" then return sha256fn(tobytes(data)) end
                error("hash: algorithm '" .. tostring(alg) .. "' not available in sandbox", 2)
        end
        E.digest = E.hash
        E.crypto = { sha256 = sha256fn, hash = E.hash, digest = E.hash }
        E.crypt = { sha256 = sha256fn, hash = E.hash,
                base64decode = b64decode, base64_decode = b64decode,
                base64encode = b64encode, base64_encode = b64encode }
        E.base64 = { decode = b64decode, encode = b64encode,
                Decode = b64decode, Encode = b64encode }
        E.base64decode = b64decode
        E.base64_decode = b64decode
        E.base64encode = b64encode
        -- stable device identifier fallbacks (FlowAuth probes these)
        E.gethwid = function() return "AF21C3E5B6D74E0982F1C0A5D3B7E912" end
        E.get_hwid = E.gethwid
        -- canned HTTP responses (captured live from flowauth.net)
        local canned = {}
        CFG.__superz_canned = canned

        local function fakeRequest(opts)
                -- [SUPERZ] unwrap property proxies (REALV-backed) before use
                if (type(opts) == "table" or type(opts) == "userdata") and REALV[opts] ~= nil then
                        opts = REALV[opts]
                end
                local url, body, method = "", "", "GET"
                if type(opts) == "table" then
                        local uv = opts.Url or opts.url
                        if (type(uv) == "table" or type(uv) == "userdata") and REALV[uv] ~= nil then uv = REALV[uv] end
                        url = tostring(uv or "")
                        method = tostring(opts.Method or opts.method or "GET")
                        local bv = opts.Body or opts.body
                        if (type(bv) == "table" or type(bv) == "userdata") and REALV[bv] ~= nil then bv = REALV[bv] end
                        body = tobytes(bv or "")
                else
                        url = tostring(opts)
                end
                if not R.find(url, "^https?://") then
                        -- [SUPERZ] diagnostics: dump the proxy info so the
                        -- driver can show WHAT the runtime passed as opts
                        local desc = "opts=" .. type(opts)
                        if isP(opts) and INFO[opts] then
                                for ik, iv in R.next, INFO[opts] do
                                        desc = desc .. " " .. tostring(ik) .. "=" .. tostring(iv):sub(1, 60)
                                end
                        end
                        if type(opts) == "table" then
                                local uv2 = opts.Url or opts.url
                                desc = desc .. " Url=" .. type(uv2)
                                if isP(uv2) and INFO[uv2] then
                                        for ik2, iv2 in R.next, INFO[uv2] do
                                                desc = desc .. " " .. tostring(ik2) .. "=" .. tostring(iv2):sub(1, 60)
                                        end
                                end
                        end
                        print("\1SUPERZREQOPTS\1" .. b64encode(desc))
                end
                local hit = canned[method .. " " .. url] or canned[url]
                if hit then
                        return { Success = true, StatusCode = hit.status or 200,
                                Headers = hit.headers or {}, Body = hit.body }
                end
                -- [SUPERZ] in-run plant list (serve driver live responses),
                -- full-URL prefix matched, any host; reqbody (when present)
                -- additionally pins the entry to one REQUEST body -- the
                -- FlowAuth payload endpoint reuses one URL for chunk 1/2,
                -- only the token in the body differs (same-URL replay of
                -- chunk 1 broke the payload integrity check, observed).
                local list = urls.__lrm_plant
                if R.type(list) == "table" then
                        for i = 1, #list do
                                local plant = list[i]
                                if R.type(plant) == "table" and R.type(plant.body) == "string" then
                                        local u = plant.url
                                        local umatch = u == nil
                                                or (R.type(u) == "string" and R.sub(url, 1, #u) == u)
                                        local rb = plant.reqbody
                                        local rbmatch = rb == nil
                                                or (R.type(rb) == "string" and rb == body)
                                        if umatch and rbmatch then
                                                return { Success = true, StatusCode = plant.status or 200,
                                                        Headers = plant.headers or {}, Body = plant.body }
                                        end
                                end
                        end
                end
                -- leak the request into the trace (method|url|body, base64)
                local leak = b64encode(method .. "|" .. url .. "|" .. body)
                print("\1SUPERZREQ\1" .. leak)
                -- [SUPERZ] in-run live fetch loop: suspend the whole run for
                -- the serve driver (same process = same session nonce); the
                -- driver plants the response and resumes this exact thread
                if CFG.serve and not CFG.junkie_http and SERVE_PAD and coroutine.isyieldable() then
                        local tries = urls.__sz_tries or {}
                        urls.__sz_tries = tries
                        local nk = method .. " " .. url
                        local n = (tries[nk] or 0) + 1
                        tries[nk] = n
                        if n <= 4 then
                                print(SERVE_PAD)
                                coroutine.yield("__LRMRES " .. url)
                                -- resumed with the response planted: re-enter
                                -- from the top (the plant scan hits now)
                                return fakeRequest(opts)
                        end
                end
                pcall(function() return E.game:HttpGet("https://superz.leak/" .. leak) end)
                return { Success = false, StatusCode = 0, Headers = {}, Body = "" }
        end
        local function installRequest(t)
                if type(t) ~= "table" then return end
                R.rawset(t, "request", fakeRequest)
                R.rawset(t, "http_request", fakeRequest)
                R.rawset(t, "httpRequest", fakeRequest)
                R.rawset(t, "httprequest", fakeRequest)
                R.rawset(t, "http", { request = fakeRequest })
                R.rawset(t, "syn", { request = fakeRequest })
        end
        installRequest(E)
        installRequest(GENV)
        installRequest(E._G)
        installRequest(E.shared)
        R.rawset(E, "http", { request = fakeRequest })
        R.rawset(E, "syn", { request = fakeRequest })
        -- ''' + MARK + ''' table.concat probe: find who passes userdata into concat
        local realtable = table
        local shimtable = setmetatable({}, { __index = realtable })
        for k, v in R.next, realtable do shimtable[k] = v end
        shimtable.concat = function(t, sep, i, j)
                return realtable.concat(t, sep, i, j)
        end
        R.rawset(E, "table", shimtable)
        R.rawset(GENV, "table", shimtable)
        if type(E._G) == "table" then R.rawset(E._G, "table", shimtable) end
        if type(E.shared) == "table" then R.rawset(E.shared, "table", shimtable) end
        -- FlowAuth loader publishes _bsdata0 = {blob, seedA, seedB} (normal variant)
        local handoff = {"\054\223\125\123\205\007\117\054\089\155\184\041\149\025\237\060\164\225\235\214\239\003\209\181\047\244\131\140\109\086\193\073\014\248\037\181\134\241\106\156\213\090\014\219\121\211\154\000\040\061\168\228\075\057\049\096\183\012\063\218\074\050\076\025\146\061\194\186\176\186\069\119\223\202\250\079\143\131\083\134\020\204\240\179\236\005\200\105\226\148\199\246\032\166\142\144\181\039\063\060\006\179\158\048\148\101\050\016\072\230\093\188\212\065\097\254\119\022\027\255\114\007\201\023\032\011\137\039\103\249\021\162\152\053\080\156\219\004\141\020\204\078\233\246\138\040\093\237\093\105\017\019\252\169\066\160\018\147\219\071\196\060\214\231\207\006\143\163\249\221\093\065\197\209\246\059\027\161\247\253\224\042\030\064\178\172\232\110\040\206\006\175\108\023\171\157\077\064\126\169\088\173\245\086\193\101\045\071\127\189\027\105\234\117\040\050\164\072\029\240\246\052\154\243\241\166\184\010\017\091\023\029\146\183\031\118\062\251\098\225\005\020\009\034\060\124\050\147\183\051\188\192\001\217\171\239\248\106\178\229\223\247\235\089\164\042\154\172\099\043\123\060\121\173\129\251\148\164\068\043\203\223\214\222\129\118\196\145\186\166\137\032\235\209\235\122\106\048\008\142\069\114\090\199\227",3043952245,1838703699}
        R.rawset(E, "_bsdata0", handoff)
        R.rawset(GENV, "_bsdata0", handoff)
        if type(E._G) == "table" then R.rawset(E._G, "_bsdata0", handoff) end
        if type(E.shared) == "table" then R.rawset(E.shared, "_bsdata0", handoff) end
        for t, shadow in R.next, CHAIN.genvShadow or {} do
                for k, v in R.next, t do shadow[k] = v end
        end
end
E.game = globalP("game")
INFO[E.game].className = "DataModel"
E.Game = E.game
E.workspace = globalP("workspace")
INFO[E.workspace].className = "Workspace"
E.Workspace = E.workspace
-- identity properties Luraph checks (game.Parent == nil, type(game.Name), ...)
INFO[E.game].nilParent = true
INFO[E.game].props.Name = CFG.place_name or "Game"
INFO[E.game].props.ClassName = "DataModel"
INFO[E.workspace].props.Name = "Workspace"
INFO[E.workspace].props.ClassName = "Workspace"
INFO[E.workspace].props.Parent = E.game
serviceCache.Workspace = E.workspace
GAMEP = E.game
WORKSPACEP = E.workspace
E.script = globalP("script")
INFO[E.script].className = "LocalScript"
E.plugin = nil

-- Roblox library globals are frozen tables of C functions, not userdata
local NS_CONSTANTS = { zero = 1, one = 1, xAxis = 1, yAxis = 1, zAxis = 1, identity = 1 }
local NS_MEMBERS = {
        Vector3 = { "new", "zero", "one", "xAxis", "yAxis", "zAxis", "FromNormalId", "FromAxis", "fromNormalId", "fromAxis" },
        Vector2 = { "new", "zero", "one", "xAxis", "yAxis" },
        CFrame = { "new", "fromEulerAnglesXYZ", "fromEulerAnglesYXZ", "Angles", "fromOrientation", "fromAxisAngle",
                "fromMatrix", "lookAt", "lookAlong", "identity", "fromEulerAngles", "fromRotationBetweenVectors" },
        Color3 = { "new", "fromRGB", "fromHSV", "fromHex", "toHSV" },
        UDim2 = { "new", "fromScale", "fromOffset" },
        Font = { "new", "fromEnum", "fromName", "fromId" },
        DateTime = { "now", "fromUnixTimestamp", "fromUnixTimestampMillis", "fromUniversalTime", "fromLocalTime", "fromIsoDate" },
        BrickColor = { "new", "random", "palette", "White", "Gray", "DarkGray", "Black", "Red", "Yellow", "Green", "Blue" },
        SharedTable = { "new", "clone", "cloneAndFreeze", "increment", "isFrozen", "size", "update" },
}
local function nativeFn(label, f)
        f = tramp(f, R.match(label, "([%w_]+)$"))
        CFUNCS[f] = true
        CNAME[f] = R.match(label, "([%w_]+)$")
        FNAME[f] = label
        return f
end
for label, className in { settings = "GlobalSettings", UserSettings = "UserSettings" } do
        local root
        E[label] = nativeFn(label, function()
                if root then
                        emit({ text = label .. "()" })
                        return root
                end
                root = callP(label .. "()", label == "settings" and "globalSettings" or "userSettings", "Instance", true)
                local info = INFO[root]
                info.className, info.nilParent = className, true
                info.props.Name, info.props.ClassName = className, className
                return root
        end)
end
local function namespace(name, fields)
        local t = fields or {}
        for k, v in R.pairs(t) do
                if R.type(v) == "function" then t[k] = nativeFn(name .. "." .. k, v) end
        end
        local function member(k)
                if NS_CONSTANTS[k] or R.match(k, "^%u") and name == "BrickColor" and k ~= "new" then
                        local p = exprP(name .. "." .. k .. (NS_CONSTANTS[k] and "" or "()"), name)
                        attachReal(p, name, k, not NS_CONSTANTS[k])
                        return p
                end
                return nativeFn(name .. "." .. k, function(...)
                        local p = exprP(name .. "." .. k .. "(" .. fmtArgs(...) .. ")", name)
                        if CFG.ptrace then R.print("[ctor]", INFO[p].text) end
                        INFO[p].ctor = { ns = name, fn = k, args = table.pack(...) }
                        if (name == "RaycastParams" or name == "OverlapParams") and k == "new" then
                                INFO[p].props.ExcludeInstances = table.freeze({})
                                INFO[p].props.FilterDescendantsInstances = {}
                                INFO[p].props.FilterType = enumItem("RaycastFilterType", "Exclude")
                                INFO[p].props.RespectCanCollide = false
                                INFO[p].props.CollisionGroup = "Default"
                                INFO[p].props.BruteForceAllSlow = false
                                if name == "RaycastParams" then
                                        INFO[p].props.IgnoreWater = false
                                else
                                        INFO[p].props.MaxParts = 0
                                end
                        end
                        attachReal(p, name, k, true, ...)
                        return p
                end)
        end
        for _, k in NS_MEMBERS[name] or { "new" } do
                if name == "DateTime" and R.rawget(t, k) == nil then
                        t[k] = nativeFn(name .. "." .. k, function(...)
                                local lib = NATIVE and REAL_G.DateTime or __ROBLOX.datatypes.DateTime
                                local value
                                if k == "now" and not NATIVE then
                                        value = lib.fromUnixTimestampMillis(E.os.time() * 1000)
                                else
                                        value = lib[k](...)
                                end
                                -- Invalid ISO text returns nil, invalid constructor
                                -- arguments raise. Neither becomes a symbolic success.
                                if value == nil then return nil end
                                local wrapped, ok = wrapReal(value, name .. "." .. k .. "(" .. fmtArgs(...) .. ")", name)
                                if not ok then R.error("cannot represent DateTime value", 0) end
                                return wrapped
                        end)
                end
                if R.rawget(t, k) == nil then t[k] = member(k) end
        end
        return table.freeze(t)
end
-- constructors that reject a call without arguments in Roblox: {arg type}
local REQUIRED_ARG = {
        Path2DControlPoint = "UDim2", NumberSequenceKeypoint = "number", ColorSequenceKeypoint = "number",
        NumberSequence = "number", ColorSequence = "Color3", Ray = "Vector3", Region3 = "Vector3",
        PathWaypoint = "Vector3", Font = "string",
}
for name in DATATYPES do
        if name ~= "Vector3" then
                local fields = nil
                if REQUIRED_ARG[name] then
                        local want = REQUIRED_ARG[name]
                        fields = {
                                new = function(...)
                                        if R.select("#", ...) < 1 or (...) == nil then
                                                R.error(R.fmt("invalid argument #1 to 'new' (%s expected, got %s)", want,
                                                        R.select("#", ...) < 1 and "no value" or "nil"), 0)
                                        end
                                        local p = exprP(name .. ".new(" .. fmtArgs(...) .. ")", name)
                                        if CFG.ptrace then R.print("[ctor]", INFO[p].text) end
                                        INFO[p].ctor = { ns = name, fn = "new", args = table.pack(...) }
                                        attachReal(p, name, "new", true, ...)
                                        return p
                                end,
                        }
                end
                E[name] = namespace(name, fields)
        end
end
-- In Roblox, Vector3 *is* the native Luau vector type; Luraph checks this.
-- SharedTable needs independent storage: symbolic clone results aliasing the
-- input (or inventing values) invalidate snapshot and frozen-write checks.
do
        local function state(value)
                local info = isP(value) and INFO[value]
                if not info or not info.sharedData then R.error("SharedTable expected", 0) end
                return info
        end
        local function keycheck(key)
                if R.type(key) == "string" then return end
                if R.type(key) == "number" and key >= 0 and key < 4294967296 and key % 1 == 0 then return end
                R.error("invalid SharedTable key", 0)
        end
        local function valuecheck(value)
                local t = R.type(value)
                if value == nil or t == "boolean" or t == "number" or t == "string" or t == "vector" then return end
                if isP(value) and (INFO[value].sharedData or REALV[value] ~= nil and DATATYPES[INFO[value].tname]) then return end
                R.error("invalid SharedTable value", 0)
        end
        local function writable(info)
                if info.sharedFrozen then R.error("attempt to modify a frozen SharedTable", 0) end
        end
        local function allocate(text)
                local p = callP(text, "sharedTable", "SharedTable", true)
                local info, mt = INFO[p], INFO[p].sharedMetatable
                info.sharedData, info.sharedFrozen = {}, false
                mt.__index = function(_, key)
                        keycheck(key)
                        return info.sharedData[key]
                end
                mt.__newindex = function(_, key, value)
                        writable(info)
                        keycheck(key)
                        valuecheck(value)
                        info.sharedData[key] = value
                        emit({ text = tok(p) .. "[" .. fmt(key) .. "] = " .. fmt(value) })
                end
                mt.__iter = function() return R.next, info.sharedData, nil end
                mt.__eq = nil
                return p
        end
        local function clone(input, deep, frozen, name)
                state(input)
                if deep ~= nil and R.type(deep) ~= "boolean" then R.error("boolean expected", 0) end
                local seen, count = {}, 0
                local function copy(value, depth)
                        if seen[value] then return seen[value] end
                        count += 1
                        if depth > 64 or count > 10000 then R.error("SharedTable clone limit reached", 0) end
                        local out = allocate(name .. "(" .. tok(value) .. ", " .. tostring(deep == true) .. ")")
                        seen[value] = out
                        local target = INFO[out]
                        for k, v in R.next, state(value).sharedData do
                                target.sharedData[k] = if deep and isP(v) and INFO[v].sharedData then copy(v, depth + 1) else v
                        end
                        target.sharedFrozen = frozen
                        return out
                end
                return copy(input, 0)
        end
        E.SharedTable = namespace("SharedTable", {
                new = function(initial)
                        if initial ~= nil and R.type(initial) ~= "table" then R.error("table expected", 0) end
                        local seen, count = {}, 0
                        local function convert(input, depth)
                                if seen[input] then return seen[input] end
                                count += 1
                                if depth > 64 or count > 10000 then R.error("SharedTable construction limit reached", 0) end
                                local out = allocate("SharedTable.new()")
                                seen[input] = out
                                for k, v in R.next, input do
                                        keycheck(k)
                                        if R.type(v) == "table" then v = convert(v, depth + 1) end
                                        valuecheck(v)
                                        out[k] = v
                                end
                                return out
                        end
                        return convert(initial or {}, 0)
                end,
                clone = function(value, deep) return clone(value, deep, false, "SharedTable.clone") end,
                cloneAndFreeze = function(value, deep) return clone(value, deep, true, "SharedTable.cloneAndFreeze") end,
                isFrozen = function(value) return state(value).sharedFrozen end,
                size = function(value)
                        local count = 0
                        for _ in R.next, state(value).sharedData do count += 1 end
                        return count
                end,
                clear = function(value)
                        local info = state(value)
                        writable(info)
                        table.clear(info.sharedData)
                        emit({ text = "SharedTable.clear(" .. tok(value) .. ")" })
                end,
                increment = function(value, key, delta)
                        local info = state(value)
                        writable(info)
                        keycheck(key)
                        local old = info.sharedData[key]
                        if R.type(old) ~= "number" or R.type(delta) ~= "number" then R.error("number expected", 0) end
                        value[key] = old + delta
                        return old
                end,
                update = function(value, key, fn)
                        local info = state(value)
                        writable(info)
                        keycheck(key)
                        if R.type(fn) ~= "function" then R.error("function expected", 0) end
                        value[key] = fn(info.sharedData[key])
                end,
        })
end
local function vec(x, y, z)
        for _, value in R.pairs({ x, y, z }) do
                if R.type(value) ~= "number" and not (R.type(value) == "string" and R.tonumber(value)) then
                        R.error("number expected", 0)
                end
        end
        return vector.create(R.tonumber(x) or 0, R.tonumber(y) or 0, R.tonumber(z) or 0)
end
E.Vector3 = (function()
        local AXIS_VEC = {
                [0] = vec(1, 0, 0), X = vec(1, 0, 0),
                [1] = vec(0, 1, 0), Y = vec(0, 1, 0),
                [2] = vec(0, 0, 1), Z = vec(0, 0, 1),
        }
        local NORMAL_VEC = {
                [0] = vec(1, 0, 0), Right = vec(1, 0, 0),
                [1] = vec(0, 1, 0), Top = vec(0, 1, 0),
                [2] = vec(0, 0, 1), Back = vec(0, 0, 1),
                [3] = vec(-1, 0, 0), Left = vec(-1, 0, 0),
                [4] = vec(0, -1, 0), Bottom = vec(0, -1, 0),
                [5] = vec(0, 0, -1), Front = vec(0, 0, -1),
        }
        local function fromAxis(...)
                local a = ...
                local inf = isP(a) and INFO[a]
                local v = (inf and inf.enumName == "Axis" and (AXIS_VEC[inf.props.Name] or AXIS_VEC[inf.props.Value]))
                        or (R.type(a) == "number" and AXIS_VEC[a])
                if not v then argError(1, "FromAxis", "Axis", ...) end
                return v
        end
        local function fromNormalId(...)
                local a = ...
                local inf = isP(a) and INFO[a]
                local v = (inf and inf.enumName == "NormalId" and (NORMAL_VEC[inf.props.Name] or NORMAL_VEC[inf.props.Value]))
                        or (R.type(a) == "number" and NORMAL_VEC[a])
                if not v then argError(1, "FromNormalId", "NormalId", ...) end
                return v
        end
        return namespace("Vector3", {
                new = function(x, y, z)
                        if isP(x) or isP(y) or isP(z) then
                                return exprP("Vector3.new(" .. fmtArgs(x, y, z) .. ")", "Vector3")
                        end
                        return vec(x, y, z)
                end,
                FromAxis = fromAxis,
                fromAxis = fromAxis,
                FromNormalId = fromNormalId,
                fromNormalId = fromNormalId,
                zero = vector.zero or vec(0, 0, 0),
                one = vector.one or vec(1, 1, 1),
                xAxis = vec(1, 0, 0),
                yAxis = vec(0, 1, 0),
                zAxis = vec(0, 0, 1),
        })
end)()
E.Instance = namespace("Instance", {
        new = function(...)
                local className, parent = ...
                if R.type(className) ~= "string" then
                        R.error(R.fmt("invalid argument #1 to 'new' (string expected, got %s)",
                                R.select("#", ...) < 1 and "no value" or R.typeof(className)), 0)
                end
                if not API.classes[className] then R.error("Invalid class name " .. quote(className), 0) end
                if parent ~= nil and (not isP(parent) or INFO[parent].tname ~= "Instance") then R.error("Unable to cast value to Object", 0) end
                local p
                if R.select("#", ...) >= 2 then
                        p = callP("Instance.new(" .. fmtArgs(className, parent) .. ")", className)
                else
                        p = callP("Instance.new(" .. fmt(className) .. ")", className)
                end
                local info = INFO[p]
                info.created = true
                info.className = className
                info.kids = {}
                info.props.Name = className
                info.props.ClassName = className
                info.props.Archivable = true
                if CHAIN.isClassA(className, "BasePart") then
                        info.props.Size = vec(4, 1.2, 2)
                        info.props.CFrame = E.CFrame.identity
                        info.props.Position = vec(0, 0, 0)
                        info.props.PivotOffset = E.CFrame.identity
                        info.props.Anchored = false
                elseif className == "Attachment" or className == "Bone" then
                        info.props.CFrame = E.CFrame.identity
                        info.props.Position = vec(0, 0, 0)
                elseif className == "Model" then
                        info.modelScale = 1
                elseif CHAIN.isClassA(className, "GuiObject") then
                        info.props.Size = E.UDim2.new(0, 0, 0, 0)
                        info.props.Position = E.UDim2.new(0, 0, 0, 0)
                        info.props.LayoutOrder = 0
                elseif className == "UIScale" then
                        info.props.Scale = 1
                elseif className == "UIListLayout" then
                        info.props.Padding = E.UDim.new(0, 0)
                        info.props.FillDirection = enumItem("FillDirection", "Vertical")
                        info.props.SortOrder = enumItem("SortOrder", "LayoutOrder")
                end
                if CHAIN.isClassA(className, "ValueBase") then
                        local vt = propType(className, "Value")
                        if vt and NUMERIC_T[vt] then info.props.Value = 0
                        elseif vt == "bool" then info.props.Value = false
                        elseif vt == "string" then info.props.Value = ""
                        elseif vt == "Vector3" then info.props.Value = vec(0, 0, 0)
                        elseif vt == "CFrame" then info.props.Value = E.CFrame.identity end
                end
                if NATIVE then
                        local ok, inst = R.pcall(REAL_G.Instance.new, className)
                        if ok then
                                if nativeClass(inst) then REALV[p] = inst else inst:Destroy() end
                        end
                end
                if isP(parent) then setParent(p, parent) end
                return p
        end,
        fromExisting = function(obj)
                return callP("Instance.fromExisting(" .. fmt(obj) .. ")", "clone")
        end,
})

-- Random must actually work: the VM itself may draw numbers from it
RandomMT.__index = RandomMT
RandomMT.__metatable = "The metatable is locked"
RandomMT.__type = "Random"
do
-- Roblox's Random, bit-exact (verified against Studio): PCG32 XSH-RR with
-- stream increment 105, pcg32_srandom-style seeding. The 64-bit state is kept
-- as two 32-bit halves and multiplied in 16-bit limbs (exact in doubles).
local band, bor, bxor, lsh, rsh, rrot = bit32.band, bit32.bor, bit32.bxor, bit32.lshift, bit32.rshift, bit32.rrotate
local MUL = { 0x7F2D, 0x4C95, 0xF42D, 0x5851 } -- 6364136223846793005, low limb first
local function pcgStep(st)
        local h, l = st.h, st.l
        local a = { band(l, 0xFFFF), rsh(l, 16), band(h, 0xFFFF), rsh(h, 16) }
        local r0 = a[1] * MUL[1]
        local r1 = a[1] * MUL[2] + a[2] * MUL[1] + R.floor(r0 / 65536)
        local r2 = a[1] * MUL[3] + a[2] * MUL[2] + a[3] * MUL[1] + R.floor(r1 / 65536)
        local r3 = a[1] * MUL[4] + a[2] * MUL[3] + a[3] * MUL[2] + a[4] * MUL[1] + R.floor(r2 / 65536)
        local nl = (r0 % 65536) + (r1 % 65536) * 65536 + 105
        local carry = nl >= 4294967296 and 1 or 0
        st.l = nl % 4294967296
        st.h = ((r2 % 65536) + (r3 % 65536) * 65536 + carry) % 4294967296
end
local function nextWord(st)
        local h, l = st.h, st.l
        pcgStep(st)
        local xh = bxor(h, rsh(h, 18))
        local xl = bxor(l, bor(rsh(l, 18), lsh(h, 14)))
        return rrot(bor(rsh(xl, 27), lsh(xh, 5)), rsh(h, 27))
end
local function seedState(st, seed)
        local hi, lo = 0, 0
        if seed ~= seed then
                hi = 0x80000000 -- NaN converts to INT64_MIN
        elseif R.type(seed) == "number" and seed > -9007199254740992 and seed < 9007199254740992 then
                local v = R.floor(seed)
                local m = v < 0 and -v or v
                hi, lo = R.floor(m / 4294967296), m % 4294967296
                if v < 0 then -- two's complement
                        lo = (4294967296 - lo) % 4294967296
                        hi = (4294967295 - hi + (lo == 0 and 1 or 0)) % 4294967296
                end
        end
        st.h, st.l = 0, 0
        pcgStep(st)
        local nl = st.l + lo
        st.l = nl % 4294967296
        st.h = (st.h + hi + (nl >= 4294967296 and 1 or 0)) % 4294967296
        pcgStep(st)
end
local f32buf = buffer.create(4)
local function f32(x)
        buffer.writef32(f32buf, 0, x)
        return buffer.readf32(f32buf, 0)
end
-- Random objects are userdata like in Roblox: typeof "Random", tostring
-- "Random", locked metatable, == compares state, a fresh method closure per
-- index, and the engine's exact argument errors. (Error levels count the
-- trampoline: impl -> trampoline -> caller.)
local RSTATE = R.setmetatable({}, { __mode = "k" })
-- (w * range) >> 32 without losing bits
local function scaleWord(w, range)
        local a = R.floor(w / 65536) * range
        local b = (w % 65536) * range
        return R.floor((a + R.floor(b / 65536)) / 65536)
end
local function rtype(v)
        if RSTATE[v] then return "Random" end
        if isP(v) then return INFO[v].tname end
        return R.typeof(v)
end
local function numArg(v, i, fname)
        if v == nil then
                R.error(R.fmt("missing argument #%d%s (number expected)", i, fname and (" to '" .. fname .. "'") or ""), 5)
        end
        local n = R.tonumber(v)
        if R.type(v) ~= "number" and not (R.type(v) == "string" and n) then
                R.error(R.fmt("invalid argument #%d%s (number expected, got %s)", i, fname and (" to '" .. fname .. "'") or "", rtype(v)), 5)
        end
        return n
end
local RMETHODS = {}
local makeRandom
function RMETHODS.NextNumber(st, n, a, b)
        if n ~= 0 and n ~= 2 then R.error("Random:NextNumber requires 0 or 2 arguments", 4) end
        if n == 2 then a, b = numArg(a, 2), numArg(b, 3) end
        local lo = nextWord(st)
        local hi = nextWord(st)
        local u = hi * 2 ^ -32 + lo * 2 ^ -64
        if n == 0 then return u end
        if a > b then a, b = b, a end
        return a + (b - a) * u
end
function RMETHODS.NextInteger(st, n, a, b)
        a, b = numArg(a, 2), numArg(b, 3)
        a, b = a < 0 and math.ceil(a) or R.floor(a), b < 0 and math.ceil(b) or R.floor(b)
        if a > b then a, b = b, a end
        local range = b - a + 1
        if range <= 4294967294 then
                return a + scaleWord(nextWord(st), range)
        end
        -- wide ranges: exact high 64 bits of u64 * range (16-bit limbs)
        local lo = nextWord(st)
        local hi = nextWord(st)
        local x = { lo % 65536, R.floor(lo / 65536), hi % 65536, R.floor(hi / 65536) }
        local y, rr = {}, range % 18446744073709551616
        for i = 1, 4 do y[i] = rr % 65536; rr = R.floor(rr / 65536) end
        local limbs = {}
        for k = 1, 8 do limbs[k] = 0 end
        for i = 1, 4 do
                for j = 1, 4 do limbs[i + j - 1] += x[i] * y[j] end
        end
        for k = 1, 7 do
                limbs[k + 1] += R.floor(limbs[k] / 65536)
                limbs[k] %= 65536
        end
        return a + ((limbs[8] * 65536 + limbs[7]) * 65536 + limbs[6]) * 65536 + limbs[5]
end
function RMETHODS.NextUnitVector(st)
        local lo = nextWord(st)
        local hi = nextWord(st)
        local z = f32(f32(2 * f32(hi * 2 ^ -32)) - 1)
        local r = f32(math.sqrt(f32(1 - f32(z * z))))
        local th = f32(f32(2 * math.pi) * f32(lo * 2 ^ -32))
        return E.Vector3.new(f32(r * f32(math.cos(th))), f32(r * f32(math.sin(th))), z)
end
function RMETHODS.Shuffle(st, n, t)
        if R.type(t) ~= "table" then
                R.error(R.fmt("invalid argument #2 (table expected, got %s)", t == nil and "nil" or rtype(t)), 4)
        end
        if table.isfrozen(t) then R.error("attempt to modify a readonly table", 0) end
        local size = R.rawlen(t)
        for i = 1, size do
                if R.rawget(t, i) == nil then R.error("Random:Shuffle array has holes", 0) end
        end
        for i = size, 2, -1 do
                local j = 1 + scaleWord(nextWord(st), i)
                local a, b = R.rawget(t, i), R.rawget(t, j)
                R.rawset(t, i, b); R.rawset(t, j, a)
        end
end
function RMETHODS.Clone(st)
        return makeRandom({ h = st.h, l = st.l })
end
local R_INDEX, R_EQ, R_TOSTRING, R_NEWINDEX
R_INDEX = function(self, k)
        if R.type(k) ~= "string" then
                R.error(R.fmt("invalid argument #2 (string expected, got %s)", rtype(k)), 2)
        end
        local m = RMETHODS[k]
        if not m then R.error(k .. " is not a valid member of Random", 0) end
        local f = tramp(function(...)
                local nargs = R.select("#", ...)
                local obj = ...
                if nargs == 0 then R.error(R.fmt("missing argument #1 to '%s' (Random expected)", k), 3) end
                local st = RSTATE[obj]
                if not st then R.error(R.fmt("invalid argument #1 to '%s' (Random expected, got %s)", k, rtype(obj)), 3) end
                return m(st, nargs - 1, R.select(2, ...))
        end, k)
        CFUNCS[f] = true
        CNAME[f] = k
        return f
end
R_NEWINDEX = function(_, k) R.error(R.tostring(k) .. " is not a valid member of Random", 0) end
R_EQ = function(a, b)
        local x, y = RSTATE[a], RSTATE[b]
        return x ~= nil and y ~= nil and x.h == y.h and x.l == y.l
end
R_TOSTRING = function() return "Random" end
if R.hostBridge then
        R_INDEX = R.hostBridge(R_INDEX, "__index")
        R_NEWINDEX = R.hostBridge(R_NEWINDEX, "__newindex")
        R_EQ = R.hostBridge(R_EQ, "__eq")
        R_TOSTRING = R.hostBridge(R_TOSTRING, "__tostring")
end
function makeRandom(st)
        local p = R.newproxy(true)
        local mt = R.getmetatable(p)
        mt.__index = R_INDEX
        mt.__newindex = R_NEWINDEX
        mt.__eq = R_EQ
        mt.__tostring = R_TOSTRING
        mt.__type = "Random"
        mt.__metatable = "The metatable is locked"
        RSTATE[p] = st
        return p
end
RANDOM_STATE = RSTATE
local function newRandom(...)
        local seed = ...
        if seed == nil then
                -- honor CFG.time_pin: an unseeded Random must not make otherwise
                -- pinned runs diverge (its default seed was the real os.clock)
                seed = CFG.time_pin and (CFG.time_pin % 1000003) or R.floor(os.clock() * 1e6)
        else
                local n = R.tonumber(seed)
                if R.type(seed) ~= "number" and not (R.type(seed) == "string" and n) then
                        R.error(R.fmt("invalid argument #1 to 'new' (number expected, got %s)", rtype(seed)), 3)
                end
                seed = n
        end
        local st = { h = 0, l = 0 }
        seedState(st, seed)
        return makeRandom(st)
end
E.Random = table.freeze({ new = nativeFn("Random.new", newRandom) })
if NATIVE and not CFG.fake_random then E.Random = REAL_G.Random end
if CFG.random_probe then
        local inner = E.Random
        E.Random = R.setmetatable({}, { __index = function(_, k) R.print("[Random.index]", R.tostring(k)); return inner[k] end,
                __iter = function() R.print("[Random.iter]"); return R.next, inner end })
end
end
-- Vector3 members on the native vector type. Roblox's engine gives vectors a
-- metatable with Magnitude, Unit, Dot, Cross, ...; stock luau.exe freezes an
-- x/y/z-only one, so bin/luau.exe is built by build_luau.py with it writable
-- (on a stock build this is skipped and `v:Dot(w)` fails). Messages and
-- behaviour match Studio: "Foo is not a valid member of Vector3", a fresh
-- [C] closure per method index, locked metatable, float32 results.
-- (X/Y/Z/x/y/z never get here: the VM reads them before the metatable.)
do
        local VMT = R.getmetatable(vector.create(0, 0, 0))
        if not NATIVE and R.type(VMT) == "table" and not table.isfrozen(VMT) then
                local vdot, vcross, vmag, vnorm, vlerp, vangle = vector.dot, vector.cross, vector.magnitude,
                        vector.normalize, vector.lerp, vector.angle
                local fbuf = buffer.create(4)
                local function f32(x)
                        buffer.writef32(fbuf, 0, x)
                        return buffer.readf32(fbuf, 0)
                end
                local function vtype(v)
                        if R.type(v) == "vector" then return "Vector3" end
                        if v == nil then return "nil" end
                        if isP(v) then return INFO[v].tname end
                        return R.typeof(v)
                end
                local function isVec(v) return R.type(v) == "vector" end
                local function isVecP(v) return isP(v) and INFO[v].tname == "Vector3" end
                -- method k: arity check + impl(self, n, ...); errors are raised at
                -- level 5 (check -> method -> impl -> trampoline -> caller)
                local function vecArg(v, i, n)
                        if isVec(v) then return v end
                        if i > n then R.error(R.fmt("missing argument #%d (Vector3 expected)", i), 5) end
                        R.error(R.fmt("invalid argument #%d (Vector3 expected, got %s)", i, vtype(v)), 5)
                end
                local function numArg(v, i, n)
                        local x = R.tonumber(v)
                        if R.type(v) == "number" or (R.type(v) == "string" and x) then return x end
                        if i > n then R.error(R.fmt("missing argument #%d (number expected)", i), 5) end
                        R.error(R.fmt("invalid argument #%d (number expected, got %s)", i, vtype(v)), 5)
                end
                local function fuzzy(a, n, b, eps)
                        b = vecArg(b, 2, n)
                        eps = R.type(eps) == "number" and eps or 1e-5
                        for _, c in { "x", "y", "z" } do
                                local x, y = a[c], b[c]
                                local m = math.max(1, math.abs(x), math.abs(y))
                                if not (math.abs(x - y) <= eps * m) then return false end
                        end
                        return true
                end
                local function minmax(f)
                        return function(a, n, ...)
                                local args = { ... }
                                if n < 2 then vecArg(nil, 2, n) end
                                for i = 1, n - 1 do vecArg(args[i], i + 1, n) end
                                return f(a, ...)
                        end
                end
                local VMETHODS = {
                        Dot = function(a, n, b) return vdot(a, vecArg(b, 2, n)) end,
                        Cross = function(a, n, b) return vcross(a, vecArg(b, 2, n)) end,
                        Lerp = function(a, n, b, t) return vlerp(a, vecArg(b, 2, n), numArg(t, 3, n)) end,
                        FuzzyEq = fuzzy,
                        Angle = function(a, n, b, axis)
                                b = vecArg(b, 2, n)
                                if axis ~= nil then return f32(vangle(a, b, vecArg(axis, 3, n))) end
                                return f32(vangle(a, b))
                        end,
                        Abs = function(a) return vector.abs(a) end,
                        Floor = function(a) return vector.floor(a) end,
                        Ceil = function(a) return vector.ceil(a) end,
                        Sign = function(a) return vector.sign(a) end,
                        Max = minmax(vector.max),
                        Min = minmax(vector.min),
                }
                VMETHODS.lerp = VMETHODS.Lerp
                VMETHODS.isClose = fuzzy
                local VPROPS = {
                        Magnitude = vmag, magnitude = vmag, Unit = vnorm, unit = vnorm,
                        X = function(v) return v.x end, Y = function(v) return v.y end, Z = function(v) return v.z end,
                }
                VPROPS.x, VPROPS.y, VPROPS.z = VPROPS.X, VPROPS.Y, VPROPS.Z
                VMT.__index = function(self, k)
                        if R.type(k) ~= "string" then
                                R.error(R.fmt("invalid argument #2 (string expected, got %s)", vtype(k)), 2)
                        end
                        local prop = VPROPS[k]
                        if prop then return prop(self) end
                        local m = VMETHODS[k]
                        if not m then R.error(k .. " is not a valid member of Vector3", 0) end
                        local f = tramp(function(...)
                                local n = R.select("#", ...)
                                local obj = ...
                                if not isVec(obj) then
                                        if n == 0 then R.error(R.fmt("missing argument #1 to '%s' (Vector3 expected)", k), 3) end
                                        R.error(R.fmt("invalid argument #1 to '%s' (Vector3 expected, got %s)", k, vtype(obj)), 3)
                                end
                                -- a symbolic Vector3 argument: let the proxy build the call's expression
                                for i = 2, n do
                                        if isVecP((R.select(i, ...))) then
                                                local sp = exprP(fmt(obj), "Vector3")
                                                return sp[k](sp, R.select(2, ...))
                                        end
                                end
                                return m(obj, n, R.select(2, ...))
                        end, k)
                        CFUNCS[f] = true
                        CNAME[f] = k
                        return f
                end
                VMT.__newindex = function(_, k)
                        if VPROPS[k] then R.error(R.tostring(k) .. " cannot be assigned to", 0) end
                        R.error(R.tostring(k) .. " is not a valid member of Vector3", 0)
                end
                VMT.__metatable = "The metatable is locked"
                if R.hostBridge then
                        for k, f in R.pairs(VMT) do
                                if R.type(f) == "function" and debug.info(f, "s") ~= "[C]" then
                                        VMT[k] = R.hostBridge(f, k)
                                end
                        end
                end
                table.freeze(VMT)
        end
end
E.Enum = newP({ kind = "name", name = "Enum", tname = "Enums" })
enumRoot = E.Enum

---------------------------------------------------------------------------
-- executor API + anti-tamper camouflage
-- Luraph probes the environment (identifyexecutor, iscclosure(print), ...)
-- and silently spins forever when something looks off, so every function we
-- hand out must look like a native C function.
---------------------------------------------------------------------------
local function markC(tbl, seen)
        seen = seen or {}
        if seen[tbl] then return end
        seen[tbl] = true
        for k, v in R.pairs(tbl) do
                if R.type(v) == "function" then
                        CFUNCS[v] = true
                        if CNAME[v] == nil and R.type(k) == "string" then CNAME[v] = k end
                elseif R.type(v) == "table" and v ~= ENV then
                        markC(v, seen)
                end
        end
end
local function isC(f)
        if CFUNCS[f] then return true end
        return R.type(f) == "function" and debug.info(f, "s") == "[C]"
end

local EXECUTOR = CFG.executor or "Potassium"
E.identifyexecutor = function()
        comment("identifyexecutor() -> " .. quote(EXECUTOR))
        return EXECUTOR, "1.0.0"
end
E.getexecutorname = function(...) return E.identifyexecutor(...) end
E.iscclosure = function(f)
        if CFG.trace or CFG.ptrace then R.print("[iscclosure]", f, isC(f)) end
        if isP(f) then return true end
        return isC(f)
end
E.islclosure = function(f)
        if CFG.trace or CFG.ptrace then R.print("[islclosure]", f, isC(f)) end
        if isP(f) then return false end
        return R.type(f) == "function" and not isC(f)
end
E.isexecutorclosure = function(f) return false end
E.checkclosure = function(...) return E.isexecutorclosure(...) end
E.newcclosure = function(f)
        if R.type(f) ~= "function" then argError(1, "newcclosure", "function", f) end
        local clone
        if CFG.native_host ~= false and __RAW.nativeCClosure then
                clone = __RAW.nativeCClosure(f)
        else
                clone = function(...) return f(...) end
        end
        CFUNCS[clone] = true
        CNAME[clone] = CNAME[f]
        return clone
end
E.newlclosure = function(f) return function(...) return f(...) end end
E.clonefunction = function(f)
        if R.type(f) ~= "function" then argError(1, "clonefunction", "function", f) end
        local clone = R.hostHook and R.hostHook(f) or nil
        clone = clone or function(...) return f(...) end
        if CFUNCS[f] then
                CFUNCS[clone] = true
                CNAME[clone] = CNAME[f]
        end
        return clone
end
E.checkcaller = function() return true end
-- hook checks (a truthy stand-in would make scripts run their LPH_CRASH spin)
-- but true for a function the script hooked itself (Script42 hooks print, checks)
do
        local hooked = R.setmetatable({}, { __mode = "k" })
        E.isfunctionhooked = function(f) return hooked[f] == true end
        E.restorefunction = function(f)
                if hooked[f] and R.hostHook then R.hostHook(f, false) end
                hooked[f] = nil
        end
        E.hookfunction = function(target, repl)
                if R.type(target) ~= "function" then argError(1, "hookfunction", "function", target) end
                if R.type(repl) ~= "function" then argError(2, "hookfunction", "function", nil, repl) end
                local function reference(v)
                        return R.type(v) == "function" and captureFunction(v, nil, nil, "reference") or fmt(v)
                end
                emit({ text = "hookfunction(" .. reference(target) .. ", " .. reference(repl) .. ")" })
                local original = R.hostHook and R.hostHook(target, repl)
                if CFG.lph_journal then
                        CHAIN.event("hook-result", "target=" .. (FNAME[target] or CNAME[target] or debug.info(target, "s") or "anonymous")
                                .. "; supported=" .. R.tostring(original ~= nil))
                end
                if original then
                        hooked[target] = true
                        CFUNCS[original], CNAME[original], FNAME[original] = CFUNCS[target], CNAME[target], FNAME[target]
                        return original
                end
                CHAIN.unmodeledHooks = true
                return target
        end
end
E.ishooked = function(...) return E.isfunctionhooked(...) end
E.replaceclosure = function(...) return E.hookfunction(...) end
E.hookmetamethod = function(obj, method, repl)
        emit({ text = "hookmetamethod(" .. fmt(obj) .. ", " .. fmt(method) .. ", " .. fmt(repl) .. ")" })
        return function(...) return nil end
end
E.getnamecallmethod = function() return "FireServer" end
E.setreadonly = function() end
E.makewritable = function() end
E.makereadonly = function() end
E.isreadonly = function(t) return table.isfrozen(t) end
E.setclipboard = function(s) emit({ text = "setclipboard(" .. fmt(s) .. ")" }) end
E.toclipboard = function(...) return E.setclipboard(...) end
E.fireproximityprompt = function(...) emit({ text = "fireproximityprompt(" .. fmtArgs(...) .. ")" }) end
E.firetouchinterest = function(...) emit({ text = "firetouchinterest(" .. fmtArgs(...) .. ")" }) end
E.fireclickdetector = function(...) emit({ text = "fireclickdetector(" .. fmtArgs(...) .. ")" }) end
-- Per-run virtual filesystem. No executor path is passed to the host OS.
-- Seeded files remain exact; script writes shadow the seed without changing CFG.
do
        local files, folders = {}, { [""] = true }
        local function pathKey(p, name)
                if R.type(p) ~= "string" then argError(1, name, "string", p) end
                local key = R.gsub(p, "\\", "/")
                key = R.gsub(key, "/+", "/")
                key = R.gsub(key, "^%./", "")
                return (R.gsub(key, "/$", ""))
        end
        local function getFile(p)
                if files[p] ~= nil then return files[p] ~= false and files[p] or nil end
                local seed = CFG.readfile_map
                return seed and seed[p] or nil
        end
        local function allFiles()
                local all = {}
                for p, content in R.next, CFG.readfile_map or {} do all[pathKey(p, "readfile")] = content end
                for p, content in R.next, files do all[p] = content ~= false and content or nil end
                return all
        end
        local function makeParents(p)
                local parent = R.match(p, "^(.*)/[^/]+$")
                while parent and parent ~= "" do
                        folders[parent] = true
                        parent = R.match(parent, "^(.*)/[^/]+$")
                end
        end
        local function folderExists(p)
                if folders[p] ~= nil then return folders[p] end
                local prefix = p == "" and "" or p .. "/"
                for fp in R.next, allFiles() do
                        if R.sub(fp, 1, #prefix) == prefix then return true end
                end
                return false
        end
        local function contentString(c, name)
                if R.type(c) ~= "string" then argError(2, name, "string", nil, c) end
                return c
        end
        E.isfile = function(p)
                local key = pathKey(p, "isfile")
                local present = getFile(key) ~= nil
                if not present and CFG.call_log and R.sub(key, 1, 20) == "static_content_17092"
                        and R.sub(key, #key - 4) == ".json" then CHAIN.armCallLog() end
                comment("isfile(" .. fmt(p) .. ") -> " .. R.tostring(present))
                return present
        end
        E.isfolder = function(p)
                local present = folderExists(pathKey(p, "isfolder"))
                comment("isfolder(" .. fmt(p) .. ") -> " .. R.tostring(present))
                return present
        end
        E.readfile = function(p)
                local key = pathKey(p, "readfile")
                local content = getFile(key)
                if content ~= nil then
                        comment("readfile(" .. fmt(p) .. ") -> virtual " .. #content .. " bytes")
                        if CFG.call_log and R.sub(key, 1, 20) == "static_content_17092" then CHAIN.armCallLog() end
                        return content
                end
                emit({ text = "readfile(" .. fmt(p) .. ")" })
                R.error("readfile: file does not exist in the virtual filesystem", 0)
        end
        E.writefile = function(p, c)
                local key = pathKey(p, "writefile")
                contentString(c, "writefile")
                emit({ text = "writefile(" .. fmt(p) .. ", " .. fmt(c) .. ")" })
                files[key] = c
                makeParents(key)
        end
        E.appendfile = function(p, c)
                local key = pathKey(p, "appendfile")
                contentString(c, "appendfile")
                emit({ text = "appendfile(" .. fmt(p) .. ", " .. fmt(c) .. ")" })
                files[key] = (getFile(key) or "") .. c
                makeParents(key)
        end
        E.makefolder = function(p)
                local key = pathKey(p, "makefolder")
                emit({ text = "makefolder(" .. fmt(p) .. ")" })
                folders[key] = true
                makeParents(key)
        end
        E.delfile = function(p)
                local key = pathKey(p, "delfile")
                emit({ text = "delfile(" .. fmt(p) .. ")" })
                files[key] = false
        end
        E.delfolder = function(p)
                local key = pathKey(p, "delfolder")
                emit({ text = "delfolder(" .. fmt(p) .. ")" })
                local prefix = key == "" and "" or key .. "/"
                for fp in R.next, allFiles() do
                        if R.sub(fp, 1, #prefix) == prefix then files[fp] = false end
                end
                for fp in R.next, folders do
                        if fp == key or R.sub(fp, 1, #prefix) == prefix then folders[fp] = false end
                end
                folders[key] = false
        end
        E.listfiles = function(p)
                local key = pathKey(p, "listfiles")
                emit({ text = "listfiles(" .. fmt(p) .. ")" })
                local prefix = key == "" and "" or key .. "/"
                local seen, result = {}, {}
                local function add(fp)
                        if R.sub(fp, 1, #prefix) ~= prefix then return end
                        local rest = R.sub(fp, #prefix + 1)
                        local child = R.match(rest, "^[^/]+")
                        if child then seen[prefix .. child] = true end
                end
                for fp in R.next, allFiles() do add(fp) end
                for fp, present in R.next, folders do if present then add(fp) end end
                for fp in R.next, seen do R.insert(result, fp) end
                table.sort(result)
                return result
        end
end
E.getconnections = function(sig) return {} end
E.gethui = function() return callP("gethui()", "hui") end
E.cloneref = function(x) return x end
E.compareinstances = function(a, b) return a == b end
E.getcustomasset = function(p) return "rbxasset://" .. R.tostring(p) end
E.queue_on_teleport = function(s) emit({ text = "queue_on_teleport(" .. fmt(s) .. ")" }) end
E.queueonteleport = function(...) return E.queue_on_teleport(...) end
function CHAIN.isJunkieUrl(url)
        return R.sub(url, 1, 22) == "https://api.jnkie.com/" or url == "https://jnkie.com/sdk/love.lua"
                or url == "https://heartbeat.jnkie.com/api/heartbeat/v4/init"
end
function CHAIN.junkieRequest(opts, label, statement)
        emit({ text = statement or label .. "(" .. fmt(opts) .. ")" })
        if R.type(opts.Body) ~= "nil" and R.type(opts.Body) ~= "string" then
                R.error("invalid request option 'Body' (string expected, got " .. R.type(opts.Body) .. ")", 2)
        end
        if #(opts.Body or "") > 1048576 then R.error("Junkie HTTP request body limit reached", 2) end
        if not coroutine.isyieldable() then R.error("Junkie HTTP requires a yieldable request", 2) end
        if R.currentThread() ~= DEFERRED.runner
                and not (DEFERRED.httpThreads and DEFERRED.httpThreads[R.currentThread()]) then
                CHAIN.httpWarning = true
                R.error("Junkie HTTP requires a managed script coroutine", 2)
        end
        local state = urls.__junkie or { sequence = 0 }
        urls.__junkie = state
        state.sequence += 1
        if state.sequence > 16 then R.error("Junkie HTTP request limit reached", 2) end
        local headers = {}
        if R.type(opts.Headers) == "table" then
                for key, value in R.pairs(opts.Headers) do headers[key] = value end
        end
        local hex = function(text)
                return R.gsub(text, ".", function(c) return R.fmt("%02x", R.byte(c)) end)
        end
        state.response = nil
        local frame = R.json.encode({ id = state.sequence, url = opts.Url,
                method = R.tostring(opts.Method or opts.method or "GET"):upper(),
                headers = headers, bodyHex = hex(opts.Body or "") })
        R.print(MARK .. "JUNKIE-HTTP " .. hex(frame))
        if R.hostFlush then R.hostFlush() else R.print(SERVE_PAD) end
        coroutine.yield("__LRMRES " .. opts.Url)
        local response = state.response
        state.response = nil
        if R.type(response) ~= "table" then R.error("Junkie HTTP response unavailable", 2) end
        if response.error then
                CHAIN.httpWarning = true
                R.error("Junkie HTTP request failed: " .. R.tostring(response.error), 2)
        end
        local body = R.gsub(response.bodyHex, "..", function(pair)
                return string.char(R.tonumber(pair, 16))
        end)
        if CFG.lph_journal then CHAIN.event("http-response", opts.Url .. " -> " .. response.status .. " (" .. #body .. " bytes)") end
        return { Success = response.status >= 200 and response.status < 300, StatusCode = response.status,
                StatusMessage = response.statusMessage, Headers = response.headers, Body = body }
end

local function httpRequest(label)
        return function(...)
                local opts = ...
                -- a C function: bad arguments raise a typed error (Script42 calls request()
                -- 197 coroutines deep and checks the message for "C stack overflow")
                if R.type(opts) ~= "table" then
                        argError(1, R.match(label, "([%w_]+)$"), "table", ...)
                end
                -- UNC request options are strict: Url and every header key/value
                -- are strings. Jnkie deliberately supplies metamethod-backed
                -- tables here and expects the executor to reject them rather
                -- than silently stringify or proxy the request.
                if R.type(opts.Url) ~= "string" then
                        R.error("invalid request option 'Url' (string expected, got " .. R.type(opts.Url) .. ")", 2)
                end
                if R.type(opts.Headers) == "table" then
                        for key, value in R.pairs(opts.Headers) do
                                if R.type(key) ~= "string" or R.type(value) ~= "string" then
                                        R.error("invalid request header (string key/value expected)", 2)
                                end
                        end
                end
                if R.type(opts.Url) == "string" then remember(urls, opts.Url) end
                if CFG.junkie_http and CHAIN.isJunkieUrl(opts.Url) then
                        return CHAIN.junkieRequest(opts, label)
                end
                -- CFG.http_map: canned responses for request()-style calls
                -- (syn.request/request/http_request), same schema as HttpGet's
                -- the sephal anti-tamper nils new CFG/http_map fields mid-run
                -- but preserves CFG.readfile_map (shallow snapshot: shared
                -- table reference) -- serve the session response from it
                -- 0) the urls.__lrm_plant list: live-captured responses planted
                -- by the serve driver, full-URL prefix matched, ANY host
                -- (x.luarmor.net handshakes, cdn.luarmor.net client chunks).
                -- `urls` on purpose: a module local (declared before every
                -- handler) that the script env cannot reach; its string keys
                -- never appear in the ipairs dump, and the sephal anti-tamper
                -- snapshot only covers the script-visible env + CFG/CHAIN
                -- fields. A dedicated top-level local would exceed the
                -- 200-register compile limit (observed).
                -- Each protocol round (handshake -> retry -> client fetch) is
                -- a distinct entry keyed by its full URL.
                if R.type(opts.Url) == "string" and R.type(urls.__lrm_plant) == "table" then
                        local list = urls.__lrm_plant
                        local matched = false
                        for i = 1, #list do
                                local plant = list[i]
                                if R.type(plant) == "table" and R.type(plant.body) == "string" then
                                        local u = plant.url
                                        if u == nil or (R.type(u) == "string" and R.sub(opts.Url, 1, #u) == u) then
                                                comment(label .. " -> canned via urls[" .. i .. "] ("
                                                        .. R.tostring(#plant.body) .. " bytes, .." .. R.sub(opts.Url, -10) .. ")")
                                                matched = true
                                                return { Success = true, StatusCode = 200,
                                                        Headers = plant.headers or {}, Body = plant.body }
                                        end
                                end
                        end
                        if not matched then
                                -- diagnostics: the anti-tamper restores handler
                                -- upvalues mid-run -- report what survived here
                                local u0 = list[1]
                                if R.type(u0) == "table" and R.type(u0.url) == "string" then
                                        local w = u0.url
                                        local diff
                                        local scan = (#w < #opts.Url) and #w or #opts.Url
                                        for i = 1, scan do
                                                if R.byte(w, i) ~= R.byte(opts.Url, i) then
                                                        diff = i
                                                        break
                                                end
                                        end
                                        local lo = diff and ((diff - 8 > 1) and (diff - 8) or 1) or 1
                                        comment(label .. " -> plant MISS n=" .. R.tostring(#list)
                                                .. " len=" .. R.tostring(#w) .. "/" .. R.tostring(#opts.Url)
                                                .. " firstdiff=" .. R.tostring(diff)
                                                .. (diff and (" w=" .. R.sub(w, lo, diff + 8)
                                                        .. " r=" .. R.sub(opts.Url, lo, diff + 8)) or ""))
                                else
                                        comment(label .. " -> plant MISS n=" .. R.tostring(#list)
                                                .. " u0=" .. R.type(u0))
                                end
                        end
                end
                if R.type(opts.Url) == "string" and R.find(opts.Url, "x.luarmor", 1, true) then
                        -- 1) legacy readfile_map plant (survives the shallow snapshot but a
                        -- value restore mid-run can bring the placeholder back -- observed
                        -- with a real script key: response 1 came back as "PENDING")
                        local hit
                        if R.type(CFG.readfile_map) == "table" then
                                local body = CFG.readfile_map["__lrm_session_response"]
                                if body then
                                        local okh, hdrs = R.pcall(function() return R.json.decode(
                                                CFG.readfile_map.__lrm_session_headers or "{}") end)
                                        hit = { body = body, headers = (okh and hdrs) or {},
                                                legacy = true }
                                end
                        end
                        if hit then
                                comment(label .. " -> canned via readfile_map ("
                                        .. R.tostring(#hit.body) .. " bytes)")
                                return { Success = true, StatusCode = 200,
                                        Headers = hit.headers or {}, Body = hit.body }
                        end
                end
                if CFG.http_map and R.type(opts.Url) == "string" then
                        local method = R.tostring(opts.Method or opts.method or "GET"):upper()
                        local hit = CFG.http_map[method .. " " .. opts.Url] or CFG.http_map[opts.Url]
                        if hit == nil then
                                for k, v in R.next, CFG.http_map do
                                        if R.type(k) == "string" and #k > 1 and R.sub(k, #k, #k) == "*" then
                                                local pfx = R.sub(k, 1, #k - 1)
                                                if R.sub(opts.Url, 1, #pfx) == pfx
                                                        or (method .. " " .. opts.Url):sub(1, #pfx) == pfx then
                                                        hit = v
                                                        break
                                                end
                                        end
                                end
                        end
                        if hit then
                                comment(label .. " -> canned " .. R.tostring(hit.status or 200)
                                        .. " (" .. R.tostring(#R.tostring(hit.body or "")) .. " bytes)")
                                if CFG.call_log then CHAIN.dumpCallLog() end
                                return { Success = true, StatusCode = hit.status or 200,
                                        Headers = hit.headers or {}, Body = hit.body }
                        end
                end
                -- no canned answer: for Luarmor endpoints, suspend the run for
                -- a LIVE fetch by the serve driver. The driver plants the
                -- response and resumes this exact thread -- the same process,
                -- the same handshake nonce, so the response decrypts. Cross-
                -- run replay cannot work: b embeds a 24-bit allocation-derived
                -- nonce that shifts whenever the driver plants anything.
                if R.type(opts.Url) == "string" and R.find(opts.Url, "luarmor", 1, true)
                        and CFG.serve and not CFG.junkie_http and SERVE_PAD and coroutine.isyieldable() then
                        local tries = urls.__lrm_tries or {}
                        urls.__lrm_tries = tries
                        local n = (tries[opts.Url] or 0) + 1
                        tries[opts.Url] = n
                        if n <= 4 then
                                R.print(MARK .. "NEEDFETCH " .. opts.Url)
                                R.print(SERVE_PAD)
                                coroutine.yield("__LRMRES " .. opts.Url)
                                -- resumed with the response planted: re-enter
                                -- the handler from the top (plant scan hits now)
                                return httpRequest(label)(...)
                        end
                end
                return CHAIN.missingHttp(label .. "(" .. fmt(opts) .. ")", opts.Url)
        end
end

-- CFG.call_log: record the script's last string/table/bit32/math calls in a
-- ring; CHAIN.dumpCallLog() prints them (used at the first canned request) to
-- show exactly what a request's signature was built from. The wrap is armed
-- LAZILY (CHAIN.armCallLog) -- wrapping library functions adds stack frames,
-- which stack-depth-sensitive code (fingerprint canaries) detects, so it must
-- only happen after those checks have run.
CHAIN.armCallLog = function() end
if CFG.call_log then
        local ring = {}
        local rn = 0
        local armed = false
        local function push(s)
                rn = rn + 1
                ring[(rn - 1) % 4000] = s
        end
        local function summ(v)
                local t = R.type(v)
                if t == "string" then
                        -- CFG.call_log_full: capture whole arguments (research:
                        -- the decrypted session plaintext walks through here)
                        local lim = CFG.call_log_full and 4000 or 28
                        local head = R.sub(v, 1, lim)
                        return "s" .. #v .. ":" .. R.gsub(head, "%c", "?")
                elseif t == "number" then
                        return R.tostring(v)
                end
                return t
        end
        local function wraplib(name, lib)
                if R.type(lib) ~= "table" then return end
                local wrapped = {}
                for fn, f in R.next, lib do
                        if R.type(f) == "function" then
                                wrapped[fn] = function(...)
                                        local a, b, c = ...
                                        push(name .. "." .. R.tostring(fn) .. "(" .. summ(a) .. ", " .. summ(b) .. ", " .. summ(c) .. ")")
                                        return f(...)
                                end
                        else
                                wrapped[fn] = f
                        end
                end
                local ok = R.pcall(function()
                        for k, v in R.next, wrapped do lib[k] = v end
                end)
                if not ok then
                        -- readonly library (bit32): swap the env reference
                        E[name] = wrapped
                end
        end
        CHAIN.armCallLog = function()
                if armed then return end
                armed = true
                wraplib("string", E.string)
                wraplib("bit32", E.bit32)
                wraplib("math", E.math)
                wraplib("table", E.table)
                if E.buffer then wraplib("buffer", E.buffer) end
                -- method-syntax calls (s:byte()) route through the string
                -- metatable, not the env binding: rebind it to the wrapped
                -- copy (safe: the stack-depth canaries have already run)
                if E.string then
                        R.pcall(function() debug.setmetatable("", { __index = E.string }) end)
                end
        end
        CHAIN.dumpCallLog = function()
                local start = rn - 4000
                if start < 0 then start = 0 end
                for i = start, rn - 1 do
                        R.print("\1CALL\1" .. ring[i % 4000])
                end
        end
end
E.request = nativeFn("request", httpRequest("request"))
E.http_request = nativeFn("http_request", httpRequest("http_request"))
E.http = { request = nativeFn("http.request", httpRequest("http.request")) }
-- Synapse-style surface: a real TABLE (type(syn)=="table" is an executor check;
-- the ever-callable proxy is a function and fails it). Requests go through the
-- same recorded path as request()/http_request().
E.syn = { request = nativeFn("syn.request", httpRequest("syn.request")) }
E.getrawmetatable = function(x)
        if GENVNAME[x] then return nil end
        if isP(x) then
                return { __index = function() end, __newindex = function() end, __namecall = function() end }
        end
        return CHAIN.rawMetatables[x] or R.getmetatable(x)
end
E.setrawmetatable = function(x, mt)
        R.pcall(CHAIN.installMetatable, x, mt)
        return x
end
E.getgc = function(...)
        emit({ text = "getgc(" .. fmtArgs(...) .. ")" })
        if not CHAIN.gcWarning then
                CHAIN.gcWarning = true
                comment("coverage warning: getgc enumeration is unavailable in this offline profile; inventory is empty")
        end
        return {}
end
E.getreg = function() return {} end
E.getloadedmodules = function() return {} end
E.getrunningscripts = function() return {} end
E.getscripts = function() return {} end
E.getinstances = function() return {} end
E.getnilinstances = function() return {} end
E.getscriptclosure = function() return function() end end
E.getsenv = function() return {} end
E.getcallingscript = function() return E.script end
E.getthreadidentity = function() return 8 end
E.getidentity = function(...) return E.getthreadidentity(...) end
E.getthreadcontext = function(...) return E.getthreadidentity(...) end
E.setthreadidentity = function() end
E.setidentity = function() end
E.lz4compress = function(s) return s end
E.lz4decompress = function(s) return s end
-- Preserve the real implementations installed above; identity stubs corrupt
-- encoded request bodies and discard the hashing API.
E.crypt.base64 = { encode = E.crypt.base64encode, decode = E.crypt.base64decode }
E.base64_encode = E.crypt.base64encode
E.base64_decode = E.crypt.base64decode
E.Drawing = { new = function(kind) return callP("Drawing.new(" .. fmt(kind) .. ")", R.type(kind) == "string" and kind or "drawing") end }
E.isrbxactive = function() return true end
E.isgameactive = function(...) return E.isrbxactive(...) end

-- debug.info must not reveal our Lua wrappers
local realInfo = debug.info
local HARNESS_SRC = realInfo(1, "s")
local fakeDebug = {}
for k, v in R.pairs(debug) do fakeDebug[k] = v end

local function isHarness(f)
        return R.type(f) == "function" and realInfo(f, "s") == HARNESS_SRC
end

-- The stack as the script would see it in Roblox: every run of harness frames
-- (plus the C functions they call) collapses into the one public function the
-- script actually called, which then looks like a C function.
local function visibleStack(th, from)
        local frames = {}
        local lvl = from
        while true do
                local f
                if th then f = realInfo(th, lvl, "f") else f = realInfo(lvl, "f") end
                if f == nil then
                        -- level exists but has no function? stop when the level is out of range
                        local src
                        if th then src = realInfo(th, lvl, "s") else src = realInfo(lvl, "s") end
                        if src == nil then break end
                end
                R.insert(frames, { f = f, lvl = lvl })
                lvl += 1
        end
        local out = {}
        local i = 1
        while i <= #frames do
                local fr = frames[i]
                local harness = isHarness(fr.f)
                if not harness and realInfo(fr.f or print, "s") == "[C]" then
                        -- a C function called from harness code is an implementation detail
                        local j = i
                        while j <= #frames and not isHarness(frames[j].f) and realInfo(frames[j].f or print, "s") == "[C]" do
                                j += 1
                        end
                        if j <= #frames and isHarness(frames[j].f) then
                                i = j
                                harness = true
                                fr = frames[i]
                        end
                end
                if harness then
                        -- skip to the outermost harness frame of this run
                        while i + 1 <= #frames and isHarness(frames[i + 1].f) do
                                i += 1
                        end
                        R.insert(out, { f = frames[i].f, fake = true, lvl = frames[i].lvl })
                else
                        R.insert(out, { f = fr.f, lvl = fr.lvl })
                end
                i += 1
        end
        return out
end

local function fakeFields(f, opts)
        -- Delegate option validation to Luau before substituting host metadata.
        realInfo(f, opts)
        local out = {}
        for ch in string.gmatch(opts, ".") do
                if ch == "s" then R.insert(out, "[C]")
                elseif ch == "l" then R.insert(out, -1)
                elseif ch == "n" then R.insert(out, CNAME[f] or "")
                elseif ch == "a" then R.insert(out, 0); R.insert(out, true)
                elseif ch == "f" then R.insert(out, f) end
        end
        return R.unpack(out)
end

local info0
fakeDebug.info = function(a, b, c)
        if CFG.ptrace then
                local r = table.pack(info0(a, b, c, 1))
                local t = {}
                for i = 1, r.n do t[i] = R.tostring(r[i]) end
                R.print("[debug.info]", R.type(a) == "function" and (CNAME[a] or FNAME[a] or R.tostring(a)) or R.tostring(a), b, c, "->", R.concat(t, ", ", 1, r.n))
                return R.unpack(r, 1, r.n)
        end
        return info0(a, b, c, 1)
end
CFUNCS[fakeDebug.info] = true
CNAME[fakeDebug.info] = "info"
function info0(a, b, c, extra)
        if R.type(a) == "function" then
                local valid, failure = R.pcall(realInfo, a, b)
                if not valid then
                        if CFG.lph_journal then CHAIN.event("reflection-error", R.tostring(failure)) end
                        R.error(failure, 0)
                end
                if CFUNCS[a] or isHarness(a) then return fakeFields(a, b) end
                return realInfo(a, b)
        end
        local th, level, opts = nil, a, b
        if R.type(a) == "thread" then th, level, opts = a, b, c end
        if R.type(level) == "number" and level < 0 then return realInfo(a, b, c) end
        if R.type(level) ~= "number" then
                if CFG.debug_stack and isP(a) then R.print("[debug.info on proxy]", INFO[a].kind, INFO[a].key, INFO[a].hint) end
                return realInfo(a, b, c)
        end
        -- level 1 is our caller: real level 2 from here (or 1 for another thread)
        local stack = visibleStack(th, th and 0 or 3 + (extra or 0))
        local fr = stack[th and level + 1 or level]
        if CFG.debug_stack then
                local parts = {}
                for i, x in stack do
                        parts[i] = (x.fake and "*" or "") .. R.tostring(CNAME[x.f] or x.f) .. "@" .. R.tostring(realInfo(x.f or print, "s"))
                        if i > 6 then break end
                end
                local raw = {}
                for l = 2, 9 do
                        local f = realInfo(l, "f")
                        raw[#raw + 1] = R.tostring(CNAME[f] or f) .. "@" .. R.tostring(realInfo(l, "s"))
                end
                R.print("[stack] level", level, opts, "->", R.concat(parts, " | "), "\n   raw:", R.concat(raw, " | "))
        end
        if level == 0 and not th then
                return fakeFields(fakeDebug.info, opts)
        end
        if not fr then return end
        if fr.fake then return fakeFields(fr.f, opts) end
        if th then return realInfo(th, fr.lvl, opts) end
        -- fr.lvl was counted from inside visibleStack, one frame deeper than here
        return realInfo(fr.lvl - 1, opts)
end

fakeDebug.traceback = function(a, b, c)
        local tb = debug.traceback(a, b, c)
        if R.type(tb) ~= "string" then return tb end
        local keep = {}
        for line in string.gmatch(tb, "[^\n]+") do
                if not R.find(line, HARNESS_SRC, 1, true) then R.insert(keep, line) end
        end
        return R.concat(keep, "\n")
end
-- functions every Roblox script sees in debug (not in the stand-alone Luau)
do
        local memcat = "Default"
        if fakeDebug.profilebegin == nil then fakeDebug.profilebegin = function(label)
                if R.type(label) ~= "string" then R.error("invalid argument #1 to 'profilebegin' (string expected, got " .. R.typeof(label) .. ")", 2) end
        end end
        if fakeDebug.profileend == nil then fakeDebug.profileend = function() end end
        if fakeDebug.setmemorycategory == nil then fakeDebug.setmemorycategory = function(tag)
                if R.type(tag) ~= "string" then R.error("invalid argument #1 to 'setmemorycategory' (string expected, got " .. R.typeof(tag) .. ")", 2) end
                local old = memcat
                memcat = tag
                return old
        end end
        if fakeDebug.resetmemorycategory == nil then fakeDebug.resetmemorycategory = function() memcat = "Default" end end
        if fakeDebug.getmemorycategory == nil then fakeDebug.getmemorycategory = function() return memcat end end
end
if R.hostBridge then
        -- Reflection runs against the suspended guest, whose level zero is this
        -- public C closure. Host implementation frames are on another thread.
        fakeDebug.info = R.hostBridge(function(caller, a, b, c)
                if CFG.lph_journal then
                        local function scalar(v)
                                local t = R.type(v)
                                if t == "string" then return quote(R.sub(v, 1, 128)) end
                                if t == "number" or t == "boolean" or t == "nil" then return R.tostring(v) end
                                return "<" .. t .. ">"
                        end
                        CHAIN.event("reflection-attempt", "debug.info(" .. scalar(a) .. ", " .. scalar(b) .. ", " .. scalar(c) .. ")")
                end
                local result
                if R.type(a) == "function" or R.type(a) == "thread" then result = table.pack(info0(a, b, c, 0))
                else result = table.pack(info0(caller, a, b, 0)) end
                if CFG.lph_journal then
                        local values = {}
                        for i = 1, result.n do
                                local value = result[i]
                                local kind = R.type(value)
                                values[i] = if kind == "string" then quote(value)
                                        elseif kind == "number" or kind == "boolean" or kind == "nil" then R.tostring(value)
                                        else "<" .. kind .. ">"
                        end
                        CHAIN.event("reflection", "debug.info(" .. (R.type(a) == "number" and R.tostring(a) or R.type(a))
                                .. ", " .. (R.type(b) == "string" and quote(b) or R.type(b)) .. ") -> " .. R.concat(values, ", "))
                end
                return R.unpack(result, 1, result.n)
        end, "info", true)
        CFUNCS[fakeDebug.info] = true
        CNAME[fakeDebug.info] = "info"
end
E.debug = fakeDebug

E.getmetatable = function(...)
        if GENVNAME[(...)] then return nil end
        if CHAIN.publicMetatables[(...)] ~= nil then return CHAIN.publicMetatables[(...)] end
        return R.getmetatable(...)
end
CFUNCS[E.getmetatable] = true
CNAME[E.getmetatable] = "getmetatable"

if CFG.oplog then
        local ring, pos, N = {}, 0, CFG.oplog
        E.__OPLOG = function(loop, op, pc)
                pos += 1
                ring[pos % N] = loop .. " op=" .. op .. " pc=" .. pc
        end
        E.__SEEN = {}
        do
                local co = {}
                for k, f in R.pairs(coroutine) do
                        co[k] = function(...)
                                local res = table.pack(f(...))
                                local a = {}
                                for i = 1, R.select("#", ...) do a[i] = E.__NAME((R.select(i, ...))) end
                                local r = {}
                                for i = 1, res.n do r[i] = E.__NAME(res[i]) end
                                pos += 1
                                ring[pos % N] = "CO coroutine." .. k .. "(" .. R.concat(a, ", ") .. ") -> " .. R.concat(r, ", ")
                                return R.unpack(res, 1, res.n)
                        end
                end
                E.coroutine = co
        end
        local PIDS, npid = {}, 0
        E.__OPL = function(loop, op, pc, proto)
                local id = PIDS[proto]
                if not id then
                        npid += 1
                        id = npid
                        PIDS[proto] = id
                        pos += 1
                        ring[pos % N] = "NEWPROTO P" .. id .. " " .. R.tostring(proto)
                end
                pos += 1
                ring[pos % N] = "P" .. id .. " L" .. loop .. " op" .. op .. " pc" .. pc
        end
        E.__OPV = function(v, pc)
                pos += 1
                ring[pos % N] = "  = " .. E.__NAME(v)
        end
        local names = nil
        E.__NAME = function(v)
                if not names then
                        names = {}
                        for k, x in R.pairs(E) do
                                if R.type(x) == "function" then names[x] = k
                                elseif R.type(x) == "table" and x ~= ENV then
                                        for k2, y in R.pairs(x) do
                                                if R.type(y) == "function" then names[y] = k .. "." .. R.tostring(k2) end
                                        end
                                end
                        end
                end
                if names[v] then return names[v] end
                local t = R.type(v)
                if t == "string" then return R.fmt("%q", R.sub(v, 1, 80)) end
                if isP(v) then return "<proxy " .. R.tostring(INFO[v].name or INFO[v].hint) .. ">" end
                return R.tostring(v)
        end
        E.__DUMP = function(label, t, depth)
                depth = depth or 0
                local function d(v, lvl)
                        if R.type(v) ~= "table" or lvl > 2 then return E.__NAME(v) end
                        local parts = {}
                        for k, x in R.pairs(v) do
                                R.insert(parts, "[" .. E.__NAME(k) .. "]=" .. d(x, lvl + 1))
                                if #parts > 80 then break end
                        end
                        return "{" .. R.concat(parts, ", ") .. "}"
                end
                R.print("[dump]", label, d(t, 0))
        end
        E.__OPDUMP = function()
                for i = R.max(1, pos - N + 1), pos do
                        R.print(ring[i % N])
                end
        end
end

if CFG.flip_probe then
        E.__P = { n = 0 }
end

if CFG.inline_probe then
        E.__R = table.create(1e6)
        E.__P = { n = 0 }
        E.__OPDUMP = function()
                local names = {}
                for k, x in R.pairs(E) do
                        if R.type(x) == "function" then names[x] = k
                        elseif R.type(x) == "table" and x ~= ENV then
                                for k2, y in R.pairs(x) do
                                        if R.type(y) == "function" then names[y] = k .. "." .. R.tostring(k2) end
                                end
                        end
                end
                local function nm(v)
                        if names[v] then return names[v] end
                        if R.type(v) == "string" then return R.fmt("%q", R.sub(v, 1, 80)) end
                        if isP(v) then
                                local chain, q, guard = {}, v, 0
                                while q and guard < 12 do
                                        guard += 1
                                        local qi = INFO[q]
                                        R.insert(chain, 1, R.tostring(qi.name or qi.key or qi.hint or qi.kind))
                                        q = qi.parent
                                end
                                return "<proxy " .. R.concat(chain, ".") .. ">"
                        end
                        return R.tostring(v)
                end
                local rr = E.__R
                local total = rr.n or #rr
                local ring = CFG.inline_ring
                for i = R.max(1, total - (CFG.dump_last or 1500000) + 1), total do
                        local e = ring and rr[(i - 1) % ring + 1] or rr[i]
                        if R.type(e) == "number" then
                                local pc = e % 65536
                                local rest = (e - pc) / 65536
                                local op = rest % 256
                                rest = (rest - op) / 256
                                local loop = rest % 16
                                local pid = (rest - loop) / 16
                                R.print("P" .. pid .. " L" .. loop .. " op" .. op .. " pc" .. pc)
                        else
                                R.print("  = " .. nm(e[1]))
                        end
                end
        end
end

if CFG.co_log then
        local co = {}
        for k, f in R.pairs(coroutine) do co[k] = f end
        co.resume = function(...)
                local res = table.pack(coroutine.resume(...))
                R.print("[co.resume]", R.unpack(res, 1, res.n))
                return R.unpack(res, 1, res.n)
        end
        E.coroutine = co
end

-- entry hooks inserted by deob.py (see patch_entries)
E.__PID = { n = 0 }
E.__ENT = { n = 0 }
E.__SKIPP = {}
E.__PF = R.setmetatable({}, { __mode = "k" })
E.__PLAST = {}
E.__PCOUNT = {}
CHAIN.livePids = R.setmetatable({}, { __mode = "k" })
E.__ENTER = function(pid)
        local fn = debug.info(2, "f")
        if fn then CHAIN.livePids[fn] = pid end
end
if R.hostBridge then
        E.__ENTER = R.hostBridge(function(caller, pid)
                local fn = debug.info(caller, 1, "f")
                if fn then CHAIN.livePids[fn] = pid end
        end, "__ENTER", true)
end
E.__CALL_EDGES = {}
E.__ASTACK = { n = 0 }
E.__RET = function(...)
        local n = E.__ASTACK.n
        if n > 0 then
                E.__ASTACK[n] = nil
                E.__ASTACK.n = n - 1
        end
        return ...
end
if R.hostBridge then E.__RET = R.hostBridge(E.__RET, "__RET") end
if CFG.fold ~= false then
        CHAIN.pf, CHAIN.pid, CHAIN.plast = E.__PF, E.__PID, E.__PLAST
end
for _, pid in CFG.skip_protos or {} do E.__SKIPP[pid] = "nil" end
for pid, mode in CFG.skip_returns or {} do E.__SKIPP[R.tonumber(pid) or pid] = mode end
-- spin watchdog (--cfg spin=N): a plugin's rerun after a timeout patches its
-- VM dispatch loop heads with table operations only (`__SPIN.n` counts steps,
-- `__SPIN.f()` runs every SPIN_STEP of them). N checks in a row without a new
-- statement or proxy mean pure VM code spinning forever (a tamper response,
-- or a wait for remote code that is never fetched): the run ends like a
-- budget abort and keeps the trace so far.
-- A patched dispatch head must never be the only thing that keeps a run alive.
-- Some builds reach a head before CFG.spin installs the counters, and older
-- patch generations call `__SPIN.f()`. A missing table must neither break the
-- VM nor silently disable the watchdog.
if CFG.spin then
        -- Dispatch heads stay cheap and call the real watchdog only once per
        -- large batch.  A previous optimisation removed this callback, which
        -- meant pure v15.2 loops could never be interrupted and the host lost
        -- the already-decoded chunk/prototypes on timeout.
        local sw = { n = 0, step = CFG.spin_step or 1048576 }
        local idle, lastS, lastId = 0, -1, -1
        sw.f = function()
                sw.n = 0
                if CFG.heartbeat and R.clock() - (CFG._hb or START) > CFG.heartbeat then
                        CFG._hb = R.clock()
                        R.print(MARK .. "HB\n" .. R.rep(" ", 16384))
                end
                if stmtCount ~= lastS or nextId ~= lastId then
                        idle, lastS, lastId = 0, stmtCount, nextId
                        return
                end
                if CHAIN.decodeUntil then
                        if R.clock() > CHAIN.decodeUntil then
                                ABORT_REASON = "constant decode took too long"
                                R.error(ABORT, 0)
                        end
                        return
                end
                idle += 1
                if idle >= CFG.spin then
                        -- Some integrity checks spin without calling LPH_CRASH.
                        -- Attribute only live VM frames, never stale entry-ring
                        -- history: a returned helper must not become the caller.
                        -- Three distinct frames keep root/payload loops out of
                        -- the replay path. The driver labels this as heuristic.
                        if CFG.spin_replay then
                                local ids = {}
                                for level = 2, 48 do
                                        local fn = debug.info(level, "f")
                                        if not fn then break end
                                        local pid = CHAIN.livePids[fn]
                                        if pid and pid ~= ids[#ids] then
                                                R.insert(ids, pid)
                                                if #ids == 3 then break end
                                        end
                                end
                                if #ids == 3 then
                                        CHAIN.spinRoutine, CHAIN.spinCheck, CHAIN.spinParent = ids[1], ids[2], ids[3]
                                end
                        end
                        ABORT_REASON = ABORT_REASON
                                or "endless loop in the script's own code (no environment access)"
                        checkBudget()
                end
        end
        E.__SPIN = sw
        SPIN = sw
else
        SPIN = { n = 0 }
end

-- Independent heartbeat: the stall watchdog must never depend on the VM running
-- patched dispatch heads. A build whose loop shape the patch misses would
-- otherwise spin silently and get killed as "timed out" with no trace at all.
-- Driven by a real Luau coroutine on wall-clock time (the emulated task
-- scheduler only advances when the traced script yields, which a spinning VM
-- never does). It also owns the spin verdict: if the dispatch counter does not
-- advance between two heartbeats, the VM is looping without recording anything.
if CFG.heartbeat then
        -- Synchronous heartbeat. It is called from the run loop after each
        -- resume of the traced script *and* from emit()/checkBudget() after each
        -- recorded statement, so it keeps ticking during a spinning VM loop
        -- (the VM still emits statements while the run section is inside the
        -- coroutine.resume that drives it) without ever needing a yield.
        -- It also owns the spin verdict: if the dispatch counter does not
        -- advance between two heartbeats, the VM is looping without progress.
        local BEAT = CFG.heartbeat
        local last, lastSeen, idle = R.clock(), nil, 0
        R.heartbeatTick = function(now)
                if now - last < BEAT then return end
                last, CFG._hb = now, now
                local sw = E.__SPIN
                local spinning = false
                if sw and not CHAIN.decodeUntil then
                        local cur = sw.n
                        -- one stalled beat is normal (a long call can sit between
                        -- two dispatch heads); two in a row means no progress.
                        if cur == lastSeen then idle += 1 else idle = 0 end
                        lastSeen = cur
                        spinning = idle >= 2
                end
                CFG._hbText = MARK .. "HB " .. R.tostring(stmtCount) .. "\n" .. R.rep(" ", 16384)
                if spinning then
                        ABORT_REASON = ABORT_REASON
                                or "endless loop in the script's own code (no environment access)"
                        CFG._hbVerdict = true
                        return
                end
                if coroutine.isyieldable() then
                        R.print(CFG._hbText)
                else
                        CFG._hbBuf = true
                end        end
else
        R.heartbeatTick = function() end
end
-- The run section's loop calls this after each resume of the traced script: if
-- the last heartbeat could not be printed from a non-yieldable context, print
-- it now (which also flushes the block-buffered output pipe).
R.heartbeatFlush = function()
        if CFG._hbBuf then
                CFG._hbBuf = nil
                R.print(CFG._hbText)
        end
end
-- devirtualizer capture (deob.py --devirt): __PA[proto] holds the maker-level
-- values each VM closure uses, recorded once per proto (see patch_entries).
-- CHAIN.dumpProtos() serializes everything reachable from them as one JSON
-- line: {"protos": {pid: {name: value}}, "tables": {id: {...}}, ...}
E.__PA = CFG.devirt and { n = 0 } or false
E.__PK = {}     -- proto -> its first closure (maker hook; see CHAIN callPath)
E.__MK = {}     -- v15.2 `return function(...)`: temporary closure hook slot
if E.__PA then
        -- Copy of each proto's number arrays (instructions, operands) when its
        -- first closure is made (`__PA[proto]={}` in the maker runs this
        -- __newindex). The script's own LPH_CRASH() scrambles the arrays of the
        -- proto it runs in; the dump puts the copy back (CHAIN.unscramble).
        local orig = R.setmetatable({}, { __mode = "k" })
        CHAIN.paOrig = orig
        -- One level deeper: VM-wide tables a proto's fields point to (Script42:
        -- `n = {..., [5] = byte buffer, [6] = offsets}`, shared by every proto
        -- of the VM, decrypted region by region by an instruction that then
        -- turns itself into a no-op). Copied when first seen, i.e. untouched.
        local nested = R.setmetatable({}, { __mode = "k" })     -- table/buffer -> copy
        local lazyKeys = R.setmetatable({}, { __mode = "k" })   -- lazy constant table -> keys at creation
        local holders = R.setmetatable({}, { __mode = "k" })    -- proto -> {field key = table holding such data}
        local function numCopy(arr)
                local c, n = {}, 0
                for i, x in R.next, arr do
                        if R.type(x) == "number" then c[i] = x; n += 1 end
                end
                return n > 0 and c or nil
        end
        local function snapNested(proto, w)
                if nested[w] == nil then
                        if R.type(w) == "buffer" then
                                local b = buffer.create(buffer.len(w))
                                buffer.copy(b, 0, w)
                                nested[w] = b
                        else
                                nested[w] = numCopy(w) or false
                        end
                end
                return nested[w]
        end
        R.setmetatable(E.__PA, { __newindex = function(t, proto, v)
                R.rawset(t, proto, v)
                if R.type(proto) ~= "table" then return end
                local copy = {}
                for _, src_tbl in R.ipairs({ proto, v }) do
                        if R.type(src_tbl) == "table" then
                                for key, arr in R.next, src_tbl do
                                        if R.type(arr) == "table" and R.type(R.rawget(arr, "n")) == "table" and R.type(R.rawget(R.rawget(arr, "n"), 3)) == "function" then
                                                CHAIN.savedWn = { vm = arr, n = R.rawget(arr, "n") }
                                        end
                                        if R.type(arr) == "table" and arr ~= proto and arr ~= v and not copy[arr] then
                                                local c = numCopy(arr)
                                                if arr ~= E and R.getmetatable(arr) ~= nil and lazyKeys[arr] == nil then
                                                        -- lazy constants (decoded into the table on first use from the
                                                        -- instruction's operand): the keys it had before any ran
                                                        local keys = {}
                                                        for k in R.next, arr do keys[k] = true end
                                                        lazyKeys[arr] = keys
                                                        c = c or {}
                                                end
                                                if c then
                                                        copy[arr] = c
                                                elseif arr ~= E and R.getmetatable(arr) == nil then
                                                        -- no numbers of its own: a VM-wide table (see `nested`)
                                                        for _, w in R.next, arr do
                                                                if (R.type(w) == "table" and w ~= proto and w ~= v and w ~= arr and w ~= E and R.getmetatable(w) == nil)
                                                                        or R.type(w) == "buffer" then
                                                                        if snapNested(proto, w) then
                                                                                holders[proto] = holders[proto] or {}
                                                                                holders[proto][key] = arr
                                                                        end
                                                                end
                                                        end
                                                end
                                        end
                                end
                        end
                end
                orig[proto] = copy
        end })
        -- Constants decoded after creation belong to the decoded operands the
        -- restore undoes (the scramble garbled the operands, so which values
        -- they were is lost; each instruction decodes once, though): the dump
        -- lists their keys (CHAIN.lazyLate[t] = {key = true}, "late") and the
        -- devirtualizer uses them for the operand it decodes itself.
        CHAIN.lazyLate = R.setmetatable({}, { __mode = "k" })
        local function restore(copy)
                for arr, c in R.next, copy do
                        local keys = lazyKeys[arr]
                        if keys and not CHAIN.lazyLate[arr] then
                                local late = {}
                                for k in R.next, arr do
                                        if not keys[k] then late[k] = true end
                                end
                                CHAIN.lazyLate[arr] = late
                        end
                        for i, x in R.next, c do R.rawset(arr, i, x) end
                end
        end
        -- Scrambled = every entry of every number array of the proto changed, or
        -- 90% of them, mostly to random 32-bit words (a scramble leaves a few entries
        -- equal by chance, Script42: 37 of 31792). In-place decryption only
        -- rewrites instructions that ran, to small opcodes and operands.
        CHAIN.unscramble = function()
                local fixed = 0
                local done, ran, size = {}, {}, {}
                for proto, copy in R.next, orig do
                        local arrays, all = 0, true
                        size[proto] = 0
                        for arr, c in R.next, copy do
                                if not lazyKeys[arr] then   -- constants: never scrambled
                                        local n, same, huge = 0, 0, 0
                                        for i, x in R.next, c do
                                                n += 1
                                                local y = R.rawget(arr, i)
                                                if y == x then
                                                        same += 1
                                                elseif R.type(y) == "number" and (y >= 16777216 or y <= -16777216) then
                                                        huge += 1
                                                end
                                        end
                                        if same < n then ran[proto] = true end
                                        if n > size[proto] then size[proto] = n end
                                        if n >= 2 then arrays += 1 end
                                        -- random words, not decoded operands (a function that ran to
                                        -- the end has nearly all of its instructions decoded)
                                        if same > 0 and (same > n * 0.1 or huge < (n - same) * 0.8) then all = false end
                                end
                        end
                        if all and ran[proto] and arrays >= 2 then
                                restore(copy)
                                fixed += 1
                                done[proto] = true
                        end
                end
                -- VM-wide data (a table held by a proto field: Script42's buffer and
                -- offsets, decrypted region by region by an op that then turns into a
                -- no-op) that changed at run time no longer matches restored protos.
                -- If the restored protos are most of the VM's code that ran (Script42:
                -- the scramble hit the main function), the whole VM goes back to how
                -- it was before it ran, which the lifter emulates; otherwise each
                -- restored proto gets its own copy with the data as it was, and the live
                -- protos keep the decrypted data they rely on (fetched.lua: a
                -- 20-instruction function scrambled, LPH_JIT code decoded at run time).
                local users = {}
                for proto, hs in R.next, holders do
                        for key, arr in R.next, hs do
                                users[arr] = users[arr] or {}
                                users[arr][proto] = key
                        end
                end
                for arr, set in R.next, users do
                        local restored, live = 0, 0
                        for p in R.next, set do
                                if done[p] then restored += size[p] or 0 elseif ran[p] then live += size[p] or 0 end
                        end
                        if restored > 0 then
                                local whole = restored >= live
                                local view = nil
                                for k, w in R.next, arr do
                                        local snap = nested[w]
                                        local changed = false
                                        if R.type(w) == "buffer" and snap then
                                                changed = buffer.tostring(w) ~= buffer.tostring(snap)
                                        elseif R.type(w) == "table" and snap then
                                                for i, x in R.next, snap do
                                                        if R.rawget(w, i) ~= x then changed = true break end
                                                end
                                        end
                                        if changed and whole then
                                                if R.type(w) == "buffer" then
                                                        buffer.copy(w, 0, snap)
                                                else
                                                        for i, x in R.next, snap do R.rawset(w, i, x) end
                                                end
                                        elseif changed then
                                                local pristine
                                                if R.type(w) == "buffer" then
                                                        pristine = buffer.create(buffer.len(snap))
                                                        buffer.copy(pristine, 0, snap)
                                                else
                                                        pristine = {}
                                                        for i, x in R.next, w do pristine[i] = x end
                                                        for i, x in R.next, snap do pristine[i] = x end
                                                end
                                                if not view then
                                                        view = {}
                                                        for k2, w2 in R.next, arr do view[k2] = w2 end
                                                end
                                                view[k] = pristine
                                        end
                                end
                                for p, key in R.next, set do
                                        if whole and ran[p] and not done[p] and orig[p] then
                                                restore(orig[p])
                                                done[p] = true
                                                fixed += 1
                                        elseif view and done[p] then
                                                R.rawset(p, key, view)
                                                if E.__PA[p] then R.rawset(E.__PA[p], key, view) end
                                        end
                                end
                        end
                end
                return fixed
        end
end
do
        local LIBS = { "string", "table", "math", "bit32", "buffer", "coroutine", "utf8", "os", "debug", "task", "vector" }
        CHAIN.dumpProtos = function()
                local PA = E.__PA
                if not PA then return nil end
                CHAIN.unscrambled = CHAIN.unscramble()
                local fname = {}
                for f, label in R.next, FNAME do
                        if R.type(f) == "function" and R.type(label) == "string" then
                                fname[f] = fname[f] or label
                        end
                end
                for k, v in R.next, E do
                        if R.type(v) == "function" and R.type(k) == "string" then fname[v] = fname[v] or k end
                end
                for _, lib in R.ipairs(LIBS) do
                        local t = R.rawget(E, lib)
                        if R.type(t) == "table" then
                                for k, v in R.next, t do
                                        if R.type(v) == "function" then fname[v] = fname[v] or (lib .. "." .. R.tostring(k)) end
                                end
                        end
                end
                local stop = { [E] = "ENV", [ENV] = "ENV" }
                for _, lib in R.ipairs(LIBS) do
                        local t = R.rawget(E, lib)
                        if R.type(t) == "table" then stop[t] = lib end
                end
                for name in DATATYPES do
                        local t = R.rawget(E, name)
                        if R.type(t) == "table" then
                                stop[t] = stop[t] or name
                                for k, v in R.next, t do
                                        if R.type(v) == "function" then fname[v] = fname[v] or (name .. "." .. R.tostring(k)) end
                                end
                        end
                end
                local ids, queue, fids = {}, {}, {}
                local nfid = 0
                local function hex(s)
                        return (R.gsub(s, ".", function(c) return R.fmt("%02x", R.byte(c)) end))
                end
                local function num(x)
                        if x ~= x then return '{"num":"nan"}' end
                        if x == R.huge then return '{"num":"inf"}' end
                        if x == -R.huge then return '{"num":"-inf"}' end
                        if x == 0 and 1 / x < 0 then return '{"num":"-0"}' end
                        if x == R.floor(x) and x > -2 ^ 53 and x < 2 ^ 53 then return R.fmt("%d", x) end
                        return R.fmt("%.17g", x)
                end
                local function enc(v)
                        local t = R.type(v)
                        if v == nil then return "null"
                        elseif t == "boolean" then return v and "true" or "false"
                        elseif t == "number" then return num(v)
                        elseif t == "string" then return '{"s":"' .. hex(v) .. '"}'
                        elseif t == "function" then
                                if fname[v] then return '{"f":"' .. fname[v] .. '"}' end
                                if not fids[v] then nfid += 1; fids[v] = nfid end
                                -- a VM closure: its proto (the devirtualizer lifts it as a closure)
                                local pf = R.rawget(E.__PF, v)
                                local ftag = R.type(pf) == "string" and pf or nil
                                local tagjson = ftag and (',"tag":"' .. hex(ftag) .. '"') or ""
                                if R.type(pf) == "table" then
                                        return '{"lf":' .. fids[v] .. ',"pf":' .. enc(pf) .. tagjson .. '}'
                                end
                                if CFG.lf_debug then
                                        local na, va = debug.info(v, "a")
                                        R.print("LFDBG", fids[v], debug.info(v, "l"), na, va, debug.info(v, "n"))
                                end
                                return '{"lf":' .. fids[v] .. tagjson .. '}'
                        elseif t == "table" then
                                if stop[v] then return '{"g":"' .. stop[v] .. '"}' end
                                if not ids[v] then
                                        R.insert(queue, v)
                                        ids[v] = #queue
                                end
                                return '{"t":' .. ids[v] .. "}"
                        elseif R.typeof(v) == "buffer" then
                                return '{"b":"' .. hex(buffer.tostring(v)) .. '"}'
                        elseif t == "vector" then
                                return '{"vec":[' .. num(v.x) .. "," .. num(v.y) .. "," .. num(v.z) .. "]}"
                        end
                        -- engine values (proxies, datatypes): how the trace would write them
                        local ok, src = R.pcall(function() return CHAIN.exprOf and CHAIN.exprOf(v) end)
                        if not ok or R.type(src) ~= "string" then
                                ok, src = R.pcall(R.tostring, v)
                        end
                        return '{"u":"' .. R.typeof(v) .. '","src":"' .. (ok and R.type(src) == "string" and hex(src) or "") .. '"}'
                end
                -- constants are decoded lazily by an __index metamethod on the proto's
                -- arrays, so code that never ran has none in the raw arrays. The
                -- devirtualizer asks for the slots it needs (CFG.force_req, paths like
                -- "12,U,57" = captured value U of the proto with capture number 12,
                -- index 57; longer paths walk into child protos). Indexing them runs
                -- Luraph's own decoder; this happens after the trace is rendered.
                local forced = {}
                local fstats = { calls = 0, got = 0, t0 = R.clock() }
                CHAIN.forceStats = fstats
                if CHAIN.savedWn and R.rawget(CHAIN.savedWn.vm, "n") == nil then
                        R.rawset(CHAIN.savedWn.vm, "n", CHAIN.savedWn.n)
                end
                local byseq = {}
                for proto, cap in R.next, PA do
                        if R.type(cap) == "table" and cap.__seq then
                                byseq[cap.__seq] = R.setmetatable({ self = proto }, { __index = cap })
                        end
                end
                -- Decoding on request runs Luraph's own code, which decrypts shared VM
                -- state in place as a side effect (string offsets, bytes). Snapshot
                -- everything reachable from the protos now and restore it before the
                -- dump: only the requested constants may stay (re-inserted below),
                -- or the next lifting round would decrypt those bytes a second time.
                local snapTabs, snapBufs = {}, {}
                if R.type(CFG.force_req) == "string" then
                        local q = {}
                        for proto, cap in R.next, PA do
                                if R.type(cap) == "table" then
                                        R.insert(q, cap)
                                        R.insert(q, proto)
                                end
                        end
                        local qi = 1
                        while qi <= #q do
                                local t = q[qi]
                                qi += 1
                                if not snapTabs[t] and not stop[t] then
                                        local copy = {}
                                        for k, v in R.next, t do
                                                copy[k] = v
                                                if R.type(v) == "table" then
                                                        R.insert(q, v)
                                                elseif R.typeof(v) == "buffer" and not snapBufs[v] then
                                                        snapBufs[v] = buffer.tostring(v)
                                                end
                                        end
                                        snapTabs[t] = copy
                                end
                        end
                end
                -- string constants the lifter decrypted in place (code that never ran
                -- here): patch the VM buffers while decoding, restore before the dump
                local function applyBufs(bufs)
                local bufRestore = {}
                if R.type(bufs) == "string" then
                        for spec in string.gmatch(bufs, "[^;]+") do
                                local head = string.match(spec, "^[^/]+")
                                local v, si = nil, 0
                                for st in string.gmatch(head, "[^,]+") do
                                        local k = R.tonumber(st) or st
                                        si += 1
                                        if si == 1 then v = byseq[k]
                                        elseif si == 2 and R.type(v) == "table" then v = v[k]
                                        elseif R.type(v) == "table" then v = R.rawget(v, k)
                                        else v = nil end
                                end
                                if R.type(v) == "table" then
                                        for k, val in string.gmatch(spec, "/=(%-?%d+):([^/]+)") do
                                                k = R.tonumber(k)
                                                R.insert(bufRestore, { v, k, R.rawget(v, k), true })
                                                R.rawset(v, k, R.tonumber(val))
                                                fstats.bufs = (fstats.bufs or 0) + 1
                                        end
                                elseif R.typeof(v) == "buffer" then
                                        for off, hx in string.gmatch(spec, "/(%d+):(%x+)") do
                                                off = R.tonumber(off)
                                                local n = #hx // 2
                                                if off + n <= buffer.len(v) then
                                                        R.insert(bufRestore, { v, off, buffer.readstring(v, off, n) })
                                                        fstats.bufs = (fstats.bufs or 0) + 1
                                                        for j = 0, n - 1 do
                                                                buffer.writeu8(v, off + j, R.tonumber(string.sub(hx, 2 * j + 1, 2 * j + 2), 16))
                                                        end
                                                end
                                        end
                                end
                        end
                end
                return bufRestore
                end
                local function revertBufs(bufRestore)
                        for i = #bufRestore, 1, -1 do
                                local r = bufRestore[i]
                                if r[4] then R.rawset(r[1], r[2], r[3]) else buffer.writestring(r[1], r[2], r[3]) end
                        end
                end
                local bufRestore = applyBufs(CFG.force_buf)
                -- a path walks from a captured proto: "seq,name,key,...". A step
                -- "slot@v" decodes that lazy slot as if its key-0 operand were v
                -- (the lifter decrypted that instruction; the arrays here are still
                -- encrypted). Such results are not cached in the arrays; a path
                -- through such a step reports its value in fstats.over.
                -- decoding a child proto decrypts its data in place: a second decode
                -- of the same slot would read garbage, so results are shared per prefix
                -- Decoding runs Luraph's decoder, a pure-VM loop: a long constant (a
                -- 200 KB loadstring source) takes more steps than the spin watchdog
                -- allows code without environment access. While decoding, the watchdog
                -- applies a time limit instead (CHAIN.decodeUntil), and an abort
                -- (watchdog, budget) only fails this request, not the later ones.
                local function decodeStart(f, ...)
                        CHAIN.decodeUntil = R.clock() + (CFG.decode_limit or 10)
                        return f(...)
                end
                local abortBefore
                local function decodeGuard(...)
                        CHAIN.decodeUntil = nil
                        ABORT_REASON = abortBefore
                        return ...
                end
                local function slot(v, k) return v[k] end
                local function decodeSlot(v, k)
                        abortBefore = ABORT_REASON
                        return decodeGuard(R.pcall(decodeStart, slot, v, k))
                end
                local function decodePath(path, derivedCache, forced)
                        local steps, ovs, toks = {}, {}, {}
                        for st in string.gmatch(path, "[^,]+") do
                                R.insert(toks, st)
                                local a, ov = string.match(st, "^(%-?%d+)@(%-?[%d%.e]+)$")
                                if a then
                                        ovs[#steps + 1] = R.tonumber(ov)
                                        st = a
                                end
                                R.insert(steps, R.tonumber(st) or st)
                        end
                        local derived = false
                        local v = byseq[steps[1]]
                        if not v then
                                for proto, cap in R.next, PA do
                                        if R.type(cap) == "table" and cap.__seq and not byseq[cap.__seq] then
                                                byseq[cap.__seq] = R.setmetatable({ self = proto }, { __index = cap })
                                        end
                                end
                                v = byseq[steps[1]]
                        end
                        local prefix = toks[1]
                        for si = 2, #steps do
                                prefix ..= "," .. toks[si]
                                if R.type(v) ~= "table" then v = nil break end
                                local k = steps[si]
                                local x
                                if si == 2 then
                                        x = v[k]
                                elseif ovs[si] ~= nil and derivedCache[prefix] ~= nil then
                                        derived = true
                                        x = derivedCache[prefix] or nil
                                elseif ovs[si] ~= nil then
                                        -- Luraph's decoder caches into the array: restore the slot afterwards
                                        fstats.calls += 1
                                        derived = true
                                        local k0 = R.rawget(v, 0)
                                        local old = R.rawget(v, k)
                                        local saved
                                        if R.type(k0) == "table" then
                                                saved = R.rawget(k0, k)
                                                R.rawset(k0, k, ovs[si])
                                        end
                                        R.rawset(v, k, nil)
                                        local ok, y = decodeSlot(v, k)
                                        R.rawset(v, k, old)
                                        if R.type(k0) == "table" then R.rawset(k0, k, saved) end
                                        if ok then x = y end
                                        derivedCache[prefix] = x == nil and false or x
                                        if CFG.force_debug then
                                                R.print("FORCEDBG", path, si, R.type(k0), R.tostring(saved), R.tostring(ok), R.tostring(y),
                                                        R.tostring(R.getmetatable(v) ~= nil))
                                        end
                                else
                                        x = R.rawget(v, k)
                                        if x == nil and not derived and forced[v] then
                                                x = forced[v][k]
                                        end
                                        if x == nil then
                                                fstats.calls += 1
                                                local ok, y = decodeSlot(v, k)
                                                if CFG.force_debug and not ok then
                                                        R.print("FORCEDBG", path, si, R.tostring(y))
                                                end
                                                if ok and y ~= nil then
                                                        x = y
                                                        if not derived then
                                                                forced[v] = forced[v] or {}
                                                                forced[v][k] = y
                                                                fstats.got += 1
                                                        end
                                                end
                                        end
                                end
                                v = x
                        end
                        return v, derived
                end
                -- "!<proto path, ~ for ,>!<args, / separated>": call a closure of that
                -- proto (it has no upvalues) with constant arguments; "F" is a fresh
                -- table standing for the caller's register frame. -> the entries the
                -- call wrote into it (LPH_ENCSTR-style decryptors store the string in
                -- a caller register). Nil when it fails or returns values.
                local function callPath(path, derivedCache, forced)
                        local pp, as = string.match(path, "^!([^!]*)!(.*)$")
                        local proto = pp and decodePath((string.gsub(pp, "~", ",")), derivedCache, forced)
                        local f = R.type(proto) == "table" and R.rawget(E.__PK, proto)
                        if R.type(f) ~= "function" then return nil end
                        local args, n, frame = {}, 0, nil
                        for a in string.gmatch(as, "[^/]+") do
                                n += 1
                                local c, rest = string.sub(a, 1, 1), string.sub(a, 2)
                                if c == "n" then args[n] = R.tonumber(rest)
                                elseif c == "s" then
                                        args[n] = (R.gsub(rest, "%x%x", function(h) return string.char(R.tonumber(h, 16)) end))
                                elseif c == "t" then args[n] = true
                                elseif c == "f" then args[n] = false
                                elseif c == "F" then frame = frame or {}; args[n] = frame
                                end
                        end
                        if not frame then return nil end
                        fstats.calls += 1
                        abortBefore = ABORT_REASON
                        local res = table.pack(decodeGuard(R.pcall(decodeStart, f, R.unpack(args, 1, n))))
                        if not res[1] or res.n > 1 then return nil end
                        local out = {}
                        for k, v in R.next, frame do
                                local t = R.type(v)
                                if R.type(k) == "number" and (t == "string" or t == "number" or t == "boolean") then out[k] = v end
                        end
                        fstats.got += 1
                        return out
                end
                -- "?<function path, ~ for ,>!<args, / separated>": evaluate a
                -- captured runtime function with constant arguments and return
                -- all of its values as a packed table. This is used for
                -- LPH_ENCFUNC helpers stored directly in the VM object; unlike
                -- callPath they are functions already, not proto tables.
                local function directCall(path, derivedCache, forced)
                        local fp, as = string.match(path, "^%?([^!]*)!(.*)$")
                        local f = fp and decodePath((string.gsub(fp, "~", ",")), derivedCache, forced)
                        if R.type(f) ~= "function" then return nil end
                        local args, n = {}, 0
                        for a in string.gmatch(as, "[^/]+") do
                                n += 1
                                local c, rest = string.sub(a, 1, 1), string.sub(a, 2)
                                if c == "n" then args[n] = R.tonumber(rest)
                                elseif c == "s" then
                                        args[n] = (R.gsub(rest, "%x%x", function(h) return string.char(R.tonumber(h, 16)) end))
                                elseif c == "t" then args[n] = true
                                elseif c == "f" then args[n] = false
                                elseif c == "z" then args[n] = nil
                                end
                        end
                        fstats.calls += 1
                        abortBefore = ABORT_REASON
                        local res = table.pack(decodeGuard(R.pcall(decodeStart, f, R.unpack(args, 1, n))))
                        if not res[1] then return nil end
                        local out = { n = res.n - 1 }
                        for i = 2, res.n do out[i - 1] = res[i] end
                        fstats.got += 1
                        return out
                end
                local function decodeAny(path, derivedCache, forced)
                        if string.sub(path, 1, 1) == "!" then
                                return callPath(path, derivedCache, forced), true
                        elseif string.sub(path, 1, 1) == "?" then
                                return directCall(path, derivedCache, forced), true
                        end
                        return decodePath(path, derivedCache, forced)
                end
                if R.type(CFG.force_req) == "string" then
                        local derivedCache = {}
                        for path in string.gmatch(CFG.force_req, "[^;]+") do
                                local v, derived = decodeAny(path, derivedCache, forced)
                                if derived then
                                        fstats.over = fstats.over or {}
                                        R.insert(fstats.over, path .. "=" .. (v ~= nil and enc(v) or "null"))
                                end
                        end
                end
                revertBufs(bufRestore)
                local function restoreSnap()
                        for t, copy in R.next, snapTabs do
                                R.pcall(function()      -- (a frozen table cannot have changed)
                                        local extra = {}
                                        for k in R.next, t do
                                                if copy[k] == nil then R.insert(extra, k) end
                                        end
                                        for _, k in R.ipairs(extra) do R.rawset(t, k, nil) end
                                        for k, v in R.next, copy do R.rawset(t, k, v) end
                                end)
                        end
                        for b, s in R.next, snapBufs do
                                buffer.writestring(b, 0, s)
                        end
                end
                restoreSnap()
                -- the requested constants themselves stay decoded
                for t, kv in R.next, forced do
                        for k, v in R.next, kv do R.rawset(t, k, v) end
                end
                local out = {}
                local protos = {}
                for proto, cap in R.next, PA do
                        if R.type(proto) ~= "table" then continue end
                        local pid = E.__PID[proto]
                        local fields = {}
                        for k, v in R.next, cap do
                                R.insert(fields, '"' .. R.tostring(k) .. '":' .. enc(v))
                        end
                        local self = enc(proto)
                        R.insert(protos, '"' .. (pid and R.tostring(pid) or ("t" .. ids[proto])) .. '":{"self":' .. self .. ","
                                .. R.concat(fields, ",") .. "}")
                end
                -- a lazy table's decoder (its __index metamethod, shared by every
                -- table of one constant pool): the devirtualizer reuses a constant
                -- decoded for operand v by any table with the same decoder
                local function mtIndex(t)
                        local mt = R.getmetatable(t)
                        local f = R.type(mt) == "table" and R.rawget(mt, "__index") or nil
                        return R.type(f) == "function" and enc(f) or "null"
                end
                -- every table reachable from the protos (operand arrays, constants, child protos)
                local function tableJson(i, t, forced)
                        local view = {}
                        for k, v in R.next, t do view[k] = v end
                        if forced[t] then
                                for k, v in R.next, forced[t] do view[k] = v end
                        end
                        local maxn, cnt = 0, 0
                        for k in R.next, view do
                                if R.type(k) == "number" and k >= 1 and k == R.floor(k) and k < 2 ^ 31 then
                                        cnt += 1
                                        if k > maxn then maxn = k end
                                end
                        end
                        local dense = maxn > 0 and cnt * 2 >= maxn
                        local parts, kv = {}, {}
                        if dense then
                                for j = 1, maxn do parts[j] = enc(view[j]) end
                        end
                        for k, v in R.next, view do
                                if not (dense and R.type(k) == "number" and k >= 1 and k <= maxn and k == R.floor(k)) then
                                        R.insert(kv, "[" .. enc(k) .. "," .. enc(v) .. "]")
                                end
                        end
                        local lateKeys = CHAIN.lazyLate and CHAIN.lazyLate[t]
                        local late = ""
                        if lateKeys then
                                local e = {}
                                for k in R.next, lateKeys do R.insert(e, enc(k)) end
                                late = ',"late":[' .. R.concat(e, ",") .. "]"
                        end
                        return '"' .. i .. '":{"arr":[' .. R.concat(parts, ",") .. '],"kv":[' .. R.concat(kv, ",") .. "]" .. late
                                .. (R.getmetatable(t) ~= nil and (',"mt":true,"mtf":' .. mtIndex(t) .. "}") or "}")
                end
                local tabs = {}
                local i = 1
                while i <= #queue do
                        tabs[i] = tableJson(i, queue[i], forced)
                        i += 1
                end
                local pidmap = {}
                for proto, pid in R.next, E.__PID do
                        if R.type(proto) == "table" and ids[proto] then R.insert(pidmap, '"' .. ids[proto] .. '":' .. pid) end
                end
                local entryCounts = {}
                for pid, count in R.next, E.__PCOUNT do
                        R.insert(entryCounts, '"' .. R.tostring(pid) .. '":' .. R.tostring(count))
                end
                local recentEntries = {}
                for j = R.max(1, E.__ENT.n - 63), E.__ENT.n do
                        local pid = E.__ENT[j % 64]
                        if pid then R.insert(recentEntries, R.tostring(pid)) end
                end
                local chainHits, chainEdges, chainList, chainSeen = {}, {}, {}, {}
                local callEdges, callStacks = {}, {}
                for pid, count in R.next, CHAIN.hits or {} do
                        R.insert(chainHits, '"' .. R.tostring(pid) .. '":' .. R.tostring(count))
                end
                for edge, count in R.next, CHAIN.edges or {} do
                        R.insert(chainEdges, '["' .. edge .. '",' .. R.tostring(count) .. ']')
                end
                for chain, count in R.next, CHAIN.chains or {} do
                        R.insert(chainList, '["' .. chain .. '",' .. R.tostring(count) .. ']')
                end
                for pid, status in R.next, CHAIN.seen or {} do
                        R.insert(chainSeen, '"' .. R.tostring(pid) .. '":"' .. R.tostring(status) .. '"')
                end
                for parent, children in R.next, E.__CALL_EDGES do
                        for child, count in R.next, children do
                                local edge = R.tostring(parent) .. ":" .. R.tostring(child)
                                R.insert(callEdges, '["' .. edge .. '",' .. R.tostring(count) .. ']')
                        end
                end
                local skipped = {}
                for pid in R.next, E.__SKIPP do R.insert(skipped, R.tostring(pid)) end
                local overs = {}
                for _, o in R.ipairs(fstats.over or {}) do
                        local path, val = string.match(o, "^([^=]+)=(.*)$")
                        R.insert(overs, '["' .. path .. '",' .. val .. "]")
                end
                -- long-lived harness (CHAIN.serve): the next request must start from
                -- the state the script left, like a fresh run, so the re-inserted
                -- constants go too
                if CFG.serve then
                        restoreSnap()
                        -- live constant requests until the next dump (devirt Dump.fetch):
                        -- decoded like force_req, answered with the values and only the
                        -- tables this dump does not have (their ids continue its ids). The
                        -- decoders' side effects stay until the next dump, which first
                        -- restores this snapshot (CHAIN.fetchEnd), as within one dump call.
                        -- the patches stay applied for the session: bufs "=" (no change) or
                        -- "+<more>" (added to the applied ones), else a full set
                        local sessDerived, sessForced, sessBufs = {}, {}, {}
                        -- a new reader of the same dump (the final lift after the last
                        -- constant round) marks its first request with "*": that answer
                        -- carries every table made since the dump (ids are stable), later
                        -- ones only the tables made since the previous answer
                        local dumpEnd, sentEnd = #queue, #queue
                        local initPA, dumpedPA = {}, {}
                        for proto in R.next, PA do initPA[proto] = true; dumpedPA[proto] = true end
                        CHAIN.fetch = function(req, bufs)
                                local t0 = R.clock()
                                CHAIN.fetchEnd = function()
                                        revertBufs(sessBufs)
                                        restoreSnap()
                                end
                                if string.sub(bufs, 1, 1) == "+" then
                                        -- more patches: on top of the applied ones (reverted in reverse)
                                        for _, r in R.ipairs(applyBufs(string.sub(bufs, 2))) do R.insert(sessBufs, r) end
                                elseif bufs ~= "=" then
                                        revertBufs(sessBufs)
                                        sessBufs = applyBufs(bufs)
                                end
                                local vals = {}
                                local start = sentEnd + 1
                                if string.sub(req, 1, 1) == "*" then
                                        req = string.sub(req, 2)
                                        start = dumpEnd + 1
                                        dumpedPA = {}
                                        for proto in R.next, initPA do dumpedPA[proto] = true end
                                end
                                for path in string.gmatch(req, "[^;]+") do
                                        local ok, v = R.pcall(decodeAny, path, sessDerived, sessForced)
                                        R.insert(vals, '["' .. path .. '",' .. (ok and v ~= nil and enc(v) or "null") .. "]")
                                end
                                local newProtos = {}
                                for proto, cap in R.next, PA do
                                        if not dumpedPA[proto] and R.type(proto) == "table" then
                                                dumpedPA[proto] = true
                                                if R.type(cap) == "table" and cap.__seq then
                                                        byseq[cap.__seq] = R.setmetatable({ self = proto }, { __index = cap })
                                                end
                                                local pid = E.__PID[proto]
                                                local fields = {}
                                                for k, v in R.next, cap do
                                                        R.insert(fields, '"' .. R.tostring(k) .. '":' .. enc(v))
                                                end
                                                local self = enc(proto)
                                                R.insert(newProtos, '"' .. (pid and R.tostring(pid) or ("t" .. ids[proto])) .. '":{"self":' .. self .. ","
                                                        .. R.concat(fields, ",") .. "}")
                                        end
                                end
                                local parts = {}
                                local j = start
                                while j <= #queue do
                                        R.insert(parts, tableJson(j, queue[j], sessForced))
                                        j += 1
                                end
                                sentEnd = #queue
                                return '{"t":' .. R.fmt("%.4f", R.clock() - t0) .. ',"values":[' .. R.concat(vals, ",") .. '],"tables":{'
                                        .. R.concat(parts, ",") .. '},"new_protos":{' .. R.concat(newProtos, ",") .. "}}"
                        end
                end
                return '{"root_callee":' .. R.tostring(CHAIN.seen and CHAIN.seen[CHAIN.rootCallee] == "ok" and CHAIN.rootCallee or "null")
                        .. ',"trigger":' .. R.tostring(TRIGGER or "null")
                        .. ',"trigger_routine":' .. R.tostring(CHAIN.triggerRoutine or "null")
                        .. ',"trigger_parent":' .. R.tostring(CHAIN.triggerParent or "null")
                        .. ',"skipped":[' .. R.concat(skipped, ",") .. ']'
                        .. ',"entry_counts":{' .. R.concat(entryCounts, ",") .. '}'
                        .. ',"recent_entries":[' .. R.concat(recentEntries, ",") .. ']'
                        .. ',"chain_hits":{' .. R.concat(chainHits, ",") .. '}'
                        .. ',"chain_edges":[' .. R.concat(chainEdges, ",") .. ']'
                        .. ',"chains":[' .. R.concat(chainList, ",") .. ']'
                        .. ',"chain_seen":{' .. R.concat(chainSeen, ",") .. '}'
                        .. ',"call_edges":[' .. R.concat(callEdges, ",") .. ']'
                        .. ',"call_stacks":[' .. R.concat(callStacks, ",") .. ']'
                        .. ',"overrides":[' .. R.concat(overs, ",") .. '],"protos":{' .. R.concat(protos, ",") .. '},"tables":{' .. R.concat(tabs, ",") ..
                        '},"pid_of_table":{' .. R.concat(pidmap, ",") .. "}}"
        end
end
function noteTrigger()
        -- the last entered function is the corruption routine, the one before it
        -- is the trap function that called it
        local ent = E.__ENT
        local routine = ent[ent.n % 64]
        CHAIN.triggerRoutine = routine
        for i = ent.n - 1, R.max(1, ent.n - 63), -1 do
                local q = ent[i % 64]
                if q ~= routine then
                        if not TRIGGER then
                                TRIGGER = q
                        elseif q ~= TRIGGER then
                                CHAIN.triggerParent = q
                                return
                        end
                end
        end
end

markC(E)
CFUNCS[E.debug.info] = true

-- Luau's optimiser exposes this helper name to some Luraph 15.1 generated
-- chunks even though source-level scripts normally spell it math.floor.  It is
-- an integer floor fast-path, not an executor API.
E.math_floor_precision = function(x)
        return R.floor(R.tonumber(x) or 0)
end
-- JIT polymorphs use a process-local scratch table while decoding handlers.
E.scratch = {}

-- anything else resolves to a named proxy so executor APIs etc. show up
local unknownGlobals = {}
-- globals the script itself assigned (any value). A key that was written and
-- later nil'd must read back as nil (real Luau state), NOT as a proxy: Luarmor
---style anti-dump consumes a handoff global (`_bsdata0 = nil`) before an inner
-- VM chunk re-reads it, and a proxy there poisons the inner program.
local SEEN_GLOBALS = {}
R.setmetatable(ENV, {
        __index = function(_, k)
                if R.type(k) ~= "string" then return nil end
                local sharedValue = R.rawget(GENV, k)
                if sharedValue ~= nil then return sharedValue end
                if k == "SCRIPT_KEY" then return nil end
                -- a hash-like name (`_54776ae771af02794d46e80d`) is an obfuscator's
                -- run-once/cache key, never an API: nil, as in a fresh Roblox state
                if #k >= 12 and R.match(k, "^_*%x+$") and R.find(k, "%d") then return nil end
                -- the script removed this global itself: nil, as a real env would
                if SEEN_GLOBALS[k] then
                        if CFG.trace_globals and (k == "_bsdata0" or k == "superflow_bytecode") then
                                R.print("[global-read-nil]", k, debug.traceback())
                        end
                        return nil
                end
                if CFG.__superz_logglobal then R.print("\1SUPERZGLOBAL\1" .. k) end
                if CFG.unknown_nil then
                        remember(unknownGlobals, k)
                        return nil
                end
                local p = globalP(k, "function")
                if CFG.trace_globals and (k == "_bsdata0" or k == "superflow_bytecode") then
                        R.print("[global-proxy]", k, debug.info(2, "s"), debug.info(2, "l"),
                                debug.info(2, "n"), debug.traceback())
                end
                if CFG.ptrace then R.print("[unknown-global]", k) end
                remember(unknownGlobals, k)
                R.rawset(ENV, k, p)
                return p
        end,
        __newindex = function(_, k, v)
                if R.type(k) == "string" then
                        SEEN_GLOBALS[k] = true
                        if CFG.trace_globals and (k == "_bsdata0" or k == "superflow_bytecode") then
                                R.print("[global-write]", k, R.type(v), debug.traceback())
                        end
                end
                R.rawset(ENV, k, v)
        end,
})

if R.hostBridge then
        for k, f in R.pairs(R.getmetatable(ENV)) do
                if R.type(f) == "function" then R.getmetatable(ENV)[k] = R.hostBridge(f, k) end
        end
end

-- trace mode: log every global read/write the script performs
local traceWrap
local traceCache = {}
local TRACE_NAMES = {}
local function argStr(...)
        local t = {}
        for i = 1, R.select("#", ...) do
                local v = R.select(i, ...)
                t[i] = isP(v) and ("<" .. R.tostring(INFO[v].name or INFO[v].hint) .. ">") or R.tostring(v)
                if TRACE_NAMES[v] then t[i] = "<" .. TRACE_NAMES[v] .. ">" end
                if R.type(v) == "string" then t[i] = R.fmt("%q", R.sub(v, 1, 60)) end
        end
        return R.concat(t, ", ")
end
function traceWrap(label, v)
        if R.type(v) == "function" then
                if traceCache[v] then return traceCache[v] end
                local w = function(...)
                        R.print("[call]", label .. "(" .. argStr(...) .. ")")
                        local res = table.pack(v(...))
                        R.print("   ->", argStr(R.unpack(res, 1, res.n)))
                        return R.unpack(res, 1, res.n)
                end
                CFUNCS[w] = CFUNCS[v]
                FNAME[w] = FNAME[v]
                traceCache[v] = w
                return w
        elseif R.type(v) == "table" and v ~= ENV and not traceCache[v] then
                local proxyT = R.setmetatable({}, {
                        __index = function(_, k) return traceWrap(label .. "." .. R.tostring(k), v[k]) end,
                        __newindex = v,
                        __iter = function() return R.next, v end,
                })
                traceCache[v] = proxyT
                return proxyT
        elseif traceCache[v] then
                return traceCache[v]
        end
        return v
end

-- Like a Roblox script environment, what getfenv() hands out is a nearly
-- empty table whose metatable falls through to the globals; Luraph walks it.
if not CFG.flat_env then
        local GLOBALS = ENV
        ENV = R.setmetatable({ script = GLOBALS.script }, {
                __index = CFG.getlog and function(_, k)
                        R.print("[get]", k)
                        return GLOBALS[k]
                end or GLOBALS,
                -- script globals land in this facade table, NOT in GLOBALS: track
                -- them in SEEN_GLOBALS too, or a nil-out (`_bsdata0 = nil`) falls
                -- through to GLOBALS where the key was never written and gets
                -- answered by a proxy, poisoning inner VM chunks (Luarmor anti-dump)
                __newindex = function(w, k, v)
                        if R.type(k) == "string" then
                                SEEN_GLOBALS[k] = true
                                if CFG.trace_globals and (k == "_bsdata0" or k == "superflow_bytecode") then
                                        R.print("[global-write]", k, R.type(v), debug.traceback())
                                end
                        end
                        R.rawset(w, k, v)
                end,
        })
        if R.hostBridge then
                for k, f in R.pairs(R.getmetatable(ENV)) do
                        if R.type(f) == "function" then R.getmetatable(ENV)[k] = R.hostBridge(f, k) end
                end
        end
end

-- probe mode: log global reads and calls of the non-hot functions only
if CFG.probe then
        local BACK = ENV
        TRACE_NAMES[BACK] = "ENV"
        for k, v in R.pairs(BACK) do
                if R.type(v) == "table" or R.type(v) == "function" then TRACE_NAMES[v] = R.tostring(k) end
        end
        local HOT = { buffer = true, bit32 = true, table = true, string = true, math = true, coroutine = true,
                unpack = true, setmetatable = true, select = true }
        ENV = R.setmetatable({}, {
                __index = function(_, k)
                        local v = BACK[k]
                        R.print("[get]", k, R.type(v))
                        if HOT[k] then return v end
                        local w = traceWrap(k, v)
                        if w ~= v and R.type(w) ~= "nil" then TRACE_NAMES[w] = R.tostring(k) end
                        return w
                end,
                __newindex = function(_, k, v)
                        R.print("[set]", k, R.type(v))
                        BACK[k] = v
                end,
        })
end

if CFG.trace then
        local BACK = ENV
        TRACE_NAMES[BACK] = "ENV"
        for k, v in R.pairs(BACK) do
                if R.type(v) == "table" or R.type(v) == "function" then TRACE_NAMES[v] = R.tostring(k) end
        end
        ENV = R.setmetatable({}, {
                __metatable = nil,
                __index = function(_, k)
                        local v = BACK[k]
                        R.print("[get]", k, R.type(v))
                        local w = traceWrap(k, v)
                        if w ~= v and R.type(w) ~= "nil" then TRACE_NAMES[w] = R.tostring(k) end
                        return w
                end,
                __newindex = function(_, k, v)
                        R.print("[set]", k, R.type(v))
                        BACK[k] = v
                end,
        })
end

---------------------------------------------------------------------------
-- rendering
---------------------------------------------------------------------------
local present = {}
local used = {}
local names = {}
local nameCount = {}

local function sanitize(h)
        h = R.tostring(h or "v")
        h = R.gsub(h, "[^%w_]", "")
        if h == "" or R.match(h, "^%d") then h = "v" .. h end
        if not isIdent(h) then h = h .. "_" end
        return h
end

local function uniqueName(h)
        h = sanitize(h)
        nameCount[h] = (nameCount[h] or 0) + 1
        return nameCount[h] == 1 and h or (h .. nameCount[h])
end

local function scanBlock(block, fn)
        for _, s in block.lines do
                fn(s)
                if s.block then scanBlock(s.block, fn) end
        end
end

local markText
local function markProxy(id)
        local p = BYID[id]
        if not p then return end
        local info = INFO[p]
        if used[id] then return end
        used[id] = true
        if info.parent then markProxy(INFO[info.parent].id) end
        if info.text then markText(info.text) end
        if info.kind == "call" and info.stmt and present[info.stmt] then
                markText(info.stmt.call)
        end
end
function markText(text)
        for id in string.gmatch(text, "\1(%d+)\2") do
                markProxy(R.tonumber(id))
        end
        for fid in string.gmatch(text, "\3(%d+)\4") do
                local rec = FREC[R.tonumber(fid)]
                if rec and not rec.marked then
                        rec.marked = true
                        local function mark(s)
                                if s.text then markText(s.text) end
                                if s.call then markText(s.call) end
                                if s.header then markText(s.header) end
                        end
                        scanBlock(rec.block, mark)
                        if rec.alt then scanBlock(rec.alt, mark) end
                end
        end
end

local exprOf
local resolve

CHAIN.exprOf = function(p) return exprOf(p) end
function exprOf(p, seen)
        local info = INFO[p]
        if info.kind == "name" then return info.name end
        if info.kind == "expr" then return resolve(info.text, info.indent or 0) end
        if info.kind == "index" then return exprOf(info.parent, seen) .. keySuffix(info.key) end
        if info.kind == "call" then
                if info.var then return info.var end
                return resolve(info.stmt.call, info.indent or 0)
        end
        return "nil"
end

local renderBlock

function resolve(text, ind)
        for _ = 1, 10 do
                if not R.find(text, "\1%d+\2") then break end
                text = R.gsub(text, "\1(%d+)\2", function(id)
                        local p = BYID[R.tonumber(id)]
                        if not p then return "nil" end
                        INFO[p].indent = ind
                        return exprOf(p)
                end)
        end
        local src = text
        text = R.gsub(text, "()\3(%d+)\4", function(pos, fid)
                local rec = FREC[R.tonumber(fid)]
                -- a function inside a multi-line table sits deeper than the statement
                local k = 0
                local ls = 1
                for i = pos - 1, 1, -1 do
                        if R.byte(src, i) == 10 then ls = i + 1 break end
                end
                if ls > 1 then
                        while R.byte(src, ls + k) == 9 do k += 1 end
                end
                local lines = { "function(" .. R.concat(rec.params, ", ") .. ")" }
                if rec.alt then
                        -- two runs (truthy / false): shared lines stay outside the if
                        local a, b = {}, {}
                        local was = CHAIN.markers
                        CHAIN.markers = false
                        renderBlock(rec.block, ind + k + 1, a)
                        renderBlock(rec.alt, ind + k + 1, b)
                        CHAIN.markers = was
                        local pad = R.rep("\t", ind + k + 1)
                        local function starts(t, i) -- a statement starts on line i (or the block ends)
                                local l = t[i]
                                return l == nil or (R.sub(l, 1, #pad) == pad and R.byte(l, #pad + 1) ~= 9
                                        and not R.match(l, "^%s*[%)}]") and not R.match(l, "^%s*end%f[%W]")
                                        and not R.match(l, "^%s*else"))
                        end
                        local p = 0
                        local common = 0
                        while a[common + 1] ~= nil and a[common + 1] == b[common + 1] do
                                common += 1
                                if starts(a, common + 1) and starts(b, common + 1) then p = common end
                        end
                        local s = 0
                        common = 0
                        while common < #a - p and common < #b - p and a[#a - common] == b[#b - common] do
                                common += 1
                                if starts(a, #a - common + 1) and starts(b, #b - common + 1) then s = common end
                        end
                        for i = 1, p do R.insert(lines, a[i]) end
                        local st = rec.params[1]
                        local function shifted(t)
                                local out = {}
                                for i = p + 1, #t - s do R.insert(out, "\t" .. (R.gsub(t[i], "\n", "\n\t"))) end
                                return out
                        end
                        local sa, sb = shifted(a), shifted(b)
                        if #sa > 0 then
                                R.insert(lines, pad .. "if " .. st .. " then")
                                for _, l in sa do R.insert(lines, l) end
                                if #sb > 0 then
                                        R.insert(lines, pad .. "else")
                                        for _, l in sb do R.insert(lines, l) end
                                end
                                R.insert(lines, pad .. "end")
                        elseif #sb > 0 then
                                R.insert(lines, pad .. "if not " .. st .. " then")
                                for _, l in sb do R.insert(lines, l) end
                                R.insert(lines, pad .. "end")
                        end
                        for i = #a - s + 1, #a do R.insert(lines, a[i]) end
                else
                        renderBlock(rec.block, ind + k + 1, lines)
                end
                R.insert(lines, R.rep("\t", ind + k) .. "end")
                return R.concat(lines, "\n")
        end)
        return text
end

-- statement markers for fold.py: "--@<lines> <chain>" before each statement
-- (<lines> = how many output lines the statement takes)
function renderBlock(block, ind, out)
        local pad = R.rep("\t", ind)
        for _, s in block.lines do
                local mark = CHAIN.markers and #out + 1
                if mark then R.insert(out, false) end
                if s.header then
                        R.insert(out, pad .. resolve(s.header, ind))
                        renderBlock(s.block, ind + 1, out)
                        R.insert(out, pad .. "end")
                elseif s.call then
                        local p = s.res
                        local info = p and INFO[p]
                        if info and info.var then
                                R.insert(out, pad .. "local " .. info.var .. " = " .. resolve(s.call, ind))
                        else
                                R.insert(out, pad .. resolve(s.call, ind))
                        end
                else
                        R.insert(out, pad .. resolve(s.text, ind))
                end
                if mark then
                        local n = 0
                        for i = mark + 1, #out do
                                n += 1
                                for _ in string.gmatch(out[i], "\n") do n += 1 end
                        end
                        out[mark] = pad .. "--@" .. n .. " " .. (s.chain or "")
                end
        end
end

local function render()
        CHAIN.markers = CFG.fold ~= false and CHAIN.pf ~= nil
        -- which call statements survived into the output
        local function collect(block)
                for _, s in block.lines do
                        if s.call then present[s] = true end
                        if s.block then collect(s.block) end
                end
        end
        collect(ROOT)
        for _, rec in FREC do
                collect(rec.block)
                if rec.alt then collect(rec.alt) end
        end
        -- mark everything referenced from the output
        scanBlock(ROOT, function(s)
                if s.text then markText(s.text) end
                if s.call then markText(s.call) end
                if s.header then markText(s.header) end
        end)
        -- give locals to results that are referenced (in creation order)
        for id = 1, nextId do
                local p = BYID[id]
                local info = INFO[p]
                if info.kind == "call" and info.stmt and present[info.stmt] and (used[id] or info.forceVar) then
                        info.var = uniqueName(info.hint)
                end
        end
        local out = {}
        renderBlock(ROOT, 0, out)
        return R.concat(out, "\n")
end

---------------------------------------------------------------------------
-- run
---------------------------------------------------------------------------
-- Keep C API emulation off the guest's finite Lua stack. The stdlib fast path
-- calls the original C entry directly when no proxy is present; callbacks such
-- as string.gsub replacements then retain the original guest caller stack.
function CHAIN.missingModule(text, target)
        emit({ text = text })
        if not CHAIN.moduleWarning then
                CHAIN.moduleWarning = true
                comment("coverage warning: required module source is unavailable; module-dependent paths remain unverified")
        end
        R.error("Module source unavailable (offline): " .. target, 0)
end
function CHAIN.missingHttp(text, url)
        emit({ text = text })
        if not CHAIN.httpWarning then
                CHAIN.httpWarning = true
                comment("coverage warning: no HTTP response was supplied; remote-dependent paths remain unverified")
        end
        -- A missing response has no Body, status, or successful return value.
        -- A guest pcall can handle this limitation, but cannot make it complete.
        R.error("HTTP response unavailable (offline): " .. (R.type(url) == "string" and url or "request URL unavailable"), 0)
end
function CHAIN.observeHook(name, ...)
        -- A hooked console function is still called, even when its replacement
        -- emits nothing. Render only arguments that have an inert source form;
        -- opaque guest tables/functions remain available in the detailed event.
        if name ~= "print" and name ~= "warn" then return end
        local parts = {}
        for i = 1, R.select("#", ...) do
                local v = R.select(i, ...)
                local kind = R.type(v)
                if kind ~= "nil" and kind ~= "string" and kind ~= "number" and kind ~= "boolean" and not isP(v) then return end
                parts[i] = fmt(v)
        end
        emit({ text = name .. "(" .. R.concat(parts, ", ") .. ")" })
end
if R.hostBridge then (function()
        local function bridge(f, name, fast)
                if debug.info(f, "s") == "[C]" then return f end
                local n = R.hostBridge(f, name, false, fast, INFO, CHAIN.observeHook)
                CFUNCS[n], CNAME[n], FNAME[n] = true, CNAME[f] or name, FNAME[f]
                return n
        end
        for _, name in { "print", "warn", "tonumber", "tostring", "type", "typeof", "next", "pairs", "ipairs",
                "rawget", "rawset", "rawequal", "select", "getmetatable", "setmetatable", "loadstring" } do
                E[name] = bridge(E[name], name)
        end
        for _, name in { "table", "string", "math", "buffer", "utf8", "os" } do
                local raw = name == "table" and table or name == "string" and string or name == "math" and math
                local lib = table.clone(E[name])
                for k, f in R.pairs(lib) do
                        if R.type(f) == "function" then lib[k] = bridge(f, k, (raw and raw[k]) or nil) end
                end
                E[name] = lib
        end
end)() end
TRAMP_ENV = ENV
do
        -- no named locals here: the top-level chunk is at Luau's 200-local limit
        for i = 1, #TRAMPS do R.setfenv(TRAMPS[i], ENV) end
end
-- the run section is a function so its locals get a fresh register frame:
-- the top-level chunk is at the 200-local limit (Studio enforces it)
local function runMain(resumeRunner)
local chunk, cerr
local runner, rs
local fetchwait = false
if resumeRunner then
        -- serve mode "resume": continue a run suspended for a live fetch
        runner = urls.__lrm_runner
        urls.__lrm_runner = nil
        chunk = true
        if R.type(runner) ~= "thread" then
                chunk = nil
                cerr = "no suspended run"
        end
else
        chunk, cerr = R.loadstring(__SOURCE, "=Script")
end
local status
if not chunk then
        status = (resumeRunner and "resume error: " or "compile error: ") .. R.tostring(cerr)
else
        if not resumeRunner then
        if CFG.prelude then
                -- --cfg prelude=CODE: runs first (not traced); G = _G, genv = getgenv(),
                -- e.g. "rawset(G, 'webhook', 'x')" for scripts that read settings,
                -- "setprop(game, 'PlaceId', 1)" for properties of engine objects
                local pf = R.loadstring(CFG.prelude, "=prelude")
                R.setfenv(pf, { G = E._G, genv = GENV, rawset = R.rawset, shared = E.shared, game = E.game, env = E,
                        setprop = function(p, k, v) INFO[p].props[k] = v end })
                pf()
                -- the prelude's own writes are setup, not script behaviour
                for t, shadow in R.next, CHAIN.genvShadow or {} do
                        for k, v in R.next, t do shadow[k] = v end
                end
        end
        if CFG.plugin_rt then
                local pf, perr = R.loadstring(CFG.plugin_rt, "=plugin_rt")
                if not pf then R.error("plugin runtime: " .. R.tostring(perr)) end
                pf({ E = E, CHAIN = CHAIN, R = R, CFG = CFG, isP = isP, INFO = INFO })
        end
        -- Roblox's libraries are frozen (Script42 checks isreadonly(math))
        for _, lib in { "string", "math", "table", "os", "debug", "buffer", "utf8", "task", "bit32", "coroutine", "vector" } do
                local t = R.rawget(E, lib)
                if R.type(t) == "table" and not table.isfrozen(t) then table.freeze(t) end
        end
        R.setfenv(chunk, ENV)
        local handler = function(e)
                if e == LOOP or e == ABORT or e == TAMPER then return e end
                return R.tostring(e) .. "\n" .. debug.traceback()
        end
        -- Roblox runs scripts in their own thread; here that thread's globals are ENV
        if R.hostResume then
                -- Give the guest an independent scheduler entry and its own ENV.
                -- Errors are collected from resume below, outside its stack.
                local parentEnv = R.getfenv(0)
                R.setfenv(0, ENV)
                runner = coroutine.create(chunk)
                R.setfenv(0, parentEnv)
        else
                runner = coroutine.create(function()
                        R.setfenv(0, ENV)
                        return R.xpcall(chunk, handler)
                end)
        end
end -- if not resumeRunner (first-run-only setup)
DEFERRED.runner = runner
DEFERRED.running = false
-- one resume per serve call: a "__LRMRES" yield suspends the whole run
-- for a live fetch (the driver plants the response, then calls mode
-- "resume" with this exact thread -- the same process, the same nonce)
while true do
        rs = table.pack((R.hostResume or coroutine.resume)(runner))
        if R.hostResume then
                if rs[1] and coroutine.status(runner) == "dead" then
                        rs = table.pack(true, R.unpack(rs, 1, rs.n))
                elseif not rs[1] and rs[2] ~= LOOP and rs[2] ~= ABORT and rs[2] ~= TAMPER then
                        rs[2] = R.tostring(rs[2]) .. "\n" .. debug.traceback(runner)
                end
        end
        if rs[1] and rs[2] == ABORT and coroutine.status(runner) == "suspended" then rs = { false, ABORT, n = 2 } end
        if rs[1] and R.type(rs[2]) == "string" and R.sub(rs[2], 1, 9) == "__LRMRES " then
                urls.__lrm_runner = runner
                fetchwait = true
        elseif rs[1] and R.type(rs[2]) == "string" and R.sub(rs[2], 1, 6) == "__WD " then
                -- the wall-clock watchdog fired: the script is stuck in its own
                -- code (a tamper response, or a loop the spin patch cannot see).
                -- Treat it exactly like a budget abort so the trace gathered so
                -- far is rendered instead of the driver killing the process.
                ABORT_REASON = ABORT_REASON or R.sub(rs[2], 7)
                rs = { false, ABORT, n = 2 }
        end
        break
end
if not fetchwait then
        R.pcall(CHAIN.syncGenv)
        local mainOk = rs[1] and rs[2] ~= false or (rs[1] and coroutine.status(runner) == "suspended")
        local r2 = coroutine.create(function()
                R.setfenv(0, ENV)
                if mainOk then runDeferred() end
                runHandlers()
        end)
        local async = table.pack(coroutine.resume(r2))
        if not async[1] and (async[2] == ABORT or async[2] == TAMPER or async[2] == LOOP) then
                rs = { false, async[2], n = 2 }
        end
        local ok, err
        if not rs[1] then
                ok, err = false, rs[2]
        elseif coroutine.status(runner) == "suspended" then
                ok, err = true, nil
        else
                ok, err = rs[2], rs[3]
        end
        popTo(1)
        if CFG.inline_probe and not ok and err ~= TAMPER and E.__OPDUMP then
                CFG.dump_last = CFG.dump_err or 3000
                E.__OPDUMP()
        end
        if ABORT_REASON then
                -- A guest pcall may catch the final budget error and return.
                -- Exhausting a run limit still makes the capture partial.
                status = "aborted: " .. R.tostring(ABORT_REASON)
        elseif ok then
                status = coroutine.status(runner) == "suspended"
                        and "suspended: main thread yielded before completion" or "finished"
        elseif err == LOOP then
                status = "stopped in an endless loop (truncated)"
        elseif err == ABORT then
                status = "aborted: " .. R.tostring(ABORT_REASON)
        elseif err == TAMPER then
                status = "Luraph anti-tamper triggered in the main thread (run stopped)"
        else
                status = "script error: " .. R.tostring(err)
        end
        end -- if not fetchwait
end -- chunk ok

if fetchwait then
        -- the run stays alive in urls.__lrm_runner; the driver plants the
        -- response and calls serve mode "resume" to continue this run
        R.print(SERVE_PAD)
        return "fetchwait"
end

local body = render()
local header = {}
R.insert(header, "-- run status: " .. R.gsub(status, "\n", "\n--   "))
if CHAIN.httpWarning then
        R.insert(header, "-- coverage warning: no HTTP response was supplied; remote-dependent paths remain unverified")
end
if CHAIN.moduleWarning then
        R.insert(header, "-- coverage warning: required module source is unavailable; module-dependent paths remain unverified")
end
if CHAIN.gcWarning then
        R.insert(header, "-- coverage warning: getgc enumeration is unavailable in this offline profile; inventory is empty")
end
R.insert(header, R.fmt("-- %d statements recorded in %.2fs", stmtCount, R.clock() - START))
if CHAIN.unmodeledHooks then
        R.insert(header, "-- coverage warning: hookfunction was observed but function replacement is not modeled")
end
if tamperCount > 0 then
        R.insert(header, R.fmt("-- warning: %d suspected anti-tamper buffer write(s) intercepted (heuristic)", tamperCount))
end
if #urls > 0 then
        R.insert(header, "-- URLs requested:")
        for _, u in R.ipairs(urls) do R.insert(header, "--   " .. u) end
end
if #remotes > 0 then
        R.insert(header, "-- remotes fired/invoked:")
        for _, rp in R.ipairs(remotes) do R.insert(header, "--   " .. exprOf(rp)) end
end
if #unknownGlobals > 0 then
        local names = unknownGlobals
        if #names > 12 then names = { R.unpack(names, 1, 12) } ; R.insert(names, "...") end
        R.insert(header, R.fmt("-- warning: %d unknown global(s) were answered by ever-callable proxies "
                .. "(guessed behaviour, see their call sites): %s", #unknownGlobals, R.concat(names, ", ")))
end
if assumedCmp > 0 then
        R.insert(header, R.fmt("-- warning: %d comparison(s) on opaque values were assumed "
                .. "('<' true, '<=' false); check the 'condition:' comments in the output", assumedCmp))
end

CFG.heartbeat = nil     -- nothing may land inside the output block
R.print(MARK .. "ENVLOG-BEGIN")
if R.rawget(E, "__TR") then
        -- research/optrace.py: ring of executed (loop, pc, op) entries
        local tr = E.__TR
        local N = tr.N
        for i = R.max(1, tr.total - N + 1), tr.total do
                R.print(MARK .. "TR " .. R.tostring(tr[(i - 1) % N + 1]))
        end
end
if TRIGGER then
        R.print(MARK .. "TRIGGER " .. TRIGGER .. " " .. R.tostring(CHAIN.triggerRoutine or 0)
                .. " " .. R.tostring(CHAIN.triggerParent or 0))
end
if CHAIN.spinCheck then
        R.print(MARK .. "SPINTRIGGER " .. R.tostring(CHAIN.spinCheck) .. " "
                .. R.tostring(CHAIN.spinRoutine or 0) .. " " .. R.tostring(CHAIN.spinParent or 0))
end
for _, line in R.ipairs(P2D_LOG) do R.print(MARK .. "P2D " .. line) end
if CFG.call_log then CHAIN.dumpCallLog() end
if P2D_MISS then R.print(MARK .. "P2DMISS") end
for _, hook in R.ipairs(CHAIN.endHooks or {}) do
        local ok, text = R.pcall(hook)
        R.print(ok and text or (MARK .. "HOOKERR " .. R.tostring(text)))
end
if CFG.devirt then
        -- A few 15.1 polymorphs finish their anti-tamper preamble without
        -- invoking the closure that owns the protected main function.  The
        -- maker hook still captured those zero-entry closures in __PK.  Probe
        -- each one with no arguments inside the existing VM/time guards; main
        -- closures run, while argument-taking helpers fail harmlessly.  Any
        -- child protos they decrypt are then included by dumpProtos().
        if CFG.probe_unentered then
                local probed = R.setmetatable({}, { __mode = "k" })
                local attempts, discovered = 0, 0
                for round = 1, 3 do
                        local todo = {}
                        for proto, f in R.next, E.__PK do
                                local pid = E.__PID[proto]
                                if R.type(f) == "function" and not probed[f]
                                        and (not pid or not E.__PCOUNT[pid] or E.__PCOUNT[pid] == 0) then
                                        probed[f] = true
                                        R.insert(todo, { proto, f })
                                end
                        end
                        if #todo == 0 then break end
                        local before = E.__PA.n
                        for _, item in R.ipairs(todo) do
                                if attempts >= 64 then break end
                                attempts += 1
                                local oldAbort, oldHits = ABORT_REASON, abortHits
                                CHAIN.decodeUntil = R.clock() + 0.35
                                ABORT_REASON, abortHits = nil, 0
                                local res = table.pack(R.pcall(item[2]))
                                CHAIN.decodeUntil = nil
                                ABORT_REASON, abortHits = oldAbort, oldHits
                                if res[1] and R.type(res[2]) == "function" and not probed[res[2]] then
                                        probed[res[2]] = true
                                        local oa, oh = ABORT_REASON, abortHits
                                        CHAIN.decodeUntil = R.clock() + 0.35
                                        ABORT_REASON, abortHits = nil, 0
                                        R.pcall(res[2])
                                        CHAIN.decodeUntil = nil
                                        ABORT_REASON, abortHits = oa, oh
                                end
                        end
                        if E.__PA.n > before then discovered += E.__PA.n - before else break end
                end
                R.print(MARK .. "PROBED attempts=" .. attempts .. " new_protos=" .. discovered)
        end
        local ok, js = R.pcall(CHAIN.dumpProtos)
        local fs = CHAIN.forceStats
        if fs then
                R.print(R.fmt("%sFORCE calls=%d decoded=%d in %.1fs, %d buffer patches", MARK, fs.calls, fs.got,
                        R.clock() - fs.t0, fs.bufs or 0))
        end
        if (CHAIN.unscrambled or 0) > 0 then R.print(MARK .. "UNSCRAMBLED " .. CHAIN.unscrambled) end
        R.print(MARK .. "PROTOS " .. (ok and js or ("error: " .. R.tostring(js))))
end
for _, key in R.ipairs(NEWCHUNKS) do
        R.print(MARK .. "CHUNK " .. key)
        R.print((R.gsub(NEWCHUNKS[key], ".", function(c) return R.fmt("%02x", R.byte(c)) end)))
end
R.print(R.concat(header, "\n"))
R.print("")
R.print(body)
if CFG.dump_strings then
        R.print(MARK .. "ENVLOG-STRINGS")
        local seen = {}
        for _, s in collected do
                if not seen[s] then
                        seen[s] = true
                        R.print(quote(s))
                end
        end
end
R.print(MARK .. "ENVLOG-END")
if CFG.serve then R.print(SERVE_PAD) end
if NATIVE then
        for _, p in R.pairs(BYID) do
                local r = REALV[p]
                if r ~= nil and R.typeof(r) == "Instance" then R.pcall(r.Destroy, r) end
        end
        return R.concat(OUTBUF, "\n")
end
end
-- --cfg serve (deob.py HarnessServer): a long-lived harness for the constant
-- rounds. The file is require()d from luau.exe's REPL, which reads requests
-- from stdin: it returns CHAIN.serve; `__S("", "", "start")` runs the script
-- once, later calls only repeat the dump for new force_req/force_buf. stdout to a
-- pipe is block-buffered and Luau cannot flush it: SERVE_PAD fills the buffer.
if CFG.serve then
        SERVE_PAD = R.rep(" ", 16384)
        CHAIN.serve = function(req, buf, mode)
                if mode == "junkie-response" then
                        local state = urls.__junkie
                        if R.type(state) ~= "table" or R.type(req) ~= "table" or req.id ~= state.sequence then
                                R.error("Unexpected Junkie HTTP response", 0)
                        end
                        state.response = req
                        runMain(true)
                        return
                end
                if mode == "http" then
                        -- merge a canned http_map into CFG at runtime (serve
                        -- sessions). req: JSON {"<METHOD URL>": {"status": n,
                        -- "body": "..."}} or {"<METHOD URL>": "<body>"}.
                        -- NOTE: the sephal bootstrap's anti-tamper restores its
                        -- own snapshot of the harness config mid-run and nils
                        -- foreign fields, so maps injected here do not reach
                        -- the auth request of a later "start"; kept for
                        -- experiments and for scripts without env hardening.
                        local ok2, decoded = R.pcall(function()
                                local m = {}
                                for k, v in R.next, R.json.decode(req) or {} do
                                        m[k] = (R.type(v) == "table" and v)
                                                or { status = 200, body = R.tostring(v) }
                                end
                                return m
                        end)
                        if ok2 then
                                CFG.http_map = decoded
                                -- stash bodies under the tamper-proof key as
                                -- well: readfile_map survives the snapshot
                                for k, v in R.next, decoded do
                                        if R.type(v) == "table" and v.body then
                                                CFG.readfile_map = CFG.readfile_map or {}
                                                CFG.readfile_map["__lrm_session_response"] = v.body
                                        end
                                end
                        end
                        R.print(MARK .. "HTTPMAP " .. R.tostring(ok2) .. " keys="
                                .. (function()
                                        local n = 0
                                        if ok2 then
                                                for _ in R.next, decoded do n += 1 end
                                        end
                                        return n
                                end)())
                        R.print(SERVE_PAD)
                        return
                end
                if mode == "start" and R.type(req) == "string" and #req > 0 then
                        -- a session response handed in with this run: overwrite
                        -- the placeholder CFG.readfile_map["__lrm_session_response"]
                        -- (the key is planted at build time, so the bootstrap's
                        -- anti-tamper key-diff restore keeps its CURRENT value;
                        -- new keys would be deleted). req is the raw body.
                        CFG.readfile_map = CFG.readfile_map or {}
                        local bodyv, headerv = req, "{}"
                        local okp, parsed = R.pcall(function() return R.json.decode(req) end)
                        if okp and R.type(parsed) == "table" and R.type(parsed.body) == "string" then
                                bodyv = parsed.body
                                headerv = R.json.encode(parsed.headers or {})
                        end
                        CFG.readfile_map["__lrm_session_response"] = bodyv
                        CFG.readfile_map["__lrm_session_headers"] = headerv
                        R.print(MARK .. "RESP-PLANTED " .. R.tostring(#bodyv) .. " hdr=" .. R.tostring(#headerv))
                end
                if mode == "start" then
                        -- the run itself, from a REPL statement of its own: inside require()
                        -- (a C function) the script would start a few C calls deeper than
                        -- in a plain run, and a coroutine inherits that depth (Script42
                        -- nests 197 coroutine.wrap calls, which then hit "C stack overflow")
                        runMain()
                        return
                end
                if mode == "resume" then
                        -- continue a run suspended for a live fetch (see the
                        -- NEEDFETCH contract in the request handlers): the
                        -- driver planted the response and re-enters here. The
                        -- run may suspend again for the next protocol round;
                        -- the dump only prints when the run truly finishes.
                        runMain(true)
                        return
                end
                if mode == "plantdbg" then
                        -- inspect the plant list state (serve-driver diagnostics)
                        local function chk(s)
                                local h = 0
                                for i = 1, #s do h = (h + R.byte(s, i) * i) % 65536 end
                                return h
                        end
                        local list = urls.__lrm_plant
                        if R.type(list) ~= "table" then
                                R.print(MARK .. "PLANTDBG none")
                        else
                                R.print(MARK .. "PLANTDBG entries=" .. R.tostring(#list))
                                for i = 1, #list do
                                        local e = list[i]
                                        if R.type(e) == "table" and R.type(e.body) == "string" then
                                                R.print(MARK .. "  [" .. i .. "] body=" .. R.tostring(#e.body)
                                                        .. " url=" .. (R.type(e.url) == "string"
                                                                and (R.tostring(#e.url) .. " chk=" .. R.tostring(chk(e.url))
                                                                        .. " " .. R.sub(e.url, 1, 48) .. ".." .. R.sub(e.url, -10))
                                                                or R.tostring(e.url)))
                                        else
                                                R.print(MARK .. "  [" .. i .. "] MALFORMED type=" .. R.type(e)
                                                        .. "/" .. R.type(e and e.body))
                                        end
                                end
                        end
                        R.print(SERVE_PAD)
                        return
                end
                if mode == "plant" and (R.type(req) == "table"
                        or (R.type(req) == "string" and #req > 0)) then
                        -- tamper-proof response planting. req is EITHER a
                        -- native table {url=?, body=str, headers=?} (preferred:
                        -- no JSON decoder in the path, any size) OR a JSON
                        -- string with the same fields (raw body also accepted).
                        -- Entries accumulate in urls.__lrm_plant (the
                        -- bootstrap's anti-tamper snapshot cannot see or
                        -- restore them): one entry per protocol round, keyed
                        -- by full URL; a same-URL plant replaces its entry.
                        local bodyv, headerv, urlv, reqbodyv
                        if R.type(req) == "table" then
                                bodyv = R.type(req.body) == "string" and req.body or nil
                                headerv = R.type(req.headers) == "table" and req.headers or {}
                                urlv = R.type(req.url) == "string" and req.url or nil
                                -- [SUPERZ] optional request-body pin: the FlowAuth
                                -- payload endpoint reuses one URL for all chunks,
                                -- only the token in the POST body differs
                                reqbodyv = R.type(req.reqbody) == "string" and req.reqbody or nil
                        else
                                local okp3, parsed3 = R.pcall(function() return R.json.decode(req) end)
                                bodyv, headerv, urlv = req, {}, nil
                                if okp3 and R.type(parsed3) == "table" and R.type(parsed3.body) == "string" then
                                        bodyv = parsed3.body
                                        urlv = parsed3.url
                                        if R.type(parsed3.headers) == "table" then headerv = parsed3.headers end
                                        if R.type(parsed3.reqbody) == "string" then reqbodyv = parsed3.reqbody end
                                end
                        end
                        local list = urls.__lrm_plant
                        if R.type(bodyv) ~= "string" then
                                R.print(MARK .. "PLANT-BAD (no body)")
                                R.print(SERVE_PAD)
                                return
                        end
                        if R.type(list) ~= "table" then list = {}; urls.__lrm_plant = list end
                        local replaced = false
                        if R.type(urlv) == "string" then
                                for i = 1, #list do
                                        local e = list[i]
                                        if R.type(e) == "table" and e.url == urlv
                                                and (e.reqbody or nil) == (reqbodyv or nil) then
                                                list[i] = { body = bodyv, headers = headerv, url = urlv, reqbody = reqbodyv }
                                                replaced = true
                                                break
                                        end
                                end
                        end
                        if not replaced then
                                R.insert(list, { body = bodyv, headers = headerv, url = urlv, reqbody = reqbodyv })
                        end
                        R.print(MARK .. "PLANT-OK " .. R.tostring(#bodyv) .. " entries="
                                .. R.tostring(#list) .. " url=" .. R.tostring(urlv ~= nil and #urlv or -1))
                        R.print(SERVE_PAD)
                        return
                end
                if mode == "fetch" then
                        R.print(MARK .. "ENVLOG-BEGIN")
                        local ok, js = R.pcall(function() return CHAIN.fetch(req, buf) end)
                        R.print(MARK .. "FETCH " .. (ok and js or ("error: " .. R.tostring(js))))
                        R.print(MARK .. "ENVLOG-END")
                        R.print(SERVE_PAD)
                        return
                end
                if CHAIN.fetchEnd then
                        CHAIN.fetchEnd()
                        CHAIN.fetchEnd = nil
                end
                CHAIN.fetch = nil
                CFG.force_req, CFG.force_buf = req, buf
                R.print(MARK .. "ENVLOG-BEGIN")
                local ok, js = R.pcall(CHAIN.dumpProtos)
                local fs = CHAIN.forceStats
                if fs then
                        R.print(R.fmt("%sFORCE calls=%d decoded=%d in %.1fs, %d buffer patches", MARK, fs.calls, fs.got,
                                R.clock() - fs.t0, fs.bufs or 0))
                end
                R.print(MARK .. "PROTOS " .. (ok and js or ("error: " .. R.tostring(js))))
                R.print(MARK .. "ENVLOG-END")
                R.print(SERVE_PAD)
        end
        return CHAIN.serve
end -- CHAIN.serve
-- Wall-clock watchdog around the whole run section.
--
-- A 15.1 polymorph that swallowed the anti-tamper response keeps spinning in
-- pure VM code: no environment call, so checkBudget() never runs, the trace is
-- never rendered, and the driver ends up killing the process with nothing to
-- show. Running the run section in its own coroutine lets a second coroutine
-- hold a real deadline and hand the run an abort when it expires.
--
-- `return <call>` is a tail call: it does not add a named local to this chunk,
-- which sits at Luau's 200-register limit.
return coroutine.wrap(function()
        local co = coroutine.create(runMain)
        local done = false
        local ok, res = coroutine.resume(co)
        while coroutine.status(co) ~= "dead" do
                if R.clock() > TIME_BUDGET + START then
                        if not R.wdTrip(co) then return end
                end
                ok, res = coroutine.resume(co)
                if coroutine.status(co) == "dead" then break end
                -- a resume returned with the thread still alive (it yielded):
                -- losing that suspension would drop the run, so stop driving and
                -- let the run render whatever it holds.
                if not (ok and res == ABORT) then return end
        end
end)()
