


return function(clockMillis)
    local floor, format = math.floor, string.format
    local MIN, MAX = -17987443200000, 253402300799999
    local state = setmetatable({}, { __mode = "k" })
    local lib, methods = {}, {}
    local mt = { __type = "DateTime", __metatable = "The metatable is locked" }
    local function integer(n, default)
        if n == nil and default ~= nil then return default end
        if type(n) == "string" then n = tonumber(n) end
        if type(n) ~= "number" or n ~= n or math.abs(n) == math.huge then error("finite number expected", 3) end
        return floor(n)
    end
    local function leap(y) return y % 4 == 0 and (y % 100 ~= 0 or y % 400 == 0) end
    local lengths = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }
    local function days(y, m, d)
        y -= m <= 2 and 1 or 0
        local era = floor(y / 400)
        local yo = y - era * 400
        local mp = m + (m > 2 and -3 or 9)
        return era * 146097 + yo * 365 + floor(yo / 4) - floor(yo / 100) + floor((153 * mp + 2) / 5) + d - 1 - 719468
    end
    local function calendar(ms)
        local seconds = floor(ms / 1000)
        local date = floor(seconds / 86400)
        local z = date + 719468
        local era = floor(z / 146097)
        local doe = z - era * 146097
        local yo = floor((doe - floor(doe / 1460) + floor(doe / 36524) - floor(doe / 146096)) / 365)
        local y = yo + era * 400
        local doy = doe - (365 * yo + floor(yo / 4) - floor(yo / 100))
        local mp = floor((5 * doy + 2) / 153)
        local d = doy - floor((153 * mp + 2) / 5) + 1
        local m = mp + (mp < 10 and 3 or -9)
        y += m <= 2 and 1 or 0
        local time = seconds % 86400
        return { Year = y, Month = m, Day = d, Hour = floor(time / 3600),
            Minute = floor(time / 60) % 60, Second = time % 60, Millisecond = ms % 1000 }, date
    end
    local function timestamp(self)
        local ms = state[self]
        if ms == nil then error("DateTime expected", 3) end
        return ms
    end
    local function make(ms)
        if ms < MIN or ms > MAX then error("DateTime timestamp outside years 1400..9999", 3) end
        local value = newproxy(true)
        local proxyMT = getmetatable(value)
        for k, v in pairs(mt) do proxyMT[k] = v end
        state[value] = ms
        return value
    end
    function lib.fromUnixTimestamp(n) return make(integer(n) * 1000) end
    function lib.fromUnixTimestampMillis(n) return make(integer(n)) end
    function lib.fromUniversalTime(y, m, d, h, mi, s, ms)
        y, m, d = integer(y, 1970), integer(m, 1), integer(d, 1)
        if y < 1400 or y > 9999 or m < 1 or m > 12 then error("invalid DateTime date", 2) end
        if d < 1 or d > lengths[m] + (m == 2 and leap(y) and 1 or 0) then error("invalid DateTime day", 2) end
        h, mi, s, ms = integer(h, 0), integer(mi, 0), integer(s, 0), integer(ms, 0)
        return make(((days(y, m, d) * 24 + h) * 60 + mi) * 60000 + s * 1000 + ms)
    end
    lib.fromLocalTime = lib.fromUniversalTime
    function lib.now() return make(integer(clockMillis and clockMillis() or os.time() * 1000)) end
    function lib.fromIsoDate(text)
        if type(text) ~= "string" then error("string expected", 2) end
        local y, m, d, h, mi, s, rest = text:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)(.*)$")
        if not y then return nil end
        y, m, d, h, mi, s = tonumber(y), tonumber(m), tonumber(d), tonumber(h), tonumber(mi), tonumber(s)
        if h > 23 or mi > 59 or s > 59 then return nil end
        local ms = 0
        if rest:sub(1, 1) == "." then
            local fraction, suffix = rest:match("^%.(%d+)(.*)$")
            if not fraction then return nil end
            ms, rest = tonumber((fraction .. "000"):sub(1, 3)), suffix
        end
        local offset = 0
        if rest ~= "Z" then
            local sign, oh, om = rest:match("^([+-])(%d%d):(%d%d)$")
            if not sign then return nil end
            oh, om = tonumber(oh), tonumber(om)
            if oh > 23 or om > 59 then return nil end
            offset = (oh * 60 + om) * 60000 * (sign == "+" and 1 or -1)
        end
        local ok, value = pcall(function()
            local utc = lib.fromUniversalTime(y, m, d, h, mi, s, ms)
            return make(timestamp(utc) - offset)
        end)
        return ok and value or nil
    end
    function methods.ToUniversalTime(self) return (calendar(timestamp(self))) end
    methods.ToLocalTime = methods.ToUniversalTime
    function methods.ToIsoDate(self)
        local t = calendar(timestamp(self))
        local fraction = t.Millisecond == 0 and "" or format(".%03d", t.Millisecond)
        return format("%04d-%02d-%02dT%02d:%02d:%02d%sZ", t.Year, t.Month, t.Day, t.Hour, t.Minute, t.Second, fraction)
    end
    local months = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" }
    local weekdays = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" }
    local composites = { LT = "h:mm A", LTS = "h:mm:ss A", L = "MM/DD/YYYY", l = "M/D/YYYY",
        LL = "MMMM D, YYYY", ll = "MMM D, YYYY", LLL = "MMMM D, YYYY h:mm A", lll = "MMM D, YYYY h:mm A",
        LLLL = "dddd, MMMM D, YYYY h:mm A", llll = "ddd, MMM D, YYYY h:mm A" }
    local tokens = { "LLLL", "llll", "LTS", "LLL", "lll", "LT", "LL", "ll", "L", "l",
        "YYYY", "YY", "MMMM", "MMM", "MM", "M", "DDDD", "DDD", "DD", "D",
        "dddd", "ddd", "dd", "d", "HH", "H", "hh", "h", "mm", "m", "ss", "s", "SSS", "SS", "S", "A", "a" }
    function methods.FormatUniversalTime(self, pattern, locale)
        if type(pattern) ~= "string" or type(locale) ~= "string" then error("format and locale strings expected", 2) end
        locale = locale:lower()
        if locale ~= "en-us" and locale ~= "en" and locale ~= "en-gb" then
            error("unsupported DateTime formatting locale: " .. locale, 2)
        end
        local t, date = calendar(timestamp(self))
        local weekday = weekdays[(date + 4) % 7 + 1]
        local doy = date - days(t.Year, 1, 1) + 1
        local hour12 = (t.Hour + 11) % 12 + 1
        local values = { YYYY = format("%04d", t.Year), YY = format("%02d", t.Year % 100),
            MMMM = months[t.Month], MMM = months[t.Month]:sub(1, 3), MM = format("%02d", t.Month), M = t.Month,
            DDDD = format("%03d", doy), DDD = doy, DD = format("%02d", t.Day), D = t.Day,
            dddd = weekday, ddd = weekday:sub(1, 3), dd = weekday:sub(1, 2), d = (date + 4) % 7,
            HH = format("%02d", t.Hour), H = t.Hour, hh = format("%02d", hour12), h = hour12,
            mm = format("%02d", t.Minute), m = t.Minute, ss = format("%02d", t.Second), s = t.Second,
            SSS = format("%03d", t.Millisecond), SS = format("%02d", floor(t.Millisecond / 10)), S = floor(t.Millisecond / 100),
            A = t.Hour < 12 and "AM" or "PM", a = t.Hour < 12 and "am" or "pm" }
        local function render(p)
            local out, i = {}, 1
            while i <= #p do
                local close = p:sub(i, i) == "[" and p:find("]", i + 1, true)
                if close then out[#out + 1] = p:sub(i + 1, close - 1); i = close + 1
                elseif p:sub(i, i) == "\\" and i < #p then out[#out + 1] = p:sub(i + 1, i + 1); i += 2
                else
                    local matched = false
                    for _, token in ipairs(tokens) do
                        if p:sub(i, i + #token - 1) == token then
                            local composite = composites[token]
                            if locale == "en-gb" and (token == "L" or token == "l") then composite = token == "L" and "DD/MM/YYYY" or "D/M/YYYY" end
                            out[#out + 1] = composite and render(composite) or tostring(values[token])
                            i += #token; matched = true; break
                        end
                    end
                    if not matched then out[#out + 1] = p:sub(i, i); i += 1 end
                end
            end
            return table.concat(out)
        end
        return render(pattern)
    end
    methods.FormatLocalTime = methods.FormatUniversalTime
    mt.__index = function(self, key)
        local ms = timestamp(self)
        if key == "UnixTimestamp" then return floor(ms / 1000) end
        if key == "UnixTimestampMillis" then return ms end
        if methods[key] then return methods[key] end
        error(tostring(key) .. " is not a valid member of DateTime", 2)
    end
    mt.__newindex = function() error("DateTime is read only", 2) end
    mt.__eq = function(a, b) return state[a] ~= nil and state[a] == state[b] end
    mt.__tostring = function(self) return format("%.0f", floor(timestamp(self) / 1000)) end
    return lib, function(value) return state[value] ~= nil end, methods
end
