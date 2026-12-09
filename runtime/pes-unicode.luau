


local function makeUnicode(data)
    local library = table.clone(utf8)
    local function property(ranges, code)
        local lo, hi = 1, #ranges
        while lo <= hi do
            local mid = math.floor((lo + hi) / 2)
            local row = ranges[mid]
            if code < row[1] then hi = mid - 1
            elseif code > row[2] then lo = mid + 1
            else return row[3] end
        end
        return nil
    end
    local function decompose(code, out)
        local syllable = code - 0xAC00
        if syllable >= 0 and syllable < 11172 then
            out[#out + 1] = 0x1100 + math.floor(syllable / 588)
            out[#out + 1] = 0x1161 + math.floor(syllable % 588 / 28)
            if syllable % 28 ~= 0 then out[#out + 1] = 0x11A7 + syllable % 28 end
        elseif data.decomposition[code] then
            for _, part in ipairs(data.decomposition[code]) do decompose(part, out) end
        else out[#out + 1] = code end
    end
    local function compose(left, right)
        if left >= 0x1100 and left < 0x1113 and right >= 0x1161 and right < 0x1176 then
            return 0xAC00 + ((left - 0x1100) * 21 + right - 0x1161) * 28
        end
        if left >= 0xAC00 and left < 0xD7A4 and (left - 0xAC00) % 28 == 0 and right > 0x11A7 and right < 0x11C3 then
            return left + right - 0x11A7
        end
        return data.composition[left] and data.composition[left][right]
    end
    local function normalize(text, composed)
        if type(text) ~= "string" then error("string expected", 3) end
        local points = {}
        for _, code in utf8.codes(text) do
            if code >= 0xD800 and code <= 0xDFFF then error("invalid UTF-8 code", 3) end
            decompose(code, points)
        end
        
        for i = 2, #points do
            local ccc, j = data.combining[points[i]] or 0, i
            while ccc ~= 0 and j > 1 and (data.combining[points[j - 1]] or 0) > ccc do
                points[j], points[j - 1] = points[j - 1], points[j]
                j -= 1
            end
        end
        if composed and #points > 0 then
            local result, starter, lastClass = { points[1] }, 1, data.combining[points[1]] or 0
            for i = 2, #points do
                local code = points[i]
                local ccc = data.combining[code] or 0
                local combined = compose(result[starter], code)
                if combined and (lastClass == 0 or lastClass < ccc) then result[starter] = combined
                else
                    if ccc == 0 then starter = #result + 1 end
                    result[#result + 1], lastClass = code, ccc
                end
            end
            points = result
        end
        local result = {}
        for _, code in ipairs(points) do result[#result + 1] = utf8.char(code) end
        return table.concat(result)
    end
    function library.nfcnormalize(text) return normalize(text, true) end
    function library.nfdnormalize(text) return normalize(text, false) end
    function library.graphemes(text, first, last)
        if type(text) ~= "string" then error("string expected", 2) end
        first, last = first or 1, last or #text
        if type(first) ~= "number" or type(last) ~= "number" or first % 1 ~= 0 or last % 1 ~= 0 then
            error("integer byte offsets expected", 2)
        end
        if first < 0 then first = #text + first + 1 end
        if last < 0 then last = #text + last + 1 end
        if first < 1 or first > #text + 1 or last > #text then error("byte offset out of bounds", 2) end
        local slice, codes, positions, props, pictographic, indic = text:sub(first, last), {}, {}, {}, {}, {}
        for position, code in utf8.codes(slice) do
            if code >= 0xD800 and code <= 0xDFFF then error("invalid UTF-8 code", 2) end
            codes[#codes + 1], positions[#positions + 1] = code, first + position - 1
            props[#props + 1] = property(data.grapheme, code) or "Other"
            pictographic[#codes] = property(data.emoji, code) == true
            indic[#codes] = property(data.indic, code) or "None"
        end
        local function control(prop) return prop == "Control" or prop == "CR" or prop == "LF" end
        local starts = {}
        if #codes > 0 then starts[1] = positions[1] end
        local regional = props[1] == "Regional_Indicator" and 1 or 0
        for i = 2, #codes do
            local left, right, join = props[i - 1], props[i], false
            if left == "CR" and right == "LF" then join = true
            elseif control(left) or control(right) then join = false
            elseif left == "L" and (right == "L" or right == "V" or right == "LV" or right == "LVT") then join = true
            elseif (left == "LV" or left == "V") and (right == "V" or right == "T") then join = true
            elseif (left == "LVT" or left == "T") and right == "T" then join = true
            elseif right == "Extend" or right == "ZWJ" or right == "SpacingMark" or left == "Prepend" then join = true
            else
                if indic[i] == "Consonant" then
                    local j, linker = i - 1, false
                    while j >= 1 and (indic[j] == "Extend" or indic[j] == "Linker") do
                        linker = linker or indic[j] == "Linker"; j -= 1
                    end
                    join = linker and j >= 1 and indic[j] == "Consonant"
                end
                if not join and left == "ZWJ" and pictographic[i] then
                    local j = i - 2
                    while j >= 1 and props[j] == "Extend" do j -= 1 end
                    join = j >= 1 and pictographic[j]
                end
                if not join and left == "Regional_Indicator" and right == "Regional_Indicator" then join = regional % 2 == 1 end
            end
            if not join then starts[#starts + 1] = positions[i] end
            regional = right == "Regional_Indicator" and (regional + 1) or 0
        end
        local index = 0
        return function()
            index += 1
            local start = starts[index]
            if start then return start, (starts[index + 1] or (first + #slice)) - 1 end
        end
    end
    return library
end
return makeUnicode
