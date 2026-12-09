-- Durable journal independent of the recursive final renderer. Never walk
-- script-owned tables/metatables or call their tostring hooks. Padding flushes
-- the VM's buffered stdout before control returns to the script.
function CHAIN.describe(v)
	local info = INFO[v]
	if info then return "proxy#" .. info.id .. "(" .. R.tostring(info.name or info.hint or info.key or info.tname or "value") .. ")" end
	local t = R.type(v)
	if t == "string" then return R.fmt("%q", R.sub(v, 1, 512)) end
	if t == "number" or t == "boolean" or t == "nil" then return R.tostring(v) end
	return "<" .. t .. ">"
end
function CHAIN.event(kind, detail)
	if not CFG.lph_journal then return end
	checkBudget()
	CHAIN.eventCount = (CHAIN.eventCount or 0) + 1
	if CHAIN.eventCount > (CFG.max_events or 20000) then
		ABORT_REASON = "detailed event limit reached"
		R.error(ABORT, 0)
	end
	detail = R.sub(detail, 1, 2048)
	detail = R.gsub(detail, "\1(%d+)\2", function(id)
		local p = BYID[R.tonumber(id)]
		return p and CHAIN.describe(p) or ("proxy#" .. id)
	end)
	detail = R.gsub(detail, "\3(%d+)\4", "callback#%1")
	local hex = R.gsub(detail, ".", function(c) return R.fmt("%02x", R.byte(c)) end)
	R.print("\0LPH " .. CHAIN.eventCount .. "\t" .. kind .. "\t" .. #STACK .. "\t" .. hex .. "\n" .. R.rep(" ", 8192))
end
local PMT = {}

	if CFG.lph_journal and R.type(src) == "string" then
		CHAIN.event("loadstring", "source bytes=" .. #src .. "; name=" .. CHAIN.describe(chunkname))
		CHAIN.loadedSources = CHAIN.loadedSources or {}
		local key = srcKey(src)
		if CHAIN.loadedSources[key] ~= src then
			CHAIN.loadedBytes = (CHAIN.loadedBytes or 0) + #src
			if #src > 8 * 1024 * 1024 or CHAIN.loadedBytes > 16 * 1024 * 1024 then
				ABORT_REASON = "decoded source byte limit reached"
				R.error(ABORT, 0)
			end
			CHAIN.loadedSources[key] = src
			CHAIN.loadedCount = (CHAIN.loadedCount or 0) + 1
			for at = 1, math.max(1, #src), 1024 do
				local hex = R.gsub(R.sub(src, at, at + 1023), ".", function(c) return R.fmt("%02x", R.byte(c)) end)
				R.print("\0LPH-CHUNK " .. CHAIN.loadedCount .. "\t" .. at .. "\t" .. hex .. "\n" .. R.rep(" ", 8192))
			end
		end
	end
	if isP(src) then

-- Preserve the original runtime verdict BEFORE recursive rendering/end hooks.
-- A renderer C-stack failure must not hide a script's earlier stopping reason.
if CFG.lph_journal then
	local raw = R.gsub(R.sub(status, 1, 16000), ".", function(c) return R.fmt("%02x", R.byte(c)) end)
	R.print("\0LPH-HOOKS " .. (CHAIN.ignoredHookReads or 0) .. "\n\0LPH-STATUS " .. raw .. "\n" .. R.rep(" ", 8192))
end
local body = render()