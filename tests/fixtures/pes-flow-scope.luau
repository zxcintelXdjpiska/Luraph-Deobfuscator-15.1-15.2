-- FlowVM v15.0
return (function(...)
  local local_0001 = 7
  local lll = 0x1_0
  local O0O = 0b1_001
  local I0I = "he" .. "llo"
  local function oOo(IIl, IIl)
    return IIl + lll
  end
  local function lOl(OOO)
    return function(III)
      return OOO + III
    end
  end
  local OOO = 0
  for lll = 1, 3 do
    OOO += lll
  end
  local III = "\000\255" .. "\001"
  local IlI = { [0xAF] = OOO }
  print(I0I, oOo(3, 5), lll, O0O, lOl(2)(4), string.char(0x41, 0x42), ...)
  print(local_0001, OOO, #III, string.byte(III, 2), IlI[175])
end)(9)
