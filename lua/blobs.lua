local function trim(s)
    return (tostring(s):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function split_csv(s)
    local out = {}
    for part in tostring(s):gmatch("[^,]+") do
        local token = trim(part)
        if #token > 0 then
            out[#out + 1] = token
        end
    end
    return out
end

local function add_host_splits(plan, value)
    for _, pos in ipairs(split_csv(value)) do
        plan.splits[#plan.splits + 1] = pos
    end
end

local function find_tls_record_offset(payload)
    if #payload < 6 then return nil end
    if payload:byte(1) ~= 0x16 or payload:byte(2) ~= 0x03 then return nil end
    local record_body = #payload - 5
    if record_body < 2 then return nil end
    local start = umbranet.find_host_range(payload)
    if start and start >= 6 and start <= #payload then
        local offset = start - 5
        if offset >= 1 and offset < record_body then
            return offset
        end
    end
    local mid = math.floor(record_body / 2)
    if mid >= 1 and mid < record_body then
        return mid
    end
    return nil
end

function lua_desync(blob, args, fooling, repeats, payload, raw, outbound, server_ttl)
    local plan = {
        splits = {},
        fooling = {},
        disorder = false,
        fake = false,
        fake_repeats = 1,
        ip_id_zero = false,
        fake_each_part = false,
    }
    local touched = false

    for _, raw_arg in ipairs(args) do
        local arg = trim(raw_arg)
        if arg == "fake" then
            plan.fake = true
            plan.fake_repeats = math.max(1, tonumber(repeats) or 1)
            touched = true
        elseif arg == "tls" then
            local tcp = umbranet.tcp_payload(raw)
            if tcp then
                local offset = find_tls_record_offset(tcp)
                if offset then
                    plan.tls_record_split = offset
                    touched = true
                end
            end
        elseif arg == "disorder" then
            plan.disorder = true
            plan.splits[#plan.splits + 1] = "sld"
            touched = true
        elseif arg == "multidisorder" then
            plan.multidisorder = true
            plan.disorder = true
            plan.splits[#plan.splits + 1] = "sld"
            touched = true
        elseif arg == "fakeeachpart" or arg == "fakedsplit" then
            plan.fake_each_part = true
            touched = true
        elseif arg == "fakeddisorder" then
            plan.fakeddisorder = true
            touched = true
        elseif arg == "hostfakesplit" then
            plan.host_fake_split = {}
            touched = true
        elseif arg == "ipidzero" then
            plan.ip_id_zero = true
            touched = true
        else
            local key, value = arg:match("^(%w+):(.*)$")
            if key == "split" or key == "multisplit" then
                add_host_splits(plan, value)
                touched = true
            elseif key == "disorder" then
                plan.disorder = true
                add_host_splits(plan, value)
                touched = true
            elseif key == "multidisorder" then
                plan.multidisorder = true
                plan.disorder = true
                add_host_splits(plan, value)
                touched = true
            elseif key == "tls_mod" then
                local tm = {}
                for _, token in ipairs(split_csv(value)) do
                    if token == "rnd" or token == "dupsid" or token == "rndsni" or token == "padencap" then
                        tm[token] = true
                    else
                        local mk, mv = token:match("^([%w_]+)=(.*)$")
                        if mk == "sni" and mv and #mv > 0 then
                            tm.sni = mv
                        end
                    end
                end
                plan.tls_mod = tm
                touched = true
            elseif key == "tlsrecordsplit" then
                local offset = tonumber(value)
                if offset then
                    plan.tls_record_split = math.max(0, math.floor(offset))
                    touched = true
                end
            elseif key == "seqovl" then
                local size = tonumber(value)
                if size then
                    plan.seq_overlap = math.max(1, math.floor(size))
                    touched = true
                end
            elseif key == "host" then
                plan.host_fake_split = plan.host_fake_split or {}
                plan.host_fake_split.host = value
                touched = true
            elseif key == "midhost" then
                plan.host_fake_split = plan.host_fake_split or {}
                plan.host_fake_split.midhost = value
                touched = true
            elseif key == "disorder_after" then
                plan.host_fake_split = plan.host_fake_split or {}
                plan.host_fake_split.disorder_after = value
                touched = true
            elseif key == "fooling" then
                for _, token in ipairs(split_csv(value)) do
                    plan.fooling[#plan.fooling + 1] = token
                end
                touched = true
            end
        end
    end

    for _, token in ipairs(fooling) do
        plan.fooling[#plan.fooling + 1] = token
    end

    if #payload > 0 then
        plan.fake_payload = payload
        if #plan.splits == 0 and not plan.fake and not plan.tls_record_split then
            plan.fake = true
            plan.fake_repeats = math.max(1, tonumber(repeats) or 1)
        end
        touched = true
    end

    if not touched then
        return { raw }
    end

    local packets = umbranet.apply_plan(raw, plan)
    if type(packets) == "table" then
        return packets
    end
    return { raw }
end
