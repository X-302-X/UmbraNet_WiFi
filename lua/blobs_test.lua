local function assert_true(condition, message)
    if not condition then
        error(message, 2)
    end
end

assert_true(type(lua_desync) == "function", "lua_desync is not defined")
assert_true(type(FIXTURE_HTTP) == "string", "FIXTURE_HTTP global is not set")

local passthrough = lua_desync("blobs", {}, {}, 1, "", FIXTURE_HTTP, true, 64)
assert_true(type(passthrough) == "table", "passthrough must return a table")
assert_true(#passthrough == 1, "passthrough must return exactly one packet")
assert_true(passthrough[1] == FIXTURE_HTTP, "passthrough must return the original packet")

local split = lua_desync("blobs", { "split:sld" }, {}, 1, "", FIXTURE_HTTP, true, 64)
assert_true(#split == 2, "split:sld must produce 2 packets, got " .. tostring(#split))

local disorder = lua_desync("blobs", { "disorder:sld" }, {}, 1, "", FIXTURE_HTTP, true, 64)
assert_true(#disorder == 2, "disorder:sld must produce 2 packets, got " .. tostring(#disorder))

local fake = lua_desync("blobs", { "fake" }, { "ttl:6" }, 2, "", FIXTURE_HTTP, true, 64)
assert_true(#fake == 3, "fake with repeats=2 must produce 3 packets, got " .. tostring(#fake))
assert_true(fake[1] ~= FIXTURE_HTTP, "fake packet must differ from the original")
assert_true(fake[1]:byte(9) == 6, "fake packet must carry TTL 6, got " .. tostring(fake[1]:byte(9)))

local fake_ts = lua_desync("blobs", { "fake" }, { "tcpts:-600000" }, 1, "", FIXTURE_HTTP, true, 64)
assert_true(#fake_ts == 2, "tcpts fake must produce 2 packets, got " .. tostring(#fake_ts))

local payload = lua_desync("blobs", { "fake" }, { "badsum" }, 1, "CUSTOM", FIXTURE_HTTP, true, 64)
assert_true(#payload == 2, "fake with custom payload must produce 2 packets, got " .. tostring(#payload))
assert_true(payload[1]:sub(-6) == "CUSTOM", "fake packet must carry the custom payload")

local order = lua_desync("blobs", { "fakeddisorder" }, {}, 1, "", FIXTURE_HTTP, true, 64)
assert_true(#order >= 2, "fakeddisorder must produce segments, got " .. tostring(#order))

umbranet.log("blobs_test passed")
