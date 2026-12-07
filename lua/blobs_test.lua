-- Тест Lua-скрипта (для GitHub Actions)
-- Адаптировано под Rust-движок (UmbraNet_WiFi / UN_DPI_Source)

-- Функция десинхронизации (вызывается из Rust `execute_desync`)
-- Параметры: blob, args, fooling, repeats, payload, raw, outbound, server_ttl
function lua_desync_test(blob, args, fooling, repeats, payload, raw, outbound, server_ttl)
    -- 1. Анализируем аргументы (например, ["tls", "split", "ttl", "6", "payload"])
    local mode = args[1] or "default"
    local split_pos = args[2] or "Sld"
    local ttl = tonumber(args[3]) or 64
    local payload_type = args[5] or "none"

    -- 2. Применяем десинхронизацию (адаптировано под Rust-движок)
    -- В реальном коде здесь будет вызов Rust-функций через C-интерфейс
    -- Например: `apply_desync(raw, plan)` или `build_fake_tcp(raw, fooling, payload)`

    local result = {}

    -- Пример: TLS Split (как в manual.en.md)
    if mode == "tls" then
        -- Разрезаем TLS ClientHello на несколько записей (адаптировано под Rust)
        -- В реальном коде: `split_tls_record(payload, split_pos)`
        table.insert(result, raw) -- Заглушка: возвращаем исходный пакет
    end

    -- Пример: TTL Fake (как в PR #18202)
    if mode == "ttl" then
        -- Устанавливаем TTL (адаптировано под Rust)
        -- В реальном коде: `build_fake_tcp(raw, {Fooling::Ttl(ttl)}, payload)`
        table.insert(result, raw) -- Заглушка
    end

    -- Пример: Payload Fake (как в manual.en.md)
    if payload_type ~= "none" then
        -- Генерируем фейковый payload (адаптировано под Rust)
        -- В реальном коде: `build_fake_tcp(raw, fooling, payload)`
        table.insert(result, raw) -- Заглушка
    end

    -- 3. Возвращаем список пакетов (как в Rust `Result<Vec<Vec<u8>>, DesyncError>`)
    return result
end

-- Тест (для GitHub Actions)
function test_lua_desync()
    local raw = { 0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02 }
    local result = lua_desync_test("blobs", {"tls", "split", "ttl", "6", "payload"}, {}, 1, {}, raw, true, 64)
    assert(#result == 1, "Ошибка: должно быть 1 пакет")
    print("Тест lua_desync пройден!")
end

-- Запускаем тест (если запущен из GitHub Actions)
if os.getenv("GITHUB_ACTIONS") then
    test_lua_desync()
end
