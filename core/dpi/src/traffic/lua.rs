use std::fs;
use std::path::PathBuf;

use mlua::{Function, Lua, Table, Value};

use crate::strategy::StrategyFooling;
use crate::traffic::desync::{
    apply_desync, auto_ttl, find_host_range, DesyncError, DesyncPlan, Fooling,
    MAX_DESYNC_PACKETS, SplitPos,
};
use crate::traffic::packet::parse_ip;

const MAX_SCRIPT_BYTES: u64 = 256 * 1024;

fn valid_blob(blob: &str) -> bool {
    !blob.is_empty()
        && blob.len() <= 64
        && blob
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn split_token(token: &str) -> Option<SplitPos> {
    let base_token = |name: &str| -> Option<SplitPos> {
        match name {
            "host" => Some(SplitPos::Host),
            "endhost" | "end_host" => Some(SplitPos::EndHost),
            "sld" => Some(SplitPos::Sld),
            "sld_start" => Some(SplitPos::SldStart),
            "midsld" => Some(SplitPos::MidSld),
            "method" => Some(SplitPos::Method),
            "mid" => Some(SplitPos::Mid),
            _ => None,
        }
    };
    if let Some(base) = base_token(token) {
        return Some(base);
    }
    if let Some(n) = token
        .strip_prefix("offset:")
        .and_then(|v| v.parse::<usize>().ok())
    {
        return Some(SplitPos::Offset(n));
    }
    // Маркеры с дельтой zapret2: `sld+3`, `endhost-1`, `midsld+2`, …
    for (idx, ch) in token.char_indices() {
        if ch == '+' || ch == '-' {
            if idx == 0 {
                continue;
            }
            let (name, suffix) = token.split_at(idx);
            let Some(base) = base_token(name) else {
                continue;
            };
            let Ok(n) = suffix[1..].parse::<usize>() else {
                continue;
            };
            let plus = ch == '+';
            return Some(match (base, plus) {
                (SplitPos::Host, true) => SplitPos::HostPlus(n),
                (SplitPos::Host, false) => SplitPos::HostMinus(n),
                (SplitPos::EndHost, true) => SplitPos::EndHostPlus(n),
                (SplitPos::EndHost, false) => SplitPos::EndHostMinus(n),
                (SplitPos::Sld, true) => SplitPos::SldPlus(n),
                (SplitPos::Sld, false) => SplitPos::SldMinus(n),
                (SplitPos::SldStart, true) => SplitPos::SldStartPlus(n),
                (SplitPos::SldStart, false) => SplitPos::SldStartMinus(n),
                (SplitPos::MidSld, true) => SplitPos::MidSldPlus(n),
                (SplitPos::MidSld, false) => SplitPos::MidSldMinus(n),
                _ => return None,
            });
        }
    }
    // Число без префикса — абсолютное смещение (как `pos=1` в zapret2).
    token.parse::<usize>().ok().map(SplitPos::Offset)
}

fn fooling_token(token: &str, server_ttl: Option<u8>) -> Option<Fooling> {
    match token {
        "badsum" => Some(Fooling::BadSum),
        "md5sig" => Some(Fooling::Md5Sig),
        "ipidzero" | "ip_id_zero" => Some(Fooling::IpIdZero),
        _ => {
            if let Some(n) = token.strip_prefix("ttl:") {
                return n.parse::<u8>().ok().map(Fooling::Ttl);
            }
            if let Some(n) = token.strip_prefix("badseq:") {
                return n.parse::<i32>().ok().map(Fooling::BadSeq);
            }
            if let Some(n) = token.strip_prefix("badack:") {
                return n.parse::<i32>().ok().map(Fooling::BadAck);
            }
            if let Some(n) = token.strip_prefix("tcpts:") {
                return n.parse::<i32>().ok().map(Fooling::TcpTs);
            }
            if let Some(rest) = token.strip_prefix("autottl:") {
                let mut parts = rest.split(',');
                let delta: u8 = parts.next()?.parse().ok()?;
                let min: u8 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
                let max: u8 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(32);
                let ttl = server_ttl
                    .map(|st| auto_ttl(st, delta, min, max))
                    .unwrap_or(min.max(1));
                return Some(Fooling::Ttl(ttl));
            }
            None
        }
    }
}

fn strategy_fooling_token(f: &StrategyFooling) -> Option<String> {
    match f {
        StrategyFooling::Ttl(t) => Some(format!("ttl:{t}")),
        StrategyFooling::AutoTtl { delta, min, max } => {
            Some(format!("autottl:{delta},{min},{max}"))
        }
        StrategyFooling::BadSum => Some("badsum".to_string()),
        StrategyFooling::BadSeq(d) => Some(format!("badseq:{d}")),
        StrategyFooling::BadAck(d) => Some(format!("badack:{d}")),
        StrategyFooling::IpIdZero => Some("ipidzero".to_string()),
        StrategyFooling::Md5Sig => Some("md5sig".to_string()),
        StrategyFooling::TcpTs(n) => Some(format!("tcpts:{n}")),
        StrategyFooling::LuaDesync { .. } => None,
    }
}

fn plan_from_table(table: &Table, server_ttl: Option<u8>) -> Result<DesyncPlan, String> {
    let mut plan = DesyncPlan {
        splits: Vec::new(),
        disorder: false,
        fake: false,
        fake_repeats: 1,
        fooling: Vec::new(),
        fake_payload: Vec::new(),
        tls_record_split: None,
        seq_overlap: None,
        overlap_pattern: Vec::new(),
        ip_id_zero: false,
        fake_each_part: false,
        fake_each_part_reversed: false,
        host_fake_split: None,
        tls_sni: None,
        multidisorder: false,
        tls_mod: None,
        tcpseg: None,
        extra_fakes: Vec::new(),
    };

    if let Some(v) = table.get::<Option<bool>>("disorder").map_err(|e| e.to_string())? {
        plan.disorder = v;
    }
    if let Some(v) = table
        .get::<Option<bool>>("multidisorder")
        .map_err(|e| e.to_string())?
    {
        plan.multidisorder = v;
        if v {
            plan.disorder = true;
        }
    }
    if let Some(tm) = table.get::<Option<Table>>("tls_mod").map_err(|e| e.to_string())? {
        let get_bool = |key: &str| -> Result<bool, String> {
            tm.get::<Option<bool>>(key)
                .map_err(|e| e.to_string())
                .map(|v| v.unwrap_or(false))
        };
        plan.tls_mod = Some(crate::traffic::desync::TlsModOptions {
            rnd: get_bool("rnd")?,
            dupsid: get_bool("dupsid")?,
            rndsni: get_bool("rndsni")?,
            sni: tm.get::<Option<String>>("sni").map_err(|e| e.to_string())?,
            padencap: get_bool("padencap")?,
        });
    }
    if let Some(v) = table.get::<Option<bool>>("fake").map_err(|e| e.to_string())? {
        plan.fake = v;
    }
    if let Some(v) = table
        .get::<Option<u64>>("fake_repeats")
        .map_err(|e| e.to_string())?
    {
        plan.fake_repeats = v.clamp(1, u8::MAX as u64) as u8;
    }
    if let Some(v) = table
        .get::<Option<u64>>("tls_record_split")
        .map_err(|e| e.to_string())?
    {
        plan.tls_record_split = Some(v as usize);
    }
    if let Some(v) = table
        .get::<Option<u64>>("seq_overlap")
        .map_err(|e| e.to_string())?
    {
        plan.seq_overlap = Some(v as usize);
    }
    if let Some(v) = table
        .get::<Option<bool>>("ip_id_zero")
        .map_err(|e| e.to_string())?
    {
        plan.ip_id_zero = v;
    }
    if let Some(v) = table
        .get::<Option<bool>>("fake_each_part")
        .map_err(|e| e.to_string())?
    {
        plan.fake_each_part = v;
    }
    if let Some(v) = table
        .get::<Option<bool>>("fakeddisorder")
        .map_err(|e| e.to_string())?
    {
        if v {
            plan.fake_each_part = true;
            plan.fake_each_part_reversed = true;
        }
    }
    if let Some(v) = table
        .get::<Option<Table>>("host_fake_split")
        .map_err(|e| e.to_string())?
    {
        let host_template: Option<String> = v.get("host").map_err(|e| e.to_string())?;
        let midhost: Option<String> = v.get("midhost").map_err(|e| e.to_string())?;
        let disorder_after: Option<String> =
            v.get("disorder_after").map_err(|e| e.to_string())?;
        let nofake1: bool = v.get::<Option<bool>>("nofake1").map_err(|e| e.to_string())?.unwrap_or(false);
        let nofake2: bool = v.get::<Option<bool>>("nofake2").map_err(|e| e.to_string())?.unwrap_or(false);
        plan.host_fake_split = Some(crate::traffic::desync::HostFakeSplitPlan {
            host_template,
            midhost: midhost.as_deref().and_then(split_token),
            disorder_after: disorder_after.as_deref().and_then(|token| {
                if token == "-1" {
                    Some(crate::traffic::desync::SplitPos::Offset(usize::MAX))
                } else {
                    split_token(token)
                }
            }),
            nofake1,
            nofake2,
        });
    }
    if let Some(v) = table.get::<Option<mlua::String>>("fake_payload").map_err(|e| e.to_string())? {
        plan.fake_payload = v.as_bytes().to_vec();
    }
    if let Some(v) = table
        .get::<Option<mlua::String>>("overlap_pattern")
        .map_err(|e| e.to_string())?
    {
        plan.overlap_pattern = v.as_bytes().to_vec();
    }
    if let Some(list) = table.get::<Option<Table>>("splits").map_err(|e| e.to_string())? {
        for item in list.sequence_values::<String>() {
            let token = item.map_err(|e| e.to_string())?;
            let pos = split_token(token.trim())
                .ok_or_else(|| format!("unknown split position: {token}"))?;
            plan.splits.push(pos);
        }
    }
    if let Some(list) = table.get::<Option<Table>>("fooling").map_err(|e| e.to_string())? {
        for item in list.sequence_values::<String>() {
            let token = item.map_err(|e| e.to_string())?;
            let f = fooling_token(token.trim(), server_ttl)
                .ok_or_else(|| format!("unknown fooling: {token}"))?;
            plan.fooling.push(f);
        }
    }
    Ok(plan)
}

fn bind_umbranet(lua: &Lua, server_ttl: Option<u8>) -> mlua::Result<()> {
    let umbranet = lua.create_table()?;

    let apply = lua.create_function(move |lua, (raw, plan): (mlua::String, Table)| {
        let plan = plan_from_table(&plan, server_ttl)
            .map_err(mlua::Error::RuntimeError)?;
        let packets = apply_desync(&raw.as_bytes(), &plan)
            .map_err(|e| mlua::Error::RuntimeError(format!("{e:?}")))?;
        let out = lua.create_table()?;
        for (i, packet) in packets.iter().enumerate() {
            out.set(i + 1, lua.create_string(packet)?)?;
        }
        Ok(out)
    })?;
    umbranet.set("apply_plan", apply)?;

    let find = lua.create_function(|_, payload: mlua::String| -> mlua::Result<mlua::MultiValue> {
        match find_host_range(&payload.as_bytes()) {
            Some((start, end)) => Ok(mlua::MultiValue::from_vec(vec![
                Value::Integer(start as i64),
                Value::Integer(end as i64),
            ])),
            None => Ok(mlua::MultiValue::new()),
        }
    })?;
    umbranet.set("find_host_range", find)?;

    let payload_fn = lua.create_function(|lua, raw: mlua::String| -> mlua::Result<Value> {
        match parse_ip(&raw.as_bytes()) {
            Ok(packet) => Ok(Value::String(lua.create_string(packet.payload)?)),
            Err(_) => Ok(Value::Nil),
        }
    })?;
    umbranet.set("tcp_payload", payload_fn)?;

    let auto = lua.create_function(move |_, (delta, min, max): (u8, u8, u8)| {
        Ok(server_ttl
            .map(|st| auto_ttl(st, delta, min, max))
            .unwrap_or(min.max(1)))
    })?;
    umbranet.set("auto_ttl", auto)?;

    let log = lua.create_function(|_, msg: String| {
        eprintln!("[lua-desync] {msg}");
        Ok(())
    })?;
    umbranet.set("log", log)?;

    lua.globals().set("umbranet", umbranet)?;
    Ok(())
}

fn script_path(blob: &str) -> Option<PathBuf> {
    if !valid_blob(blob) {
        return None;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("UMBRANET_LUA_DIR") {
        candidates.push(PathBuf::from(dir).join(format!("{blob}.lua")));
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest.join("../../lua").join(format!("{blob}.lua")));
    candidates.push(manifest.join("../lua").join(format!("{blob}.lua")));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("lua").join(format!("{blob}.lua")));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("lua").join(format!("{blob}.lua")));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn execute_desync(
    blob: &str,
    args: &[String],
    fooling: &[StrategyFooling],
    repeats: u8,
    payload: &[u8],
    raw: &[u8],
    outbound: bool,
    server_ttl: Option<u8>,
) -> Result<Vec<Vec<u8>>, DesyncError> {
    let path = script_path(blob).ok_or(DesyncError::InvalidConfig)?;
    let size = fs::metadata(&path).map_err(|_| DesyncError::InvalidConfig)?.len();
    if size > MAX_SCRIPT_BYTES {
        return Err(DesyncError::InvalidConfig);
    }
    let content = fs::read_to_string(&path).map_err(|_| DesyncError::InvalidConfig)?;

    let lua = Lua::new();
    bind_umbranet(&lua, server_ttl).map_err(|e| {
        eprintln!("[lua-desync] failed to bind primitives: {e}");
        DesyncError::InvalidConfig
    })?;
    lua.load(&content)
        .set_name(path.to_string_lossy().into_owned())
        .exec()
        .map_err(|e| {
            eprintln!("[lua-desync] failed to load {blob}.lua: {e}");
            DesyncError::InvalidConfig
        })?;

    let func: Function = lua.globals().get("lua_desync").map_err(|_| {
        eprintln!("[lua-desync] {blob}.lua does not define lua_desync");
        DesyncError::InvalidConfig
    })?;

    let args_tbl = lua.create_table().map_err(|_| DesyncError::InvalidConfig)?;
    for (i, arg) in args.iter().enumerate() {
        args_tbl.set(i + 1, arg.as_str()).map_err(|_| DesyncError::InvalidConfig)?;
    }
    let fooling_tbl = lua.create_table().map_err(|_| DesyncError::InvalidConfig)?;
    for (i, token) in fooling.iter().filter_map(strategy_fooling_token).enumerate() {
        fooling_tbl.set(i + 1, token).map_err(|_| DesyncError::InvalidConfig)?;
    }

    let raw_s = lua.create_string(raw).map_err(|_| DesyncError::InvalidConfig)?;
    let payload_s = lua.create_string(payload).map_err(|_| DesyncError::InvalidConfig)?;

    let result: Value = func
        .call((blob, args_tbl, fooling_tbl, repeats, payload_s, raw_s, outbound, server_ttl))
        .map_err(|e| {
            eprintln!("[lua-desync] lua_desync in {blob}.lua failed: {e}");
            DesyncError::InvalidConfig
        })?;

    let packets = match result {
        Value::Nil => vec![raw.to_vec()],
        Value::Table(table) => {
            let mut out = Vec::with_capacity(table.len().unwrap_or(0) as usize);
            for item in table.sequence_values::<mlua::String>() {
                out.push(item.map_err(|_| DesyncError::InvalidConfig)?.as_bytes().to_vec());
            }
            out
        }
        _ => return Err(DesyncError::InvalidConfig),
    };

    if packets.len() > MAX_DESYNC_PACKETS {
        return Err(DesyncError::TooManyPackets);
    }
    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_http_packet() -> Vec<u8> {
        let payload = b"GET /resource HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut raw = vec![0u8; 20 + 20 + payload.len()];
        raw[0] = 0x45;
        raw[2..4].copy_from_slice(&((20 + 20 + payload.len()) as u16).to_be_bytes());
        raw[8] = 64;
        raw[9] = 6;
        raw[12..16].copy_from_slice(&[192, 168, 0, 1]);
        raw[16..20].copy_from_slice(&[93, 184, 216, 34]);
        raw[20..22].copy_from_slice(&12345u16.to_be_bytes());
        raw[22..24].copy_from_slice(&80u16.to_be_bytes());
        raw[24..28].copy_from_slice(&1000u32.to_be_bytes());
        raw[32] = 5 << 4;
        raw[33] = 0x18;
        raw[34..36].copy_from_slice(&65535u16.to_be_bytes());
        raw[40..].copy_from_slice(payload);
        raw
    }

    #[test]
    fn lua_desync_fake_returns_fake_plus_original() {
        let raw = raw_http_packet();
        let out = execute_desync(
            "blobs",
            &["fake".to_string()],
            &[StrategyFooling::Ttl(6)],
            1,
            &[],
            &raw,
            true,
            Some(64),
        )
        .unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn lua_desync_split_sld_produces_two_packets() {
        let raw = raw_http_packet();
        let out = execute_desync(
            "blobs",
            &["split:sld".to_string()],
            &[],
            1,
            &[],
            &raw,
            true,
            Some(64),
        )
        .unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn lua_desync_passthrough_on_empty_args() {
        let raw = raw_http_packet();
        let out = execute_desync("blobs", &[], &[], 1, &[], &raw, true, Some(64)).unwrap();
        assert_eq!(out, vec![raw]);
    }

    #[test]
    fn lua_desync_rejects_traversal_in_blob() {
        let raw = raw_http_packet();
        let result = execute_desync(
            "../secrets",
            &[],
            &[],
            1,
            &[],
            &raw,
            true,
            Some(64),
        );
        assert!(result.is_err());
    }

    #[test]
    fn lua_blobs_script_end_to_end() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let blobs = fs::read_to_string(root.join("lua").join("blobs.lua")).unwrap();
        let test = fs::read_to_string(root.join("lua").join("blobs_test.lua")).unwrap();

        let lua = Lua::new();
        bind_umbranet(&lua, Some(64)).unwrap();
        lua.load(&blobs).set_name("blobs.lua").exec().unwrap();
        lua.globals()
            .set("FIXTURE_HTTP", lua.create_string(raw_http_packet()).unwrap())
            .unwrap();
        lua.load(&test).set_name("blobs_test.lua").exec().unwrap();
    }

    #[test]
    fn lua_tcp_payload_binding_returns_http_body() {
        let lua = Lua::new();
        bind_umbranet(&lua, Some(64)).unwrap();
        lua.globals()
            .set("FIXTURE_HTTP", lua.create_string(raw_http_packet()).unwrap())
            .unwrap();
        let payload: mlua::String = lua
            .load("return umbranet.tcp_payload(FIXTURE_HTTP)")
            .eval()
            .unwrap();
        assert!(payload.as_bytes().starts_with(b"GET /resource"));
    }
}
