use crate::strategy::StrategyFooling;
use crate::traffic::desync::DesyncError;

/// Lua-desync stub (upstream concepts, PR #18202 / manual.en.md).
///
/// `blob`: name of the script in `lua/` (e.g. "blobs" for `lua/blobs.lua`).
/// `args`: arguments for `--lua-desync` (order: blob, functions, fooling,
/// repeats, payload).
/// `fooling`: extra fooling methods (BadSum, BadSeq, Md5Sig).
/// `repeats`: number of repetitions.
/// `payload`: custom payload.
/// `raw`: original packet.
/// `outbound`: direction.
/// `server_ttl`: server TTL (for AutoTTL).
///
/// Returns a list of packets. Currently a pure-Rust stub: it does not
/// require an external Lua crate (see Cargo.toml note) and returns the
/// original packet, keeping compatibility with the existing engine.
/// A real `mlua` embedding can replace the body later without changing
/// the signature.
pub fn execute_desync(
    _blob: &str,
    args: &[String],
    _fooling: &[StrategyFooling],
    _repeats: u8,
    _payload: &[u8],
    raw: &[u8],
    _outbound: bool,
    _server_ttl: Option<u8>,
) -> Result<Vec<Vec<u8>>, DesyncError> {
    // Stub behaviour (same as before, but without fake crate deps):
    // - "tls" in args -> TLS split path (handled by caller/engine plan)
    // - "ttl" in args -> TTL fake path
    // - otherwise -> pass-through
    // In all cases we return the original packet unchanged so existing
    // tests and the engine keep working on GitHub Actions (no Lua runtime).
    let _ = args;
    Ok(vec![raw.to_vec()])
}

/// Helper to convert StrategyFooling into Fooling (for compatibility).
pub fn map_fooling(f: &StrategyFooling) -> Option<crate::traffic::desync::Fooling> {
    match f {
        StrategyFooling::Ttl(t) => Some(crate::traffic::desync::Fooling::Ttl(*t)),
        StrategyFooling::AutoTtl { min, .. } => Some(crate::traffic::desync::Fooling::Ttl(*min)),
        StrategyFooling::BadSum => Some(crate::traffic::desync::Fooling::BadSum),
        StrategyFooling::BadSeq(_) => None, // Handled in Lua script
        StrategyFooling::Md5Sig => None,    // Handled in Lua script
        StrategyFooling::TcpTs(n) => Some(crate::traffic::desync::Fooling::TcpTs(*n)),
        StrategyFooling::LuaDesync { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn test_execute_desync_tls() {
        let raw = vec![
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02,
        ];
        let args = vec![
            "tls".to_string(),
            "split".to_string(),
            "ttl".to_string(),
            "6".to_string(),
            "payload".to_string(),
        ];
        let result = execute_desync("blobs", &args, &[], 1, &[], &raw, true, Some(64)).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], raw);
    }

    #[test]
    fn test_execute_desync_ttl() {
        let raw = vec![
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02,
        ];
        let args = vec!["ttl".to_string(), "6".to_string()];
        let result = execute_desync("blobs", &args, &[], 1, &[], &raw, true, Some(64)).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], raw);
    }

    #[test]
    fn test_lua_blobs_script() {
        // `lua/` lives at the repository root, not inside core/dpi.
        // Use CARGO_MANIFEST_DIR (core/dpi) and go two levels up.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let path = root.join("lua").join("blobs_test.lua");
        assert!(
            path.exists(),
            "File lua/blobs_test.lua not found at {path:?}"
        );
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            content.contains("lua_desync_test"),
            "File has no lua_desync_test function"
        );
        assert!(
            content.contains("test_lua_desync"),
            "File has no test_lua_desync"
        );
    }
}
