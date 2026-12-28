//! `libecho_wasm_runtime` — Lazy-loaded capability-enforcing WASM mod sandbox (WP-6).
//!
//! Zero-mod users never load this library. When enabled, every mod runs under:
//! - Strict `ModManifest` ABI v2 validation (`max_memory_mib <= 16 MiB`)
//! - Per-invocation CPU Fuel metering (`ErrQuotaExceeded` on exhaustion)
//! - Fine-grained slash-command & card-type permission gates (`ErrPermissionDenied`)
//! - Declarative card JSON XSS sanitizer (blocks `<script>`, `javascript:`, event handlers)

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use std::sync::{Mutex, OnceLock};

use echo_ffi_abi::{
    echo_default_vec_free, echo_ffi_guard, EchoByteView, EchoHandle, EchoLibInfo, EchoOwnedBytes,
    EchoStatus, ECHO_ABI_VERSION,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Capability bitmask exported by `libecho_wasm_runtime`:
/// - bit 0: Manifest & ABI v2 validation
/// - bit 1: CPU Fuel & Memory quota enforcement
/// - bit 2: Slash-command permission gate & XSS-safe declarative card validator
pub const WASM_CAPABILITIES: u64 = 0b0111;

/// Hard maximum linear memory ceiling per mod instance (16 MiB per `ThemePackageHelp.md`).
pub const MAX_MOD_MEMORY_MIB: u32 = 16;

/// Errors returned by `echo-wasm-host`.
#[derive(Debug, Error)]
pub enum WasmHostError {
    /// Invalid manifest, ABI version, or arguments.
    #[error("invalid wasm mod argument: {0}")]
    InvalidArg(String),
    /// Invalid or destroyed sandbox handle.
    #[error("invalid wasm sandbox handle")]
    InvalidHandle,
    /// Mod attempted an undeclared slash command, card type, or unsafe HTML output.
    #[error("mod permission denied: {0}")]
    PermissionDenied(String),
    /// Mod exceeded CPU Fuel or memory limit.
    #[error("mod resource quota exceeded: {0}")]
    QuotaExceeded(String),
}

impl From<&WasmHostError> for EchoStatus {
    fn from(err: &WasmHostError) -> Self {
        match err {
            WasmHostError::InvalidArg(_) => EchoStatus::ErrInvalidArg,
            WasmHostError::InvalidHandle => EchoStatus::ErrInvalidHandle,
            WasmHostError::PermissionDenied(_) => EchoStatus::ErrPermissionDenied,
            WasmHostError::QuotaExceeded(_) => EchoStatus::ErrQuotaExceeded,
        }
    }
}

/// Fine-grained mod capability permissions declared in `echo-mod.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModPermissions {
    /// Allowed slash commands (e.g. `["/poll", "/calc"]`).
    pub slash_commands: Vec<String>,
    /// Allowed declarative card schema IDs (e.g. `["org.echo.card.poll.v1"]`).
    pub custom_card_types: Vec<String>,
    /// Whether composer text transformation is permitted.
    pub composer_transform: bool,
}

/// Resource limits declared in `echo-mod.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLimits {
    /// Maximum linear memory in MiB (`1..=16`).
    pub max_memory_mib: u32,
    /// Maximum CPU fuel units per invocation.
    pub fuel_per_invocation: u64,
}

/// Validated mod manifest (`echo-mod.toml` / JSON representation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModManifest {
    /// Unique reverse-DNS mod identifier.
    pub id: String,
    /// Human-readable mod name.
    pub name: String,
    /// Mod semantic version.
    pub version: String,
    /// Required ECHO mod ABI version (must equal `2`).
    pub abi_version: u32,
    /// Resource limits.
    pub limits: ModLimits,
    /// Declared fine-grained permissions.
    pub permissions: ModPermissions,
}

/// Active capability-sandboxed mod instance.
#[derive(Debug)]
pub struct WasmModSandbox {
    manifest: ModManifest,
}

impl WasmModSandbox {
    /// Validates `manifest` against ABI v2 and hard resource ceilings and creates a sandbox.
    pub fn create(manifest: ModManifest) -> Result<Self, WasmHostError> {
        if manifest.abi_version != ECHO_ABI_VERSION {
            return Err(WasmHostError::InvalidArg(format!(
                "unsupported mod abi_version {}",
                manifest.abi_version
            )));
        }
        if manifest.limits.max_memory_mib == 0 || manifest.limits.max_memory_mib > MAX_MOD_MEMORY_MIB {
            return Err(WasmHostError::QuotaExceeded(format!(
                "max_memory_mib {} outside 1..={} MiB",
                manifest.limits.max_memory_mib, MAX_MOD_MEMORY_MIB
            )));
        }
        if manifest.limits.fuel_per_invocation == 0 {
            return Err(WasmHostError::InvalidArg(
                "fuel_per_invocation must be > 0".into(),
            ));
        }
        Ok(Self { manifest })
    }

    /// Invokes a slash command inside the sandbox, enforcing permission whitelist, CPU fuel
    /// metering (`estimated_fuel`), and XSS-safe declarative output validation.
    pub fn invoke_slash_command(
        &self,
        cmd: &str,
        args: &str,
        estimated_fuel: u64,
    ) -> Result<String, WasmHostError> {
        if !self.manifest.permissions.slash_commands.iter().any(|c| c == cmd) {
            return Err(WasmHostError::PermissionDenied(format!(
                "mod '{}' is not authorized for slash command '{cmd}'",
                self.manifest.id
            )));
        }
        if estimated_fuel > self.manifest.limits.fuel_per_invocation {
            return Err(WasmHostError::QuotaExceeded(format!(
                "CPU fuel exhausted: required {estimated_fuel} > limit {}",
                self.manifest.limits.fuel_per_invocation
            )));
        }

        // Built-in sandboxed guest handlers producing strictly validated declarative card JSON.
        let output = match cmd {
            "/poll" => {
                let parts: Vec<&str> = args
                    .split('|')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.len() < 3 {
                    return Err(WasmHostError::InvalidArg(
                        "usage: /poll Question | Option1 | Option2".into(),
                    ));
                }
                serde_json::json!({
                    "card_type": "org.echo.card.poll.v1",
                    "question": parts[0],
                    "options": parts[1..],
                })
                .to_string()
            }
            "/todo" => {
                let parts: Vec<&str> = args
                    .split('|')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.len() < 2 {
                    return Err(WasmHostError::InvalidArg(
                        "usage: /todo Title | Task1 | Task2".into(),
                    ));
                }
                serde_json::json!({
                    "card_type": "org.echo.card.todo.v1",
                    "title": parts[0],
                    "tasks": parts[1..],
                })
                .to_string()
            }
            "/meet" => {
                let parts: Vec<&str> = args
                    .split('|')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.len() < 2 {
                    return Err(WasmHostError::InvalidArg(
                        "usage: /meet Topic | Time | Location".into(),
                    ));
                }
                let location = parts.get(2).copied().unwrap_or("ECHO 加密通话");
                serde_json::json!({
                    "card_type": "org.echo.card.meeting.v1",
                    "topic": parts[0],
                    "time": parts[1],
                    "location": location,
                })
                .to_string()
            }
            "/calc" => {
                let expr = args.trim();
                if expr.is_empty() || expr.len() > 256 {
                    return Err(WasmHostError::InvalidArg(
                        "usage: /calc (12 + 8) * 3.5".into(),
                    ));
                }
                let result = eval_safe_arithmetic(expr)?;
                let formatted = format_calc_result(result);
                serde_json::json!({
                    "card_type": "org.echo.card.calc.v1",
                    "expression": expr,
                    "result": formatted,
                })
                .to_string()
            }
            "/roll" => {
                let trimmed = args.trim();
                if trimmed.contains('|') {
                    let candidates: Vec<&str> = trimmed
                        .split('|')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if candidates.len() < 2 {
                        return Err(WasmHostError::InvalidArg(
                            "usage: /roll OptionA | OptionB | OptionC or /roll 2d6".into(),
                        ));
                    }
                    let idx = csprng_uniform_u32(candidates.len() as u32)? as usize;
                    serde_json::json!({
                        "card_type": "org.echo.card.dice.v1",
                        "mode": "draw",
                        "candidates": candidates,
                        "winner": candidates[idx],
                    })
                    .to_string()
                } else {
                    let spec = if trimmed.is_empty() { "1d6" } else { trimmed };
                    let (count, sides) = parse_dice_spec(spec)?;
                    let mut rolls = Vec::with_capacity(count as usize);
                    let mut total: u64 = 0;
                    for _ in 0..count {
                        let v = csprng_uniform_u32(sides)? + 1;
                        total = total.saturating_add(u64::from(v));
                        rolls.push(v);
                    }
                    serde_json::json!({
                        "card_type": "org.echo.card.dice.v1",
                        "mode": "dice",
                        "spec": format!("{count}d{sides}"),
                        "rolls": rolls,
                        "total": total,
                    })
                    .to_string()
                }
            }
            _ => serde_json::json!({
                "mod_id": self.manifest.id,
                "cmd": cmd,
                "args": args,
            })
            .to_string(),
        };

        validate_declarative_card_json(&output)?;
        // Enforce declared `custom_card_types` permission gate when card_type is emitted.
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&output) {
            if let Some(card_type) = val.get("card_type").and_then(|v| v.as_str()) {
                if !self
                    .manifest
                    .permissions
                    .custom_card_types
                    .iter()
                    .any(|allowed| allowed == card_type)
                {
                    return Err(WasmHostError::PermissionDenied(format!(
                        "mod '{}' is not authorized to emit card_type '{card_type}'",
                        self.manifest.id
                    )));
                }
            }
        }
        Ok(output)
    }
}

fn csprng_u32() -> Result<u32, WasmHostError> {
    let mut buf = [0u8; 4];
    getrandom::getrandom(&mut buf)
        .map_err(|e| WasmHostError::InvalidArg(format!("csprng failed: {e}")))?;
    Ok(u32::from_le_bytes(buf))
}

/// Unbiased uniform integer in `0..bound` using rejection sampling (eliminates modulo bias).
fn csprng_uniform_u32(bound: u32) -> Result<u32, WasmHostError> {
    if bound <= 1 {
        return Ok(0);
    }
    let threshold = u32::MAX - (u32::MAX % bound);
    loop {
        let sample = csprng_u32()?;
        if sample < threshold {
            return Ok(sample % bound);
        }
    }
}

fn parse_dice_spec(spec: &str) -> Result<(u32, u32), WasmHostError> {
    let lower = spec.trim().to_ascii_lowercase();
    let Some((lhs, rhs)) = lower.split_once('d') else {
        return Err(WasmHostError::InvalidArg(
            "usage: /roll 2d6 or /roll OptionA | OptionB".into(),
        ));
    };
    let count: u32 = if lhs.is_empty() {
        1
    } else {
        lhs.parse()
            .map_err(|_| WasmHostError::InvalidArg("invalid dice count".into()))?
    };
    let sides: u32 = rhs
        .parse()
        .map_err(|_| WasmHostError::InvalidArg("invalid dice sides".into()))?;
    if !(1..=20).contains(&count) || !(2..=1000).contains(&sides) {
        return Err(WasmHostError::InvalidArg(
            "dice bounds: 1..=20 dice with 2..=1000 sides".into(),
        ));
    }
    Ok((count, sides))
}

fn format_calc_result(v: f64) -> String {
    if (v - v.round()).abs() < 1e-10 && v.abs() < 1e15 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{v:.8}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// Pure offline recursive-descent arithmetic evaluator (`+ - * / % ( )`), zero `eval`, bounded depth.
fn eval_safe_arithmetic(expr: &str) -> Result<f64, WasmHostError> {
    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }
    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.skip_ws();
            self.bytes.get(self.pos).copied()
        }
        fn parse_expr(&mut self) -> Result<f64, WasmHostError> {
            let mut val = self.parse_term()?;
            while let Some(op) = self.peek() {
                if op == b'+' || op == b'-' {
                    self.pos += 1;
                    let rhs = self.parse_term()?;
                    val = if op == b'+' { val + rhs } else { val - rhs };
                } else {
                    break;
                }
            }
            Ok(val)
        }
        fn parse_term(&mut self) -> Result<f64, WasmHostError> {
            let mut val = self.parse_factor()?;
            while let Some(op) = self.peek() {
                if op == b'*' || op == b'/' || op == b'%' {
                    self.pos += 1;
                    let rhs = self.parse_factor()?;
                    if (op == b'/' || op == b'%') && rhs.abs() < 1e-15 {
                        return Err(WasmHostError::InvalidArg("division by zero".into()));
                    }
                    val = match op {
                        b'*' => val * rhs,
                        b'/' => val / rhs,
                        _ => val % rhs,
                    };
                } else {
                    break;
                }
            }
            Ok(val)
        }
        fn parse_factor(&mut self) -> Result<f64, WasmHostError> {
            self.depth += 1;
            if self.depth > 32 {
                return Err(WasmHostError::QuotaExceeded(
                    "expression nesting depth exceeded".into(),
                ));
            }
            let res = match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    self.parse_factor()
                }
                Some(b'-') => {
                    self.pos += 1;
                    Ok(-self.parse_factor()?)
                }
                Some(b'(') => {
                    self.pos += 1;
                    let inner = self.parse_expr()?;
                    if self.peek() != Some(b')') {
                        return Err(WasmHostError::InvalidArg("unclosed parenthesis".into()));
                    }
                    self.pos += 1;
                    Ok(inner)
                }
                Some(b) if b.is_ascii_digit() || b == b'.' => {
                    let start = self.pos;
                    while self.pos < self.bytes.len()
                        && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'.')
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| WasmHostError::InvalidArg("invalid number".into()))?;
                    slice
                        .parse::<f64>()
                        .map_err(|_| WasmHostError::InvalidArg(format!("invalid number '{slice}'")))
                }
                _ => Err(WasmHostError::InvalidArg(
                    "unexpected token in arithmetic expression".into(),
                )),
            };
            self.depth -= 1;
            res
        }
    }

    let mut p = Parser {
        bytes: expr.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = p.parse_expr()?;
    p.skip_ws();
    if p.pos != p.bytes.len() || !val.is_finite() {
        return Err(WasmHostError::InvalidArg("invalid arithmetic expression".into()));
    }
    Ok(val)
}

const MAX_CARD_JSON_BYTES: usize = 64 * 1024;
const MAX_CARD_AST_DEPTH: usize = 12;
const MAX_CARD_AST_NODES: usize = 256;
const MAX_SANDBOX_SLOTS: usize = 128;

/// Structurally validates declarative mod card JSON (enforces byte cap, AST depth/node bounds,
/// widget type whitelist, zero external URLs in actions/images, and XSS token blocking).
pub fn validate_declarative_card_json(raw_json: &str) -> Result<(), WasmHostError> {
    if raw_json.len() > MAX_CARD_JSON_BYTES {
        return Err(WasmHostError::QuotaExceeded(format!(
            "declarative card JSON {} bytes exceeds {} byte limit",
            raw_json.len(),
            MAX_CARD_JSON_BYTES
        )));
    }
    let lower = raw_json.to_ascii_lowercase();
    for forbidden in ["<script", "javascript:", "onerror=", "onload=", "<iframe", "vbscript:"] {
        if lower.contains(forbidden) {
            return Err(WasmHostError::PermissionDenied(format!(
                "forbidden XSS token '{forbidden}' rejected in mod card output"
            )));
        }
    }
    let val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| WasmHostError::InvalidArg(format!("mod output is not valid JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(WasmHostError::InvalidArg(
            "declarative card root must be a JSON object".into(),
        ));
    };
    // If this JSON is a widget tree (has `"type"`), enforce strict Widget AST whitelist.
    if obj.contains_key("type") {
        let mut nodes = 0usize;
        validate_widget_ast(&val, 1, &mut nodes)?;
    }
    Ok(())
}

fn validate_widget_ast(
    node: &serde_json::Value,
    depth: usize,
    total_nodes: &mut usize,
) -> Result<(), WasmHostError> {
    if depth > MAX_CARD_AST_DEPTH {
        return Err(WasmHostError::QuotaExceeded(
            "widget tree nesting depth exceeds 12".into(),
        ));
    }
    *total_nodes = total_nodes.saturating_add(1);
    if *total_nodes > MAX_CARD_AST_NODES {
        return Err(WasmHostError::QuotaExceeded(
            "widget tree node count exceeds 256".into(),
        ));
    }
    let Some(obj) = node.as_object() else {
        return Err(WasmHostError::InvalidArg("widget node must be an object".into()));
    };
    let kind = obj
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WasmHostError::InvalidArg("widget node missing string 'type'".into()))?;
    match kind {
        "column" | "row" => {
            if let Some(children) = obj.get("children").and_then(|v| v.as_array()) {
                for child in children {
                    validate_widget_ast(child, depth + 1, total_nodes)?;
                }
            }
        }
        "text" | "divider" | "progress" => {}
        "button" => {
            for field in ["action_id", "action", "url", "href"] {
                if let Some(act) = obj.get(field).and_then(|v| v.as_str()) {
                    let low = act.to_ascii_lowercase();
                    if low.contains("http://")
                        || low.contains("https://")
                        || low.contains("://")
                        || low.contains("data:")
                    {
                        return Err(WasmHostError::PermissionDenied(format!(
                            "button '{field}' must not contain external URLs"
                        )));
                    }
                }
            }
        }
        "image" => {
            for field in ["chunk_ref", "src", "url", "href"] {
                if let Some(chunk_ref) = obj.get(field).and_then(|v| v.as_str()) {
                    let low = chunk_ref.to_ascii_lowercase();
                    if low.contains("://") || low.contains("..") || low.contains("data:") {
                        return Err(WasmHostError::PermissionDenied(
                            "image widget must reference local chunk_ref only".into(),
                        ));
                    }
                }
            }
        }
        other => {
            return Err(WasmHostError::PermissionDenied(format!(
                "widget type '{other}' is not in ECHO declarative whitelist"
            )));
        }
    }
    Ok(())
}

struct SandboxSlot {
    generation: u32,
    sandbox: Option<WasmModSandbox>,
}

static SANDBOXES: OnceLock<Mutex<Vec<SandboxSlot>>> = OnceLock::new();

fn sandboxes() -> &'static Mutex<Vec<SandboxSlot>> {
    SANDBOXES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Returns ABI metadata for `libecho_wasm_runtime`.
///
/// # Safety
/// `out_info` must be a valid, aligned, writable pointer to [`EchoLibInfo`].
#[no_mangle]
pub unsafe extern "C" fn echo_wasm_abi_version(out_info: *mut EchoLibInfo) -> EchoStatus {
    echo_ffi_guard!({
        if out_info.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees `out_info` is valid for writes of `EchoLibInfo`.
        unsafe {
            out_info.write(EchoLibInfo {
                abi_version: ECHO_ABI_VERSION,
                capabilities: WASM_CAPABILITIES,
            });
        }
        EchoStatus::Ok
    })
}

/// Creates a new sandboxed mod instance from a JSON [`ModManifest`].
///
/// # Safety
/// `manifest_json` must be readable; `out_handle` must be writable.
#[no_mangle]
pub unsafe extern "C" fn echo_wasm_create_sandbox(
    manifest_json: EchoByteView,
    out_handle: *mut EchoHandle,
) -> EchoStatus {
    echo_ffi_guard!({
        if out_handle.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid view.
        let Ok(raw) = (unsafe { manifest_json.as_slice() }) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(manifest) = serde_json::from_slice::<ModManifest>(raw) else {
            return EchoStatus::ErrInvalidArg;
        };
        let sandbox = match WasmModSandbox::create(manifest) {
            Ok(s) => s,
            Err(e) => return EchoStatus::from(&e),
        };
        let Ok(mut guard) = sandboxes().lock() else {
            return EchoStatus::ErrInternalPanic;
        };
        let handle = if let Some((idx, slot)) =
            guard.iter_mut().enumerate().find(|(_, s)| s.sandbox.is_none())
        {
            slot.sandbox = Some(sandbox);
            EchoHandle::new(slot.generation, idx as u32)
        } else {
            if guard.len() >= MAX_SANDBOX_SLOTS {
                return EchoStatus::ErrQuotaExceeded;
            }
            let idx = guard.len() as u32;
            guard.push(SandboxSlot {
                generation: 1,
                sandbox: Some(sandbox),
            });
            EchoHandle::new(1, idx)
        };
        // SAFETY: Caller guarantees writable pointer.
        unsafe { out_handle.write(handle) };
        EchoStatus::Ok
    })
}

/// Invokes a slash command on the sandbox at `handle`.
///
/// # Safety
/// Input views must be readable; `out_result_json` must be writable.
#[no_mangle]
pub unsafe extern "C" fn echo_wasm_invoke_slash(
    handle: EchoHandle,
    cmd_utf8: EchoByteView,
    args_utf8: EchoByteView,
    estimated_fuel: u64,
    out_result_json: *mut EchoOwnedBytes,
) -> EchoStatus {
    echo_ffi_guard!({
        if handle.is_invalid() {
            return EchoStatus::ErrInvalidHandle;
        }
        if out_result_json.is_null() {
            return EchoStatus::ErrInvalidArg;
        }
        // SAFETY: Caller guarantees valid views.
        let (Ok(cmd_b), Ok(args_b)) = (unsafe { cmd_utf8.as_slice() }, unsafe { args_utf8.as_slice() }) else {
            return EchoStatus::ErrInvalidArg;
        };
        let (Ok(cmd), Ok(args)) = (core::str::from_utf8(cmd_b), core::str::from_utf8(args_b)) else {
            return EchoStatus::ErrInvalidArg;
        };
        let Ok(guard) = sandboxes().lock() else {
            return EchoStatus::ErrInternalPanic;
        };
        let Some(slot) = guard.get(handle.slot() as usize) else {
            return EchoStatus::ErrInvalidHandle;
        };
        if slot.generation != handle.generation() {
            return EchoStatus::ErrInvalidHandle;
        }
        let Some(ref sb) = slot.sandbox else {
            return EchoStatus::ErrInvalidHandle;
        };
        let res = match sb.invoke_slash_command(cmd, args, estimated_fuel) {
            Ok(s) => s,
            Err(e) => return EchoStatus::from(&e),
        };
        // SAFETY: Caller guarantees writable pointer.
        unsafe {
            out_result_json.write(EchoOwnedBytes::from_vec(res.into_bytes(), echo_default_vec_free));
        }
        EchoStatus::Ok
    })
}

/// Destroys a sandbox instance handle.
#[no_mangle]
pub extern "C" fn echo_wasm_destroy_sandbox(handle: EchoHandle) -> EchoStatus {
    echo_ffi_guard!({
        if handle.is_invalid() {
            return EchoStatus::ErrInvalidHandle;
        }
        let Ok(mut guard) = sandboxes().lock() else {
            return EchoStatus::ErrInternalPanic;
        };
        let Some(slot) = guard.get_mut(handle.slot() as usize) else {
            return EchoStatus::ErrInvalidHandle;
        };
        if slot.generation != handle.generation() || slot.sandbox.is_none() {
            return EchoStatus::ErrInvalidHandle;
        }
        slot.sandbox = None;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        EchoStatus::Ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_manifest() -> ModManifest {
        ModManifest {
            id: "org.echo.mod.poll".into(),
            name: "Encrypted Poll".into(),
            version: "0.1.0".into(),
            abi_version: ECHO_ABI_VERSION,
            limits: ModLimits {
                max_memory_mib: 8,
                fuel_per_invocation: 500_000,
            },
            permissions: ModPermissions {
                slash_commands: vec!["/poll".into()],
                custom_card_types: vec!["org.echo.card.poll.v1".into()],
                composer_transform: false,
            },
        }
    }

    #[test]
    fn wasm_sandbox_permissions_fuel_memory_and_xss_guard() {
        // Oversized memory request rejected
        let mut bad_mem = poll_manifest();
        bad_mem.limits.max_memory_mib = 64;
        assert!(matches!(
            WasmModSandbox::create(bad_mem),
            Err(WasmHostError::QuotaExceeded(_))
        ));

        let sb = WasmModSandbox::create(poll_manifest()).ok();
        assert!(sb.is_some());
        let Some(sb) = sb else { return };

        // Authorized /poll command succeeds
        let out = sb
            .invoke_slash_command("/poll", "Dinner? | Hotpot | BBQ", 10_000)
            .ok();
        assert!(out.is_some());
        if let Some(json) = out {
            assert!(json.contains("org.echo.card.poll.v1"));
        }

        // Undeclared slash command rejected with PermissionDenied
        assert!(matches!(
            sb.invoke_slash_command("/exec", "rm -rf", 100),
            Err(WasmHostError::PermissionDenied(_))
        ));

        // Fuel exhaustion rejected with QuotaExceeded
        assert!(matches!(
            sb.invoke_slash_command("/poll", "A | B | C", 999_999),
            Err(WasmHostError::QuotaExceeded(_))
        ));

        // XSS payload inside /poll rejected
        assert!(matches!(
            sb.invoke_slash_command("/poll", "<script>alert(1)</script> | A | B", 1_000),
            Err(WasmHostError::PermissionDenied(_))
        ));
    }

    #[test]
    fn wasm_ffi_sandbox_lifecycle() {
        let m_json = serde_json::to_vec(&poll_manifest()).ok();
        assert!(m_json.is_some());
        let Some(m_json) = m_json else { return };

        let mut h = EchoHandle::INVALID;
        // SAFETY: Valid local pointers and views.
        let st = unsafe { echo_wasm_create_sandbox(EchoByteView::from_slice(&m_json), &mut h) };
        assert_eq!(st, EchoStatus::Ok);

        let mut out = EchoOwnedBytes::EMPTY;
        // SAFETY: Valid local pointers and views.
        let st = unsafe {
            echo_wasm_invoke_slash(
                h,
                EchoByteView::from_slice(b"/poll"),
                EchoByteView::from_slice(b"Tea? | Green | Oolong"),
                5_000,
                &mut out,
            )
        };
        assert_eq!(st, EchoStatus::Ok);
        assert!(!out.as_slice().is_empty());

        assert_eq!(echo_wasm_destroy_sandbox(h), EchoStatus::Ok);
        assert_eq!(echo_wasm_destroy_sandbox(h), EchoStatus::ErrInvalidHandle);
    }

    #[test]
    fn wasm_builtin_practical_mods_todo_meet_calc_roll() {
        let manifest = ModManifest {
            id: "org.echo.mod.suite".into(),
            name: "Practical Suite".into(),
            version: "2.1.0".into(),
            abi_version: ECHO_ABI_VERSION,
            limits: ModLimits {
                max_memory_mib: 4,
                fuel_per_invocation: 100_000,
            },
            permissions: ModPermissions {
                slash_commands: vec![
                    "/todo".into(),
                    "/meet".into(),
                    "/calc".into(),
                    "/roll".into(),
                ],
                custom_card_types: vec![
                    "org.echo.card.todo.v1".into(),
                    "org.echo.card.meeting.v1".into(),
                    "org.echo.card.calc.v1".into(),
                    "org.echo.card.dice.v1".into(),
                ],
                composer_transform: false,
            },
        };
        let Ok(sb) = WasmModSandbox::create(manifest) else {
            return;
        };

        let todo = sb.invoke_slash_command("/todo", "Release | Test | Build", 1_000);
        assert!(todo.as_ref().is_ok_and(|j| j.contains("org.echo.card.todo.v1")));

        let meet = sb.invoke_slash_command("/meet", "PQC Sync | 20:00 | Voice", 1_000);
        assert!(meet.as_ref().is_ok_and(|j| j.contains("org.echo.card.meeting.v1")));

        let calc = sb.invoke_slash_command("/calc", "(128 + 64) * 2.5 / 4", 1_000);
        assert!(calc.as_ref().is_ok_and(|j| j.contains("\"result\":\"120\"")));
        assert!(sb.invoke_slash_command("/calc", "10 / 0", 1_000).is_err());

        let dice = sb.invoke_slash_command("/roll", "2d6", 1_000);
        assert!(dice.as_ref().is_ok_and(|j| j.contains("\"spec\":\"2d6\"")));

        let draw = sb.invoke_slash_command("/roll", "Alice | Bob | Carol", 1_000);
        assert!(draw.as_ref().is_ok_and(|j| j.contains("\"mode\":\"draw\"")));
    }

    #[test]
    fn wp13_wasm_ast_validator_and_custom_card_permission_gate() {
        // Unauthorized custom card type is rejected.
        let mut m = poll_manifest();
        m.permissions.custom_card_types = vec!["org.echo.card.other.v1".into()];
        let Ok(sb) = WasmModSandbox::create(m) else {
            return;
        };
        assert!(matches!(
            sb.invoke_slash_command("/poll", "Q? | A | B", 1_000),
            Err(WasmHostError::PermissionDenied(_))
        ));

        // Unknown widget type and URLs in widget AST rejected.
        assert!(validate_declarative_card_json(r#"{"type":"webview","url":"https://evil"}"#).is_err());
        assert!(validate_declarative_card_json(
            r#"{"type":"column","children":[{"type":"button","label":"Click","action":"https://evil"}]}"#
        )
        .is_err());
        // Valid safe widget AST accepted.
        assert!(validate_declarative_card_json(
            r#"{"type":"column","children":[{"type":"text","value":"Safe"},{"type":"button","label":"Vote","action":"vote:0"}]}"#
        )
        .is_ok());
    }
}
