//! MCP（Model Context Protocol）只读端点 —— `POST /agent/v1/mcp`。
//!
//! 协议基线：规范修订 `2026-07-28`（已对照官方规范 changelog 核实）：
//! - 无状态：没有 `initialize` 握手、不签发会话 ID、忽略收到的
//!   `Mcp-Session-Id`；GET/DELETE 直接 405。
//! - 每请求必须在 `params._meta` 携带 `io.modelcontextprotocol/protocolVersion`
//!   与 `io.modelcontextprotocol/clientCapabilities`，并带 `MCP-Protocol-Version`、
//!   `Mcp-Method`（工具调用另加 `Mcp-Name`）请求头；头与请求体不一致回
//!   `-32020`，版本不受支持回 `-32022`，缺必填 `_meta` 回 `-32602`，
//!   未知方法回 HTTP 404 + `-32601`，批量数组直接拒绝。
//! - 服务器必须实现的 `server/discover` 返回版本、能力与身份；全部结果
//!   携带 `resultType: "complete"` 与 `_meta` 中的 serverInfo，
//!   discover / tools/list 另带 `ttlMs` 与 `cacheScope`。
//!
//! 安全边界（在规范之上的本项目约束）：
//! - 双重开关：端点总开关（`ApiState::mcp_enabled`，默认关，关时在任何
//!   鉴权之前按不存在回 404）与令牌唯一范围 `mcp`（与经典 Agent API 互斥，
//!   见 `AccessRuntime::authenticate_mcp_token`）。
//! - `Origin` 与 `Host` 不一致回 403（DNS rebinding 防护，与远程审批台一致）。
//! - 工具只有 list_dir / read_file / search 三个只读操作。起始路径与遍历中
//!   的每个条目都在打开前经 `resolve_mcp_file_for` 重新规范化并做包含校验，
//!   文件访问经 `core/handle` 句柄层（fd 相对遍历、拒绝符号链接组件与
//!   非普通文件）；MuseLink 自身数据目录（配置/令牌/审计所在目录）整体拒绝。
//! - 审计只取请求体的值（方法、工具、根、路径），不取请求头；每次调用恰好
//!   一条审计记录，工具级失败（HTTP 200 + `isError`）以 error 字段记为失败
//!   （字段截断由审计层统一处理，条目为单行 JSON，换行天然转义）。
//! - `search` 是内容搜索＝読み取り：Search（ファイル名検索）権限では足りず、
//!   Read 権限の根でのみ解決する。走査中はアクセスの読み取りロックを保持せず、
//!   権限・令牌変更（generation フラグ）で結果を破棄する。
//! - ツールのパス拒否は HTTP エラーではなく `isError: true` のツール結果で返す
//!   （非 JSON-RPC の 400/403 を旧プロトコルと誤認するクライアント対策）。

use std::io::{Read as _, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, request::Parts};
use axum::response::Response;
use serde_json::{Value, json};

use super::access::{ERR_NOT_AUTHORIZED, ERR_PROTECTED, ERR_REPARSE, Operation};
use super::agent_tokens::AgentPrincipal;
use super::api::{self, ApiState, McpAuditInfo};
use super::handle;
use super::path_guard;

/// 本端点实现的规范修订（唯一支持的版本，现代纪元专用服务器）。
const PROTOCOL_VERSION: &str = "2026-07-28";
/// MCP 专用请求体上限（参数只有根名、相对路径与短查询，64 KiB 足够宽松）。
const MAX_MCP_REQUEST_BYTES: usize = 64 * 1024;
/// read_file 单次返回上限：按最终 HTTP 响应中内容部分的エンコード後バイト数で钳制
/// （内側 JSON 文字列が外側で再エスケープされる二重エンコード込み。封筒分は別）。
const MAX_MCP_READ_BYTES: u64 = 512 * 1024;
/// 二进制嗅探窗口：窗口内出现 NUL 即按二进制拒绝/跳过。
const BINARY_SNIFF_BYTES: usize = 8192;

const SEARCH_DEFAULT_LIMIT: usize = 50;
const SEARCH_MAX_LIMIT: usize = 200;
const SEARCH_MAX_FILES_SCANNED: usize = 2000;
const SEARCH_MAX_FILE_BYTES: u64 = 1024 * 1024;
const SEARCH_MAX_MATCHES_PER_FILE: usize = 20;
const SEARCH_MAX_DEPTH: usize = 32;
const SEARCH_MAX_QUERY_CHARS: usize = 1024;
const SEARCH_LINE_MAX_CHARS: usize = 300;
/// 搜索结果整体序列化字节上限。
const SEARCH_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// 单次搜索的墙钟预算。
const SEARCH_TIME_BUDGET: Duration = Duration::from_secs(10);
/// 搜索并发上限（端点级，独立于 file_jobs 信号量）。
const SEARCH_MAX_CONCURRENT: usize = 2;
/// 1ディレクトリで収集するエントリ上限（巨大ディレクトリでのメモリ膨張防止）。
const SEARCH_MAX_ENTRIES_PER_DIR: usize = 4096;

const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_HEADER_MISMATCH: i64 = -32020;
const ERR_UNSUPPORTED_VERSION: i64 = -32022;

// ---------- 端点入口 ----------

/// `/agent/v1/mcp` 全メソッドの入口。OFF 時は未知パスと区別できない応答
/// （既存 API の not_found と同一ステータス・本文・ヘッダ、Allow 無し）に
/// 揃える。判定は認証より前で、MCP 令牌は未知パスでも受理されないため
/// 令牌の有効性は漏れない。
pub(crate) async fn entry(State(s): State<ApiState>, req: Request) -> Response {
    if !s.mcp_enabled() {
        return api::not_found(State(s), req).await;
    }
    match *req.method() {
        axum::http::Method::POST => endpoint(State(s), req).await,
        axum::http::Method::GET | axum::http::Method::DELETE => {
            unsupported_method(State(s), req).await
        }
        _ => {
            // ON 時の他メソッドは従来どおり未知パス応答＋Allow。
            let mut response = api::not_found(State(s), req).await;
            response.headers_mut().insert(
                header::ALLOW,
                header::HeaderValue::from_static("POST,GET,DELETE"),
            );
            response
        }
    }
}

async fn endpoint(State(s): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    // Host 許可リスト（DNS rebinding 対策）：認証より前に判定する。
    if let Some(response) = reject_bad_host(&s, &parts).await {
        return response;
    }
    if let Some(response) = reject_bad_origin(&s, &parts).await {
        return response;
    }
    let (principal, request) = match api::mcp_gate(&s, &parts, body, MAX_MCP_REQUEST_BYTES).await {
        Ok(pair) => pair,
        Err(response) => return response,
    };

    // 批量数组与非对象请求直接拒绝（不进入方法分发）。
    if !request.is_object() {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &Value::Null,
            ERR_INVALID_REQUEST,
            "batch and non-object requests are not supported",
            None,
            None,
            None,
        )
        .await;
    }
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &Value::Null,
            ERR_INVALID_REQUEST,
            "invalid request",
            None,
            None,
            None,
        )
        .await;
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &Value::Null,
            ERR_INVALID_REQUEST,
            "invalid request",
            None,
            None,
            None,
        )
        .await;
    };
    // 请求头校验（固定顺序）：先 MCP-Protocol-Version 存在性，再 Mcp-Method
    // 存在且与请求体一致；重复出现的语义头按歧义拒绝。审计只取请求体的值，
    // 请求头仅作一致性校验。通知同样必须带这两个头。
    let header_version = match single_header(&parts, "mcp-protocol-version") {
        Ok(Some(version)) => version.to_string(),
        _ => {
            return respond_rpc_error(
                &s,
                &parts,
                400,
                &request["id"],
                ERR_HEADER_MISMATCH,
                "MCP-Protocol-Version header is required exactly once",
                None,
                Some(method),
                None,
            )
            .await;
        }
    };
    let header_method = single_header(&parts, "mcp-method");
    if header_method != Ok(Some(method)) {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &request["id"],
            ERR_HEADER_MISMATCH,
            "Mcp-Method header is missing, duplicated, or does not match the request body",
            None,
            Some(method),
            None,
        )
        .await;
    }

    // 非対応バージョンは _meta 検証より先に -32022（旧クライアントの
    // initialize に _meta が無くても、版の不一致として正しく伝える）。
    if header_version != PROTOCOL_VERSION {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &request["id"],
            ERR_UNSUPPORTED_VERSION,
            "unsupported protocol version",
            Some(json!({
                "supported": [PROTOCOL_VERSION],
                "requested": header_version,
            })),
            Some(method),
            None,
        )
        .await;
    }

    // 通知（无 id）：受理回 202 空 body，不回 JSON-RPC 响应体。
    if request.get("id").is_none() {
        let audit_method = method.to_string();
        return api::blocking_response(s.control_jobs(), move || {
            api::respond_empty_mcp(&s, &parts, 202, true, Some(audit_method))
        })
        .await;
    }
    let id = request["id"].clone();

    // 协议版本：_meta 必须给出、与请求头一致且受支持。
    let meta = request
        .get("params")
        .and_then(|p| p.get("_meta"))
        .cloned()
        .unwrap_or(Value::Null);
    let meta_version = meta
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str);
    let Some(meta_version) = meta_version else {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &id,
            ERR_INVALID_PARAMS,
            "missing io.modelcontextprotocol/protocolVersion in _meta",
            None,
            Some(method),
            None,
        )
        .await;
    };
    if header_version != meta_version {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &id,
            ERR_HEADER_MISMATCH,
            "MCP-Protocol-Version header does not match _meta",
            None,
            Some(method),
            None,
        )
        .await;
    }
    if meta_version != PROTOCOL_VERSION {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &id,
            ERR_UNSUPPORTED_VERSION,
            "unsupported protocol version",
            Some(json!({
                "supported": [PROTOCOL_VERSION],
                "requested": meta_version,
            })),
            Some(method),
            None,
        )
        .await;
    }
    if !meta
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(Value::is_object)
    {
        return respond_rpc_error(
            &s,
            &parts,
            400,
            &id,
            ERR_INVALID_PARAMS,
            "missing io.modelcontextprotocol/clientCapabilities in _meta",
            None,
            Some(method),
            None,
        )
        .await;
    }

    // 工具调用另需 Mcp-Name 与 params.name 一致；非 ASCII 等不安全值按规范的
    // Base64 哨兵格式（=?base64?…?=）携带，比较前先解码，解码失败按不一致处理。
    if method == "tools/call" {
        let body_name = request
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str);
        let header_name = match single_header(&parts, "mcp-name") {
            Ok(Some(value)) => decode_header_value(value),
            _ => None,
        };
        if body_name.is_none() || header_name.as_deref() != body_name {
            return respond_rpc_error(
                &s,
                &parts,
                400,
                &id,
                ERR_HEADER_MISMATCH,
                "Mcp-Name header is missing, duplicated, or does not match the request body",
                None,
                Some(method),
                body_name,
            )
            .await;
        }
    }

    let slots = if method == "tools/call" {
        s.file_jobs()
    } else {
        s.control_jobs()
    };
    api::blocking_response(slots, move || dispatch(&s, &parts, &principal, &request)).await
}

/// GET/DELETE：现代规范已移除服务端推送流与会话终止，端点开启时回 405。
async fn unsupported_method(State(s): State<ApiState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    if let Some(response) = reject_bad_host(&s, &parts).await {
        return response;
    }
    api::blocking_response(s.control_jobs(), move || {
        api::respond(
            &s,
            &parts,
            405,
            json!({"error": "method not allowed"}),
            false,
            None,
            None,
            None,
        )
    })
    .await
}

/// 读取恰好出现一次的请求头：Ok(None) 缺失、Ok(Some) 唯一值、Err 重复或非 ASCII。
fn single_header<'a>(parts: &'a Parts, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = parts.headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value.to_str().map(Some).map_err(|_| ()),
        (Some(_), Some(_)) => Err(()),
    }
}

/// 解码 Mcp-Name 的 Base64 哨兵格式（`=?base64?…?=`，标记大小写敏感）；
/// 非哨兵值原样返回，哨兵内不是合法 Base64/UTF-8 时返回 None（按不一致拒绝）。
fn decode_header_value(value: &str) -> Option<String> {
    use base64::Engine;
    match value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        Some(encoded) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()?;
            String::from_utf8(bytes).ok()
        }
        None => Some(value.to_string()),
    }
}

/// Host が許可リスト（ループバック＋設定追加分）に無い場合 403。
/// Origin と Host を攻撃者ドメインに揃える DNS rebinding もここで落ちる。
async fn reject_bad_host(s: &ApiState, parts: &Parts) -> Option<Response> {
    let host = match single_header(parts, "host") {
        Ok(host) => host,
        Err(()) => None,
    };
    if s.mcp_host_allowed(host) {
        return None;
    }
    let s = s.clone();
    let parts = parts.clone();
    Some(
        api::blocking_response(s.control_jobs(), move || {
            api::respond_mcp(
                &s,
                &parts,
                403,
                json!({"error": "host_not_allowed"}),
                false,
                None,
                None,
                None,
                &McpAuditInfo {
                    method: None,
                    tool: None,
                    error: Some("host_not_allowed".to_string()),
                },
            )
        })
        .await,
    )
}

/// Origin 与 Host 不一致回 403（与远程审批台 reject_cross_site 相同的判定面）。
async fn reject_bad_origin(s: &ApiState, parts: &Parts) -> Option<Response> {
    // Origin 缺失放行（非浏览器客户端）；出现多次按歧义拒绝。
    let origin = match single_header(parts, "origin") {
        Ok(None) => return None,
        Ok(Some(origin)) => origin,
        Err(()) => "",
    };
    let host = parts
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin_host = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .map(|rest| rest.split('/').next().unwrap_or(rest))
        .unwrap_or("");
    if origin_host.eq_ignore_ascii_case(host) {
        return None;
    }
    let s = s.clone();
    let parts = parts.clone();
    Some(
        api::blocking_response(s.control_jobs(), move || {
            api::respond(
                &s,
                &parts,
                403,
                json!({"error": "origin_mismatch"}),
                false,
                None,
                None,
                None,
            )
        })
        .await,
    )
}

#[allow(clippy::too_many_arguments)]
async fn respond_rpc_error(
    s: &ApiState,
    parts: &Parts,
    http_code: u16,
    id: &Value,
    code: i64,
    message: &str,
    data: Option<Value>,
    audit_method: Option<&str>,
    audit_tool: Option<&str>,
) -> Response {
    let s = s.clone();
    let parts = parts.clone();
    let body = rpc_error_body(id, code, message, data);
    let info = McpAuditInfo {
        method: audit_method.map(str::to_owned),
        tool: audit_tool.map(str::to_owned),
        error: Some(message.to_string()),
    };
    api::blocking_response(s.control_jobs(), move || {
        api::respond_mcp(&s, &parts, http_code, body, true, None, None, None, &info)
    })
    .await
}

fn rpc_error_body(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

// ---------- JSON-RPC 分发 ----------

fn dispatch(s: &ApiState, parts: &Parts, principal: &AgentPrincipal, request: &Value) -> Response {
    let id = &request["id"];
    let method = request["method"].as_str().unwrap_or_default();
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    // search 走査は最大10秒かかり得るため、アクセス読み取りロックを保持しない
    // （保持すると令牌失効・権限変更が走査終了まで止まる）。tool_search が
    // 起点解決だけロック下で行い、走査中は generation フラグで変更を検知する。
    let is_search =
        method == "tools/call" && params.get("name").and_then(Value::as_str) == Some("search");
    let _guard = if is_search { None } else { s.access_guard() };
    match method {
        "server/discover" => rpc_result(
            s,
            parts,
            id,
            json!({
                "supportedVersions": [PROTOCOL_VERSION],
                "capabilities": {"tools": {"listChanged": false}},
                "instructions": "Read-only access to authorized folders: list_dir lists a directory, read_file reads a text file in offset-based chunks, search finds substrings in file contents.",
                "ttlMs": 60000,
                "cacheScope": "private",
            }),
            None,
            None,
            None,
            &McpAuditInfo {
                method: Some(method.to_string()),
                tool: None,
                error: None,
            },
        ),
        "tools/list" => rpc_result(
            s,
            parts,
            id,
            json!({
                "tools": tool_definitions(),
                "ttlMs": 60000,
                "cacheScope": "private",
            }),
            None,
            None,
            None,
            &McpAuditInfo {
                method: Some(method.to_string()),
                tool: None,
                error: None,
            },
        ),
        "tools/call" => call_tool(s, parts, principal, id, &params),
        // 现代纪元没有 initialize / ping：与一切未知方法同样回 404 + -32601。
        _ => api::respond_mcp(
            s,
            parts,
            404,
            rpc_error_body(id, ERR_METHOD_NOT_FOUND, "method not found", None),
            true,
            None,
            None,
            None,
            &McpAuditInfo {
                method: Some(method.to_string()),
                tool: None,
                error: Some("method not found".to_string()),
            },
        ),
    }
}

fn server_meta() -> Value {
    json!({
        "io.modelcontextprotocol/serverInfo": {
            "name": "MuseLink",
            "version": env!("CARGO_PKG_VERSION"),
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn rpc_result(
    s: &ApiState,
    parts: &Parts,
    id: &Value,
    mut result: Value,
    root: Option<&str>,
    path: Option<&str>,
    bytes: Option<u64>,
    audit: &McpAuditInfo,
) -> Response {
    result["resultType"] = json!("complete");
    result["_meta"] = server_meta();
    api::respond_mcp(
        s,
        parts,
        200,
        json!({"jsonrpc": "2.0", "id": id, "result": result}),
        true,
        root,
        path,
        bytes,
        audit,
    )
}

#[allow(clippy::too_many_arguments)]
fn tool_result(
    s: &ApiState,
    parts: &Parts,
    id: &Value,
    text: String,
    is_error: bool,
    root: Option<&str>,
    path: Option<&str>,
    bytes: Option<u64>,
    tool: Option<&str>,
) -> Response {
    // 工具级失败も HTTP 200 だが、監査には error として記録し成功と区別する。
    let audit = McpAuditInfo {
        method: Some("tools/call".to_string()),
        tool: tool.map(str::to_owned),
        error: is_error.then(|| text.clone()),
    };
    rpc_result(
        s,
        parts,
        id,
        json!({
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }),
        root,
        path,
        bytes,
        &audit,
    )
}

// ---------- 工具定义 ----------

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_dir",
            "description": "List entries of a directory inside an authorized root. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": {"type": "string", "description": "Authorized root alias."},
                    "path": {"type": "string", "description": "Directory path relative to the root. Defaults to the root itself."}
                },
                "required": ["root"]
            },
            "annotations": {"readOnlyHint": true}
        },
        {
            "name": "read_file",
            "description": "Read a chunk of a text file inside an authorized root. Content is capped at 512 KiB after JSON encoding in the final response; returned_bytes is the number of source bytes consumed, pass offset+returned_bytes to continue losslessly. Non-UTF-8 bytes are shown as replacement characters. Binary and non-regular files are refused. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": {"type": "string", "description": "Authorized root alias."},
                    "path": {"type": "string", "description": "File path relative to the root."},
                    "offset": {"type": "integer", "description": "Byte offset to start from. Defaults to 0."}
                },
                "required": ["root", "path"]
            },
            "annotations": {"readOnlyHint": true}
        },
        {
            "name": "search",
            "description": "Search file contents under an authorized root for a substring. Binary and oversized files are skipped; results are capped by count, output size and time. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": {"type": "string", "description": "Authorized root alias."},
                    "query": {"type": "string", "description": "Substring to search for."},
                    "path": {"type": "string", "description": "Subdirectory relative to the root to search under. Defaults to the whole root."},
                    "case_sensitive": {"type": "boolean", "description": "Match case exactly. Defaults to false."},
                    "limit": {"type": "integer", "description": "Maximum matches to return (1-200, default 50)."}
                },
                "required": ["root", "query"]
            },
            "annotations": {"readOnlyHint": true}
        }
    ])
}

// ---------- 路径解析与拒绝名单 ----------

/// MuseLink 自身数据目录（配置、文件令牌、审计日志所在目录）整体不可经 /mcp 读取，
/// 即使它落在某个授权根内；令牌存储（agent-tokens.json）与该目录同址，一并覆盖。
#[derive(Clone)]
struct DenyList {
    homes: Vec<PathBuf>,
    files: Vec<PathBuf>,
}

fn deny_list(s: &ApiState) -> DenyList {
    let paths = s.paths();
    let mut homes: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    // 配置/文件令牌/审计所在目录整体拒绝（覆盖同目录的未来文件与子目录）。
    for file in [&paths.config, &paths.token, &paths.audit] {
        if let Ok(canonical) = std::fs::canonicalize(file) {
            files.push(canonical);
        }
        if let Some(parent) = file.parent()
            && let Ok(canonical) = std::fs::canonicalize(parent)
            && !homes.contains(&canonical)
        {
            homes.push(canonical);
        }
    }
    // Agent 令牌存储按文件精确拒绝（其父目录在开发布局下可能是授权根的祖先，
    // 不能整目录拒绝；生产布局下它本就位于上面已拒绝的目录内）。
    if let Some(store) = s.access().map(|access| access.agent_tokens_path())
        && let Ok(canonical) = std::fs::canonicalize(store)
    {
        files.push(canonical);
    }
    DenyList { homes, files }
}

/// 開いたハンドルが拒否対象と同一ファイルか（ハードリンク対策）。
/// リンク数が1の通常ファイルは照合自体を省略する（拒否リストの
/// 毎回再構築を避ける）。リンク数が2以上のときだけ、拒否ファイル群と
/// 拒否ディレクトリ配下（サブフォルダ含む）の同一性を照合する。
fn denied_identity(deny: &DenyList, file: &std::fs::File) -> bool {
    if handle::link_count(file) == Some(1) {
        return false;
    }
    let Some(target) = handle::file_identity(file) else {
        return false;
    };
    let mut candidates: Vec<PathBuf> = deny.files.clone();
    // サブフォルダまで再帰するが、暴走防止に上限を置く。
    // 上限超過時は照合未完了として安全側（拒否）に倒す。
    const MAX_DENY_SCAN_ENTRIES: usize = 200_000;
    let mut stack: Vec<PathBuf> = deny.homes.clone();
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            scanned += 1;
            if scanned > MAX_DENY_SCAN_ENTRIES {
                return true;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                candidates.push(entry.path());
            }
        }
    }
    candidates.iter().any(|path| {
        std::fs::File::open(path)
            .ok()
            .and_then(|candidate| handle::file_identity(&candidate))
            .is_some_and(|id| id == target)
    })
}

fn denied(deny: &DenyList, path: &Path) -> bool {
    deny.files.iter().any(|file| file == path)
        || deny.homes.iter().any(|home| path.starts_with(home))
}

/// 工具路径解析：起始路径与遍历条目共用。拒否は HTTP エラーではなく
/// ツールエラー（`isError: true`、HTTP 200 の JSON-RPC 結果）として返す：
/// 非 JSON-RPC 形式の 400/403 本文を旧プロトコルと誤認して initialize へ
/// フォールバックする二重対応クライアントを避けるため。監査は呼び出し側の
/// tool_result が一括して記録する（1リクエスト1記録）。
fn resolve_tool(
    s: &ApiState,
    principal: &AgentPrincipal,
    deny: &DenyList,
    op: Operation,
    root: &str,
    rel: &str,
) -> Result<path_guard::Resolved, ToolFailure> {
    let result = s
        .access()
        .ok_or(ERR_NOT_AUTHORIZED)
        .and_then(|access| access.resolve_mcp_file_for(principal, op, root, rel));
    let resolved = match result {
        Ok(resolved) => resolved,
        Err(ERR_NOT_AUTHORIZED | ERR_PROTECTED | ERR_REPARSE | path_guard::ERR_UNKNOWN_ROOT) => {
            return Err(ToolFailure::Tool("file access denied".to_string()));
        }
        Err(path_guard::ERR_ROOT_UNAVAILABLE) => {
            return Err(ToolFailure::Tool(
                path_guard::ERR_ROOT_UNAVAILABLE.to_string(),
            ));
        }
        Err(error) => return Err(ToolFailure::Tool(error.to_string())),
    };
    if denied(deny, &resolved.path) {
        return Err(ToolFailure::Tool("file access denied".to_string()));
    }
    Ok(resolved)
}

/// 遍历中的条目级解析：失败（逃逸、受保护、拒绝名单、竞态消失）一律跳过该条目。
fn resolve_entry(
    s: &ApiState,
    principal: &AgentPrincipal,
    deny: &DenyList,
    op: Operation,
    root: &str,
    rel: &str,
) -> Option<path_guard::Resolved> {
    let resolved = s
        .access()?
        .resolve_mcp_file_for(principal, op, root, rel)
        .ok()?;
    if denied(deny, &resolved.path) {
        return None;
    }
    Some(resolved)
}

fn join_rel(rel: &str, name: &str) -> String {
    let base = rel.trim_end_matches('/');
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

// ---------- tools/call ----------

/// 工具失败はすべてツール級エラー（HTTP 200 + `isError: true`）で返す。
/// 輸送層の失敗（認証・Origin・ヘッダ不一致・未知メソッド）だけが HTTP
/// エラーになる。
enum ToolFailure {
    Tool(String),
}

fn call_tool(
    s: &ApiState,
    parts: &Parts,
    principal: &AgentPrincipal,
    id: &Value,
    params: &Value,
) -> Response {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return api::respond_mcp(
            s,
            parts,
            400,
            rpc_error_body(id, ERR_INVALID_PARAMS, "invalid params", None),
            true,
            None,
            None,
            None,
            &McpAuditInfo {
                method: Some("tools/call".to_string()),
                tool: None,
                error: Some("invalid params".to_string()),
            },
        );
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return api::respond_mcp(
            s,
            parts,
            400,
            rpc_error_body(id, ERR_INVALID_PARAMS, "invalid params", None),
            true,
            None,
            None,
            None,
            &McpAuditInfo {
                method: Some("tools/call".to_string()),
                tool: Some(name.to_string()),
                error: Some("invalid params".to_string()),
            },
        );
    }
    let root_arg = args.get("root").and_then(Value::as_str);
    let path_arg = args.get("path").and_then(Value::as_str);
    let deny = deny_list(s);
    let outcome = match name {
        "list_dir" => tool_list_dir(s, principal, &deny, &args),
        "read_file" => tool_read_file(s, principal, &deny, &args),
        "search" => tool_search(s, principal, &deny, &args),
        _ => {
            return tool_result(
                s,
                parts,
                id,
                format!("unknown tool: {name}"),
                true,
                root_arg,
                path_arg,
                None,
                Some(name),
            );
        }
    };
    match outcome {
        Ok((text, bytes)) => tool_result(
            s,
            parts,
            id,
            text,
            false,
            root_arg,
            path_arg,
            bytes,
            Some(name),
        ),
        Err(ToolFailure::Tool(message)) => tool_result(
            s,
            parts,
            id,
            message,
            true,
            root_arg,
            path_arg,
            None,
            Some(name),
        ),
    }
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolFailure> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ToolFailure::Tool(format!("missing required argument: {key}")))
}

fn optional_str<'a>(args: &'a Value, key: &str) -> &'a str {
    args.get(key).and_then(Value::as_str).unwrap_or("")
}

fn handle_error_message(error: &handle::Error) -> String {
    match error {
        handle::Error::Escape => "path escapes root".to_string(),
        handle::Error::Changed => "path changed; retry".to_string(),
        handle::Error::Missing => "not found".to_string(),
        handle::Error::IsDirectory => "target is a directory".to_string(),
        handle::Error::NotDirectory => "not a directory".to_string(),
        handle::Error::Exists => "already exists".to_string(),
        handle::Error::Io(error) => error.to_string(),
    }
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

/// 内容1文字が最終 HTTP 本文で占めるバイト数：内容は内側 JSON 文字列に
/// 入り、それが外側 JSON の text として再エスケープされる（二重エンコード）。
/// `"` は内側で `\"`、外側で `\\\"` の4バイトになる。
fn final_encoded_cost(ch: char) -> usize {
    match ch {
        '"' | '\\' => 4,
        '\n' | '\r' | '\t' => 3,
        c if (c as u32) < 0x20 => 7,
        c => c.len_utf8(),
    }
}

/// 先頭から、最終エンコード後コストが budget 以内に収まる分だけ復号する。
/// 戻り値は (内容, 消費した元バイト数)。非 UTF-8 バイト列は置換文字
/// U+FFFD として表示するが、消費量は元のバイト数で数えるため
/// offset 継続で欠落も重複も起きない。末尾で途切れた UTF-8 列は
/// EOF でない限り消費せず次ページに残す。
// take_char! の最終加算は戻り値に影響しない
#[allow(unused_assignments)]
fn decode_read_prefix(data: &[u8], at_eof: bool, budget: usize) -> (String, usize) {
    let mut content = String::new();
    let mut used = 0usize;
    let mut consumed = 0usize;
    // 1文字分を取り込む。budget 超過なら false。
    macro_rules! take_char {
        ($ch:expr, $source_bytes:expr) => {{
            let cost = final_encoded_cost($ch);
            if used + cost > budget {
                return (content, consumed);
            }
            used += cost;
            content.push($ch);
            consumed += $source_bytes;
        }};
    }
    while consumed < data.len() {
        match std::str::from_utf8(&data[consumed..]) {
            Ok(text) => {
                for ch in text.chars() {
                    take_char!(ch, ch.len_utf8());
                }
            }
            Err(error) => {
                let valid = error.valid_up_to();
                let text = std::str::from_utf8(&data[consumed..consumed + valid])
                    .expect("valid_up_to prefix is UTF-8");
                for ch in text.chars() {
                    take_char!(ch, ch.len_utf8());
                }
                match error.error_len() {
                    Some(invalid) => take_char!('\u{FFFD}', invalid),
                    None => {
                        // 末尾の不完全列：EOF なら置換して全消費、そうでなければ残す。
                        if at_eof {
                            let rest = data.len() - consumed;
                            take_char!('\u{FFFD}', rest);
                        }
                        return (content, consumed);
                    }
                }
            }
        }
    }
    (content, consumed)
}

// ---------- list_dir ----------

fn tool_list_dir(
    s: &ApiState,
    principal: &AgentPrincipal,
    deny: &DenyList,
    args: &Value,
) -> Result<(String, Option<u64>), ToolFailure> {
    let root = required_str(args, "root")?;
    let rel = optional_str(args, "path");
    let resolved = resolve_tool(s, principal, deny, Operation::Read, root, rel)?;

    // 收集上限即 list_max（与 /agent/v1/list 相同的返回上限），集满后只记 truncated。
    // 每个条目在列入前都重新经 resolve_mcp_file_for 规范化+包含校验并过拒绝名单。
    let list_max = s.options().list_max;
    let mut entries: Vec<((bool, String), Value)> = Vec::new();
    let mut truncated = false;
    let listed = handle::list(&resolved, |entry| {
        if entries.len() >= list_max {
            truncated = true;
            return;
        }
        let name = entry.name.to_string_lossy().into_owned();
        let child_rel = join_rel(rel, &name);
        let Some(child) = resolve_entry(s, principal, deny, Operation::Read, root, &child_rel)
        else {
            return;
        };
        // B-5: 拒否対象へのハードリンクは名前・サイズも出さない。
        if !entry.is_directory
            && handle::read(&child).is_ok_and(|file| denied_identity(deny, &file))
        {
            return;
        }
        entries.push((
            (!entry.is_directory, name.to_lowercase()),
            json!({
                "name": name,
                "type": if entry.is_directory { "dir" } else { "file" },
                "size": entry.size,
                "mtime": entry.mtime,
            }),
        ));
    });
    if let Err(error) = listed {
        return Err(ToolFailure::Tool(handle_error_message(&error)));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let entries: Vec<Value> = entries.into_iter().map(|(_, entry)| entry).collect();
    let body = json!({
        "root": root,
        "path": rel,
        "entries": entries,
        "truncated": truncated,
    });
    Ok((body.to_string(), None))
}

// ---------- read_file ----------

fn tool_read_file(
    s: &ApiState,
    principal: &AgentPrincipal,
    deny: &DenyList,
    args: &Value,
) -> Result<(String, Option<u64>), ToolFailure> {
    let root = required_str(args, "root")?;
    let rel = required_str(args, "path")?;
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let resolved = resolve_tool(s, principal, deny, Operation::Read, root, rel)?;

    let mut file =
        handle::read(&resolved).map_err(|e| ToolFailure::Tool(handle_error_message(&e)))?;
    if denied_identity(deny, &file) {
        return Err(ToolFailure::Tool("file access denied".to_string()));
    }
    let metadata = file
        .metadata()
        .map_err(|e| ToolFailure::Tool(e.to_string()))?;
    if !metadata.is_file() {
        return Err(ToolFailure::Tool("not a regular file".to_string()));
    }
    let size = metadata.len();
    if offset > size {
        return Err(ToolFailure::Tool(format!(
            "offset {offset} exceeds file size {size}"
        )));
    }
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| ToolFailure::Tool(e.to_string()))?;
    }
    // 读取中硬截止：最多读上限+1 字节，文件在检查后增长也不会突破上限。
    let mut data = Vec::new();
    (&mut file)
        .take(MAX_MCP_READ_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| ToolFailure::Tool(e.to_string()))?;
    if is_binary(&data) {
        return Err(ToolFailure::Tool(
            "binary file; read_file only returns text".to_string(),
        ));
    }
    // 上限は最終エンコード後サイズ（二重エスケープ込み）で効かせ、
    // returned_bytes は消費した元バイト数（offset 継続が無損失になる）。
    let at_eof = offset + data.len() as u64 >= size;
    let (content, consumed) = decode_read_prefix(&data, at_eof, MAX_MCP_READ_BYTES as usize);
    let returned = consumed as u64;
    let truncated = offset + returned < size;
    let body = json!({
        "root": root,
        "path": rel,
        "offset": offset,
        "total_size": size,
        "returned_bytes": returned,
        "truncated": truncated,
        "content": content,
    });
    Ok((body.to_string(), Some(returned)))
}

// ---------- search ----------

static SEARCH_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

struct SearchSlot;

impl SearchSlot {
    fn acquire() -> Option<Self> {
        let mut current = SEARCH_IN_FLIGHT.load(Ordering::Relaxed);
        loop {
            if current >= SEARCH_MAX_CONCURRENT {
                return None;
            }
            match SEARCH_IN_FLIGHT.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for SearchSlot {
    fn drop(&mut self) {
        SEARCH_IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SearchWalk {
    needle: String,
    case_sensitive: bool,
    limit: usize,
    matches: Vec<Value>,
    output_bytes: usize,
    files_scanned: usize,
    truncated: bool,
    deadline: Instant,
    /// 権限・令牌変更で立つ generation フラグ（走査はロック外のため）。
    cancel: Arc<AtomicBool>,
    /// ハードリンクでも同一ファイルなら除外するための同一性集合。
    deny: DenyList,
}

impl SearchWalk {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn full(&mut self) -> bool {
        if self.cancelled() || Instant::now() >= self.deadline {
            self.truncated = true;
            return true;
        }
        self.matches.len() >= self.limit
            || self.files_scanned >= SEARCH_MAX_FILES_SCANNED
            || self.output_bytes >= SEARCH_MAX_OUTPUT_BYTES
    }

    fn scan_file(&mut self, target: &path_guard::Resolved, display_path: &str) {
        if self.full() {
            self.truncated = true;
            return;
        }
        self.files_scanned += 1;
        let Ok(mut file) = handle::read(target) else {
            return;
        };
        if denied_identity(&self.deny, &file) {
            return;
        }
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return;
        }
        let mut data = Vec::new();
        if (&mut file)
            .take(SEARCH_MAX_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .is_err()
        {
            return;
        }
        if data.len() as u64 > SEARCH_MAX_FILE_BYTES || is_binary(&data) {
            return;
        }
        let text = String::from_utf8_lossy(&data);
        let mut per_file = 0usize;
        for (index, line) in text.lines().enumerate() {
            if self.matches.len() >= self.limit || self.output_bytes >= SEARCH_MAX_OUTPUT_BYTES {
                self.truncated = true;
                return;
            }
            let haystack = if self.case_sensitive {
                line.to_string()
            } else {
                line.to_lowercase()
            };
            if !haystack.contains(&self.needle) {
                continue;
            }
            per_file += 1;
            if per_file > SEARCH_MAX_MATCHES_PER_FILE {
                self.truncated = true;
                break;
            }
            let clamped: String = line.chars().take(SEARCH_LINE_MAX_CHARS).collect();
            let hit = json!({
                "path": display_path,
                "line": index + 1,
                "text": clamped,
            });
            self.output_bytes += hit.to_string().len();
            self.matches.push(hit);
        }
    }

    fn walk(
        &mut self,
        s: &ApiState,
        principal: &AgentPrincipal,
        deny: &DenyList,
        root: &str,
        dir: &path_guard::Resolved,
        dir_rel: &str,
        depth: usize,
    ) {
        if self.full() {
            self.truncated = true;
            return;
        }
        // 先收集本层条目再递归，避免在 handle::list 回调内嵌套打开目录；
        // 每个条目在打开前都重新解析（规范化+包含校验）并过拒绝名单。
        let mut files: Vec<(String, path_guard::Resolved)> = Vec::new();
        let mut subdirs: Vec<(String, path_guard::Resolved)> = Vec::new();
        let mut overflow = false;
        let deadline = self.deadline;
        let cancel = self.cancel.clone();
        let listed = handle::list(dir, |entry| {
            // 列挙コールバック内でも期限・取消・収集上限を確認し、
            // 巨大ディレクトリで正規化を回し続けない。
            if overflow || cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                overflow = true;
                return;
            }
            if files.len() + subdirs.len() >= SEARCH_MAX_ENTRIES_PER_DIR {
                overflow = true;
                return;
            }
            if entry.is_reparse {
                return;
            }
            let name = entry.name.to_string_lossy().into_owned();
            if name.contains('/') || name.contains('\\') {
                return;
            }
            let child_rel = join_rel(dir_rel, &name);
            // 内容検索＝読み取り：Search 権限ではなく Read 権限の根で解決する。
            let Some(child) = resolve_entry(s, principal, deny, Operation::Read, root, &child_rel)
            else {
                return;
            };
            if entry.is_directory {
                subdirs.push((child_rel, child));
            } else {
                files.push((child_rel, child));
            }
        });
        if overflow {
            self.truncated = true;
        }
        if listed.is_err() {
            return;
        }
        for (display, child) in &files {
            self.scan_file(child, display);
            if self.full() {
                self.truncated = true;
                return;
            }
        }
        if depth >= SEARCH_MAX_DEPTH {
            if !subdirs.is_empty() {
                self.truncated = true;
            }
            return;
        }
        for (display, child) in &subdirs {
            self.walk(s, principal, deny, root, child, display, depth + 1);
            if self.full() {
                return;
            }
        }
    }
}

fn tool_search(
    s: &ApiState,
    principal: &AgentPrincipal,
    deny: &DenyList,
    args: &Value,
) -> Result<(String, Option<u64>), ToolFailure> {
    let Some(_slot) = SearchSlot::acquire() else {
        return Err(ToolFailure::Tool(
            "another search is running; retry shortly".to_string(),
        ));
    };
    let root = required_str(args, "root")?;
    let rel = optional_str(args, "path");
    let query = required_str(args, "query")?;
    if query.chars().count() > SEARCH_MAX_QUERY_CHARS {
        return Err(ToolFailure::Tool("query too long".to_string()));
    }
    let case_sensitive = args
        .get("case_sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, SEARCH_MAX_LIMIT))
        .unwrap_or(SEARCH_DEFAULT_LIMIT);
    // 起点解決と generation フラグ取得だけロック下で行い、走査前に解放する。
    // 走査中の権限・令牌変更はフラグで検知して結果を破棄する（既存 search と同方式）。
    // 内容検索＝読み取りのため、解決は Read 権限で行う。
    let (resolved, cancel) = {
        let _guard = s.access_guard();
        let cancel = s
            .access()
            .map(|access| access.agent_search_generation())
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let resolved = resolve_tool(s, principal, deny, Operation::Read, root, rel)?;
        (resolved, cancel)
    };

    let mut walk = SearchWalk {
        needle: if case_sensitive {
            query.to_string()
        } else {
            query.to_lowercase()
        },
        case_sensitive,
        limit,
        matches: Vec::new(),
        output_bytes: 0,
        files_scanned: 0,
        truncated: false,
        deadline: Instant::now() + SEARCH_TIME_BUDGET,
        cancel,
        deny: deny.clone(),
    };
    walk.walk(s, principal, deny, root, &resolved, rel, 0);
    if walk.cancelled() {
        return Err(ToolFailure::Tool(
            "file access changed; retry search".to_string(),
        ));
    }
    let body = json!({
        "root": root,
        "path": rel,
        "query": query,
        "matches": walk.matches,
        "files_scanned": walk.files_scanned,
        "truncated": walk.truncated,
    });
    Ok((body.to_string(), None))
}

// ---------- 测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, Request};
    use tower::ServiceExt;

    use crate::core::access::{AccessPolicy, GrantScope, ScopeMode};
    use crate::core::access_runtime::AccessRuntime;
    use crate::core::agent_tokens::{AgentTokenDraft, AgentTokenScopes, AgentTokenUpdate};
    use crate::core::api::{ApiOptions, ApiState, BridgePaths, router};
    use crate::core::config::BridgeConfig;
    use crate::core::token;
    use crate::profile::{ProfileKind, RuntimeProfile};

    static NONCE: AtomicU64 = AtomicU64::new(0);

    struct Env {
        dir: PathBuf,
        app: Router,
        state: ApiState,
        access: Arc<AccessRuntime>,
        audit_path: PathBuf,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct Tokens {
        mcp: String,
        mcp_id: String,
        mixed: String,
        classic: String,
        classic_id: String,
    }

    fn setup() -> (Env, Tokens) {
        let n = NONCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "muse-mcp-test-{}-{n}-{}",
            std::process::id(),
            token::generate()
        ));
        // 开发模式要求授权根位于 profile home 之内：home = dir，
        // BridgePaths 文件放在 dir/bridge（与生产布局同构：自身数据目录独立）。
        let bridge = dir.join("bridge");
        let root = dir.join("root");
        std::fs::create_dir_all(&bridge).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(
            root.join("hello.txt"),
            "Hello world\nsecond HELLO line\nplain\n",
        )
        .unwrap();
        std::fs::write(root.join("sub").join("nested.txt"), "nested needle here\n").unwrap();
        std::fs::write(root.join("binary.bin"), b"BIN\x00secretword\x00BIN").unwrap();
        std::fs::write(root.join("big.txt"), "a".repeat(600 * 1024)).unwrap();

        let legacy_token = format!("legacy-token-{n}");
        std::fs::write(bridge.join("token"), &legacy_token).unwrap();
        let audit_path = bridge.join("audit.log");
        let mut roots = BTreeMap::new();
        roots.insert("fixture".to_string(), root.clone());
        let cfg = BridgeConfig {
            port: 0,
            exec_concurrency_limit: crate::core::config::DEFAULT_EXEC_CONCURRENCY_LIMIT,
            exec_memory_limit_mb: None,
            read_only: true,
            roots,
        };
        let paths = BridgePaths {
            config: bridge.join("config.json"),
            token: bridge.join("token"),
            audit: audit_path.clone(),
        };
        let (state, _rx) = ApiState::new(cfg, legacy_token, paths, ApiOptions::default());
        state.set_mcp_enabled(true);

        let profile = RuntimeProfile {
            kind: ProfileKind::Development,
            home: dir.clone(),
            onboarding_qa: false,
        };
        let (access1, error) = AccessRuntime::open(&profile);
        assert!(error.is_none());
        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: [
                ("fixture".into(), root.clone()),
                ("home".into(), dir.clone()),
            ]
            .into(),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Off,
            ..Default::default()
        };
        access1.validate(&policy).unwrap();
        access1.save(policy, false).unwrap();

        let issue = |scopes: AgentTokenScopes| {
            access1
                .create_agent_token(
                    AgentTokenDraft {
                        note: "mcp-test".into(),
                        scopes,
                        roots: None,
                    },
                    false,
                    |secret| state.audit().protect_secret(secret),
                )
                .unwrap()
        };
        let mcp = issue(AgentTokenScopes {
            search: false,
            read: false,
            write: false,
            exec: false,
            mcp: true,
        });
        // 混合令牌发行侧已被拒绝创建；这里先发唯一 mcp 令牌，再手改存储
        // 把它变成混合范围（模拟旧存储/手改），验证侧互斥必须仍然生效。
        let mixed = issue(AgentTokenScopes {
            search: false,
            read: false,
            write: false,
            exec: false,
            mcp: true,
        });
        let classic = issue(AgentTokenScopes {
            search: true,
            read: true,
            write: false,
            exec: false,
            mcp: false,
        });
        let store_path = dir.join("agent-tokens.json");
        let mut store: Value =
            serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        for record in store["tokens"].as_array_mut().unwrap() {
            if record["id"] == mixed.token.id {
                record["scopes"]["read"] = json!(true);
            }
        }
        std::fs::write(&store_path, store.to_string()).unwrap();
        drop(access1);
        let (access, error) = AccessRuntime::open(&profile);
        assert!(error.is_none());
        state.attach_access(access.clone());

        let tokens = Tokens {
            mcp_id: mcp.token.id.clone(),
            mcp: mcp.secret,
            mixed: mixed.secret,
            classic_id: classic.token.id.clone(),
            classic: classic.secret,
        };
        let app = router(state.clone());
        (
            Env {
                dir,
                app,
                state,
                access,
                audit_path,
            },
            tokens,
        )
    }

    fn meta(version: &str) -> Value {
        json!({
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
        })
    }

    fn rpc_body(id: i64, method: &str, mut params: Value, meta_version: &str) -> Value {
        params["_meta"] = meta(meta_version);
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    fn good_headers(method: &str, name: Option<&str>) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Mcp-Method".to_string(), method.to_string()),
            (
                "MCP-Protocol-Version".to_string(),
                PROTOCOL_VERSION.to_string(),
            ),
        ];
        if let Some(name) = name {
            headers.push(("Mcp-Name".to_string(), name.to_string()));
        }
        headers
    }

    async fn send_raw(
        env: &Env,
        token: Option<&str>,
        body: Value,
        headers: Vec<(String, String)>,
    ) -> (u16, Vec<u8>, HeaderMap) {
        let mut builder = Request::builder().method("POST").uri("/agent/v1/mcp");
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            builder = builder.header("host", "127.0.0.1");
        }
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let req = builder.body(Body::from(body.to_string())).unwrap();
        let resp = env.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, bytes.to_vec(), headers)
    }

    async fn send(
        env: &Env,
        token: Option<&str>,
        body: Value,
        headers: Vec<(String, String)>,
    ) -> (u16, Value) {
        let (status, bytes, _) = send_raw(env, token, body, headers).await;
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    async fn rpc(env: &Env, token: Option<&str>, method: &str, params: Value) -> (u16, Value) {
        let name = (method == "tools/call")
            .then(|| params["name"].as_str().unwrap_or_default().to_string());
        send(
            env,
            token,
            rpc_body(7, method, params, PROTOCOL_VERSION),
            good_headers(method, name.as_deref()),
        )
        .await
    }

    async fn tool_call(env: &Env, token: &str, name: &str, arguments: Value) -> (u16, Value) {
        rpc(
            env,
            Some(token),
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
        .await
    }

    fn tool_text(resp: &Value) -> String {
        resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn tool_json(resp: &Value) -> Value {
        serde_json::from_str(&tool_text(resp)).unwrap()
    }

    #[tokio::test]
    async fn disabled_is_indistinguishable_from_unknown_path() {
        let (env, tokens) = setup();
        env.state.set_mcp_enabled(false);
        // OFF 時は全メソッドで未知パスと同一応答（ステータス・本文・Allow 無し）。
        // MCP 令牌でも未知パスと同じく受理されないので有効性は漏れない。
        async fn raw(
            env: &Env,
            method: &str,
            uri: &str,
            token: Option<&str>,
        ) -> (u16, Vec<u8>, bool) {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "127.0.0.1");
            if let Some(token) = token {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            let req = builder.body(Body::empty()).unwrap();
            let resp = env.app.clone().oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let has_allow = resp.headers().contains_key("allow");
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, bytes.to_vec(), has_allow)
        }
        for method in ["POST", "GET", "DELETE", "PUT", "PATCH", "OPTIONS"] {
            for token in [
                None,
                Some(tokens.mcp.as_str()),
                Some(tokens.classic.as_str()),
            ] {
                let mcp = raw(&env, method, "/agent/v1/mcp", token).await;
                let unknown = raw(&env, method, "/agent/v1/no-such-path", token).await;
                assert_eq!(mcp, unknown, "{method} token={token:?}");
                assert!(!mcp.2, "{method} must not carry Allow");
            }
        }
    }

    #[tokio::test]
    async fn only_sole_mcp_scope_tokens_are_accepted() {
        let (env, tokens) = setup();
        let (code, _) = rpc(&env, None, "server/discover", json!({})).await;
        assert_eq!(code, 401);
        // 经典令牌（无 mcp 范围）被拒。
        let (code, _) = rpc(&env, Some(&tokens.classic), "server/discover", json!({})).await;
        assert_eq!(code, 401);
        // 混合范围令牌（手改存储得到）被拒：唯一范围要求在验证侧生效。
        let (code, _) = rpc(&env, Some(&tokens.mixed), "server/discover", json!({})).await;
        assert_eq!(code, 401);
        // 默认范围令牌（经典全开、mcp 关）被拒。
        let default_token = env
            .access
            .issue_agent_token(|secret| env.state.audit().protect_secret(secret))
            .unwrap();
        let (code, _) = rpc(&env, Some(&default_token), "server/discover", json!({})).await;
        assert_eq!(code, 401);
        // 唯一 mcp 范围令牌通过。
        let (code, _) = rpc(&env, Some(&tokens.mcp), "server/discover", json!({})).await;
        assert_eq!(code, 200);
    }

    #[tokio::test]
    async fn issuance_rejects_mixed_scopes() {
        let (env, tokens) = setup();
        let mixed = AgentTokenScopes {
            search: false,
            read: true,
            write: false,
            exec: false,
            mcp: true,
        };
        let created = env.access.create_agent_token(
            AgentTokenDraft {
                note: "mixed".into(),
                scopes: mixed.clone(),
                roots: None,
            },
            false,
            |_| {},
        );
        assert!(created.is_err());
        let updated = env.access.update_agent_token(
            &tokens.classic_id,
            AgentTokenUpdate {
                note: "mixed".into(),
                enabled: true,
                scopes: mixed,
                roots: None,
            },
            false,
        );
        assert!(updated.is_err());
    }

    #[tokio::test]
    async fn mcp_tokens_are_rejected_by_the_classic_api() {
        let (env, tokens) = setup();
        for token in [&tokens.mcp, &tokens.mixed] {
            let req = Request::builder()
                .method("GET")
                .uri("/agent/v1/roots")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let resp = env.app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 401);
            let req = Request::builder()
                .method("GET")
                .uri("/agent/v1/read?root=fixture&path=hello.txt")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let resp = env.app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 401);
        }
        // 经典令牌在经典表面正常。
        let req = Request::builder()
            .method("GET")
            .uri("/agent/v1/roots")
            .header("authorization", format!("Bearer {}", tokens.classic))
            .body(Body::empty())
            .unwrap();
        let resp = env.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[tokio::test]
    async fn discover_and_tools_list_follow_modern_shape() {
        let (env, tokens) = setup();
        let (code, resp) = rpc(&env, Some(&tokens.mcp), "server/discover", json!({})).await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["resultType"], "complete");
        assert_eq!(resp["result"]["supportedVersions"], json!(["2026-07-28"]));
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(
            resp["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "MuseLink"
        );
        assert!(resp["result"]["ttlMs"].is_number());
        assert_eq!(resp["result"]["cacheScope"], "private");

        let (code, resp) = rpc(&env, Some(&tokens.mcp), "tools/list", json!({})).await;
        assert_eq!(code, 200);
        let names: Vec<&str> = resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["list_dir", "read_file", "search"]);
    }

    #[tokio::test]
    async fn initialize_is_an_unknown_method_in_the_modern_era() {
        let (env, tokens) = setup();
        let (code, resp) = rpc(
            &env,
            Some(&tokens.mcp),
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {}}),
        )
        .await;
        assert_eq!(code, 404);
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn notification_is_accepted_with_202_and_no_body() {
        let (env, tokens) = setup();
        let body = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1},
        });
        let (code, bytes, _) = send_raw(
            &env,
            Some(&tokens.mcp),
            body,
            good_headers("notifications/cancelled", None),
        )
        .await;
        assert_eq!(code, 202);
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn jsonrpc_response_bodies_are_rejected() {
        let (env, tokens) = setup();
        // 客户端不得发送 JSON-RPC 响应（无 method）。
        let body = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            body,
            good_headers("tools/list", None),
        )
        .await;
        assert_eq!(code, 400);
    }

    #[tokio::test]
    async fn session_id_header_is_ignored() {
        let (env, tokens) = setup();
        let mut headers = good_headers("server/discover", None);
        headers.push(("Mcp-Session-Id".to_string(), "garbage".to_string()));
        let (code, _, resp_headers) = send_raw(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 200);
        assert!(!resp_headers.contains_key("mcp-session-id"));
    }

    #[tokio::test]
    async fn header_body_mismatches_are_rejected() {
        let (env, tokens) = setup();
        // Mcp-Method 与请求体不一致。
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "tools/list", json!({}), PROTOCOL_VERSION),
            good_headers("tools/call", None),
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32020);
        // 缺 Mcp-Method。
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "tools/list", json!({}), PROTOCOL_VERSION),
            vec![(
                "MCP-Protocol-Version".to_string(),
                PROTOCOL_VERSION.to_string(),
            )],
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32020);
        // tools/call 的 Mcp-Name 与 params.name 不一致。
        let mut headers = good_headers("tools/call", Some("read_file"));
        headers.retain(|(name, _)| name != "Mcp-Name");
        headers.push(("Mcp-Name".to_string(), "search".to_string()));
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(
                1,
                "tools/call",
                json!({"name": "read_file", "arguments": {"root": "fixture", "path": "hello.txt"}}),
                PROTOCOL_VERSION,
            ),
            headers,
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn base64_encoded_mcp_name_is_decoded_before_comparing() {
        let (env, tokens) = setup();
        // "read_file" 的 Base64 哨兵形式。
        let mut headers = good_headers("tools/call", Some("read_file"));
        headers.retain(|(name, _)| name != "Mcp-Name");
        headers.push((
            "Mcp-Name".to_string(),
            "=?base64?cmVhZF9maWxl?=".to_string(),
        ));
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(
                1,
                "tools/call",
                json!({"name": "read_file", "arguments": {"root": "fixture", "path": "hello.txt"}}),
                PROTOCOL_VERSION,
            ),
            headers,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], false);
        // 哨兵内非法 Base64 按不一致拒绝。
        let mut headers = good_headers("tools/call", Some("read_file"));
        headers.retain(|(name, _)| name != "Mcp-Name");
        headers.push(("Mcp-Name".to_string(), "=?base64?!!!?=".to_string()));
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(
                1,
                "tools/call",
                json!({"name": "read_file", "arguments": {"root": "fixture", "path": "hello.txt"}}),
                PROTOCOL_VERSION,
            ),
            headers,
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32020);
    }

    #[tokio::test]
    async fn protocol_version_validation() {
        let (env, tokens) = setup();
        // 旧纪元版本：头与 _meta 一致但不受支持。
        let mut headers = good_headers("tools/list", None);
        headers.retain(|(name, _)| name != "MCP-Protocol-Version");
        headers.push(("MCP-Protocol-Version".to_string(), "2025-11-25".to_string()));
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "tools/list", json!({}), "2025-11-25"),
            headers,
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32022);
        assert_eq!(resp["error"]["data"]["supported"], json!(["2026-07-28"]));
        assert_eq!(resp["error"]["data"]["requested"], "2025-11-25");
        // 缺 _meta.protocolVersion。
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {"_meta": {"io.modelcontextprotocol/clientCapabilities": {}}},
        });
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            body,
            good_headers("tools/list", None),
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn batch_arrays_are_rejected() {
        let (env, tokens) = setup();
        for body in [
            json!([rpc_body(1, "tools/list", json!({}), PROTOCOL_VERSION)]),
            json!([]),
        ] {
            let (code, _) = send(
                &env,
                Some(&tokens.mcp),
                body,
                good_headers("tools/list", None),
            )
            .await;
            assert_eq!(code, 400);
        }
    }

    #[tokio::test]
    async fn origin_validation() {
        let (env, tokens) = setup();
        // 与 Host 不一致回 403。
        let mut headers = good_headers("server/discover", None);
        headers.push(("Host".to_string(), "127.0.0.1:18790".to_string()));
        headers.push(("Origin".to_string(), "https://evil.example.com".to_string()));
        let (code, resp) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 403);
        assert_eq!(resp["error"], "origin_mismatch");
        // Origin: null（沙箱 iframe 等）同样拒绝。
        let mut headers = good_headers("server/discover", None);
        headers.push(("Host".to_string(), "127.0.0.1:18790".to_string()));
        headers.push(("Origin".to_string(), "null".to_string()));
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 403);
        // 重复 Origin 按歧义拒绝（即使每个都与 Host 一致）。
        let mut headers = good_headers("server/discover", None);
        headers.push(("Host".to_string(), "127.0.0.1:18790".to_string()));
        headers.push(("Origin".to_string(), "http://127.0.0.1:18790".to_string()));
        headers.push(("Origin".to_string(), "http://127.0.0.1:18790".to_string()));
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 403);
        // Origin 与 Host 一致时放行。
        let mut headers = good_headers("server/discover", None);
        headers.push(("Host".to_string(), "127.0.0.1:18790".to_string()));
        headers.push(("Origin".to_string(), "http://127.0.0.1:18790".to_string()));
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 200);
    }

    #[tokio::test]
    async fn content_type_and_body_size_limits() {
        let (env, tokens) = setup();
        // 非 JSON Content-Type 回 415。
        let mut headers = good_headers("server/discover", None);
        headers.push(("Content-Type".to_string(), "text/plain".to_string()));
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION),
            headers,
        )
        .await;
        assert_eq!(code, 415);
        // 超过 MCP 专用请求体上限（64 KiB）在解析前回 413。
        let body = rpc_body(
            1,
            "tools/call",
            json!({"name": "search", "arguments": {"root": "fixture", "query": "x".repeat(100 * 1024)}}),
            PROTOCOL_VERSION,
        );
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            body,
            good_headers("tools/call", Some("search")),
        )
        .await;
        assert_eq!(code, 413);
    }

    #[tokio::test]
    async fn get_and_delete_return_405_when_enabled() {
        let (env, tokens) = setup();
        for method in ["GET", "DELETE"] {
            let req = Request::builder()
                .method(method)
                .uri("/agent/v1/mcp")
                .header("host", "127.0.0.1")
                .header("authorization", format!("Bearer {}", tokens.mcp))
                .body(Body::empty())
                .unwrap();
            let resp = env.app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 405, "{method}");
        }
    }

    #[tokio::test]
    async fn list_dir_and_read_file_happy_paths() {
        let (env, tokens) = setup();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "list_dir",
            json!({"root": "fixture", "path": ""}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], false);
        let listed = tool_json(&resp);
        let names: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"hello.txt"));
        assert!(names.contains(&"sub"));

        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "hello.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        let file = tool_json(&resp);
        assert!(file["content"].as_str().unwrap().contains("Hello world"));
        assert_eq!(file["total_size"], 36);
        assert_eq!(file["truncated"], false);
    }

    #[tokio::test]
    async fn read_file_pages_large_files_with_a_hard_cutoff() {
        let (env, tokens) = setup();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "big.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        let first = tool_json(&resp);
        assert_eq!(first["total_size"], 600 * 1024);
        assert_eq!(first["returned_bytes"], 512 * 1024);
        assert_eq!(first["truncated"], true);
        // offset 续读拿到剩余部分。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "big.txt", "offset": 512 * 1024}),
        )
        .await;
        assert_eq!(code, 200);
        let rest = tool_json(&resp);
        assert_eq!(rest["returned_bytes"], 600 * 1024 - 512 * 1024);
        assert_eq!(rest["truncated"], false);
        assert!(rest["content"].as_str().unwrap().chars().all(|c| c == 'a'));
    }

    #[tokio::test]
    async fn read_file_cap_boundary_plus_minus_one() {
        let (env, tokens) = setup();
        let root = env.dir.join("root");
        std::fs::write(root.join("exact.txt"), "b".repeat(512 * 1024)).unwrap();
        std::fs::write(root.join("over.txt"), "b".repeat(512 * 1024 + 1)).unwrap();
        // 恰好等于上限：完整返回，不截断。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "exact.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        let exact = tool_json(&resp);
        assert_eq!(exact["returned_bytes"], 512 * 1024);
        assert_eq!(exact["truncated"], false);
        // 超出 1 字节：硬截止并标记截断。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "over.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        let over = tool_json(&resp);
        assert_eq!(over["returned_bytes"], 512 * 1024);
        assert_eq!(over["truncated"], true);
    }

    #[tokio::test]
    async fn read_file_refuses_binary_and_escapes() {
        let (env, tokens) = setup();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "binary.bin"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert!(tool_text(&resp).contains("binary"));
        // 逃逸出根：isError ツール結果（HTTP 200 の JSON-RPC 形式）。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "../bridge/token"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert!(tool_text(&resp).contains("escapes"));
        // 未知根：同样是 isError，不再是裸 403。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "nope", "path": "hello.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(tool_text(&resp), "file access denied");
    }

    #[tokio::test]
    async fn denylist_refuses_muselink_own_files_inside_a_root() {
        let (env, tokens) = setup();
        // home 根覆盖整个测试目录：令牌存储与 bridge/ 自身数据目录都在其中。
        assert!(env.dir.join("agent-tokens.json").exists());
        for path in ["agent-tokens.json", "bridge/token", "bridge/audit.log"] {
            let (code, resp) = tool_call(
                &env,
                &tokens.mcp,
                "read_file",
                json!({"root": "home", "path": path}),
            )
            .await;
            assert_eq!(code, 200, "{path}");
            assert_eq!(resp["result"]["isError"], true, "{path}");
        }
        // 同一根下的普通文件仍可读。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "home", "path": "root/hello.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], false);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn denylist_cannot_be_bypassed_via_symlink() {
        let (env, tokens) = setup();
        // 根内符号链接指向自身数据目录：规范化后命中拒绝名单。
        std::os::unix::fs::symlink(
            env.dir.join("bridge"),
            env.dir.join("root").join("bridge-link"),
        )
        .unwrap();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "home", "path": "root/bridge-link/token"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
    }

    #[tokio::test]
    async fn search_finds_matches_and_skips_binary_files() {
        let (env, tokens) = setup();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "hello"}),
        )
        .await;
        assert_eq!(code, 200);
        let found = tool_json(&resp);
        let hits: Vec<(&str, u64)> = found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hit| (hit["path"].as_str().unwrap(), hit["line"].as_u64().unwrap()))
            .collect();
        assert!(hits.contains(&("hello.txt", 1)));
        assert!(hits.contains(&("hello.txt", 2)));
        // 嵌套目录可达。
        let (_, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "needle"}),
        )
        .await;
        let found = tool_json(&resp);
        assert_eq!(found["matches"][0]["path"], "sub/nested.txt");
        // 二进制文件被跳过：secretword 只存在于 binary.bin。
        let (_, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "secretword"}),
        )
        .await;
        let found = tool_json(&resp);
        assert_eq!(found["matches"].as_array().unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escapes_are_blocked_for_read_and_search() {
        let (env, tokens) = setup();
        let outside = env.dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "outside needle\n").unwrap();
        let root = env.dir.join("root");
        std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linkdir")).unwrap();

        // 直接读符号链接文件：规范化后落在根外，isError 拒绝。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "link.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        // 搜索不得经文件链接或目录链接读到根外内容。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "outside needle"}),
        )
        .await;
        assert_eq!(code, 200);
        let found = tool_json(&resp);
        assert_eq!(found["matches"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn audit_records_token_id_once_and_never_secret_or_content() {
        let (env, tokens) = setup();
        let count_lines = |path: &Path| {
            std::fs::read_to_string(path)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        };
        let before = count_lines(&env.audit_path);
        let (code, _) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "hello.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        // 恰好一条审计记录；主体是令牌 ID，令牌值与文件内容都不落日志。
        assert_eq!(count_lines(&env.audit_path), before + 1);
        let audit = std::fs::read_to_string(&env.audit_path).unwrap();
        assert!(audit.contains(r#""endpoint":"/agent/v1/mcp""#));
        assert!(audit.contains(&format!(r#""token_id":"{}""#, tokens.mcp_id)));
        assert!(!audit.contains(&tokens.mcp));
        assert!(!audit.contains("Hello world"));
    }

    fn set_policy(env: &Env, search: GrantScope, read: GrantScope) {
        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: [
                ("fixture".into(), env.dir.join("root")),
                ("home".into(), env.dir.clone()),
            ]
            .into(),
            search,
            read,
            write: GrantScope::Off,
            ..Default::default()
        };
        env.access.validate(&policy).unwrap();
        env.access.save(policy, false).unwrap();
    }

    #[tokio::test]
    async fn search_requires_read_permission_not_search_permission() {
        let (env, tokens) = setup();
        // Search（ファイル名検索）のみ ON：内容検索は読み取りなので拒否され、
        // 一致行の本文が漏れない。
        set_policy(&env, GrantScope::Folders, GrantScope::Off);
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "hello"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert!(!tool_text(&resp).contains("Hello world"));
        // Read のみ ON（Search OFF）：search は使える。
        set_policy(&env, GrantScope::Off, GrantScope::Folders);
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "hello"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], false);
        let found = tool_json(&resp);
        assert!(!found["matches"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn audit_distinguishes_tools_and_records_tool_failures() {
        let (env, tokens) = setup();
        let audit_entries = |env: &Env| -> Vec<Value> {
            std::fs::read_to_string(&env.audit_path)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter(|entry| entry["endpoint"] == "/agent/v1/mcp")
                .collect()
        };
        let before = audit_entries(&env).len();
        let _ = rpc(&env, Some(&tokens.mcp), "tools/list", json!({})).await;
        let _ = tool_call(
            &env,
            &tokens.mcp,
            "list_dir",
            json!({"root": "fixture", "path": ""}),
        )
        .await;
        let _ = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": "hello"}),
        )
        .await;
        // ツール失敗（バイナリ拒否）も1記録で、error 付きで残る。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "binary.bin"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);

        let entries = audit_entries(&env);
        assert_eq!(entries.len(), before + 4, "exactly one record per request");
        let new = &entries[before..];
        assert_eq!(new[0]["mcp_method"], "tools/list");
        assert!(new[0].get("mcp_tool").is_none());
        assert_eq!(new[1]["mcp_method"], "tools/call");
        assert_eq!(new[1]["mcp_tool"], "list_dir");
        assert_eq!(new[2]["mcp_tool"], "search");
        assert_eq!(new[3]["mcp_tool"], "read_file");
        assert!(
            new[3]["error"]
                .as_str()
                .is_some_and(|e| e.contains("binary")),
            "tool failure must be recorded as a failure: {}",
            new[3]
        );
        assert!(new[1].get("error").is_none());
    }

    #[tokio::test]
    async fn read_file_non_utf8_pagination_is_lossless() {
        let (env, tokens) = setup();
        // Shift-JIS 風の非 UTF-8 を含む約700KB：offset 継続で欠落・重複がない。
        let unit: &[u8] = b"\x82\xa0abc\n";
        let mut data = Vec::new();
        while data.len() < 700 * 1024 {
            data.extend_from_slice(unit);
        }
        let size = data.len() as u64;
        std::fs::write(env.dir.join("root").join("sjis.txt"), &data).unwrap();
        let mut offset = 0u64;
        let mut pages = 0;
        loop {
            let (code, resp) = tool_call(
                &env,
                &tokens.mcp,
                "read_file",
                json!({"root": "fixture", "path": "sjis.txt", "offset": offset}),
            )
            .await;
            assert_eq!(code, 200);
            assert_eq!(resp["result"]["isError"], false);
            let page = tool_json(&resp);
            let returned = page["returned_bytes"].as_u64().unwrap();
            assert!(returned > 0, "page at {offset} made no progress");
            assert_eq!(page["offset"].as_u64().unwrap(), offset);
            offset += returned;
            pages += 1;
            if page["truncated"] == false {
                break;
            }
            assert!(pages < 20, "pagination did not terminate");
        }
        assert_eq!(offset, size, "pages must cover the file exactly");
        assert!(pages >= 2);
    }

    #[tokio::test]
    async fn read_file_final_body_within_cap_for_quotes() {
        let (env, tokens) = setup();
        // 引号だけのファイル：二重エンコードでも最終本文が上限＋封筒内に収まる。
        std::fs::write(
            env.dir.join("root").join("quotes.txt"),
            "\"".repeat(600 * 1024),
        )
        .unwrap();
        let body = rpc_body(
            7,
            "tools/call",
            json!({"name": "read_file", "arguments": {"root": "fixture", "path": "quotes.txt"}}),
            PROTOCOL_VERSION,
        );
        let (code, bytes, _) = send_raw(
            &env,
            Some(&tokens.mcp),
            body,
            good_headers("tools/call", Some("read_file")),
        )
        .await;
        assert_eq!(code, 200);
        assert!(
            bytes.len() <= MAX_MCP_READ_BYTES as usize + 1024,
            "final body {} exceeds cap + envelope",
            bytes.len()
        );
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        let page = tool_json(&resp);
        let mut offset = page["returned_bytes"].as_u64().unwrap();
        assert_eq!(page["truncated"], true);
        // 継続読みで残りが全て取れる（引号は最終本文で4バイト/文字）。
        loop {
            let (code, resp) = tool_call(
                &env,
                &tokens.mcp,
                "read_file",
                json!({"root": "fixture", "path": "quotes.txt", "offset": offset}),
            )
            .await;
            assert_eq!(code, 200);
            let page = tool_json(&resp);
            offset += page["returned_bytes"].as_u64().unwrap();
            if page["truncated"] == false {
                break;
            }
        }
        assert_eq!(offset, 600 * 1024);
    }

    #[tokio::test]
    async fn search_scan_does_not_block_policy_change() {
        let (env, tokens) = setup();
        // 走査に時間がかかるツリー（hard link で実体は1つ）。
        let many = env.dir.join("root").join("many");
        std::fs::create_dir_all(&many).unwrap();
        let line = format!("{}\n", "x".repeat(100));
        std::fs::write(many.join("f0000.txt"), line.repeat(10_000)).unwrap();
        for i in 1..250 {
            std::fs::hard_link(many.join("f0000.txt"), many.join(format!("f{i:04}.txt"))).unwrap();
        }
        let app = env.app.clone();
        let token = tokens.mcp.clone();
        let search = tokio::spawn(async move {
            let body = rpc_body(
                7,
                "tools/call",
                json!({"name": "search", "arguments": {"root": "fixture", "path": "many", "query": "zzz-absent-needle"}}),
                PROTOCOL_VERSION,
            );
            let mut builder = Request::builder()
                .method("POST")
                .uri("/agent/v1/mcp")
                .header("host", "127.0.0.1")
                .header("authorization", format!("Bearer {token}"));
            for (name, value) in good_headers("tools/call", Some("search")) {
                builder = builder.header(name, value);
            }
            let req = builder.body(Body::from(body.to_string())).unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        });
        // 走査開始を待ってから権限変更（書き込みロック）が即座に通ることを確認。
        // ロックを保持していれば save は走査終了まで止まり、検索は成功で返る。
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!search.is_finished(), "scan finished before policy change");
        let started = Instant::now();
        set_policy(&env, GrantScope::Folders, GrantScope::Folders);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "policy change blocked for {:?}",
            started.elapsed()
        );
        let (code, resp) = search.await.unwrap();
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert!(tool_text(&resp).contains("file access changed"));
    }

    #[tokio::test]
    async fn host_allowlist_blocks_rebinding_and_normalizes() {
        let (env, tokens) = setup();
        let discover = |host: Option<&str>, origin: Option<&str>| {
            let mut headers = good_headers("server/discover", None);
            if let Some(host) = host {
                headers.push(("Host".to_string(), host.to_string()));
            }
            if let Some(origin) = origin {
                headers.push(("Origin".to_string(), origin.to_string()));
            }
            headers
        };
        let body = || rpc_body(1, "server/discover", json!({}), PROTOCOL_VERSION);
        // 許可外 Host は認証前 403（Origin を揃えた rebinding でも）。
        for (host, origin) in [
            (Some("evil.example.com"), Some("https://evil.example.com")),
            (Some("evil.example.com:443"), None),
        ] {
            let (code, resp) = send(&env, Some(&tokens.mcp), body(), discover(host, origin)).await;
            assert_eq!(code, 403, "host={host:?}");
            assert_eq!(resp["error"], "host_not_allowed");
        }
        // Host ヘッダ自体が無い場合も 403。
        let req = Request::builder()
            .method("POST")
            .uri("/agent/v1/mcp")
            .header("authorization", format!("Bearer {}", tokens.mcp))
            .header("mcp-method", "server/discover")
            .header("mcp-protocol-version", PROTOCOL_VERSION)
            .body(Body::from(body().to_string()))
            .unwrap();
        let resp = env.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        // ループバック各種表記は通過（大文字・末尾ドット・ポート付き含む）。
        for host in [
            "localhost",
            "LOCALHOST:18790",
            "localhost.",
            "127.0.0.1",
            "127.0.0.1:18790",
            "[::1]",
            "[::1]:18790",
        ] {
            let (code, _) = send(&env, Some(&tokens.mcp), body(), discover(Some(host), None)).await;
            assert_eq!(code, 200, "host={host}");
        }
        // 設定追加ホストは正規化して一致（大文字・末尾ドット・ポート）。
        env.state
            .set_mcp_allowed_hosts(vec!["MyPC.tail123.ts.net.".to_string()]);
        for host in [
            "mypc.tail123.ts.net",
            "MYPC.TAIL123.TS.NET:443",
            "mypc.tail123.ts.net.",
        ] {
            let (code, _) = send(&env, Some(&tokens.mcp), body(), discover(Some(host), None)).await;
            assert_eq!(code, 200, "host={host}");
        }
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            body(),
            discover(Some("other.tail123.ts.net"), None),
        )
        .await;
        assert_eq!(code, 403);
        // B-1: トンネル公開ホストは自動許可され、差し替えで消える。
        env.state
            .set_mcp_tunnel_hosts(vec!["box.tail999.ts.net".to_string()]);
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            body(),
            discover(Some("box.tail999.ts.net:443"), None),
        )
        .await;
        assert_eq!(code, 200);
        env.state.set_mcp_tunnel_hosts(Vec::new());
        let (code, _) = send(
            &env,
            Some(&tokens.mcp),
            body(),
            discover(Some("box.tail999.ts.net"), None),
        )
        .await;
        assert_eq!(code, 403);

        // B-2: URL 形式・パス付き・userinfo 付きは正規化され、
        // ワイルドカードは黙殺されずエラーになる。
        assert_eq!(
            api::parse_allowed_hosts(vec![
                "https://a.ts.net".to_string(),
                "d.ts.net/path".to_string(),
                "user@e.ts.net".to_string(),
                "https://f.ts.net:8443/x?y=1".to_string(),
            ])
            .unwrap(),
            vec!["a.ts.net", "d.ts.net", "e.ts.net", "f.ts.net"]
        );
        assert_eq!(
            api::parse_allowed_hosts(vec!["*.ts.net".to_string()]).unwrap_err(),
            vec!["*.ts.net".to_string()]
        );
    }

    #[tokio::test]
    async fn unsupported_header_version_precedes_meta_validation() {
        let (env, tokens) = setup();
        // 旧クライアントの initialize（_meta 無し）＋非対応ヘッダ版 → -32022。
        let mut headers = good_headers("initialize", None);
        headers.retain(|(name, _)| name != "MCP-Protocol-Version");
        headers.push(("MCP-Protocol-Version".to_string(), "2025-11-25".to_string()));
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
        });
        let (code, resp) = send(&env, Some(&tokens.mcp), body, headers).await;
        assert_eq!(code, 400);
        assert_eq!(resp["error"]["code"], -32022);
        assert_eq!(resp["error"]["data"]["supported"], json!(["2026-07-28"]));
        assert_eq!(resp["error"]["data"]["requested"], "2025-11-25");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hard_link_to_denied_files_is_refused_by_identity() {
        let (env, tokens) = setup();
        // 許可ルート内に令牌保管へのハードリンクを置く（パスは正規の根内）。
        let link = env.dir.join("root").join("linked-tokens.json");
        std::fs::hard_link(env.dir.join("agent-tokens.json"), &link).unwrap();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "linked-tokens.json"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(tool_text(&resp), "file access denied");
        // search でも除外される（中身の断片が一致行に出ない）。
        let store = std::fs::read_to_string(env.dir.join("agent-tokens.json")).unwrap();
        let needle = &store[10..30];
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "search",
            json!({"root": "fixture", "query": needle}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], false);
        let found = tool_json(&resp);
        assert!(
            found["matches"]
                .as_array()
                .unwrap()
                .iter()
                .all(|hit| hit["path"] != "linked-tokens.json"),
            "hard-linked token store must not be searched: {found}"
        );
        // C: 拒否ディレクトリのサブフォルダ内ファイルへのハードリンクも拒否。
        let sub = env.dir.join("bridge").join("search-indexes");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("index.txt"), "subfolder secret\n").unwrap();
        std::fs::hard_link(
            sub.join("index.txt"),
            env.dir.join("root").join("linked-index.txt"),
        )
        .unwrap();
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "read_file",
            json!({"root": "fixture", "path": "linked-index.txt"}),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(tool_text(&resp), "file access denied");
        // B-5: list_dir にも名前が出ない。
        let (code, resp) = tool_call(
            &env,
            &tokens.mcp,
            "list_dir",
            json!({"root": "fixture", "path": ""}),
        )
        .await;
        assert_eq!(code, 200);
        let listed = tool_json(&resp);
        assert!(
            listed["entries"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["name"] != "linked-index.txt"
                    && entry["name"] != "linked-tokens.json"),
            "hard links to denied files must not be listed: {listed}"
        );
    }

    #[tokio::test]
    async fn token_kind_cannot_switch_on_update() {
        let (env, tokens) = setup();
        // 通常 → MCP への切替は拒否。
        let to_mcp = env.access.update_agent_token(
            &tokens.classic_id,
            AgentTokenUpdate {
                note: "switch".into(),
                enabled: true,
                scopes: AgentTokenScopes {
                    search: false,
                    read: false,
                    write: false,
                    exec: false,
                    mcp: true,
                },
                roots: None,
            },
            false,
        );
        assert!(to_mcp.is_err());
        // MCP → 通常への切替も拒否。
        let to_classic = env.access.update_agent_token(
            &tokens.mcp_id,
            AgentTokenUpdate {
                note: "switch".into(),
                enabled: true,
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: false,
                    exec: false,
                    mcp: false,
                },
                roots: None,
            },
            false,
        );
        assert!(to_classic.is_err());
        // 同じ種類の範囲変更は可能。
        let same_kind = env.access.update_agent_token(
            &tokens.classic_id,
            AgentTokenUpdate {
                note: "same".into(),
                enabled: true,
                scopes: AgentTokenScopes {
                    search: false,
                    read: true,
                    write: false,
                    exec: false,
                    mcp: false,
                },
                roots: None,
            },
            false,
        );
        assert!(same_kind.is_ok());
    }

    #[test]
    fn legacy_scope_json_without_mcp_field_loads_as_denied() {
        // 旧令牌存储没有 mcp 字段：反序列化按未授权（false）加载。
        let scopes: AgentTokenScopes = serde_json::from_value(
            json!({"search": true, "read": true, "write": true, "exec": true}),
        )
        .unwrap();
        assert!(!scopes.mcp);
        assert!(!AgentTokenScopes::default().mcp);
    }

    #[test]
    fn decode_read_prefix_counts_final_encoding_and_source_bytes() {
        assert_eq!(decode_read_prefix(b"abc", true, 10), ("abc".to_string(), 3));
        // 引号は最終本文で4バイト：budget 9 では2個（8バイト）まで。
        assert_eq!(
            decode_read_prefix(b"\"\"\"", true, 9),
            ("\"\"".to_string(), 2)
        );
        // 非 UTF-8 は置換表示だが消費は元バイト数。
        let (text, consumed) = decode_read_prefix(&[0x82, 0xa0, b'a'], true, 100);
        assert_eq!(consumed, 3);
        assert!(text.ends_with('a'));
        // 末尾の不完全列は EOF でなければ残す。
        let (text, consumed) = decode_read_prefix(&[b'a', 0xe3, 0x81], false, 100);
        assert_eq!((text.as_str(), consumed), ("a", 1));
        let (_, consumed) = decode_read_prefix(&[b'a', 0xe3, 0x81], true, 100);
        assert_eq!(consumed, 3);
    }
}
