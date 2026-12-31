"""Shared constants for bawbel-gate.

Every magic string, numeric code, and ordered set lives here.
Implementation modules import from this module; they never define literals inline.
"""

# --- Schema identifiers (see DESIGN.md 4.2, 9.1; BAWBEL_GATE_MITIGATIONS_SPEC.md 3) ---
SCHEMA_CAPABILITY_MANIFEST_V1 = "bawbel/capability-manifest/v1"
SCHEMA_AVE_MITIGATIONS_V1 = "bawbel/ave-mitigations/v1"
SCHEMA_GATE_CONFIG_V1 = "bawbel/gate-config/v1"
SCHEMA_AVE_VERSION_SUPPORTED = "1.2"

# Schema file names (relative to schemas/ directory)
SCHEMA_FILE_CAPABILITY_MANIFEST = "capability-manifest-v1.json"
SCHEMA_FILE_AVE_12 = "ave-1.2.json"
SCHEMA_FILE_AVE_MITIGATIONS = "bawbel-ave-mitigations-v1.json"

# --- Effect lattice (see DESIGN.md 5.1) ---
EFFECT_ALLOW = "allow"
EFFECT_APPROVE = "approve"
EFFECT_DENY = "deny"

# Permissiveness order: higher = more permissive. Used by lattice_min.
EFFECT_ORDER: dict[str, int] = {
    EFFECT_ALLOW:   2,
    EFFECT_APPROVE: 1,
    EFFECT_DENY:    0,
}

# --- Provenance classes (see DESIGN.md 4.2 provenanceClass $def) ---
PROVENANCE_USER_DIRECT = "user.direct"
PROVENANCE_OPERATOR_SYSTEM = "operator.system"
PROVENANCE_SKILL_FILE = "skill.file"
PROVENANCE_MEMORY_PERSISTED = "memory.persisted"
PROVENANCE_MODEL_GENERATED = "model.generated"
PROVENANCE_WEB_FETCHED = "web.fetched"
PROVENANCE_TOOL_RESPONSE_PREFIX = "tool.response."

# Entry classes that exist only at grant/verify time (not runtime taint classes)
ENTRY_CLASS_TOOL_SCHEMA = "tool.schema"
ENTRY_CLASS_SERVER_CARD = "server.card"

# --- Trifecta leg names (see DESIGN.md 5.2 step 6, 7.2) ---
TRIFECTA_PRIVATE_DATA = "private_data"
TRIFECTA_UNTRUSTED_CONTENT = "untrusted_content"
TRIFECTA_EXTERNAL_COMMS = "external_comms"

TRIFECTA_LEGS: tuple[str, ...] = (
    TRIFECTA_PRIVATE_DATA,
    TRIFECTA_UNTRUSTED_CONTENT,
    TRIFECTA_EXTERNAL_COMMS,
)

# --- JSON-RPC error codes (see DESIGN.md 6.2) ---
JSONRPC_DENY_CODE = -32031
JSONRPC_METHOD_NOT_FOUND = -32601  # JSON-RPC 2.0 section 5.1; see DESIGN.md 3.3
JSONRPC_INVALID_PARAMS = -32602  # JSON-RPC 2.0 section 5.1; DESIGN.md 3.3
JSONRPC_UNSUPPORTED_PROTOCOL_VERSION = -32022  # MCP 2026-07-28, basic/versioning; DESIGN.md 3.3

# --- MCP handshake (see DESIGN.md 3.3) ---
MCP_PROTOCOL_VERSION = "2025-06-18"  # advertised to the host and sent to every upstream
MCP_PEER_NAME = "bawbel-gate"  # serverInfo.name to the host, clientInfo.name to each upstream
# The revision with no initialize handshake: a request declares it in params._meta, and the results
# to it carry resultType, and on tools/list ttlMs and cacheScope (issue #304).
MCP_STATELESS_PROTOCOL_VERSION = "2026-07-28"
MCP_META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"

# --- Deny reasons: closed set (see DESIGN.md 6.2, docs/LANGUAGE.md) ---
REASON_NO_GRANT = "no_grant"
REASON_CONDITION_FAILED = "condition_failed"
REASON_TRIFECTA_THIRD_LEG = "trifecta_third_leg"
REASON_GUARD_SECRET_SCAN = "guard:secret_scan"  # nosec B105 # noqa: S105 -- deny reason code, not a password
REASON_GUARD_BYTE_CAP = "guard:byte_cap"
REASON_APPROVAL_TIMEOUT = "approval_timeout"
REASON_APPROVAL_DENIED = "approval_denied"
REASON_APPROVAL_UNAVAILABLE = "approval_unavailable"  # DESIGN.md 7.5: standard input is no terminal
REASON_DRIFT_SUSPENDED = "drift:suspended"
REASON_PARSE_ERROR = "parse_error"
REASON_AUDIT_UNAVAILABLE = "audit_unavailable"
REASON_INVALID_PARAMS = "invalid_params"  # DESIGN.md 3.3, a call the gate cannot decide
REASON_UPSTREAM_UNAVAILABLE = "upstream_unavailable"  # DESIGN.md 3.3, "An upstream that fails"

# --- AVE record identifiers ---
AVE_ID_PATTERN = r"^AVE-\d{4}-\d{5}$"

# --- Tool namespace separator (see DESIGN.md 3.2) ---
TOOL_NS_SEP = "__"

# --- Audit chain constants (see DESIGN.md 8.6) ---
AUDIT_CHAIN_GENESIS = "sha256:" + "0" * 64  # prev for the first record
AUDIT_HASH_PREFIX = "sha256:"
ARGS_SHA256_DEFAULT = None  # args hashed, not stored, by default

# --- Lock between processes that write one audit log (see DESIGN.md 8.6, "Two gates on one
# audit file"). A constant and not a setting: no config member, flag or variable changes it. ---
AUDIT_LOCK_WAIT_SECONDS = 2.0  # at most this long for the lock; then audit_unavailable
AUDIT_LOCK_RETRY_SECONDS = 0.001  # between two tries for the lock
AUDIT_LOCK_SUFFIX = ".lock"  # the lock file is <audit_log>.lock, beside the resolved log path
AUDIT_LOCK_MODE = 0o600
AUDIT_TAIL_BLOCK_BYTES = 4096  # the last record is read from the end of the log in blocks
AUDIT_TAIL_MAX_BYTES = 1024 * 1024  # a last line longer than this is not read: audit_unavailable

# --- Approval (see DESIGN.md 7.5) ---
APPROVAL_TIMEOUT_DEFAULT_S = 120
APPROVAL_ON_TIMEOUT = EFFECT_DENY  # fail-closed; not configurable
# Channel names the config and manifest schemas accept (DESIGN.md 3.1). Only the terminal channel
# is implemented. The others are reserved names, and a config that sets one is refused.
APPROVAL_CHANNEL_TERMINAL = "terminal"
APPROVAL_CHANNELS_RESERVED = ("webhook", "slack")

# --- Latency budget (see DESIGN.md 11.2, IMPLEMENTATION_PLAN.md M4) ---
LATENCY_P95_MAX_MS = 5

# --- Approval budget (see DESIGN.md 7.5, IMPLEMENTATION_PLAN.md M4) ---
APPROVAL_BUDGET_P95 = 0   # zero prompts at p95 on benign corpus
APPROVAL_BUDGET_P99 = 1   # at most one prompt at p99

# --- Instruction authority levels (see DESIGN.md 4.2) ---
INSTRUCTION_AUTHORITY_NONE = "none"
INSTRUCTION_AUTHORITY_ADVISORY = "advisory"
INSTRUCTION_AUTHORITY_FULL = "full"

# --- AVE mitigation review states (see BAWBEL_GATE_MITIGATIONS_SPEC.md 2) ---
REVIEW_STATUS_UNREVIEWED = "unreviewed"
REVIEW_STATUS_LLM_DRAFTED = "llm_drafted"
REVIEW_STATUS_REVIEWED = "reviewed"

# --- The mitigations file that comes with the gate (see DESIGN.md 9.1, 11.5) ---
MITIGATIONS_DIR_NAME = "mitigations"
MITIGATIONS_FILE_NAME = "ave-mitigations.json"

# --- Rule ID format for stanza-to-rule provenance (see BAWBEL_GATE_MITIGATIONS_SPEC.md 4) ---
RULE_ID_PREFIX = "bawbel-gate"
RULE_ID_PATTERN = r"^bawbel-gate/[a-z0-9-]+/AVE-\d{4}-\d{5}/\d+$"

# --- Session state events (see DESIGN.md 6.2) ---
EVENT_SESSION_START = "SESSION_START"
EVENT_TOOL_LIST = "TOOL_LIST"
EVENT_CALL_RECEIVED = "CALL_RECEIVED"
EVENT_CALL_DECIDED = "CALL_DECIDED"
EVENT_RESPONSE_RECEIVED = "RESPONSE_RECEIVED"
EVENT_APPROVAL_GRANTED = "APPROVAL_GRANTED"
EVENT_APPROVAL_DENIED = "APPROVAL_DENIED"
EVENT_APPROVAL_TIMEOUT = "APPROVAL_TIMEOUT"
EVENT_DRIFT_DETECTED = "DRIFT_DETECTED"
EVENT_SESSION_CLEAR = "SESSION_CLEAR"
EVENT_SESSION_END = "SESSION_END"

# --- Integrity / drift (see DESIGN.md 8.1, 8.2) ---
ON_DRIFT_SUSPEND = "suspend"
ON_DRIFT_DENY = "deny"
ON_DRIFT_APPROVE = "approve"

INTEGRITY_KIND_TOOL_SCHEMA = "tool_schema"
INTEGRITY_KIND_BINARY = "binary"
INTEGRITY_KIND_REMOTE_RESOURCE = "remote_resource"

# --- Lint warnings (see DESIGN.md 2.2, 11.5) ---
LINT_WARN_UNENFORCED = "W-UNENFORCED"
LINT_UNENFORCED_ISSUE = 42  # tracking issue named in the warning
# integrity_watch kinds the schema accepts and the gate does not enforce
UNENFORCED_WATCH_KINDS = (INTEGRITY_KIND_BINARY, INTEGRITY_KIND_REMOTE_RESOURCE)

# --- Alertable event classes (see DESIGN.md 8.5) ---
# Dot-notation names as emitted to OTel / CEF / syslog.
ALERT_DRIFT_DETECTED = "gate.drift.detected"
ALERT_TRIFECTA_TRIP = "gate.trifecta.trip"
ALERT_DENY_BURST = "gate.deny.burst"
ALERT_SECRET_SCAN_HIT = "gate.secretscan.hit"  # nosec B105 # noqa: S105 -- alert class name, not a password
ALERT_APPROVAL_TIMEOUT = "gate.approval.timeout"
ALERT_CHAIN_GAP = "gate.chain.gap"

# Severity levels (matched to CEF and common SEM terminology)
ALERT_SEV_CRITICAL = "critical"
ALERT_SEV_HIGH = "high"
ALERT_SEV_MEDIUM = "medium"
ALERT_SEV_LOW = "low"

# Default severities per DESIGN.md 8.5
ALERT_DEFAULT_SEVERITIES: dict[str, str] = {
    ALERT_DRIFT_DETECTED:   ALERT_SEV_HIGH,
    ALERT_TRIFECTA_TRIP:    ALERT_SEV_MEDIUM,
    ALERT_DENY_BURST:       ALERT_SEV_MEDIUM,
    ALERT_SECRET_SCAN_HIT:  ALERT_SEV_HIGH,
    ALERT_APPROVAL_TIMEOUT: ALERT_SEV_LOW,
    ALERT_CHAIN_GAP:        ALERT_SEV_CRITICAL,
}

# OTel span name for decision pipeline (see DESIGN.md 8.5, 11.2)
OTEL_SPAN_DECISION = "bawbel.gate.decision"

# CEF header constants (ArcSight Common Event Format v25)
CEF_VERSION = 0
CEF_VENDOR = "bawbel"
CEF_PRODUCT = "gate"
CEF_DEV_VERSION = "1"

# CEF severity mapping: ALERT_SEV_* -> CEF 0-10 integer
CEF_SEVERITY: dict[str, int] = {
    ALERT_SEV_LOW:      3,
    ALERT_SEV_MEDIUM:   5,
    ALERT_SEV_HIGH:     8,
    ALERT_SEV_CRITICAL: 10,
}

# Deny burst threshold: alert when deny rate exceeds this per minute (see DESIGN.md 8.5)
DENY_BURST_THRESHOLD_PER_MIN = 10

# --- Network defaults (see DESIGN.md 13.1, 14) ---
# All overridable via env vars documented in README; see cli.py for envvar= bindings.
CONSOLE_DEFAULT_HOST = "127.0.0.1"
CONSOLE_DEFAULT_PORT = 7317
HUB_DEFAULT_HOST = "127.0.0.1"
HUB_DEFAULT_PORT = 8443
# Ingest limits (HUB-R12a). A batch is flushed at 200 records or 2 s (DESIGN.md 13.2) and a
# record is a few hundred bytes, so 1 MiB is several times a full batch.
HUB_MAX_BODY_BYTES = 1_048_576
HUB_REQUEST_TIMEOUT_S = 10.0   # whole-body deadline, and the socket timeout while reading headers
HUB_LINGER_S = 1.0             # after an early refusal, how long to drain the client's bytes
HUB_LINGER_MAX_BYTES = 1_048_576

# --- Internal server tuning ---
SSE_HEARTBEAT_INTERVAL_S = 15.0  # seconds between SSE keepalive comments
HTTP_POLL_INTERVAL_S = 0.5   # seconds between SSE audit-log polls
HTTP_SHUTDOWN_TIMEOUT_S = 2.0   # join timeout when stopping background thread
HTTP_SERVER_POLL_S = 0.5   # HTTPServer.timeout (select loop granularity)

# --- Upstream process environment (DESIGN.md 3.4) ---
# The only variables, besides the names a manifest declares, that an upstream server starts
# with. None is a credential. One place, so the list is reviewed as a list.
UPSTREAM_ENV_BASELINE_POSIX = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
# The default list of the official MCP Python SDK on Windows (mcp 2.3.0, mcp.client.stdio), plus
# COMSPEC and TMP.
UPSTREAM_ENV_BASELINE_WINDOWS = (
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE", "PROCESSOR_ARCHITECTURE", "USERNAME",
)
