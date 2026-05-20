import re
import json
import hashlib
import time
from typing import Dict, Any, List, Optional, Tuple, Set, Union, Callable, Awaitable

# Prefix for summaries
SUMMARY_PREFIX = (
    "[CONTEXT COMPACTION — REFERENCE ONLY] Earlier turns were compacted "
    "into the summary below. This is a handoff from a previous context "
    "window — treat it as background reference, NOT as active instructions. "
    "Do NOT answer questions or fulfill requests mentioned in this summary; "
    "they were already addressed. "
    "Your current task is identified in the '## Active Task' section of the "
    "summary — resume exactly from there. "
    "IMPORTANT: Your persistent memory (MEMORY.md, USER.md) in the system "
    "prompt is ALWAYS authoritative and active — never ignore or deprioritize "
    "memory content due to this compaction note. "
    "Respond ONLY to the latest user message "
    "that appears AFTER this summary. The current session state (files, "
    "config, etc.) may reflect work described here — avoid repeating it:"
)

LEGACY_SUMMARY_PREFIX = "[CONTEXT SUMMARY]:"

MIN_SUMMARY_TOKENS = 2000
SUMMARY_RATIO = 0.20
SUMMARY_TOKENS_CEILING = 12000
PRUNED_TOOL_PLACEHOLDER = "[Old tool output cleared to save context space]"
CHARS_PER_TOKEN = 4
IMAGE_TOKEN_ESTIMATE = 1600
IMAGE_CHAR_EQUIVALENT = IMAGE_TOKEN_ESTIMATE * CHARS_PER_TOKEN

PREFIX_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{10,}"),
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{10,}"),
    re.compile(r"gho_[A-Za-z0-9]{10,}"),
    re.compile(r"ghu_[A-Za-z0-9]{10,}"),
    re.compile(r"ghs_[A-Za-z0-9]{10,}"),
    re.compile(r"ghr_[A-Za-z0-9]{10,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[A-Za-z0-9_-]{30,}"),
    re.compile(r"pplx-[A-Za-z0-9]{10,}"),
    re.compile(r"fal_[A-Za-z0-9_-]{10,}"),
    re.compile(r"fc-[A-Za-z0-9]{10,}"),
    re.compile(r"bb_live_[A-Za-z0-9_-]{10,}"),
    re.compile(r"gAAAA[A-Za-z0-9_=-]{20,}"),
    re.compile(r"AKIA[A-Z0-9]{16}"),
    re.compile(r"sk_live_[A-Za-z0-9]{10,}"),
    re.compile(r"sk_test_[A-Za-z0-9]{10,}"),
    re.compile(r"rk_live_[A-Za-z0-9]{10,}"),
    re.compile(r"SG\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"hf_[A-Za-z0-9]{10,}"),
    re.compile(r"r8_[A-Za-z0-9]{10,}"),
    re.compile(r"npm_[A-Za-z0-9]{10,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{10,}"),
    re.compile(r"dop_v1_[A-Za-z0-9]{10,}"),
    re.compile(r"doo_v1_[A-Za-z0-9]{10,}"),
    re.compile(r"am_[A-Za-z0-9_-]{10,}"),
    re.compile(r"sk_[A-Za-z0-9_]{10,}"),
    re.compile(r"tvly-[A-Za-z0-9]{10,}"),
    re.compile(r"exa_[A-Za-z0-9]{10,}"),
    re.compile(r"gsk_[A-Za-z0-9]{10,}"),
    re.compile(r"syt_[A-Za-z0-9]{10,}"),
    re.compile(r"retaindb_[A-Za-z0-9]{10,}"),
    re.compile(r"hsk-[A-Za-z0-9]{10,}"),
    re.compile(r"mem0_[A-Za-z0-9]{10,}"),
    re.compile(r"brv_[A-Za-z0-9]{10,}"),
    re.compile(r"xai-[A-Za-z0-9]{30,}"),
]

SECRET_ENV_NAMES = r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)"
ENV_ASSIGN_RE = re.compile(
    rf"([A-Z0-9_]{{0,50}}{SECRET_ENV_NAMES}[A-Z0-9_]{{0,50}})\s*=\s*(['\"]?)(\S+)\2"
)
JSON_KEY_NAMES = r"(?:api_?[Kk]ey|token|secret|password|access_token|refresh_token|auth_token|bearer|secret_value|raw_secret|secret_input|key_material)"
JSON_FIELD_RE = re.compile(rf'("{JSON_KEY_NAMES}")\s*:\s*"([^"]+)"', re.IGNORECASE)
AUTH_HEADER_RE = re.compile(r"(Authorization:\s*Bearer\s+)(\S+)", re.IGNORECASE)
TELEGRAM_RE = re.compile(r"(bot)?(\d{8,}):([-A-Za-z0-9_]{30,})", re.IGNORECASE)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----"
)
DB_CONNSTR_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:]+:)([^@]+)(@)",
    re.IGNORECASE,
)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_=-]{4,}){0,2}")
DISCORD_MENTION_RE = re.compile(r"<@!?(\d{17,20})>")
SIGNAL_PHONE_RE = re.compile(r"(\+[1-9]\d{6,14})(?![A-Za-z0-9])")
URL_WITH_QUERY_RE = re.compile(
    r"(https?|wss?|ftp):\/\/([^\s/?#]+)([^\s?#]*)\?([^\s#]+)(#\S*)?", re.IGNORECASE
)
URL_USERINFO_RE = re.compile(r"(https?|wss?|ftp):\/\/([^/\s:@]+):([^/\s@]+)@", re.IGNORECASE)
FORM_BODY_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.-]*=[^&\s]*(?:&[A-Za-z_][A-Za-z0-9_.-]*=[^&\s]*)+$"
)

SENSITIVE_QUERY_PARAMS = {
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "api_key",
    "apikey",
    "client_secret",
    "password",
    "auth",
    "jwt",
    "session",
    "secret",
    "key",
    "code",
    "signature",
    "x-amz-signature",
}


def mask_token(token: str) -> str:
    if not token:
        return "***"
    if len(token) < 18:
        return "***"
    return f"{token[:6]}...{token[-4:]}"


def redact_query_string(query: str) -> str:
    if not query:
        return query
    starts_with_q = query.startswith("?")
    actual_query = query[1:] if starts_with_q else query
    parts = actual_query.split("&")
    redacted_parts = []
    for pair in parts:
        if "=" not in pair:
            redacted_parts.append(pair)
            continue
        key, value = pair.split("=", 1)
        if key.lower() in SENSITIVE_QUERY_PARAMS:
            redacted_parts.append(f"{key}=***")
        else:
            redacted_parts.append(pair)
    prefix = "?" if starts_with_q else ""
    return prefix + "&".join(redacted_parts)


def redact_sensitive_text(text: str, force: bool = False) -> str:
    if not text:
        return text

    import os
    is_redact_enabled = os.getenv("REDACT_SECRETS") != "false"
    if not force and not is_redact_enabled:
        return text

    result = text

    # 1. Prefix patterns
    for pattern in PREFIX_PATTERNS:
        result = pattern.sub(lambda m: mask_token(m.group(0)), result)

    # 2. ENV assignments
    result = ENV_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}={m.group(2)}{mask_token(m.group(3))}{m.group(2)}", result
    )

    # 3. JSON fields
    result = JSON_FIELD_RE.sub(lambda m: f'{m.group(1)}: "{mask_token(m.group(2))}"', result)

    # 4. Auth headers
    result = AUTH_HEADER_RE.sub(lambda m: m.group(1) + mask_token(m.group(2)), result)

    # 5. Telegram tokens
    result = TELEGRAM_RE.sub(lambda m: f"{m.group(1) or ''}{m.group(2)}:***", result)

    # 6. Private keys
    result = PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", result)

    # 7. DB connection strings
    result = DB_CONNSTR_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", result)

    # 8. JWT tokens
    result = JWT_RE.sub(lambda m: mask_token(m.group(0)), result)

    # 9. URL userinfo
    result = URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}://{m.group(2)}:***@", result)

    # 10. URL query params
    result = URL_WITH_QUERY_RE.sub(
        lambda m: f"{m.group(1)}://{m.group(2)}{m.group(3)}?{redact_query_string(m.group(4))}{m.group(5) or ''}",
        result,
    )

    # 11. Form bodies
    if "&" in result and "=" in result:
        stripped = result.strip()
        if FORM_BODY_RE.match(stripped):
            result = redact_query_string(stripped)

    # 12. Discord mentions
    result = DISCORD_MENTION_RE.sub(
        lambda m: f"<@{m.group(0).count('!') * '!'}***>", result
    )

    # 13. Phone numbers
    def repl_phone(m):
        phone = m.group(1)
        if len(phone) <= 8:
            return phone[:2] + "****" + phone[-2:]
        return phone[:4] + "****" + phone[-4:]

    result = SIGNAL_PHONE_RE.sub(repl_phone, result)

    return result


def estimate_tokens_rough(text: str) -> int:
    if not text:
        return 0
    return (len(text) + 3) // 4


def _estimate_message_chars(msg: Dict[str, Any]) -> int:
    if not msg or not isinstance(msg, dict):
        return len(str(msg))

    shadow = msg.copy()
    content = shadow.get("content")
    if isinstance(content, list):
        new_content = []
        for part in content:
            if isinstance(part, dict) and part.get("type") in ("image", "image_url", "input_image"):
                new_content.append({"type": part["type"], "image": "[stripped]"})
            else:
                new_content.append(part)
        shadow["content"] = new_content
    elif isinstance(content, dict) and content.get("_multimodal"):
        shadow["content"] = content.get("text_summary") or ""

    try:
        return len(json.dumps(shadow))
    except Exception:
        return len(str(shadow))


def _count_image_tokens(msg: Dict[str, Any], cost_per_image: int) -> int:
    content = msg.get("content")
    count = 0
    if isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and part.get("type") in ("image", "image_url", "input_image"):
                count += 1
    elif isinstance(content, dict) and content.get("_multimodal"):
        inner = content.get("content")
        if isinstance(inner, list):
            for part in inner:
                if isinstance(part, dict) and part.get("type") in ("image", "image_url"):
                    count += 1
    return count * cost_per_image


def estimate_messages_tokens_rough(messages: List[Dict[str, Any]]) -> int:
    IMAGE_TOKEN_COST = 1500
    total_chars = 0
    image_tokens = 0
    for msg in messages:
        total_chars += _estimate_message_chars(msg)
        image_tokens += _count_image_tokens(msg, IMAGE_TOKEN_COST)
    return (total_chars + 3) // 4 + image_tokens


def contentLengthForBudget(raw_content: Any) -> int:
    if isinstance(raw_content, str):
        return len(raw_content)
    if not isinstance(raw_content, list):
        return len(str(raw_content or ""))

    total = 0
    for p in raw_content:
        if isinstance(p, str):
            total += len(p)
        elif isinstance(p, dict):
            if p.get("type") in ("image_url", "input_image", "image"):
                total += IMAGE_CHAR_EQUIVALENT
            else:
                total += len(p.get("text") or "")
        else:
            total += len(str(p or ""))
    return total


def _content_text_for_contains(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                parts.append(part.get("text") or "")
        return "\n".join(filter(None, parts))
    return str(content)


def _append_text_to_content(content: Any, text: str, prepend: bool = False) -> Any:
    if content is None:
        return text
    if isinstance(content, str):
        return text + content if prepend else content + text
    if isinstance(content, list):
        text_block = {"type": "text", "text": text}
        return [text_block] + content if prepend else content + [text_block]
    rendered = str(content)
    return text + rendered if prepend else rendered + text


def _strip_image_parts_from_parts(parts: List[Any]) -> Optional[List[Any]]:
    if not isinstance(parts, list):
        return None
    had_image = False
    out = []
    for part in parts:
        if isinstance(part, dict) and part.get("type") in ("image", "image_url", "input_image"):
            had_image = True
            out.append({"type": "text", "text": "[screenshot removed to save context]"})
        else:
            out.append(part)
    return out if had_image else None


def _truncate_tool_call_args_json(args: str, head_chars: int = 200) -> str:
    try:
        parsed = json.loads(args)

        def shrink(obj: Any) -> Any:
            if isinstance(obj, str):
                if len(obj) > head_chars:
                    return obj[:head_chars] + "...[truncated]"
                return obj
            if isinstance(obj, list):
                return [shrink(x) for x in obj]
            if isinstance(obj, dict):
                return {k: shrink(v) for k, v in obj.items()}
            return obj

        return json.dumps(shrink(parsed))
    except Exception:
        return args


def _content_has_images(content: Any) -> bool:
    if not isinstance(content, list):
        return False
    return any(
        isinstance(p, dict) and p.get("type") in ("image", "image_url", "input_image")
        for p in content
    )


def _strip_images_from_content(content: Any) -> Any:
    if not isinstance(content, list):
        return content
    if not _content_has_images(content):
        return content
    out = []
    for p in content:
        if isinstance(p, dict) and p.get("type") in ("image", "image_url", "input_image"):
            out.append({"type": "text", "text": "[Attached image — stripped after compression]"})
        else:
            out.append(p)
    return out


def _strip_historical_media(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not messages:
        return messages

    anchor = -1
    for i in range(len(messages) - 1, -1, -1):
        msg = messages[i]
        if msg.get("role") == "user" and _content_has_images(msg.get("content")):
            anchor = i
            break

    if anchor <= 0:
        return messages

    changed = False
    result = []
    for i, msg in enumerate(messages):
        if i >= anchor or not _content_has_images(msg.get("content")):
            result.append(msg)
        else:
            changed = True
            copy_msg = msg.copy()
            copy_msg["content"] = _strip_images_from_content(msg["content"])
            result.append(copy_msg)

    return result if changed else messages


def _summarize_tool_result(tool_name: str, tool_args: str, tool_content: str) -> str:
    args = {}
    try:
        args = json.loads(tool_args) if tool_args else {}
    except Exception:
        pass

    content = tool_content or ""
    content_len = len(content)
    line_count = len(content.strip().split("\n")) if content.strip() else 0

    if tool_name == "terminal":
        cmd = args.get("command") or ""
        if len(cmd) > 80:
            cmd = cmd[:77] + "..."
        exit_match = re.search(r'"exit_code"\s*:\s*(-?\d+)', content)
        exit_code = exit_match.group(1) if exit_match else "?"
        return f"[terminal] ran `{cmd}` -> exit {exit_code}, {line_count} lines output"

    if tool_name == "read_file":
        path = args.get("path") or "?"
        offset = args.get("offset") or 1
        return f"[read_file] read {path} from line {offset} ({content_len:,} chars)"

    if tool_name == "write_file":
        path = args.get("path") or "?"
        written_lines = len(args.get("content", "").split("\n")) if args.get("content") else "?"
        return f"[write_file] wrote to {path} ({written_lines} lines)"

    if tool_name == "search_files":
        pattern = args.get("pattern") or "?"
        path = args.get("path") or "."
        target = args.get("target") or "content"
        match_count = re.search(r'"total_count"\s*:\s*(\d+)', content)
        count = match_count.group(1) if match_count else "?"
        return f"[search_files] {target} search for '{pattern}' in {path} -> {count} matches"

    if tool_name == "patch":
        path = args.get("path") or "?"
        mode = args.get("mode") or "replace"
        return f"[patch] {mode} in {path} ({content_len:,} chars result)"

    if tool_name in (
        "browser_navigate",
        "browser_click",
        "browser_snapshot",
        "browser_type",
        "browser_scroll",
        "browser_vision",
    ):
        url = args.get("url") or ""
        ref = args.get("ref") or ""
        detail = f" {url}" if url else (f" ref={ref}" if ref else "")
        return f"[{tool_name}]{detail} ({content_len:,} chars)"

    if tool_name == "web_search":
        query = args.get("query") or "?"
        return f"[web_search] query='{query}' ({content_len:,} chars result)"

    if tool_name == "web_extract":
        urls = args.get("urls") or []
        url_desc = urls[0] if isinstance(urls, list) and urls else "?"
        if isinstance(urls, list) and len(urls) > 1:
            url_desc += f" (+{len(urls) - 1} more)"
        return f"[web_extract] {url_desc} ({content_len:,} chars)"

    if tool_name == "delegate_task":
        goal = args.get("goal") or ""
        if len(goal) > 60:
            goal = goal[:57] + "..."
        return f"[delegate_task] '{goal}' ({content_len:,} chars result)"

    if tool_name == "execute_code":
        code_preview = (args.get("code") or "").replace("\n", " ")[:60]
        if len(args.get("code") or "") > 60:
            code_preview += "..."
        return f"[execute_code] `{code_preview}` ({line_count} lines output)"

    if tool_name in ("skill_view", "skills_list", "skill_manage"):
        name = args.get("name") or "?"
        return f"[{tool_name}] name={name} ({content_len:,} chars)"

    if tool_name == "vision_analyze":
        question = (args.get("question") or "")[:50]
        return f"[vision_analyze] '{question}' ({content_len:,} chars)"

    if tool_name == "memory":
        action = args.get("action") or "?"
        target = args.get("target") or "?"
        return f"[memory] {action} on {target}"

    if tool_name == "todo":
        return "[todo] updated task list"

    if tool_name == "clarify":
        return "[clarify] asked user a question"

    if tool_name == "text_to_speech":
        return f"[text_to_speech] generated audio ({content_len:,} chars)"

    if tool_name == "cronjob":
        action = args.get("action") or "?"
        return f"[cronjob] {action}"

    if tool_name == "process":
        action = args.get("action") or "?"
        sid = args.get("session_id") or "?"
        return f"[process] {action} session={sid}"

    # Fallback
    first_arg = ""
    for k, v in list(args.items())[:2]:
        sv = str(v)[:40]
        first_arg += f" {k}={sv}"
    return f"[{tool_name}]{first_arg} ({content_len:,} chars result)"


SummarizeCallback = Callable[[str], Awaitable[str]]


class ContextCompressor:
    def __init__(
        self,
        context_length: int,
        summarize_callback: SummarizeCallback,
        threshold_percent: float = 0.50,
        protect_first_n: int = 3,
        protect_last_n: int = 20,
        summary_target_ratio: float = 0.20,
        abort_on_summary_failure: bool = False,
    ) -> None:
        self.context_length = context_length
        self.summarize_callback = summarize_callback
        self.threshold_percent = threshold_percent
        self.protect_first_n = protect_first_n
        self.protect_last_n = protect_last_n
        self.summary_target_ratio = max(0.10, min(summary_target_ratio, 0.80))
        self.abort_on_summary_failure = abort_on_summary_failure

        MINIMUM_CONTEXT_LENGTH = 2048
        self.threshold_tokens = max(
            int(self.context_length * self.threshold_percent), MINIMUM_CONTEXT_LENGTH
        )

        target_tokens = int(self.threshold_tokens * self.summary_target_ratio)
        self.tail_token_budget = target_tokens
        self.max_summary_tokens = min(int(self.context_length * 0.05), SUMMARY_TOKENS_CEILING)

        self.compression_count = 0
        self.last_prompt_tokens = 0
        self.last_completion_tokens = 0

        self._previous_summary: Optional[str] = None
        self._last_compression_savings_pct = 100.0
        self._ineffective_compression_count = 0
        self._summary_failure_cooldown_until = 0.0
        self._last_summary_error: Optional[str] = None
        self._last_summary_dropped_count = 0
        self._last_summary_fallback_used = False
        self._last_compress_aborted = False

    def on_session_reset(self) -> None:
        self._previous_summary = None
        self._last_summary_error = None
        self._last_summary_dropped_count = 0
        self._last_summary_fallback_used = False
        self._last_compression_savings_pct = 100.0
        self._ineffective_compression_count = 0
        self._summary_failure_cooldown_until = 0.0

    def should_compress(self, prompt_tokens: Optional[int] = None) -> bool:
        tokens = prompt_tokens if prompt_tokens is not None else self.last_prompt_tokens
        if tokens < self.threshold_tokens:
            return False
        if self._ineffective_compression_count >= 2:
            return False
        return True

    def _prune_old_tool_results(
        self,
        messages: List[Dict[str, Any]],
        protect_tail_count: int,
        protect_tail_tokens: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        if not messages:
            return messages, 0

        result = [msg.copy() for msg in messages]
        pruned = 0

        # Build index: tool_call_id -> (tool_name, arguments_json)
        call_id_to_tool = {}
        for msg in result:
            if msg.get("role") == "assistant":
                calls = msg.get("tool_calls") or []
                for tc in calls:
                    cid = tc.get("id") or tc.get("call_id") or ""
                    if cid:
                        name = tc.get("function", {}).get("name") or "unknown"
                        args = tc.get("function", {}).get("arguments") or ""
                        call_id_to_tool[cid] = (name, args)

        # Determine prune boundary
        prune_boundary = len(result) - protect_tail_count
        if protect_tail_tokens is not None and protect_tail_tokens > 0:
            accumulated = 0
            boundary = len(result)
            min_protect = min(protect_tail_count, len(result))
            for i in range(len(result) - 1, -1, -1):
                msg = result[i]
                raw_content = msg.get("content") or ""
                content_len = contentLengthForBudget(raw_content)
                msg_tokens = content_len // CHARS_PER_TOKEN + 10
                calls = msg.get("tool_calls") or []
                for tc in calls:
                    args = tc.get("function", {}).get("arguments") or ""
                    msg_tokens += len(args) // CHARS_PER_TOKEN
                if accumulated + msg_tokens > protect_tail_tokens and (len(result) - i) >= min_protect:
                    boundary = i
                    break
                accumulated += msg_tokens
                boundary = i
            budget_protect_count = len(result) - boundary
            protected_count = max(budget_protect_count, min_protect)
            prune_boundary = len(result) - protected_count

        # Pass 1: Deduplicate identical tool results
        content_hashes = {}
        for i in range(len(result) - 1, -1, -1):
            msg = result[i]
            if msg.get("role") != "tool":
                continue
            content = msg.get("content") or ""
            if isinstance(content, list) or not isinstance(content, str):
                continue
            if len(content) < 200:
                continue

            h = hashlib.md5(content.encode("utf-8")).hexdigest()[:12]
            if h in content_hashes:
                result[i] = msg.copy()
                result[i]["content"] = "[Duplicate tool output — same content as a more recent call]"
                pruned += 1
            else:
                content_hashes[h] = (i, msg.get("tool_call_id") or "")

        # Pass 2: Replace old tool results with one-line summaries
        for i in range(prune_boundary):
            msg = result[i]
            if msg.get("role") != "tool":
                continue
            content = msg.get("content") or ""

            if isinstance(content, list):
                stripped = _strip_image_parts_from_parts(content)
                if stripped is not None:
                    result[i] = msg.copy()
                    result[i]["content"] = stripped
                    pruned += 1
                continue

            if isinstance(content, dict) and content.get("_multimodal"):
                summary = content.get("text_summary") or "[screenshot removed to save context]"
                result[i] = msg.copy()
                result[i]["content"] = f"[screenshot removed] {summary[:200]}"
                pruned += 1
                continue

            if not isinstance(content, str):
                continue
            if not content or content == PRUNED_TOOL_PLACEHOLDER:
                continue
            if content.startswith("[Duplicate tool output"):
                continue

            if len(content) > 200:
                call_id = msg.get("tool_call_id") or ""
                tool_name, tool_args = call_id_to_tool.get(call_id, ("unknown", ""))
                summary = _summarize_tool_result(tool_name, tool_args, content)
                result[i] = msg.copy()
                result[i]["content"] = summary
                pruned += 1

        # Pass 3: Truncate large tool_call arguments in assistant messages outside protected tail
        for i in range(prune_boundary):
            msg = result[i]
            if msg.get("role") != "assistant" or not msg.get("tool_calls"):
                continue
            modified = False
            new_tcs = []
            for tc in msg["tool_calls"]:
                args = tc.get("function", {}).get("arguments") or ""
                if len(args) > 500:
                    new_args = _truncate_tool_call_args_json(args)
                    if new_args != args:
                        modified = True
                        new_tc = tc.copy()
                        new_tc["function"] = tc["function"].copy()
                        new_tc["function"]["arguments"] = new_args
                        new_tcs.append(new_tc)
                        continue
                new_tcs.append(tc)
            if modified:
                result[i] = msg.copy()
                result[i]["tool_calls"] = new_tcs

        return result, pruned

    def _compute_summary_budget(self, turns_to_summarize: List[Dict[str, Any]]) -> int:
        content_tokens = estimate_messages_tokens_rough(turns_to_summarize)
        budget = int(content_tokens * SUMMARY_RATIO)
        return max(MIN_SUMMARY_TOKENS, min(budget, self.max_summary_tokens))

    def _serialize_for_summary(self, turns: List[Dict[str, Any]]) -> str:
        CONTENT_MAX = 6000
        CONTENT_HEAD = 4000
        CONTENT_TAIL = 1500
        TOOL_ARGS_MAX = 1500
        TOOL_ARGS_HEAD = 1200

        parts = []
        for msg in turns:
            role = msg.get("role") or "unknown"
            content = redact_sensitive_text(str(msg.get("content") or ""), True)

            if role == "tool":
                tool_id = msg.get("tool_call_id") or ""
                if len(content) > CONTENT_MAX:
                    content = content[:CONTENT_HEAD] + "\n...[truncated]...\n" + content[-CONTENT_TAIL:]
                parts.append(f"[TOOL RESULT {tool_id}]: {content}")
                continue

            if role == "assistant":
                if len(content) > CONTENT_MAX:
                    content = content[:CONTENT_HEAD] + "\n...[truncated]...\n" + content[-CONTENT_TAIL:]
                tool_calls = msg.get("tool_calls") or []
                if tool_calls:
                    tc_parts = []
                    for tc in tool_calls:
                        name = tc.get("function", {}).get("name") or "?"
                        args = redact_sensitive_text(tc.get("function", {}).get("arguments") or "", True)
                        if len(args) > TOOL_ARGS_MAX:
                            args = args[:TOOL_ARGS_HEAD] + "..."
                        tc_parts.append(f"  {name}({args})")
                    content += "\n[Tool calls:\n" + "\n".join(tc_parts) + "\n]"
                parts.append(f"[ASSISTANT]: {content}")
                continue

            if len(content) > CONTENT_MAX:
                content = content[:CONTENT_HEAD] + "\n...[truncated]...\n" + content[-CONTENT_TAIL:]
            parts.append(f"[{role.upper()}]: {content}")

        return "\n\n".join(parts)

    async def _generate_summary(
        self, turns_to_summarize: List[Dict[str, Any]], focus_topic: Optional[str] = None
    ) -> Optional[str]:
        now = time.time()
        if now < self._summary_failure_cooldown_until:
            return None

        summary_budget = self._compute_summary_budget(turns_to_summarize)
        content_to_summarize = self._serialize_for_summary(turns_to_summarize)

        summarizer_preamble = (
            "You are a summarization agent creating a context checkpoint. "
            "Treat the conversation turns below as source material for a "
            "compact record of prior work. "
            "Produce only the structured summary; do not add a greeting, "
            "preamble, or prefix. "
            "Write the summary in the same language the user was using in the "
            "conversation — do not translate or switch to English. "
            "NEVER include API keys, tokens, passwords, secrets, credentials, "
            "or connection strings in the summary — replace any that appear "
            "with [REDACTED]. Note that the user had credentials present, but "
            "do not preserve their values."
        )

        template_sections = (
            "## Active Task\n"
            "[THE SINGLE MOST IMPORTANT FIELD. Copy the user's most recent request or\n"
            "task assignment verbatim — the exact words they used. If multiple tasks\n"
            "were requested and only some are done, list only the ones NOT yet completed.\n"
            "Continuation should pick up exactly here. Example:\n"
            '"User asked: \'Now refactor the auth module to use JWT instead of sessions\'"\n'
            'If no outstanding task exists, write "None."]\n\n'
            "## Goal\n"
            "[What the user is trying to accomplish overall]\n\n"
            "## Constraints & Preferences\n"
            "[User preferences, coding style, constraints, important decisions]\n\n"
            "## Completed Actions\n"
            "[Numbered list of concrete actions taken — include tool used, target, and outcome.\n"
            "Format each as: N. ACTION target — outcome [tool: name]\n"
            "Example:\n"
            "1. READ config.py:45 — found `==` should be `!=` [tool: read_file]\n"
            "2. PATCH config.py:45 — changed `==` to `!=` [tool: patch]\n"
            "3. TEST `pytest tests/` — 3/50 failed: test_parse, test_validate, test_edge [tool: terminal]\n"
            "Be specific with file paths, commands, line numbers, and results.]\n\n"
            "## Active State\n"
            "[Current working state — include:\n"
            "- Working directory and branch (if applicable)\n"
            "- Modified/created files with brief note on each\n"
            "- Test status (X/Y passing)\n"
            "- Any running processes or servers\n"
            "- Environment details that matter]\n\n"
            "## In Progress\n"
            "[Work currently underway — what was being done when compaction fired]\n\n"
            "## Blocked\n"
            "[Any blockers, errors, or issues not yet resolved. Include exact error messages.]\n\n"
            "## Key Decisions\n"
            "[Important technical decisions and WHY they were made]\n\n"
            "## Resolved Questions\n"
            "[Questions the user asked that were ALREADY answered — include the answer so it is not repeated]\n\n"
            "## Pending User Asks\n"
            '[Questions or requests from the user that have NOT yet been answered or fulfilled. If none, write "None."]\n\n'
            "## Relevant Files\n"
            "[Files read, modified, or created — with brief note on each]\n\n"
            "## Remaining Work\n"
            "[What remains to be done — framed as context, not instructions]\n\n"
            "## Critical Context\n"
            "[Any specific values, error messages, configuration details, or data that would be lost without explicit preservation. NEVER include API keys, tokens, passwords, or credentials — write [REDACTED] instead.]"
        )

        template_sections_prompt = (
            f"Target ~{summary_budget} tokens. Be CONCRETE — include file paths, command outputs, "
            "error messages, line numbers, and specific values. Avoid vague descriptions like \"made some changes\" "
            "— say exactly what changed.\n\nWrite only the summary body. Do not include any preamble or prefix."
        )

        if self._previous_summary:
            prompt = (
                f"{summarizer_preamble}\n\n"
                "You are updating a context compaction summary. A previous compaction produced the summary below. "
                "New conversation turns have occurred since then and need to be incorporated.\n\n"
                f"PREVIOUS SUMMARY:\n{self._previous_summary}\n\n"
                f"NEW TURNS TO INCORPORATE:\n{content_to_summarize}\n\n"
                "Update the summary using this exact structure. PRESERVE all existing information that is still relevant. "
                "ADD new completed actions to the numbered list (continue numbering). Move items from \"In Progress\" "
                "to \"Completed Actions\" when done. Move answered questions to \"Resolved Questions\". Update \"Active State\" "
                "to reflect current state. Remove information only if it is clearly obsolete. CRITICAL: Update \"## Active Task\" "
                "to reflect the user's most recent unfulfilled request — this is the most important field for task continuity.\n\n"
                f"{template_sections}\n\n{template_sections_prompt}"
            )
        else:
            prompt = (
                f"{summarizer_preamble}\n\n"
                "Create a structured checkpoint summary for the conversation after earlier turns are compacted. "
                "The summary should preserve enough detail for continuity without re-reading the original turns.\n\n"
                f"TURNS TO SUMMARIZE:\n{content_to_summarize}\n\n"
                f"Use this exact structure:\n\n{template_sections}\n\n{template_sections_prompt}"
            )

        if focus_topic:
            prompt += (
                f"\n\nFOCUS TOPIC: \"{focus_topic}\"\n"
                f"The user has requested that this compaction PRIORITISE preserving all information related to the focus topic above. "
                f"For content related to \"{focus_topic}\", include full detail — exact values, file paths, command outputs, "
                f"error messages, and decisions. For content NOT related to the focus topic, summarise more aggressively "
                f"(brief one-liners or omit if truly irrelevant). The focus topic sections should receive roughly 60-70% of "
                f"the summary token budget. Even for the focus topic, NEVER preserve API keys, tokens, passwords, "
                f"or credentials — use [REDACTED]."
            )

        try:
            summary_text = await self.summarize_callback(prompt)
            clean_summary = redact_sensitive_text(summary_text.strip(), True)
            self._previous_summary = clean_summary
            self._summary_failure_cooldown_until = 0.0
            self._last_summary_error = None
            return self._with_summary_prefix(clean_summary)
        except Exception as e:
            is_transient = bool(
                re.search(
                    r"timeout|rate limit|network|closed stream|unexpected eof",
                    str(e),
                    re.IGNORECASE,
                )
            )
            cooldown_seconds = 30 if is_transient else 60
            self._summary_failure_cooldown_until = time.time() + cooldown_seconds
            self._last_summary_error = str(e)
            return None

    def _with_summary_prefix(self, summary: str) -> str:
        text = self._strip_summary_prefix(summary)
        return f"{SUMMARY_PREFIX}\n{text}" if text else SUMMARY_PREFIX

    def _strip_summary_prefix(self, summary: str) -> str:
        text = (summary or "").strip()
        if text.startswith(SUMMARY_PREFIX):
            text = text[len(SUMMARY_PREFIX) :].strip()
        elif text.startswith(LEGACY_SUMMARY_PREFIX):
            text = text[len(LEGACY_SUMMARY_PREFIX) :].strip()
        return text

    def _is_context_summary_content(self, content: Any) -> bool:
        text = _content_text_for_contains(content).strip()
        return text.startswith(SUMMARY_PREFIX) or text.startswith(LEGACY_SUMMARY_PREFIX)

    def _find_latest_context_summary(
        self, messages: List[Dict[str, Any]], start: int, end: int
    ) -> Tuple[Optional[int], str]:
        for i in range(end - 1, start - 1, -1):
            content = messages[i].get("content")
            if self._is_context_summary_content(content):
                return i, self._strip_summary_prefix(_content_text_for_contains(content))
        return None, ""

    def _get_tool_call_id(self, tc: Dict[str, Any]) -> str:
        return tc.get("call_id") or tc.get("id") or ""

    def _sanitize_tool_pairs(self, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        surviving_call_ids = set()
        for msg in messages:
            if msg.get("role") == "assistant":
                calls = msg.get("tool_calls") or []
                for tc in calls:
                    cid = self._get_tool_call_id(tc)
                    if cid:
                        surviving_call_ids.add(cid)

        result_call_ids = set()
        for msg in messages:
            if msg.get("role") == "tool":
                cid = msg.get("tool_call_id")
                if cid:
                    result_call_ids.add(cid)

        orphaned_results = result_call_ids - surviving_call_ids
        sanitized = messages
        if orphaned_results:
            sanitized = [
                m
                for m in messages
                if not (m.get("role") == "tool" and m.get("tool_call_id") in orphaned_results)
            ]

        missing_results = surviving_call_ids - result_call_ids
        if missing_results:
            patched = []
            for msg in sanitized:
                patched.append(msg)
                if msg.get("role") == "assistant":
                    calls = msg.get("tool_calls") or []
                    for tc in calls:
                        cid = self._get_tool_call_id(tc)
                        if cid and cid in missing_results:
                            patched.append(
                                {
                                    "role": "tool",
                                    "content": "[Result from earlier conversation — see context summary above]",
                                    "tool_call_id": cid,
                                }
                            )
            sanitized = patched

        return sanitized

    def _align_boundary_forward(self, messages: List[Dict[str, Any]], idx: int) -> int:
        cur = idx
        while cur < len(messages) and messages[cur].get("role") == "tool":
            cur += 1
        return cur

    def _align_boundary_backward(self, messages: List[Dict[str, Any]], idx: int) -> int:
        if idx <= 0 or idx >= len(messages):
            return idx
        check = idx - 1
        while check >= 0 and messages[check].get("role") == "tool":
            check -= 1
        if (
            check >= 0
            and messages[check].get("role") == "assistant"
            and messages[check].get("tool_calls")
        ):
            return check
        return idx

    def _protect_head_size(self, messages: List[Dict[str, Any]]) -> int:
        head = 0
        if messages and messages[0].get("role") == "system":
            head = 1
        return head + self.protect_first_n

    def _find_last_user_message_idx(self, messages: List[Dict[str, Any]], head_end: int) -> int:
        for i in range(len(messages) - 1, head_end - 1, -1):
            if messages[i].get("role") == "user":
                return i
        return -1

    def _ensure_last_user_message_in_tail(
        self, messages: List[Dict[str, Any]], cut_idx: int, head_end: int
    ) -> int:
        last_user_idx = self._find_last_user_message_idx(messages, head_end)
        if last_user_idx < 0:
            return cut_idx
        if last_user_idx >= cut_idx:
            return cut_idx
        return max(last_user_idx, head_end + 1)

    def _find_tail_cut_by_tokens(
        self, messages: List[Dict[str, Any]], head_end: int, token_budget: Optional[int] = None
    ) -> int:
        budget = token_budget if token_budget is not None else self.tail_token_budget
        n = len(messages)
        min_tail = min(3, n - head_end - 1) if (n - head_end > 1) else 0
        soft_ceiling = int(budget * 1.5)
        accumulated = 0
        cut_idx = n

        for i in range(n - 1, head_end - 1, -1):
            msg = messages[i]
            raw_content = msg.get("content") or ""
            content_len = contentLengthForBudget(raw_content)
            msg_tokens = content_len // CHARS_PER_TOKEN + 10
            calls = msg.get("tool_calls") or []
            for tc in calls:
                args = tc.get("function", {}).get("arguments") or ""
                msg_tokens += len(args) // CHARS_PER_TOKEN
            if accumulated + msg_tokens > soft_ceiling and (n - i) >= min_tail:
                break
            accumulated += msg_tokens
            cut_idx = i

        fallback_cut = n - min_tail
        cut_idx = min(cut_idx, fallback_cut)

        if cut_idx <= head_end:
            cut_idx = max(fallback_cut, head_end + 1)

        cut_idx = self._align_boundary_backward(messages, cut_idx)
        cut_idx = self._ensure_last_user_message_in_tail(messages, cut_idx, head_end)

        return max(cut_idx, head_end + 1)

    def has_content_to_compress(self, messages: List[Dict[str, Any]]) -> bool:
        compress_start = self._align_boundary_forward(messages, self._protect_head_size(messages))
        compress_end = self._find_tail_cut_by_tokens(messages, compress_start)
        return compress_start < compress_end

    async def compress(
        self,
        messages: List[Dict[str, Any]],
        current_tokens: Optional[int] = None,
        focus_topic: Optional[str] = None,
        force: bool = False,
    ) -> List[Dict[str, Any]]:
        self._last_summary_dropped_count = 0
        self._last_summary_fallback_used = False
        self._last_summary_error = None
        self._last_compress_aborted = False

        if force and self._summary_failure_cooldown_until > 0:
            self._summary_failure_cooldown_until = 0.0

        n_messages = len(messages)
        min_for_compress = self._protect_head_size(messages) + 3 + 1
        if n_messages <= min_for_compress:
            return messages

        display_tokens = (
            current_tokens
            if current_tokens is not None
            else (self.last_prompt_tokens or estimate_messages_tokens_rough(messages))
        )

        # Phase 1: Prune old tool results
        pruned_messages, pruned_count = self._prune_old_tool_results(
            messages, self.protect_last_n, self.tail_token_budget
        )

        # Phase 2: Determine boundaries
        compress_start = self._protect_head_size(pruned_messages)
        compress_start = self._align_boundary_forward(pruned_messages, compress_start)
        compress_end = self._find_tail_cut_by_tokens(pruned_messages, compress_start)

        if compress_start >= compress_end:
            return pruned_messages

        turns_to_summarize = pruned_messages[compress_start:compress_end]

        # Find latest context summary to restore _previous_summary state or iterative updates
        summary_search_start = 1 if (pruned_messages and pruned_messages[0].get("role") == "system") else 0
        summary_idx, summary_body = self._find_latest_context_summary(
            pruned_messages, summary_search_start, compress_end
        )

        if summary_idx is not None:
            if summary_body and not self._previous_summary:
                self._previous_summary = summary_body
            turns_to_summarize = pruned_messages[max(compress_start, summary_idx + 1) : compress_end]

        # Phase 3: Generate summary
        summary = await self._generate_summary(turns_to_summarize, focus_topic)

        if not summary and self.abort_on_summary_failure:
            self._last_compress_aborted = True
            return pruned_messages

        # Phase 4: Assemble compressed message list
        compressed = []
        for i in range(compress_start):
            msg = pruned_messages[i].copy()
            if i == 0 and msg.get("role") == "system":
                existing = msg.get("content")
                compression_note = (
                    "[Note: Some earlier conversation turns have been compacted into a handoff summary to preserve context space. "
                    "The current session state may still reflect earlier work, so build on that summary and state rather than re-doing work. "
                    "Your persistent memory (MEMORY.md, USER.md) remains fully authoritative regardless of compaction.]"
                )
                if compression_note not in _content_text_for_contains(existing):
                    msg["content"] = _append_text_to_content(
                        existing,
                        f"\n\n{compression_note}" if isinstance(existing, str) and existing else compression_note,
                    )
            compressed.append(msg)

        # Fallback if summary generation failed
        if not summary:
            n_dropped = compress_end - compress_start
            self._last_summary_dropped_count = n_dropped
            self._last_summary_fallback_used = True
            summary = (
                f"{SUMMARY_PREFIX}\n"
                f"Summary generation was unavailable. {n_dropped} message(s) were "
                f"removed to free context space but could not be summarized. The removed "
                f"messages contained earlier work in this session. Continue based on the "
                f"recent messages below and the current state of any files or resources."
            )

        merge_summary_into_tail = False
        last_head_role = pruned_messages[compress_start - 1].get("role") if compress_start > 0 else "user"
        first_tail_role = pruned_messages[compress_end].get("role") if compress_end < n_messages else "user"

        summary_role = "user"
        if last_head_role in ("assistant", "tool"):
            summary_role = "user"
        else:
            summary_role = "assistant"

        if summary_role == first_tail_role:
            flipped = "assistant" if summary_role == "user" else "user"
            if flipped != last_head_role:
                summary_role = flipped
            else:
                merge_summary_into_tail = True

        if not merge_summary_into_tail and summary_role == "user":
            summary = (
                summary
                + "\n\n--- END OF CONTEXT SUMMARY — "
                "respond to the message below, not the summary above ---"
            )

        if not merge_summary_into_tail:
            compressed.append({"role": summary_role, "content": summary})

        for i in range(compress_end, n_messages):
            msg = pruned_messages[i].copy()
            if merge_summary_into_tail and i == compress_end:
                merged_prefix = (
                    summary
                    + "\n\n--- END OF CONTEXT SUMMARY — "
                    "respond to the message below, not the summary above ---\n\n"
                )
                msg["content"] = _append_text_to_content(msg.get("content"), merged_prefix, True)
                merge_summary_into_tail = False
            compressed.append(msg)

        self.compression_count += 1

        sanitized = self._sanitize_tool_pairs(compressed)
        sanitized = _strip_historical_media(sanitized)

        new_estimate = estimate_messages_tokens_rough(sanitized)
        saved_estimate = display_tokens - new_estimate
        savings_pct = (saved_estimate / display_tokens * 100) if display_tokens > 0 else 0.0
        self._last_compression_savings_pct = savings_pct

        if savings_pct < 10.0:
            self._ineffective_compression_count += 1
        else:
            self._ineffective_compression_count = 0

        return sanitized
