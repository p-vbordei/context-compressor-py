import pytest
import asyncio
import time
from context_compressor import (
    ContextCompressor,
    redact_sensitive_text,
    estimate_tokens_rough,
    estimate_messages_tokens_rough,
    SUMMARY_PREFIX,
)

def test_redact_sensitive_text():
    assert redact_sensitive_text("my openai key is sk-proj-1234567890abcdefghij", True) == "my openai key is sk-pro...ghij"
    assert redact_sensitive_text("github token: ghp_1234567890abcdefghij1234567890abcdefghij", True) == "github token: ghp_12...ghij"
    assert redact_sensitive_text("google: AIzaSyD1234567890abcdefghij1234567890", True) == "google: AIzaSy...7890"

    assert redact_sensitive_text("OPENAI_API_KEY=sk-proj-1234567890abcdefghij", True) == "OPENAI_API_KEY=***"
    assert redact_sensitive_text('{"apiKey": "sk-proj-1234567890abcdefghij"}', True) == '{"apiKey": "***"}'
    assert redact_sensitive_text("Authorization: Bearer sk-proj-1234567890abcdefghij", True) == "Authorization: Bearer ***"

    raw = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7...\n-----END PRIVATE KEY-----"
    assert redact_sensitive_text(raw, True) == "[REDACTED PRIVATE KEY]"

    assert redact_sensitive_text("postgresql://admin:supersecretpassword123@localhost:5432/mydb", True) == "postgresql://admin:***@localhost:5432/mydb"

    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    assert redact_sensitive_text(f"my token is {jwt}", True) == "my token is eyJhbG...sw5c"

    assert redact_sensitive_text("https://example.com/api?api_key=sk-proj-1234567890abcdefghij&other=param", True) == "https://example.com/api?api_key=***&other=param"
    assert redact_sensitive_text("api_key=sk-proj-1234567890abcdef&foo=bar", True) == "api_key=***&foo=bar"

    assert redact_sensitive_text("my phone is +14155552671", True) == "my phone is +141****2671"
    assert redact_sensitive_text("short phone is +12345", True) == "short phone is +12345"

def test_catastrophic_backtracking_resilience():
    # Construct paths designed to trigger backtracking in poorly written regexes
    malicious_input = "Authorization: Bearer " + ("A" * 1000) + "\n"
    start_time = time.time()
    redact_sensitive_text(malicious_input, force=True)
    duration = time.time() - start_time
    assert duration < 0.1 # Should be instant, indicating no catastrophic backtracking

    malicious_db = "postgresql://admin:" + ("A" * 1000) + "\n"
    start_time = time.time()
    redact_sensitive_text(malicious_db, force=True)
    duration = time.time() - start_time
    assert duration < 0.1

def test_token_estimation():
    assert estimate_tokens_rough("hello world") == 3
    assert estimate_tokens_rough("") == 0

    messages = [
        {"role": "system", "content": "You are a helpful assistant"},
        {"role": "user", "content": [{"type": "text", "text": "Hello"}, {"type": "image_url", "image_url": {"url": "data:..."}}]}
    ]
    tokens = estimate_messages_tokens_rough(messages)
    assert tokens > 1500
    assert tokens < 1600

def test_pruning_old_tool_results():
    async def mock_summarize(prompt):
        return "summary"
    comp = ContextCompressor(
        context_length=10000,
        summarize_callback=mock_summarize
    )

    long_output = "A" * 300
    messages = [
        {"role": "tool", "content": long_output, "tool_call_id": "call_1"},
        {"role": "tool", "content": long_output, "tool_call_id": "call_2"}
    ]

    pruned, count = comp._prune_old_tool_results(messages, 1)
    assert count == 1
    assert pruned[0]["content"] == "[Duplicate tool output — same content as a more recent call]"
    assert pruned[1]["content"] == long_output

    messages_2 = [
        {
            "role": "assistant",
            "tool_calls": [{"id": "call_1", "function": {"name": "terminal", "arguments": '{"command": "pytest"}'}}]
        },
        {
            "role": "tool",
            "content": '{"exit_code": 0, "output": "stdout"}'.ljust(210),
            "tool_call_id": "call_1"
        }
    ]
    pruned_2, count_2 = comp._prune_old_tool_results(messages_2, 0)
    assert count_2 == 1
    assert "[terminal] ran `pytest` -> exit 0" in pruned_2[1]["content"]

    huge_args = '{"code": "' + ("B" * 1000) + '"}'
    messages_3 = [
        {
            "role": "assistant",
            "tool_calls": [{"id": "call_1", "function": {"name": "execute_code", "arguments": huge_args}}]
        }
    ]
    pruned_3, _ = comp._prune_old_tool_results(messages_3, 0)
    args = pruned_3[0]["tool_calls"][0]["function"]["arguments"]
    assert len(args) < len(huge_args)
    assert "...[truncated]" in args

def test_boundary_detection():
    async def mock_summarize(prompt):
        return "summary"
    comp = ContextCompressor(
        context_length=1000,
        threshold_percent=0.5,
        protect_first_n=1,
        protect_last_n=2,
        summarize_callback=mock_summarize
    )

    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "first user msg"},
        {"role": "assistant", "content": "assist 1", "tool_calls": [{"id": "tc_1", "function": {"name": "test"}}]},
        {"role": "tool", "content": "res 1", "tool_call_id": "tc_1"},
        {"role": "user", "content": "second user"},
        {"role": "assistant", "content": "assist 2"}
    ]

    start = comp._align_boundary_forward(messages, comp._protect_head_size(messages))
    assert start == 2

    end = comp._find_tail_cut_by_tokens(messages, start, 100)
    assert end <= 4

    # Ensure last user message is in tail
    messages_user = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "important query"},
        {"role": "assistant", "content": "response"},
        {"role": "user", "content": "last user query"},
        {"role": "assistant", "content": "final response"}
    ]
    head_end = comp._protect_head_size(messages_user) # 2
    cut_idx = 4
    cut_idx = comp._ensure_last_user_message_in_tail(messages_user, cut_idx, head_end)
    assert cut_idx == 3

@pytest.mark.asyncio
async def test_compression_lifecycle():
    async def mock_summarize(prompt):
        return "## Active Task\nFix tests\n\n## Goal\nComplete goal"

    comp = ContextCompressor(
        context_length=4000,
        threshold_percent=0.2,
        protect_first_n=1,
        protect_last_n=1,
        summarize_callback=mock_summarize
    )

    messages = [
        {"role": "system", "content": "System instruction"},
        {"role": "user", "content": "Help me write code."},
        {"role": "assistant", "content": "Sure, what do you need?", "tool_calls": [{"id": "tc1", "function": {"name": "terminal", "arguments": '{"command": "ls"}'}}]},
        {"role": "tool", "content": "file1.js file2.js", "tool_call_id": "tc1"},
        {"role": "user", "content": "Wait, also run tests."},
        {"role": "assistant", "content": "Okay.", "tool_calls": [{"id": "tc2", "function": {"name": "terminal", "arguments": '{"command": "pytest"}'}}]},
        {"role": "tool", "content": "all passed", "tool_call_id": "tc2"},
        {"role": "user", "content": "Fix the bug in file1.js."}
    ]

    result = await comp.compress(messages, 2000, None, True)
    assert result[0]["role"] == "system"
    assert "[Note: Some earlier conversation turns have been compacted" in result[0]["content"]

    summary_msg = next((m for m in result if m.get("content") and str(m["content"]).startswith(SUMMARY_PREFIX)), None)
    assert summary_msg is not None
    assert "Fix tests" in summary_msg["content"]
    assert "Complete goal" in summary_msg["content"]
    assert "--- END OF CONTEXT SUMMARY" in summary_msg["content"]

@pytest.mark.asyncio
async def test_compression_fallback():
    async def failing_summarize(prompt):
        raise ValueError("LLM Timeout")

    comp = ContextCompressor(
        context_length=4000,
        threshold_percent=0.2,
        protect_first_n=1,
        protect_last_n=1,
        summarize_callback=failing_summarize
    )

    messages = [
        {"role": "system", "content": "System instruction"},
        {"role": "user", "content": "Help me write code."},
        {"role": "assistant", "content": "Sure, what do you need?", "tool_calls": [{"id": "tc1", "function": {"name": "terminal", "arguments": '{"command": "ls"}'}}]},
        {"role": "tool", "content": "file1.js file2.js", "tool_call_id": "tc1"},
        {"role": "user", "content": "Wait, also run tests."},
        {"role": "assistant", "content": "Okay.", "tool_calls": [{"id": "tc2", "function": {"name": "terminal", "arguments": '{"command": "pytest"}'}}]},
        {"role": "tool", "content": "all passed", "tool_call_id": "tc2"},
        {"role": "user", "content": "Fix the bug in file1.js."}
    ]

    result = await comp.compress(messages, 2000, None, True)
    summary_msg = next((m for m in result if m.get("content") and "Summary generation was unavailable." in str(m["content"])), None)
    assert summary_msg is not None
