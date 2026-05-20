# context-compressor

Context budget manager and conversation compressor for AI agents.

## Usage

```python
from context_compressor import ContextCompressor

async def mock_summarize(prompt):
    return "## Active Task\n...\n\n## Goal\n..."

compressor = ContextCompressor(
    context_length=8000,
    summarize_callback=mock_summarize
)
```
