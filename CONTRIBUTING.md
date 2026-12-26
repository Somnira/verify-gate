# Contributing

1. Clone and install dev dependencies with `uv`:
   ```bash
   uv venv && uv pip install -e ".[dev]"
   ```
2. Run the test suite and rule checks:
   ```bash
   .venv/bin/pytest -v
   .venv/bin/vgate validate-rules --rules-dir src/verify_gate/rules
   ```
3. Never write debug output to `stdout` in library or `mcp_server.py` code (it breaks `stdio` JSON-RPC framing). Always use `sys.stderr`.
4. Always pass `stdin=subprocess.DEVNULL` on child `subprocess.run` calls.
