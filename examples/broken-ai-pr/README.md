# One-Command Demo: Catching a "Fake Green" AI PR

Run this script to create an isolated temporary Git repository with four common AI coding failure modes (deleted test assertion, added `@pytest.mark.skip`, hardcoded private key header, missing `requests.get` `timeout`, and TypeScript `as any`) and see `verify-gate` block it deterministically:

```bash
python examples/broken-ai-pr/run_demo.py
```

Expected: prints the structured Markdown gate report with `verdict: blocked` and exits cleanly after verifying `exit code == 1`.
