# Contributing

## Checks

```bash
pip install -e ".[test]"
pytest
python examples/verify_sample.py
```

A new check needs a test that shows evidence failing it. Never add an option
that turns off a check of the certificate chain.

## Style

- Every file starts with a short comment that says what it is for.
- Comment only what the code cannot say: why, not what.
- Prefer simple, readable code over clever code.
- Keep READMEs short (overview and usage); details go in `docs/`.

Report security problems as described in [SECURITY.md](SECURITY.md), not in public issues.
