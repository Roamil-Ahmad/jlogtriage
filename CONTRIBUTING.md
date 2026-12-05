# Contributing to jlogtriage

Thanks for helping improve Java log triage for Tomcat, WildFly/JBoss, and HikariCP.

## Ground rules

- Use **synthetic** log samples only. Never commit production hosts, IPs, customer data, credentials, or employer/project names.
- Keep the runtime **stdlib-only** unless there is a strong reason discussed in an issue first.
- Prefer a failing unittest + fixture over a prose-only description.

## Dev setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Unix: source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -v
```

## Pull requests

1. Open an issue for larger changes (new detector, output format).
2. Add or update a fixture under `tests/fixtures/` when changing parsers/detectors.
3. Keep CLI help and README flags in sync.
4. One focused change per PR when possible.

## Good first contributions

- New timeout / pool / deploy regex with a tiny fixture
- Better stack-frame heuristics for a framework you use
- Docs: another 30-second example for a common log layout
