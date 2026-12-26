# netproxy — contributor orientation

| Shipped header | Covers |
| --- | --- |
| [`src/netproxy/AGENTS.md`](src/netproxy/AGENTS.md) | the whole public API |

## Layout

- `src/netproxy/` — the package; `cli/` is the command line (extra `cli`).
- `tests/` — loopback tests; `tests/pki.py` generates a throwaway test PKI (CA,
  server, RSA and P-256 clients) on each run; no key or certificate is committed.

## Environment

One venv per interpreter in `.pyvenv/<version>-<os>-<arch>/`
(`dotagents pyvenv`, `dotagents pyvenv 3.9`). Dependencies come from PyPI
(add `-e ../sslcontext` to work on both at once); proxylib 2 is released
(2.0.2 on PyPI), so no checkout of its `v2` branch is needed.

```bash
.pyvenv/<tag>/Scripts/python -m pip install -e ".[dev]"
```

## Checks

```bash
.pyvenv/<tag>/Scripts/python -m pytest -q -rs
.pyvenv/<tag>/Scripts/black --check src tests
```

## Conventions

- Every socket in tests binds 127.0.0.1 port 0; nothing reaches the network.
- The library configures no logging and installs no signal handlers; the
  command line does both.

## Releasing

Tag `vX.Y.Z` after the changelog entry and the version bump land together;
the release workflow does the rest.
