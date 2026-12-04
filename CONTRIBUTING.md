# Contributing

- Run the tests: `python -m unittest discover -s tests`.
- Add a server to `src/mcp_lantern/catalog.json`: give the package or URL fragments in `match`, the capabilities you can justify (in the order the roles are listed), a `confidence` and a `note` saying why. Use `medium` only with a `checked` field naming the document and date. Add a launch line to `LAUNCHES` in `tests/test_catalog.py`. Order matters: a more specific `match` must come before a more general one.
- Add a rule in `src/mcp_lantern/flows.py` (`RULES`). The report's browser code reads the same rule data, so no JavaScript change is needed. Run the parity check described in docs/DESIGN.md.
- Never put real credentials in fixtures. Build fake ones at runtime, as in `tests/test_lantern.py`.
