# Contributing

Thanks for your interest! Issues and pull requests are welcome.

- Set up: `python -m venv venv && . venv/bin/activate && pip install -e '.[test,tor]'`
- Run the tests (no network needed): `pytest`
- Keep user-facing text in English (source strings) and add the Portuguese version to
  `src/crl_ocsp_check/pt_cli.py` or `pt_report.py` (see `i18n.py`).
- New source files carry the SPDX header used in the existing ones.
- Never commit real CRLs, certificates, configurations or results from a run (`runs/`, `out/`).
- By contributing you agree that your contribution is licensed under the Apache License 2.0.
