# Lessons learned

## Direct example execution assumes the editable install

- **Expected:** Running `python3 examples/01_threat_model.py` from the repository
  root would import the local `genai_security` package during development.
- **Actual:** Python placed `examples/`, not the repository root, first on the import
  path and raised `ModuleNotFoundError` before the documented editable install.
- **Next time:** Create and install the course environment before exercising direct
  script paths. For pre-install development checks, set `PYTHONPATH=.` explicitly;
  keep CI responsible for proving the documented installed workflow.
