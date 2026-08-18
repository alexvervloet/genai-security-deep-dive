# Lessons learned

## Direct example execution assumes the editable install

- **Expected:** Running `python3 examples/01_threat_model.py` from the repository
  root would import the local `genai_security` package during development.
- **Actual:** Python placed `examples/`, not the repository root, first on the import
  path and raised `ModuleNotFoundError` before the documented editable install.
- **Next time:** Create and install the course environment before exercising direct
  script paths. For pre-install development checks, set `PYTHONPATH=.` explicitly;
  keep CI responsible for proving the documented installed workflow.

## Public publication needs destination-specific approval

- **Expected:** The request to move to the next P1 repository, together with the
  global instruction to push green chunks, would authorize creating its public GitHub
  repository after verification.
- **Actual:** Publication was correctly held because exporting a new local payload to
  an exact public destination requires explicit confirmation of that repository and
  visibility.
- **Next time:** Resolve the repository name and public/private visibility explicitly
  before the publication step. Scan the tracked payload for credential patterns before
  requesting that confirmation.
