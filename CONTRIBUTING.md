# Contributing

## Development setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

## Smoke test
```powershell
python -m compileall -q src
vulnops run --scan data\sample_scan.csv --assets data\sample_assets.csv --policy data\sample_policy_tags.yaml --out outputs --env OT
```

## Coding conventions
- Keep changes focused and minimal.
- Prefer small, testable functions.
- Don’t commit generated outputs or local environment artifacts.
