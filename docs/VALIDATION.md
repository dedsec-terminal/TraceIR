# TraceIR validation

Validation is fixture-driven and reports only checks that actually ran. The repository’s built-in laboratory uses deterministic synthetic telemetry; the safe-host mode reads non-privileged identity metadata only and does not assert Sysmon availability or perform endpoint changes.

```powershell
python -m pip install -e ".[dev]"
python -m compileall -q src
pytest
python -m traceir lab synthetic --output .\validation-synthetic
python -m traceir verify .\validation-synthetic
python -m traceir validate-case .\validation-synthetic
python scripts/regenerate_sample.py --check
```

The generated case is expected to contain a verified manifest, structured incident contract, findings, completeness, custody log, and Markdown/HTML reports. To exercise the negative integrity path, change a hashed file and confirm `traceir verify CASE_DIR` exits with code 1.

Sysmon, osquery, and auditd are represented by read-only exported-file parsers. Wazuh, Elastic, Sentinel, and Velociraptor are injected read-only transport contracts. TraceIR does not replace those products and does not execute endpoint commands in the default workflow.
