# TraceIR validation

TraceIR validation is fixture-driven and records actual results in `validation-results.json`. Synthetic mode uses only repository data. Safe-host mode reads current username, hostname, and platform metadata without elevation, persistence, telemetry changes, or intentional external connections.

The project does not claim legal forensic chain of custody, threat scoring, malware attribution, or investigation-time reduction. `observed` evidence is separated from `derived` deterministic correlations; enrichment and inference require later explicit adapters.

Run:

```powershell
pytest
python -m traceir.cli --lab synthetic --output .\validation-synthetic
python -m traceir.cli --lab safe-host --output .\validation-safe-host
```

The harness reports actual event, artifact, and verification counts. Sysmon, Wazuh, Elastic, Sentinel, and Velociraptor are telemetry/security platforms that TraceIR can orchestrate through bounded adapters; TraceIR does not replace them.
