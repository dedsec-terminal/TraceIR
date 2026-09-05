# Detection metadata routing

TraceIR uses repository-owned YAML files under `detections/sigma/` as a safe metadata registry. A definition may provide a rule ID, analyst-facing title, ATT&CK context, and an approved `investigation_profile`. The registry rejects duplicate IDs, unknown profiles, unsupported keys, and collector declarations.

TraceIR does not evaluate Sigma conditions. The `detection` mapping is retained as analyst metadata; it is never interpreted as executable logic and cannot select arbitrary collectors.

Runtime precedence is explicit:

1. an operator-supplied profile override;
2. a known `detection_metadata.rule_id` resolved through `DetectionRegistry`;
3. an embedded approved profile when no rule ID is supplied;
4. an explicitly enabled generic fallback;
5. a clear error when no approved profile is available.
