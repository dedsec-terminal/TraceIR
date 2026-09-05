# Responsible use

TraceIR is for authorized defensive incident response, digital forensics education, telemetry normalization, and evidence-integrity validation. Operate it only on systems and data for which you have explicit permission.

The repository defaults to deterministic synthetic telemetry and read-only exported-file parsing. Do not use it to execute malware, deploy payloads, evade detection, dump credentials, establish persistence, or access third-party systems. Treat all generated findings as analyst leads that require source validation.

Before sharing a case, inspect redaction, remove private raw telemetry, verify the manifest, protect any separately held HMAC key, and preserve the custody record. Report unsafe behavior or boundary violations through the project’s security process.
