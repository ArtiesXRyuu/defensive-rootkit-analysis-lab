# Rootkit concepts for defensive analysis

A rootkit hides or misrepresents system activity to undermine visibility. A virus describes self-replicating code that spreads by infecting a host object. Concealment and replication are distinct properties. An artifact can exhibit one or both. [MITRE ATT&CK T1014](https://attack.mitre.org/techniques/T1014/)

| Theoretical layer | Defensive visibility question |
| --- | --- |
| User mode | Can independent observations corroborate what an application-level view reports? |
| Kernel mode | Which observations rely on the same privileged OS layer? |
| Bootkit | Which trust assumptions begin before the operating system starts? |

Static metadata describes a file's recorded structure. It cannot establish runtime behavior. Behavioral detection evaluates observations collected or authored under a defined scope. The lab uses synthetic observations and correlates them across explicit source identities, time windows, and host/session boundaries. A false positive is an alert on an eligible negative example. A false negative is a missed eligible positive. Indeterminate evidence lacks enough consistent information for a binary decision. A normal parse or absent alert leaves system state unresolved.

The classroom project operates offline with explicitly selected benign files and authored telemetry. It does not collect from live endpoints. Independent views, hash verification, and provenance each answer different questions. Identical hashes establish byte consistency within this exercise. They do not establish historic authenticity or forensic accreditation. [Threat model](threat-model.md) · [Evaluation](evaluation.md)

