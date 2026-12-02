# Architecture and data flows

These editable Mermaid sources describe the implemented boundaries and the recorded validation state. Dashed edges mark optional or independently assessed activities.

## System architecture

```mermaid
flowchart LR
Fixture[Approved read-only files and synthetic records] --> Guard[Path and size boundary]
Guard --> Native[C++17 native reader and PE metadata]
Native --> Python[Python CLI and local schemas]
Python --> Analysis[Integrity detection and correlation]
Analysis --> Reports[Separate case output directory]
```

## Native integration

```mermaid
flowchart LR
CLI[Public CLI supervisor] --> Worker[Bounded Python worker]
Worker --> V[Fixed helper executable and argument array]
V --> N[Read-only native handle]
N --> J[Bounded UTF-8 JSON or transfer protocol]
J --> K[Local validation and controlled diagnostics]
```

## Integrity and IOC

```mermaid
flowchart LR
Input[Read-only benign files] --> SHA[Streaming SHA-256]
SHA --> M[Explicit baseline and current manifests]
M --> D[Manifest difference]
M --> IOC[Exact synthetic IOC match with UTC expiry]
D --> Case[Typed case evidence]
IOC --> Case
```

## Telemetry and detection

```mermaid
flowchart LR
JSONL[Authored JSONL or CSV] --> Normalize[Normalize and validate Event records]
File[Explicit benign file] --> YARA[YARA-X pattern evaluation]
Normalize --> Sigma[pySigma and restricted evaluator]
Normalize --> P[Process inventory and independent snapshot comparison]
YARA --> F[Detection Result and Finding 0.2]
Sigma --> F
```

## Evidence correlation

```mermaid
flowchart LR
E[Validated manifests events and detections] --> Scope[Host and session plus time window]
Scope --> Registry[Typed evidence registry and PID instances]
Registry --> Eval[Four reviewed correlation rules]
Eval --> Find[Finding 0.3 or indeterminate]
Find --> Map[T1014 educational mapping where applicable]
```

## Forensic reporting

```mermaid
flowchart LR
Case[Declared synthetic case] --> Check[SHA-256 and semantic validation]
Check --> UTC[Canonical UTC timeline and untimed observations]
UTC --> Model[Shared validated report model]
Model --> JSON[JSON output]
Model --> HTML[Escaped self-contained HTML output]
JSON --> Review[Separate report directory and manifest verification]
HTML --> Review
```

## Ghidra education

```mermaid
flowchart LR
Source[Original benign worksheet C++ source] --> Builds[Debug and Release]
Builds --> Evidence[Binary SHA-256 and PE provenance]
Evidence --> G[Ghidra 12.2 headless with Temurin]
G --> Ex[Listings decompilation and CFG]
Ex --> Docs[Verified Part 08 evidence]
G -. Optional .-> GUI[GUI screenshot blocked]
```

## Validation and CI

```mermaid
flowchart LR
Input[Allowlisted defensive source] --> Windows[Windows CTest and pytest verified]
Input --> Linux[Ubuntu GCC and Clang target]
Linux --> Pending[Runtime not run]
Windows --> Evidence[Coverage schema package and SBOM evidence]
Input --> CI[Pinned hosted CI configured]
CI --> NotRun[Hosted execution not run]
```

## Release gate

```mermaid
flowchart LR
Evidence[Validation evidence] --> V1[V01 blocked on Linux]
Evidence --> V2[V02 blocked on symlink and OS isolation]
Evidence --> V3[V03 holdout passed]
V1 --> Gate[Release gate closed]
V2 --> Gate
V3 --> Gate
Docs[Part 11 documentation acceptance] -. Independent .-> Gate
```

