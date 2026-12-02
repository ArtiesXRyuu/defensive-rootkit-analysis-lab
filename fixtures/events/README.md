# Synthetic endpoint scenarios

normal.jsonl and normal.csv carry the same deliberately unordered events. They contain two children, PID reuse after a valid stop, an isolated host and session, and three descriptive file observations. ambiguous.jsonl presents an orphan stop, overlapping PID instances, two simultaneous reciprocal parent claims and a self-parent claim. The two snapshot JSON files are independent authored inputs with separate fixture IDs and include agreement and discrepancy.

scenarios.json contains independently specified outcomes for 34 scenarios in the normal, malformed and ambiguous categories. Negative payloads are assembled in the unit tests from synthetic constants. These labels describe format and relationship outcomes. Detection ground truth, holdout and detection metrics are later tasks.

Copy only approved fixture inputs to the dedicated disposable temporary root defined in the integrity guide before using the runtime CLI.
