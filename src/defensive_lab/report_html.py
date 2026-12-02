"""Render the same validated report as a self-contained accessible HTML document."""

from html import escape

from .contracts import LabError


def render(report, limit, *, confidence=True):
    model = report["canonical"]
    case, timeline = model["case"], model["timeline"]
    output = bytearray()

    def emit(value):
        raw = value.encode("utf-8")
        if len(output) + len(raw) > limit:
            raise LabError("RESOURCE_LIMIT")
        output.extend(raw)

    def h(value):
        return escape(str(value), quote=True)

    def section(title):
        emit(f"<h2>{h(title)}</h2>\n")

    def table(headings, records):
        emit("<div class='table'><table><thead><tr>")
        for heading in headings:
            emit(f"<th scope='col'>{h(heading)}</th>")
        emit("</tr></thead><tbody>\n")
        for record in records:
            emit("<tr>")
            for value in record:
                emit(f"<td>{h(value)}</td>")
            emit("</tr>\n")
        emit("</tbody></table></div>\n")

    def items(values):
        emit("<ul>")
        for value in values:
            emit(f"<li>{h(value)}</li>")
        emit("</ul>\n")

    emit("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Classroom forensic case report</title>
<style>
*{box-sizing:border-box}body{font:16px/1.55 system-ui,sans-serif;color:#162c33;background:#edf4f3;margin:0}
main{max-width:76rem;background:white;margin:0 auto;padding:clamp(1.25rem,5vw,4rem)}
header{background:#122c36;color:#fff;padding:2rem;border-radius:.5rem}header p{color:#d5ede9}
h1,h2{line-height:1.2}h2{border-bottom:2px solid #417c77;padding-bottom:.35rem;margin-top:2.25rem}
table{width:100%;border-collapse:collapse;text-align:left;font-size:.9rem}
th,td{padding:.6rem;border-bottom:1px solid #c4d1d1;vertical-align:top;overflow-wrap:anywhere}
th{background:#dcecea;color:#122c36}tbody tr:nth-child(even){background:#f2f7f6}
.table{overflow-x:auto}td,li,header,h1{overflow-wrap:anywhere}
@media print{body,main,header{background:white;color:#111}header p{color:#222}
main{padding:0}.table{overflow:visible}thead{display:table-header-group}tr{break-inside:avoid}h2{break-after:avoid}}
</style></head><body><main>
""")
    emit(f"<header><p>Synthetic digital forensics case</p><h1>{h(case['title'])}</h1>"
         f"<p>{h(case['case_id'])} · {h(case['status'])}</p></header>")
    section("Executive summary")
    emit(f"<p>{h(case['description'])}</p>")
    table(("Verified evidence", "Findings", "Integrity"), [(
        model["metrics"]["verified_evidence"], model["metrics"]["findings"], report["integrity_verification"])])
    table(("Missing sources", "Ambiguous observations", "Indeterminate evaluations"),
          [(model["metrics"]["missing_sources"], model["metrics"]["ambiguous_observations"],
            model["metrics"]["indeterminate_evaluations"])])
    section("Case information")
    table(("Case", "Analyst", "Case time (UTC)", "Scope"),
          [(case["case_id"], case["analyst"], case["timestamp_utc"],
            ", ".join(row["host_id"] + " / " + row["session_id"] for row in case["scope"]))])
    section("Evidence inventory and integrity")
    table(("Evidence ID", "Source", "Integrity", "SHA-256", "Acquisition context"),
          ((row["evidence_id"], row["source"], row["integrity_status"], row["sha256"] or "Unavailable",
            row["acquisition_context"]) for row in case["evidence"]))
    section("Finding summary")
    headings = ["Finding ID", "Rule", "Evidence IDs", "Severity"]
    if confidence:
        headings.append("Confidence")
    headings.append("Explanation")
    rows = []
    for row in model["findings"]:
        finding = row["finding"]
        values = [finding["finding_id"], finding["rule_id"], ", ".join(row["resolved_evidence_ids"]),
                  finding["severity"]]
        if confidence:
            values.append(finding["confidence"])
        rows.append([*values, finding["explanation"]])
    table(headings, rows)
    section("UTC timeline")
    table(("Time (UTC)", "Time type", "Observation", "Evidence IDs"),
          ((row["timestamp_utc"] or "Untimed", row["time_type"], row["description"], ", ".join(row["evidence_ids"]))
           for row in (*timeline["records"], *timeline["untimed"])))
    section("Operation history")
    table(("Time (UTC)", "Operation", "Provenance", "Target"),
          ((row["timestamp_utc"], row["operation_type"], row["provenance"], row["object_id"])
           for row in (*case["operation_history"], *report["execution"]["operation_history"])))
    section("Observations")
    table(("Observation", "Description", "Evidence IDs"),
          ((row["observation_id"], row["description"], ", ".join(row["evidence_ids"]))
           for row in model["observations"]))
    section("Inferences")
    table(("Rationale", "Observations", "Evidence IDs", "Limitations"),
          ((row["rationale"], ", ".join(row["observation_ids"]), ", ".join(row["evidence_ids"]),
            " ".join(row["limitations"])) for row in model["inferences"]))
    section("ATT&CK educational references")
    table(("Technique", "Finding", "Evidence IDs", "Context"),
          ((row["technique_id"] + " " + row["technique_name"], row["related_finding_id"],
            ", ".join(row["evidence_ids"]), row["mapping_rationale"]) for row in model["attack"]))
    section("Memory education")
    table(("Synthetic tables", "Volatility advanced", "Actual execution"), [(
        model["memory_education"]["synthetic"], model["memory_education"]["advanced_volatility"],
        model["memory_education"]["actual_execution"])])
    section("Limitations")
    items(model["limitations"])
    section("Recommendations")
    items(model["recommendations"])
    section("Tool versions")
    table(("Tool", "Version"), sorted(model["tool_versions"].items()))
    section("Methodology references")
    table(("Reference", "Official source", "Application"),
          ((row["id"], row["url"], row["role"]) for row in model["methodology"]))
    emit("</main></body></html>\n")
    return bytes(output)
