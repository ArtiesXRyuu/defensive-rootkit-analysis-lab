"""Render selected observed CFGs from the bounded Ghidra JSON evidence."""

from html import escape
from pathlib import Path

from workflow import ROOT, read_json, require

EVIDENCE = ROOT / "evidence/re"


def panel(record, name, x, top):
    function = next(row for row in record["ghidra"]["functions"] if row["source_name"] == name)
    nodes = function["cfg"]["nodes"]
    positions = {node["id"]: top + 34 + i * 49 for i, node in enumerate(nodes)}
    parts = [f'<text x="{x}" y="{top - 13}" font-size="16" font-weight="bold">{escape(name)}</text>']
    edge_parts = []
    for index, edge in enumerate(function["cfg"]["edges"]):
        require(edge["internal"], "DRAW_REQUIRES_INTERNAL_EDGE")
        start, end = positions[edge["from"]], positions[edge["to"]]
        right = end > start
        port = x + 156 if right else x + 18
        lane = port + (1 if right else -1) * (16 + 8 * (index % 6))
        color = "#186b7f" if edge["conditional"] else "#66757a"
        edge_parts.append(f'<path d="M{port},{start} H{lane} V{end - 5} H{port}" '
                          f'fill="none" stroke="{color}" stroke-width="1.35" marker-end="url(#arrow)"/>')
    parts.extend(edge_parts)
    for node in nodes:
        y = positions[node["id"]]
        background = "#ddf2e8" if node["terminal"] else "#eef3f5"
        parts.append(f'<rect x="{x + 18}" y="{y - 15}" width="138" height="30" rx="4" '
                     f'fill="{background}" stroke="#526a71"/>')
        parts.append(f'<text x="{x + 87}" y="{y + 4}" text-anchor="middle" font-size="13">'
                     f'{escape(node["id"])}</text>')
    return parts


def main():
    debug = read_json(EVIDENCE / "worksheet-debug.json")
    release = read_json(EVIDENCE / "worksheet-release.json")
    content = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="690" height="650" viewBox="0 0 690 650" role="img">',
        '<title>Ghidra basic-block graphs from classroom sample builds</title>',
        '<desc>Debug grade conditional and Release sum loop from the actual exported basic-block model.</desc>',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto">'
        '<path d="M0,0 L9,5 L0,10 Z" fill="#44575b"/></marker></defs>',
        '<rect width="690" height="650" fill="#fff"/>',
        '<g font-family="Consolas, monospace" fill="#243338">',
        '<text x="32" y="35" font-size="20" font-weight="bold">Ghidra control flow</text>',
        '<text x="32" y="61" font-size="13">Debug conditional and Release loop</text>',
        *panel(debug, "lab_grade", 105, 125),
        *panel(release, "lab_sum", 424, 125),
        '<text x="32" y="605" font-size="13">Blue edges are conditional. Green blocks are terminal.</text>',
        '<text x="32" y="625" font-size="13">Labels are static block start addresses.</text>',
        '</g></svg>',
    ]
    with (EVIDENCE / "worksheet-cfg.svg").open("x", encoding="utf-8") as output:
        output.write("\n".join(content) + "\n")


if __name__ == "__main__":
    main()
