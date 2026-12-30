"""Keep test names, outcomes and timing, excluding captured output and machine identifiers."""
import re
from pathlib import Path
from xml.etree import ElementTree as ET

out = Path("capture")
expected = ("browser",) if (out / "services.txt").exists() else ("backend", "frontend")
for name in expected:
    path = out / f"{name}.xml"
    tree = ET.parse(path)
    cases = tree.findall(".//testcase")
    if not cases or any(tree.find(f".//{tag}") is not None for tag in ("failure", "error", "skipped")):
        raise SystemExit(f"Check {name} for empty, failing or skipped cases")
    for node in tree.iter():
        node.attrib.pop("hostname", None)
        if node.tag == "testcase" and "name" in node.attrib:
            node.attrib["name"] = re.sub(
                r"\[https?://[^/\s\]]+@[^\]]+\]",
                "[URL with embedded credentials redacted]",
                node.attrib["name"],
            )
        for child in list(node):
            if child.tag in ("system-out", "system-err", "properties"):
                node.remove(child)
    ET.indent(tree)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    print(f"{name}: {len(cases)} passing cases")
