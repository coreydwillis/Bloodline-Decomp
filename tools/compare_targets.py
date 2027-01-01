"""Compare local PE metadata without exporting game code."""
import argparse
import json
from pathlib import Path

if __package__:
    from .inspect_pe import inspect
else:
    from inspect_pe import inspect


def compare(paths):
    reports = [inspect(path) for path in paths]
    if len(reports) < 2:
        raise ValueError("Provide at least two executables")
    baseline = reports[0]
    comparisons = []
    for index, report in enumerate(reports[1:], 1):
        left, right = baseline["sections"], report["sections"]
        sections = []
        for i in range(max(len(left), len(right))):
            a = left[i] if i < len(left) else None
            b = right[i] if i < len(right) else None
            same = bool(a and b and a["name"] == b["name"] and a["rawSha256"]
                        and a["rawSha256"] == b["rawSha256"])
            sections.append({"index": i, "baselineName": a["name"] if a else None,
                             "targetName": b["name"] if b else None, "sameRawBytes": same})
        comparisons.append({"targetIndex": index,
                            "sameExecutable": baseline["sha256"] == report["sha256"],
                            "sameMachine": baseline["machine"] == report["machine"],
                            "sectionsByIndex": sections})
    return {"schemaVersion": 1, "targets": [
        {key: report[key] for key in ("filename", "sha256", "machine", "format", "imageBase")}
        for report in reports], "baselineIndex": 0, "comparisons": comparisons}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executables", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.executables), indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
