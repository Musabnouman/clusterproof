"""Turn the raw answers of all runs into results.csv, new-problems.txt and a table.

    python research/03-silent-failures/table.py FOLDER_WITH_THE_REPORTS
"""

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent


def judge(phases: dict[str, dict], tool: str) -> dict:
    """Did this tool notice the break, and how much changes in its answer even without one?"""
    first, second, after = (phases[p][tool] for p in ("healthy", "healthy again", "broken"))
    if broke := next((a["broke"] for a in (first, second, after) if "broke" in a), None):
        return {"noticed": "?", "noise": "?", "new": [f"the tool itself broke: {broke}"]}
    before = {*first["found"], *second["found"]}
    new = sorted({*after["found"]} - before)
    noise = len({*second["found"]} - {*first["found"]})
    return {"noticed": "yes" if new else "no", "noise": noise, "new": new}


def main() -> None:
    predicted = {r["scenario"]: r for r in csv.DictReader((HERE / "predictions.csv").open())}
    tools = [name for name in next(iter(predicted.values())) if name != "scenario"]
    rows, texts, cells = [], [], defaultdict(list)
    for file in sorted(Path(sys.argv[1]).rglob("*.json")):
        report = json.loads(file.read_text(encoding="utf-8"))
        scenario, run = report["scenario"], file.stem.rsplit("-", 1)[1]
        for tool in tools:
            found = judge(report["phases"], tool)
            cells[scenario, tool].append(found["noticed"])
            rows.append(
                dict(
                    scenario=scenario,
                    run=run,
                    tool=tool,
                    noticed=found["noticed"],
                    new_problems=len(found["new"]),
                    noise=found["noise"],
                )
            )
            texts += [f"{scenario} | run {run} | {tool} | {line}" for line in found["new"]]
    rows.sort(key=lambda r: (list(predicted).index(r["scenario"]), r["run"], tools.index(r["tool"])))
    with (HERE / "results.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    (HERE / "new-problems.txt").write_text("\n".join(texts) + "\n", encoding="utf-8", newline="\n")

    print("| Break | " + " | ".join(tools) + " |")
    print("|---" * (len(tools) + 1) + "|")
    surprises = 0
    for scenario, guess in predicted.items():
        line = [f"`{scenario}`"]
        for tool in tools:
            seen = cells[scenario, tool]
            text = f"{seen.count('yes')} of {len(seen)}" + (" ?" if "?" in seen else "")
            if seen and (seen.count("yes") > len(seen) / 2) != (guess[tool] == "yes"):
                text, surprises = f"**{text}**", surprises + 1
            line.append(text)
        print("| " + " | ".join(line) + " |")
    print(f"\nBold: not what we predicted ({surprises} of {len(predicted) * len(tools)}).")
    noise = defaultdict(list)
    for row in rows:
        noise[row["tool"]].append(row["noise"])
    print("\nNoise: runs in which two looks at the same healthy cluster differed")
    for tool in tools:
        counts = [n for n in noise[tool] if n != "?"]
        print(f"- {tool}: {sum(n > 0 for n in counts)} of {len(counts)}")


if __name__ == "__main__":
    main()
