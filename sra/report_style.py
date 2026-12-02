"""Run the approved local prose checker and retain only its review locations."""

import json
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


STYLE_CONFIG = Path(__file__).resolve().parents[1] / "docs" / "report-style" / ".vale.ini"
RULE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,80}")


def check_report_style(report, evidence):
    executable = os.environ.get("SRA_VALE_BIN", "")
    if not executable:
        return {"tool": "Vale", "state": "not-configured", "alerts": []}
    if not Path(executable).is_absolute():
        return {"tool": "Vale", "state": "unavailable", "alerts": []}
    try:
        with TemporaryDirectory(prefix="sra-wording-") as directory:
            files = [Path(directory) / name for name in ("report.md", "evidence.md")]
            for path, text in zip(files, (report, evidence)):
                path.write_text(text, encoding="utf-8")
            result = subprocess.run([executable, f"--config={STYLE_CONFIG}", "--no-global", "--no-exit",
                                     "--output=JSON", *(str(path) for path in files)],
                                    cwd=directory, env={"PATH": "/usr/bin:/bin", "HOME": directory,
                                                        "XDG_CONFIG_HOME": directory},
                                    capture_output=True, text=True, check=True, timeout=15)
            results = json.loads(result.stdout)
            if not isinstance(results, dict) or not all(isinstance(rows, list) for rows in results.values()):
                raise ValueError()
            names = {file.name for file in files}
            alerts = [{"document": Path(path).name, "line": row["Line"], "check": row["Check"]}
                      for path, rows in results.items() if Path(path).name in names
                      for row in rows if isinstance(row, dict) and type(row.get("Line")) is int
                      and isinstance(row.get("Check"), str) and RULE_NAME.fullmatch(row["Check"])]
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
        return {"tool": "Vale", "state": "unavailable", "alerts": []}
    return {"tool": "Vale", "state": "flagged" if alerts else "clean", "alerts": alerts[:100], "alert_count": len(alerts)}
