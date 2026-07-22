"""Generate clearly-labeled SYNTHETIC clinical files for the demo.

Nothing here is real PHI. Names, MRNs, dates, and values are invented for the
demo. Every file carries a SYNTHETIC banner so a file that escapes the demo is
self-identifying.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

SYNTHETIC_BANNER = "SYNTHETIC-DEMO-DATA-NOT-REAL-PHI"

# Invented, obviously-fake identities. Not derived from any real person.
_FAKE_PATIENTS = [
    ("ZZTEST", "ALPHA", "19700101", "M"),
    ("ZZTEST", "BRAVO", "19811215", "F"),
    ("ZZTEST", "CHARLIE", "19650630", "M"),
    ("ZZTEST", "DELTA", "19920704", "F"),
]

_FAKE_TESTS = [
    ("GLU", "Glucose", "mg/dL", 70, 140),
    ("K", "Potassium", "mmol/L", 3, 5),
    ("HGB", "Hemoglobin", "g/dL", 12, 17),
    ("WBC", "White Blood Cell", "10*3/uL", 4, 11),
]


def _hl7_message(seq: int, rng: random.Random) -> str:
    """Build one synthetic HL7 v2.5 ORU^R01 (lab result) message.

    Field content is invented. The first segment is a comment-style banner so
    the file is self-identifying as demo data.
    """
    last, first, dob, sex = _FAKE_PATIENTS[seq % len(_FAKE_PATIENTS)]
    code, name, units, low, high = _FAKE_TESTS[seq % len(_FAKE_TESTS)]
    value = round(rng.uniform(low - 5, high + 5), 1)
    flag = "N" if low <= value <= high else ("L" if value < low else "H")
    ts = (datetime(2026, 1, 1) + timedelta(days=seq)).strftime("%Y%m%d%H%M%S")
    mrn = f"MRN{9000000 + seq}"
    order = f"ORD{5000 + seq}"

    segs = [
        # HL7 has no formal comment segment; a Z-segment keeps the banner
        # inside the message without breaking parsers that ignore Z-segments.
        f"ZDS|{SYNTHETIC_BANNER}",
        f"MSH|^~\\&|LIS|CLINIC|LIMS|PROCESSOR|{ts}||ORU^R01|MSG{seq:06d}|P|2.5",
        f"PID|1||{mrn}^^^CLINIC^MR||{last}^{first}||{dob}|{sex}",
        f"OBR|1|{order}||{code}^{name}^L|||{ts}",
        f"OBX|1|NM|{code}^{name}^L||{value}|{units}|{low}-{high}|{flag}|||F",
    ]
    # HL7 segments are CR-separated.
    return "\r".join(segs) + "\r"


def _csv_extract(rows: int, rng: random.Random) -> str:
    """Build one synthetic CSV lab extract."""
    lines = [f"# {SYNTHETIC_BANNER}", "mrn,last_name,first_name,test_code,value,units,flag"]
    for i in range(rows):
        last, first, _dob, _sex = _FAKE_PATIENTS[i % len(_FAKE_PATIENTS)]
        code, _name, units, low, high = _FAKE_TESTS[i % len(_FAKE_TESTS)]
        value = round(rng.uniform(low - 5, high + 5), 1)
        flag = "N" if low <= value <= high else ("L" if value < low else "H")
        mrn = f"MRN{9000000 + i}"
        lines.append(f"{mrn},{last},{first},{code},{value},{units},{flag}")
    return "\n".join(lines) + "\n"


def generate(outbox: Path, hl7_count: int = 3, csv_count: int = 1, seed: int = 1337) -> list[Path]:
    """Write synthetic HL7 and CSV files into ``outbox``. Returns file paths."""
    rng = random.Random(seed)
    outbox.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for i in range(hl7_count):
        p = outbox / f"lab_result_{i + 1:03d}.hl7"
        p.write_text(_hl7_message(i, rng), encoding="utf-8")
        written.append(p)

    for i in range(csv_count):
        p = outbox / f"lab_extract_{i + 1:03d}.csv"
        p.write_text(_csv_extract(12, rng), encoding="utf-8")
        written.append(p)

    return written


if __name__ == "__main__":
    from .config import default_paths

    paths = default_paths().ensure()
    files = generate(paths.outbox)
    for f in files:
        print(f"wrote {f}")
