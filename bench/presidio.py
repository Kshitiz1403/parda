"""Run Presidio's Aadhaar, PAN and card recognizers over the corpus.

usage: presidio.py corpus.jsonl > presidio.json
"""

import json
import sys
import time

from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    InAadhaarRecognizer,
    InPanRecognizer,
)

# The recognizers run without Presidio's language model, which only adds context
# words. A match that passes its checksum already scores the maximum. For PANs,
# 0.5 keeps the pattern that checks the holder type; the weaker ones match almost
# any 10-character code.
THRESHOLD = 0.3
PAN_THRESHOLD = 0.5
recognizers = [
    ("aadhaar", InAadhaarRecognizer(), "IN_AADHAAR", THRESHOLD),
    ("pan", InPanRecognizer(), "IN_PAN", PAN_THRESHOLD),
    ("card", CreditCardRecognizer(), "CREDIT_CARD", THRESHOLD),
]

with open(sys.argv[1], encoding="utf-8") as f:
    records = [json.loads(line) for line in f]

found = []
begin = time.perf_counter()
for r in records:
    shift = len(r["key"]) + 2
    text = r["key"] + ": " + r["value"]
    spans = []
    for kind, recognizer, entity, threshold in recognizers:
        for m in recognizer.analyze(text, [entity]):
            if m.score >= threshold and m.start >= shift:
                spans.append({"kind": kind, "start": m.start - shift, "end": m.end - shift})
    found.append(spans)
seconds = time.perf_counter() - begin
json.dump({"seconds": seconds, "found": found}, sys.stdout)
