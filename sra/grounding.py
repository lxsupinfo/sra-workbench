"""Check proposed claims against a deterministic register of scoped source excerpts."""

import re
from decimal import Decimal
from itertools import combinations

VENDOR_REFERENCE = "vendor-reference"
INLINE_LINK = re.compile(r"\[([^\]\n]+)\]\(https?://[^\s)]+\)")
DOCUMENTED_DEFAULT = re.compile(r"\b(?:by default|default (?:setting|configuration|install(?:ation)?|behaviou?r|role))\b", re.I)
DEFAULT_CLAUSE = re.compile(r"(?<=[.!?;])\s+|,?\s+\b(?:but|however|whereas|while)\b\s+", re.I)
DISCLAIMED_DEFAULT = re.compile(
    r"\b(?:never|no longer|does not|do not|must not|should not|example only|optional(?:ly)?|"
    r"(?:is|are) not (?:used|granted|assigned|required|configured)|can be configured)\b", re.I,
)
REFERENCE_DEFAULTS = {
    "AC-6": (
        re.compile(r"\b(?:cluster[ -]?admin(?:istrator)?|administrator[ -]level|full write (?:access|privileges))\b", re.I),
        "Administrator-level access in the documented default",
    ),
    "SC-8": (
        re.compile(r"\b(?:cleartext|plaintext|plain (?:tcp|http)|unencrypted|without (?:tls|encryption)|tls (?:is )?(?:disabled|off))\b", re.I),
        "Transport without TLS in the documented default",
    ),
}
REFERENCE_REQUESTS = {
    "AC-6": "Review deployed roles and bindings. Verify write permissions match the approved namespaces and resources.",
    "AU-2": "Obtain the approved event inventory and redacted exported-event samples. Verify actor attribution, event coverage and retention.",
    "CP-10": "Obtain the latest restoration exercise, measured recovery time and data loss, and the approved recovery objectives.",
    "IA-5": "Obtain redacted credential lifecycle settings and a dated test of rotation or revocation.",
    "SC-8": "Verify the affected link in the deployed client and server TLS settings, including certificate verification.",
    "SC-28": "Obtain encryption settings for the deployed storage and redacted evidence that they apply to the relevant data.",
}

DURATION = re.compile(
    r"(?<![\w.])([0-9]+(?:\.[0-9]+)?)\s*-?\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?)\b", re.I
)
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
NONPROD = re.compile(r"^(?:pre[- ]?production|staging|test|uat|sandbox|development|dev)\b", re.I)
PRODUCTION_ASSERTION = re.compile(r"\b(?:in|on|against|for) (?:the )?(?:live )?production\b", re.I)
DIFFERENCE = re.compile(r"^\s*(?:above|below|over|under|overrun|shortfall|difference)\b", re.I)
CHANGE_BY = re.compile(r"\b(?:missed by|exceeded by|over by|overrun of|shortfall of)\s*$", re.I)
NO_AUTHENTICATOR_EVIDENCE = re.compile(r"\b(?:contains|provides|includes|records|documents) no\b.{0,220}\b(?:test|results?|evidence|configuration)\b", re.I)
AUTHENTICATOR = re.compile(r"\b(?:authenticators?|credentials?|tokens?|passwords?|passphrases?|certificates?|secrets?|private keys?|api keys?)\b", re.I)
RECOVERY_OBSERVED = re.compile(r"\b(?:restored|recovered)\b[^.\n]{0,150}?\bin\s+([0-9]+(?:\.[0-9]+)?)\s+minutes?\b", re.I)
RECOVERY_TARGET = re.compile(r"\bapproved\s+(?:recovery time objective|RTO|target)\s+(?:is|was|of|:)\s+([0-9]+(?:\.[0-9]+)?)\s+minutes?\b", re.I)
RTO_COMPARISON = re.compile(r"\b(?:exceeded|exceeding|missed|missing)\s+[^.\n]{1,100}\b(?:RTO|target|objective)\s+by\s*$", re.I)
OFFBOARD_TEST = re.compile(r"\b(?:disabled|offboarded)\b[^.\n]{0,120}\b(?:could still submit|submitted)\b[^.\n]{0,100}?([0-9]+(?:\.[0-9]+)?)\s+minutes? after (?:offboarding|disablement|it was disabled)\b", re.I)
OFFBOARD_TARGET = re.compile(r"\bapproved\s+(?:[\w-]+\s+){0,3}(?:account[- ]disablement|offboarding) target"
                            r"\s+(?:is|was|of)\s+(\d+(?:\.\d+)?) minutes?\b", re.I)


def source_register(excerpts):
    return {doc["id"]: {"role": doc["role"], "text": doc["text"],
                        "environment": doc.get("environment", ""),
                        "phase": doc.get("phase", doc["role"]),
                        "kind": doc.get("kind", "document")} for doc in excerpts}


def formatted_text(value):
    """Fold whitespace and display inline link labels while tracking source offsets."""
    omitted = set()
    for link in INLINE_LINK.finditer(value):
        omitted.update(range(link.start(), link.start(1)))
        omitted.update(range(link.end(1), link.end()))
    text, offsets = [], []
    for index, char in enumerate(value):
        if index in omitted:
            continue
        if char.isspace():
            if not text or text[-1] == " ":
                continue
            char = " "
        text.append(char)
        offsets.append(index)
    return "".join(text), offsets


def locate_quote(quote, source, *, limit=380):
    """Return a unique continuous original quote without changing its wording."""
    if not 12 <= len(quote) <= limit:
        return ""
    start = source.find(quote)
    if start >= 0:
        return quote if source.find(quote, start + 1) < 0 else ""
    needle = formatted_text(quote)[0].strip()
    if len(needle) < 12:
        return ""
    text, offsets = formatted_text(source)
    start = text.find(needle)
    if start < 0 or text.find(needle, start + 1) >= 0:
        return ""
    original = source[offsets[start]:offsets[start + len(needle) - 1] + 1]
    return original if len(original) <= limit else ""


def documented_default(control, quote):
    entry = REFERENCE_DEFAULTS.get(control)
    if not entry:
        return None
    exposure, title = entry
    text, offsets = formatted_text(quote)
    separators = [(part.start(), part.end()) for part in DEFAULT_CLAUSE.finditer(text)]
    start = 0
    for stop, next_start in [*separators, (len(text), len(text))]:
        statement = text[start:stop]
        if DOCUMENTED_DEFAULT.search(statement) and exposure.search(statement) and not DISCLAIMED_DEFAULT.search(statement):
            original = quote[offsets[start]:offsets[stop - 1] + 1].strip()
            if 12 <= len(original) <= 380:
                return title, original
        start = next_start
    return None


def amounts(value):
    return {(Decimal(number), UNITS[unit[0].lower()]) for number, unit in DURATION.findall(value)}


def recovery_fact(value):
    observed, target = RECOVERY_OBSERVED.findall(value), RECOVERY_TARGET.findall(value)
    if len(observed) == len(target) == 1:
        measured, limit = Decimal(observed[0]), Decimal(target[0])
        return {"kind": "recovery-time", "observed": str(measured), "target": str(limit),
                "overrun": str(measured - limit), "unit": "minutes"}
    return None


def offboarding_fact(value):
    found = OFFBOARD_TEST.findall(value)
    return {"kind": "post-offboarding-submission", "elapsed": found[0], "unit": "minutes"} if len(found) == 1 else None


def fact_statement(fact):
    if fact["kind"] == "recovery-time":
        return (f"Recovery took {fact['observed']} minutes against the approved {fact['target']}-minute objective, "
                f"exceeding it by {fact['overrun']} minutes.")
    return f"A submission from the disabled principal succeeded at the {fact['elapsed']}-minute mark after offboarding."


def supports_observation(value, scope, evidence):
    if NONPROD.search(scope) and PRODUCTION_ASSERTION.search(value):
        return False
    cited = amounts(evidence)
    # An observed duration and its stated target can also ground their difference.
    differences = {(abs(first[0] - second[0]), first[1]) for first, second in combinations(cited, 2)
                   if first[1] == second[1]}
    recovery = recovery_fact(evidence)
    for match in DURATION.finditer(value):
        item = Decimal(match[1]), UNITS[match[2][0].lower()]
        derived = DIFFERENCE.search(value[match.end():]) or CHANGE_BY.search(value[:match.start()])
        recovery_delta = (recovery and RTO_COMPARISON.search(value[:match.start()])
                          and item == (Decimal(recovery["overrun"]), "minutes"))
        if item not in cited and not (derived and item in differences) and not recovery_delta:
            return False
    return True


def retain_independent_test_fact(control, observation, source, quote, factual_text):
    """Preserve a first, independently checkable test claim when separate prose fails validation."""
    scope = source["environment"]
    if source["kind"] != "test" or (NONPROD.search(scope) and PRODUCTION_ASSERTION.search(observation)):
        return ""
    primary = re.split(r"(?<=[.!?])\s+", observation, maxsplit=1)[0]
    if control in ("CP-4", "CP-10"):
        fact = recovery_fact(factual_text)
        if not fact or Decimal(fact["overrun"]) <= 0:
            return ""
        elapsed = fact["observed"]
    elif control in ("AC-2", "AC-3", "AC-6"):
        fact = offboarding_fact(quote)
        target = OFFBOARD_TARGET.findall(factual_text)
        primary = re.split(r",\s*(?:exceeding|which exceeded)\b", primary, maxsplit=1, flags=re.I)[0]
        if (not fact or offboarding_fact(primary) != fact or len(target) != 1
                or Decimal(fact["elapsed"]) <= Decimal(target[0])):
            return ""
        elapsed = fact["elapsed"]
    else:
        return ""
    if (primary == observation or (Decimal(elapsed), "minutes") not in amounts(primary)
            or not supports_observation(primary, scope, factual_text)):
        return ""
    return fact_statement(fact)
