"""[F001][S001] English given name precedes the legal full name in coach-facing displays."""
import re


def coach_student_name(student) -> str:
    """[F001][S001] English name plus parenthesized full name; preserve stored names and legacy fallback."""
    full = " ".join((student.full_name or "").split())
    english = " ".join((student.nickname or "").split())
    if not english:
        return full
    combined = english if full.casefold() == english.casefold() or not full else f"{english} ({full})"
    return re.sub(r"[A-Za-z]+", lambda match: match.group(0)[0].upper() + match.group(0)[1:] if match.group(0).islower() else match.group(0), combined)
