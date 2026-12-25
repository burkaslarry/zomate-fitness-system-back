"""[F002][S003] Interpret ratio notation once when saving category configuration."""

import re


def ratio_from_category_name(name: str) -> str:
    """[F002][S003] Recognize paired notation without mistaking 1:20 for 1:2."""
    normalized = re.sub(r"\s+", "", name)
    return "1:2" if re.search(r"(?<!\d)1[:：-]2(?!\d)|1對2(?!\d)|一對二", normalized) else "1:1"
