import re


def extract_value(rule, *flags):
    for flag in flags:
        match = re.search(
            rf"(?<!\S){re.escape(flag)}\s+(\S+)",
            rule
        )

        if match:
            return match.group(1)

    return None