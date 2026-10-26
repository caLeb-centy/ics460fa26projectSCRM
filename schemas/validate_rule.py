from dataclasses import dataclass

from schemas.error_type import ErrorType


@dataclass
class ValidateRule:
    status: bool       # True if this validation stage passed
    rule: str          # iptables configuration being validated
    input: str         # original natural-language requirement

    errorType: ErrorType = ErrorType.NONE
    error: str = ""         # machine/useful error message
    desc: str = ""          # human-readable comments/details