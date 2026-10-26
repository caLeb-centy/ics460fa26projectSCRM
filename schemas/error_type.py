from enum import Enum


class ErrorType(Enum):
    NONE = "none"
    BATFISH = "batfish_error"
    SYNTAX = "syntax_error"
    TEST = "test_error"

