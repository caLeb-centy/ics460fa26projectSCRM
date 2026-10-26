import subprocess

from schemas.error_type import ErrorType
from schemas.validate_rule import ValidateRule


def syntax_validator(rule, request):
    restore_rule = rule.replace("iptables ", "")

    full = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        + restore_rule +
        "\nCOMMIT\n"
    )

    result = subprocess.run(
        ["sudo", "-n", "/usr/local/sbin/firewall-syntax-check"],
        input=full,
        text=True,
        capture_output=True
    )

    if result.returncode == 0:
        return ValidateRule(
            status=True,
            rule=rule,
            input=request,
            desc="iptables syntax validation passed"
        )

    return ValidateRule(
        status=False,
        rule=rule,
        input=request,
        errorType=ErrorType.SYNTAX,
        error=result.stderr,
        desc="iptables syntax validation failed"
    )