from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints

from schemas.error_type import ErrorType
from schemas.validate_rule import ValidateRule
from pathlib import Path


SNAPSHOT_PATH = Path(
    "/mnt/ai-ssd/firewall-llm/batfish_snapshot"
)


def write_batfish_rule(firewall_config):
    restore_rule = firewall_config.replace("iptables ", "")

    full = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        + restore_rule
        + "\nCOMMIT\n"
    )

    path = (
        SNAPSHOT_PATH
        / "iptables"
        / "host1.iptables"
    )

    path.write_text(full)

    return path


def batfish_validator(
        bf,
        firewall_config,
        request,
        src_ip,
        dst_ip,
        protocol,
        dst_port,
        expected,
):
    write_batfish_rule(firewall_config)

    bf.init_snapshot(
        str(SNAPSHOT_PATH),
        name="runtime-test",
        overwrite=True
    )

    headers = HeaderConstraints(
        srcIps=src_ip,
        dstIps=dst_ip,
        ipProtocols=[protocol],
        dstPorts=str(dst_port)
    )

    result = bf.q.testFilters(
        headers=headers,
        nodes="host1",
        filters="filter::INPUT"
    ).answer().frame()

    if result.empty:
        return ValidateRule(
            status=False,
            rule=firewall_config,
            input=request,
            errorType=ErrorType.BATFISH,
            error="Batfish returned no result",
            desc="Batfish could not determine firewall behavior"
        )

    action = str(
        result.iloc[0]["Action"]
    ).upper()

    actual = {
        "PERMIT": "ALLOW",
        "DENY": "DENY"
    }.get(action, action)

    expected = expected.upper()

    if actual == expected:
        return ValidateRule(
            status=True,
            rule=firewall_config,
            input=request,
            desc=(
                "Batfish validation passed: "
                f"expected {expected}, got {actual}"
            )
        )

    return ValidateRule(
        status=False,
        rule=firewall_config,
        input=request,
        errorType=ErrorType.BATFISH,
        error=(
            f"Expected {expected}, "
            f"but Batfish returned {actual}"
        ),
        desc=(
            "Matched rule: "
            f"{result.iloc[0]['Line_Content']}"
        )
    )


if __name__ == "__main__":
    bf = Session(host="localhost")
    bf.set_network("firewall-llm")

    firewall_config = (
        "iptables -A INPUT "
        "-s 10.0.0.10 "
        "-d 10.0.0.20 "
        "-p tcp --dport 22 "
        "-j DROP"
    )

    result = batfish_validator(
        bf=bf,
        firewall_config=firewall_config,
        request=(
            "Allow SSH from 10.0.0.10 "
            "to 10.0.0.20"
        ),
        src_ip="10.0.0.10",
        dst_ip="10.0.0.20",
        protocol="TCP",
        dst_port=22,
        expected="ALLOW"
    )

    print(result)