from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints

import shutil
from schemas.error_type import ErrorType
from schemas.validate_rule import ValidateRule
from pathlib import Path


SNAPSHOT_PATH = Path(
    "/mnt/ai-ssd/firewall-llm/batfish_snapshot"
)


RUNTIME_SNAPSHOT_DIR = Path(
    "/mnt/ai-ssd/firewall-llm/runtime_snapshots"
)


def write_batfish_rule(firewall_config, job_id):
    restore_rule = firewall_config.replace("iptables ", "")

    full = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        + restore_rule
        + "\nCOMMIT\n"
    )

    snapshot_path = RUNTIME_SNAPSHOT_DIR / job_id

    iptables_dir = snapshot_path / "iptables"
    iptables_dir.mkdir(parents=True, exist_ok=True)

    source_hosts = SNAPSHOT_PATH / "hosts"
    destination_hosts = snapshot_path / "hosts"

    if not destination_hosts.exists():
        shutil.copytree(
            source_hosts,
            destination_hosts
        )

    path = iptables_dir / "host1.iptables"

    path.write_text(full)

    return snapshot_path


def batfish_validator(
        bf,
        firewall_config,
        prompt,
        src_ip,
        dst_ip,
        protocol,
        dst_port,
        expected,
        job_id,
):


    snapshot_path = write_batfish_rule(
        firewall_config,
        job_id
    )

    bf.init_snapshot(
        str(snapshot_path),
        name=f"runtime-{job_id}",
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
            input=prompt,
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
            input=prompt,
            desc=(
                "Batfish validation passed: "
                f"expected {expected}, got {actual}"
            )
        )

    return ValidateRule(
        status=False,
        rule=firewall_config,
        input=prompt,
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
        prompt=(
            "Allow SSH from 10.0.0.10 "
            "to 10.0.0.20"
        ),
        src_ip="10.0.0.10",
        dst_ip="10.0.0.20",
        protocol="TCP",
        dst_port=22,
        expected="ALLOW",
        job_id="test-job-1",
    )

    print(result)