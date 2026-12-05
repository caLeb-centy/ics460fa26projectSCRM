from pybatfish.client.session import Session

import shutil
import uuid

from schemas.error_type import ErrorType
from schemas.validate_rule import ValidateRule
from pathlib import Path


SNAPSHOT_PATH = Path(
    "/mnt/ai-ssd/firewall-llm/batfish_snapshot"
)

RUNTIME_SNAPSHOT_DIR = Path(
    "/mnt/ai-ssd/firewall-llm/runtime_snapshots"
)


def batfish_validator(
    bf,
    firewall_config,
    prompt,
    job_id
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

    parse_status = (
        bf.q.fileParseStatus()
        .answer()
        .frame()
    )

    firewall_parse = parse_status[
        parse_status["File_Name"] == "iptables/host1.iptables"
    ]

    parse_results = firewall_parse[
        firewall_parse["Status"] != "PASSED"
    ]

    if not parse_results.empty:
        parse_error = (
            bf.q.parseWarning()
            .answer()
        )

        return ValidateRule(
            status=False,
            rule=firewall_config,
            input=prompt,
            errorType=ErrorType.BATFISH,
            error=(
                "Batfish failed to fully parse "
                "the firewall configuration."
            ),
            desc=str(parse_error)
        )

    return ValidateRule(
        status=True,
        rule=firewall_config,
        input=prompt,
        desc="Batfish validation passed."
    )


def write_batfish_rule(
    firewall_config,
    job_id
):
    restore_rule = firewall_config.replace(
        "iptables ",
        ""
    )

    full = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        + restore_rule
        + "\nCOMMIT\n"
    )

    snapshot_path = (
        RUNTIME_SNAPSHOT_DIR
        / job_id
    )

    iptables_dir = (
        snapshot_path
        / "iptables"
    )

    iptables_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    source_hosts = (
        SNAPSHOT_PATH
        / "hosts"
    )

    destination_hosts = (
        snapshot_path
        / "hosts"
    )

    if not destination_hosts.exists():
        shutil.copytree(
            source_hosts,
            destination_hosts
        )

    path = (
        iptables_dir
        / "host1.iptables"
    )

    path.write_text(full)

    return snapshot_path


if __name__ == "__main__":
    bf = Session(
        host="localhost"
    )

    bf.set_network(
        "firewall-llm"
    )

    firewall_config = (
        "iptables -A INPUT "
        "-s 10.0.0.10 "
        "-d 10.0.0.20 "
        "-p tcp --dport 22 "
        "-j DROP"
    )

    job_id = str(uuid.uuid4())

    print(
        f"\nJob ID: {job_id}"
    )

    result = batfish_validator(
        bf=bf,
        firewall_config=firewall_config,
        prompt=(
            "Allow SSH from 10.0.0.10 "
            "to 10.0.0.20"
        ),
        job_id=job_id,
    )

    print(result)