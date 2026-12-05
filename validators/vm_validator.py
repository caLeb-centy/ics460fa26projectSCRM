import subprocess
import uuid
from pathlib import Path
from workers.workers_pool import get_worker, put_worker

VAGRANT_DIR = Path(
    "/mnt/ai-ssd/firewall-llm/firewall_vagrant"
)

RUNTIME_RULES_DIR = (
    VAGRANT_DIR / "runtime_rules"
)


def convert_to_restore_format(firewall_config):
    restore_rules = firewall_config.replace(
        "iptables ",
        ""
    )

    full_config = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":OUTPUT ACCEPT [0:0]\n"
        "-A INPUT -i eth0 -j ACCEPT\n"
        "-A OUTPUT -o eth0 -j ACCEPT\n"
        f"{restore_rules}\n"
        "COMMIT\n"
    )

    return full_config


def write_runtime_config(firewall_config, job_id):
    RUNTIME_RULES_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    rule_path = (
        RUNTIME_RULES_DIR
        / f"{job_id}.rules"
    )

    restore_config = convert_to_restore_format(
        firewall_config
    )

    rule_path.write_text(restore_config)

    return job_id, rule_path


def apply_firewall(worker, rule_path):
    guest_path = (
        f"/vagrant/runtime_rules/"
        f"{rule_path.name}"
    )

    command = [
        "vagrant",
        "ssh",
        worker,
        "-c",
        (
            "sudo /usr/local/bin/apply-firewall "
            f"{guest_path}"
        )
    ]

    return subprocess.run(
        command,
        cwd=VAGRANT_DIR,
        text=True,
    )


def run_on_worker(rule_path):
    worker = get_worker()

    try:
        apply_result = apply_firewall(worker, rule_path)

        if apply_result.returncode != 0:
            return worker, apply_result

        return worker,apply_result

    finally:
        reset_firewall(worker)
        put_worker(worker)


def reset_firewall(worker):
    command = [
        "vagrant",
        "ssh",
        worker,
        "-c",
        "sudo /usr/local/bin/reset-firewall"
    ]

    return subprocess.run(
        command,
        cwd=VAGRANT_DIR,
        text=True,
        capture_output=True
    )


if __name__ == "__main__":
    firewall_config = (
        "iptables -P INPUT ACCEPT\n"
        "iptables -A INPUT -p tcp --dport 22 -j ACCEPT"
    )

    job_id = str(uuid.uuid4())


    job_id, rule_path = write_runtime_config(firewall_config, job_id)

    print(f"Job ID: {job_id}")
    print(f"Rule file: {rule_path}")

    worker, result = run_on_worker(rule_path)

    print(f"Used worker: {worker}")
    print(f"Return code: {result.returncode}")
    
    if result.stderr:
        print(result.stderr)