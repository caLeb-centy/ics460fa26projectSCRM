import subprocess

from validators.probe_generator import service_port_probes

import shlex

from validators.rule_extractor import extract_value

from validators.network_config import configure_probe
from validators.probe_generator import traffic_allow_probes


VAGRANT_DIR = "/mnt/ai-ssd/firewall-llm/firewall_vagrant"
WORKER = "firewall-worker-1"
CHAIN_TARGETS = {
    "INPUT": "10.0.0.1",
    "OUTPUT": "10.0.1.20",
    "FORWARD": "10.0.1.20"
}

CHAIN_NAMESPACES = {
    "INPUT": "sender",
    "OUTPUT": "firewall",
    "FORWARD": "sender"
}

def install_rule(rule):
    arguments = shlex.split(rule)

    if arguments[0] == "iptables":
        arguments = arguments[1:]

    if arguments[0] not in ("-A", "--append"):
        raise ValueError("Expected an append rule")

    arguments[0] = "-I"
    arguments.insert(2, "1")

    run_on_vm(
        "sudo ip netns exec firewall iptables "
        + shlex.join(arguments)
    )

def remove_rule(rule):
    arguments = shlex.split(rule)

    if arguments[0] == "iptables":
        arguments = arguments[1:]

    arguments[0] = "-D"

    run_on_vm(
        "sudo ip netns exec firewall iptables "
        + shlex.join(arguments)
    )

def run_on_vm(command):
    result = subprocess.run(
        ["vagrant", "ssh", WORKER, "-c", command],
        cwd=VAGRANT_DIR,
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    return result.stdout


def get_rule_counter(chain="INPUT", rule_number=1):
    output = run_on_vm(
        f"sudo ip netns exec firewall iptables "
        f"-L {chain} -v -n -x --line-numbers"
    )

    for line in output.splitlines():
        parts = line.split()

        if parts and parts[0] == str(rule_number):
            return int(parts[1])

    raise RuntimeError("Could not find firewall rule")


def run_probe(command, chain):
    namespace = CHAIN_NAMESPACES[chain]

    if command[0] == "sudo":
        command = command[1:]

    full_command = [
        "sudo", "ip", "netns", "exec", namespace
    ] + command

    return run_on_vm(shlex.join(full_command))


def evaluate_rule(rule, probes, probe_chain):

    chain = extract_value(rule, "-A", "--append")
    action = extract_value(rule, "-j", "--jump")

    if chain is None or chain not in CHAIN_NAMESPACES:
        raise ValueError("Unsupported chain")

    if action not in ("ACCEPT", "DROP", "REJECT"):
        raise ValueError("Unsupported action")

    arguments = shlex.split(rule)

    if arguments[0] == "iptables":
        arguments = arguments[1:]

    if arguments[0] not in ("-A", "--append"):
        raise ValueError("Expected append rule")

    insert_args = arguments.copy()
    insert_args[0] = "-I"
    insert_args.insert(2, "1")

    delete_args = arguments.copy()
    delete_args[0] = "-D"

    iptables = "sudo ip netns exec firewall iptables"

    install = iptables + " " + shlex.join(insert_args)
    remove = iptables + " " + shlex.join(delete_args)

    counter = (
        f"{iptables} -L {chain} -v -n -x --line-numbers "
        "| awk '$1 == 1 {print $2}'"
    )

    script = [
        "set -e",
        "set -o pipefail",
        install,
        f"trap {shlex.quote(remove)} EXIT"
    ]

    for probe in probes:

        setup, command, cleanup = configure_probe(
            probe, probe_chain
        )

        script.append("(")

        if cleanup:
            cleanup_command = "; ".join(
                cmd + " || true" for cmd in cleanup
            )

            script.append(
                f"trap {shlex.quote(cleanup_command)} EXIT"
            )

        else:
            script.append("trap - EXIT")

        script.extend(setup)

        script.extend([
            f'before=$({counter})',
            'test -n "$before"',
            command + " >/dev/null",
            f'after=$({counter})',
            'test -n "$after"',
            'echo "RESULT:$before:$after"',
            ")"
        ])

    output = run_on_vm(
        "bash -c " + shlex.quote("\n".join(script))
    )

    results = []

    for line in output.splitlines():

        if line.startswith("RESULT:"):

            _, before, after = line.split(":")

            matched = int(after) > int(before)

            results.append(matched)

            print(f"Before: {before}")
            print(f"After: {after}")
            print(f"Matched: {matched}")
            print()

    if len(results) != len(probes):
        raise RuntimeError("Missing probe results")

    return results, action


def validate_runtime(category, reference_rule, generated_rule):

    chain = extract_value(reference_rule, "-A", "--append")

    if chain is None or chain not in CHAIN_TARGETS:
        raise ValueError("Unsupported reference chain")

    target = CHAIN_TARGETS[chain]

    match category:

        case "service_port":
            probes = service_port_probes(
                reference_rule, target
            )

        case "traffic_allow":
            probes = traffic_allow_probes(
                reference_rule, target
            )

        case _:
            raise ValueError(f"Unsupported category: {category}")

    expected = evaluate_rule(reference_rule, probes, chain)

    if not expected[0][0] or any(expected[0][1:]):
        raise RuntimeError("Reference probe validation failed")

    actual = evaluate_rule(generated_rule, probes, chain)

    print("Reference results:", expected)
    print("Generated results:", actual)

    generated_chain = extract_value(
        generated_rule, "-A", "--append"
    )

    return chain == generated_chain and expected == actual
