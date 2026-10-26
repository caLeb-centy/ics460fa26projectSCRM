from generators.qwen_generate import generate_config
from validators.syntax_validator import syntax_validator
from validators.batfish_validator import batfish_validator
from schemas.flow_expectation import FlowExpectation

from logging_utils.result_logger import log_result

from pybatfish.client.session import Session

import time


MAX_ATTEMPTS = 3


def run_syntax_check(firewall_config, prompt):
    result = syntax_validator(firewall_config, prompt)

    if result.status:
        print("\nSyntax validation passed.")
        return True, None

    print("\nSyntax validation failed.")
    print(result.error)

    feedback = (
        "The previous firewall configuration failed "
        "iptables syntax validation.\n"
        f"Error: {result.error}"
    )

    return False, feedback


def run_batfish_check(bf, firewall_config, prompt, expected_flows):

    for expected_flow in expected_flows:
        result = batfish_validator(
            bf=bf,
            firewall_config=firewall_config,
            prompt=prompt,
            src_ip=expected_flow.src_ip,
            dst_ip=expected_flow.dst_ip,
            protocol=expected_flow.protocol,
            dst_port=expected_flow.dst_port,
            expected=expected_flow.expected
        )

        if not result.status:
            print("\nBatfish validation failed.")
            print(result.error)

            feedback = (
                "The previous firewall configuration failed "
                "logical validation.\n"
                f"{result.error}\n"
                f"{result.desc}"
            )

            return False, feedback

    print("\nAll Batfish validations passed.")

    return True, None


def process_prompt(prompt, bf, expected_flows, test_case_id=None, category=None):
    start_time = time.perf_counter()

    expected_flows_log = [
        {
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "protocol": flow.protocol,
            "dst_port": flow.dst_port,
            "expected": flow.expected
        }
        for flow in expected_flows
    ]

    feedback = None
    error_count = 0

    syntax_pass = False
    batfish_pass = False

    attempt_history = []

    while error_count < MAX_ATTEMPTS:
        print(f"\nAttempt {error_count + 1}")

        attempt_data = {
            "attempt": error_count + 1,
            "firewall_config": None,
            "syntax_pass": False,
            "batfish_pass": False,
            "feedback": None,
        }

        firewall_config = generate_config(
            prompt,
            feedback=feedback,
        )

        attempt_data["firewall_config"] = firewall_config

        print("\nGenerated configuration:")
        print(firewall_config)

        syntax_ok, feedback = run_syntax_check(
            firewall_config,
            prompt
        )

        syntax_pass = syntax_ok
        attempt_data["syntax_pass"] = syntax_ok

        if not syntax_ok:
            attempt_data["feedback"] = feedback
            attempt_history.append(attempt_data)

            error_count += 1
            continue

        batfish_ok, feedback = run_batfish_check(
            bf,
            firewall_config,
            prompt,
            expected_flows
        )

        batfish_pass = batfish_ok
        attempt_data["batfish_pass"] = batfish_ok

        if not batfish_ok:
            attempt_data["feedback"] = feedback
            attempt_history.append(attempt_data)

            error_count += 1
            continue

        print("\nFirewall passed all current validation stages.")

        print("\nFinal configuration:")
        print(firewall_config)

        attempt_history.append(attempt_data)

        print(f"\nAttempts used: {error_count + 1}")

        duration = time.perf_counter() - start_time

        log_result(
            prompt=prompt,
            final_config=firewall_config,
            attempts=error_count + 1,
            final_status="PASS",
            syntax_pass=syntax_pass,
            batfish_pass=batfish_pass,
            attempt_history=attempt_history,
            test_case_id=test_case_id,
            category=category,
            expected_flows=expected_flows_log,
            duration_seconds=duration,
        )

        return firewall_config

    print("\nMaximum attempts reached.")
    print("Firewall generation failed.")

    duration = time.perf_counter() - start_time

    log_result(
        prompt=prompt,
        final_config=None,
        attempts=MAX_ATTEMPTS,
        final_status="FAIL",
        syntax_pass=syntax_pass,
        batfish_pass=batfish_pass,
        attempt_history=attempt_history,
        duration_seconds=duration,
        test_case_id=test_case_id,
        category=category,
        expected_flows=expected_flows_log,
        error=feedback,
    )

    return None


def main():
    bf = Session(host="localhost")
    bf.set_network("firewall-llm")

    ssh_flows = [
        FlowExpectation(
            src_ip="10.0.0.10",
            dst_ip="10.0.0.20",
            protocol="TCP",
            dst_port=22,
            expected="ALLOW",
        ),

        FlowExpectation(
            src_ip="10.0.0.50",
            dst_ip="10.0.0.20",
            protocol="TCP",
            dst_port=22,
            expected="DENY",
        )
    ]

    while True:
        prompt = input(
            "\nEnter firewall requirement (or 'quit'): "
        )

        if prompt.lower() == "quit":
            break

        process_prompt(prompt, bf, ssh_flows)


if __name__ == "__main__":
    main()