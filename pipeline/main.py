from generators.qwen_generate import generate_config
from validators.syntax_validator import syntax_validator
from validators.batfish_validator import batfish_validator
from validators.vm_validator import (
    write_runtime_config,
    run_on_worker,
)

import uuid
import time

from logging_utils.result_logger import log_result
from pybatfish.client.session import Session

from validators.runtime_validator import validate_runtime

MAX_ATTEMPTS = 3


def run_syntax_check(firewall_config, prompt):
    result = syntax_validator(
        firewall_config,
        prompt
    )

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


def run_batfish_check(
    bf,
    firewall_config,
    prompt,
    job_id
):
    result = batfish_validator(
        bf=bf,
        firewall_config=firewall_config,
        prompt=prompt,
        job_id=job_id,
    )

    if not result.status:
        print("\nBatfish validation failed.")
        print(result.error)

        feedback = (
            "The previous firewall configuration failed "
            "Batfish static validation.\n"
            f"{result.error}\n"
            f"{result.desc}"
        )

        return False, feedback

    print("\nBatfish validation passed.")

    return True, None


def process_prompt(
    prompt,
    bf,
    test_case_id=None,
    category=None,
    reference_rule=None,
):

    job_id = str(uuid.uuid4())

    start_time = time.perf_counter()

    print(f"\nJob ID: {job_id}")

    feedback = None
    error_count = 0

    syntax_pass = False
    batfish_pass = False
    vm_pass = False
    runtime_pass = None
    vm_returncode = None
    worker = None

    attempt_history = []

    while error_count < MAX_ATTEMPTS:
        print(f"\nAttempt {error_count + 1}")

        syntax_pass = False
        batfish_pass = False
        vm_pass = False
        runtime_pass = None
        vm_returncode = None
        worker = None

        attempt_data = {
            "attempt": error_count + 1,
            "firewall_config": None,
            "syntax_pass": False,
            "batfish_pass": False,
            "vm_pass": False,
            "runtime_pass": None,
            "runtime_error": None,
            "vm_returncode": None,
            "worker": None,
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
            job_id,
        )

        batfish_pass = batfish_ok
        attempt_data["batfish_pass"] = batfish_ok

        if not batfish_ok:
            attempt_data["feedback"] = feedback
            attempt_history.append(attempt_data)

            error_count += 1
            continue

        job_id, rule_path = write_runtime_config(
            firewall_config,
            job_id
        )

        worker, vm_result = run_on_worker(
            rule_path
        )

        vm_returncode = vm_result.returncode
        vm_pass = vm_returncode == 0

        attempt_data["worker"] = worker
        attempt_data["vm_pass"] = vm_pass
        attempt_data["vm_returncode"] = vm_returncode

        if not vm_pass:
            print("\nVM validation failed.")

            feedback = (
                "The previous firewall configuration "
                "failed runtime VM validation."
            )

            attempt_data["feedback"] = feedback
            attempt_history.append(attempt_data)

            error_count += 1
            continue

        if reference_rule is not None and category in (
            "service_port",
            "traffic_allow",
        ):

            print("\nStarting Nping runtime validation.")

            try:
                runtime_pass = validate_runtime(
                    category,
                    reference_rule,
                    firewall_config.strip(),
                )

            except Exception as error:
                runtime_pass = None

                attempt_data["runtime_error"] = str(error)
                attempt_data["runtime_pass"] = None

                feedback = f"Runtime validation error: {error}"

                attempt_data["feedback"] = feedback
                attempt_history.append(attempt_data)

                print(feedback)
                break

            attempt_data["runtime_pass"] = runtime_pass

            if not runtime_pass:

                print("\nNping runtime validation failed.")

                feedback = (
                    "The previous firewall rule failed "
                    "runtime differential validation. "
                    "Review the original requirement and "
                    "correct the traffic direction, protocol, "
                    "ports, source address, destination address, "
                    "and firewall action as applicable."
                )

                attempt_data["feedback"] = feedback
                attempt_history.append(attempt_data)

                error_count += 1
                continue

            print("\nNping runtime validation passed.")

        else:
            print("\nNping runtime validation skipped.")

        print(
            "\nFirewall passed all current "
            "validation stages."
        )

        print("\nFinal configuration:")
        print(firewall_config)

        attempt_history.append(attempt_data)

        print(
            f"\nAttempts used: "
            f"{error_count + 1}"
        )

        duration = (
            time.perf_counter()
            - start_time
        )

        log_result(
            job_id=job_id,
            prompt=prompt,
            final_config=firewall_config,
            attempts=error_count + 1,
            final_status="PASS",
            syntax_pass=syntax_pass,
            batfish_pass=batfish_pass,
            attempt_history=attempt_history,
            test_case_id=test_case_id,
            category=category,
            reference_rule=reference_rule,
            duration_seconds=duration,
            worker=worker,
            vm_pass=vm_pass,
            runtime_pass=runtime_pass,
            vm_returncode=vm_returncode,
        )

        return firewall_config, job_id

    if error_count >= MAX_ATTEMPTS:
        print("\nMaximum attempts reached.")
        print("Firewall generation failed.")
    else:
        print("\nValidation terminated due to a runtime error.")
    reference_config = None

    if reference_rule is not None and error_count >= MAX_ATTEMPTS:
        print(
            "\nGenerating one final response "
            "using the reference rule."
        )

        previous_attempts = []

        for attempt in attempt_history:
            previous_attempts.append(
                (
                    f"Attempt {attempt['attempt']}:\n"
                    f"{attempt['firewall_config']}\n"
                    f"Feedback: {attempt['feedback']}"
                )
            )

        previous_attempts_text = "\n\n".join(
            previous_attempts
        )

        reference_feedback = (
            "You failed to produce a configuration that "
            "passed validation after three attempts.\n\n"

            "Here are your previous attempts and their "
            "validation feedback:\n\n"

            f"{previous_attempts_text}\n\n"

            "Here is one valid reference implementation "
            "for the original requirement:\n"

            f"{reference_rule}\n\n"

            "The reference is one valid implementation, "
            "not necessarily the only correct solution. "

            "Use the previous failures and the reference "
            "to generate a corrected firewall configuration."
        )

        reference_config = generate_config(
            prompt,
            feedback=reference_feedback,
        )

        print("\nReference-assisted configuration:")
        print(reference_config)

        attempt_history.append(
            {
                "type": "reference_assisted_generation",
                "firewall_config": reference_config,
                "reference_rule": reference_rule,
                "validated": False,
            }
        )

    duration = (
        time.perf_counter()
        - start_time
    )

    log_result(
        job_id=job_id,
        prompt=prompt,
        final_config=None,
        attempts=len([
            attempt for attempt in attempt_history
            if "attempt" in attempt
        ]),
        final_status=(
            "ERROR"
            if attempt_history
            and any(a.get("runtime_error") for a in attempt_history)
            else "FAIL"
        ),
        syntax_pass=syntax_pass,
        batfish_pass=batfish_pass,
        attempt_history=attempt_history,
        duration_seconds=duration,
        test_case_id=test_case_id,
        category=category,
        reference_rule=reference_rule,
        worker=worker,
        vm_pass=vm_pass,
        runtime_pass=runtime_pass,
        vm_returncode=vm_returncode,
        error=feedback,
    )

    return None, job_id


def main():
    bf = Session(host="localhost")
    bf.set_network("firewall-llm")

    while True:
        prompt = input(
            "\nEnter firewall requirement "
            "(or 'quit'): "
        )

        if prompt.lower() == "quit":
            break

        process_prompt(
            prompt,
            bf
        )


if __name__ == "__main__":
    main()