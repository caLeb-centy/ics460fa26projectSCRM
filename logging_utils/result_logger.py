import json
from pathlib import Path
from datetime import datetime


RESULTS_DIR = Path(
    "/mnt/ai-ssd/firewall-llm/results"
)


def log_result(
    job_id,
    prompt,
    final_config,
    attempts,
    final_status,
    syntax_pass,
    batfish_pass,
    attempt_history,
    reference_used=False,
    reference_rule=None,
    test_case_id=None,
    category=None,
    duration_seconds=None,
    worker=None,
    vm_pass=None,
    vm_returncode=None,
    error=None,
    runtime_pass=None,
):
    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    result = {
        "job_id": job_id,
        "test_case_id": test_case_id,
        "category": category,
        "timestamp": datetime.now().isoformat(),
        "model": "Qwen3-4B",
        "prompt": prompt,
        "reference_rule": reference_rule,
        "reference_used": reference_used,
        "final_config": final_config,
        "attempts": attempts,
        "syntax_pass": syntax_pass,
        "batfish_pass": batfish_pass,
        "vm_pass": vm_pass,
        "runtime_pass": runtime_pass,
        "vm_returncode": vm_returncode,
        "worker": worker,
        "final_status": final_status,
        "attempt_history": attempt_history,
        "duration_seconds": duration_seconds,
        "error": error,
    }

    if category:
        category_dir = RESULTS_DIR / category

        category_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        results_file = (
            category_dir
            / "results.jsonl"
        )
    else:
        results_file = (
            RESULTS_DIR
            / "qwen3_results.jsonl"
        )

    with open(
        results_file,
        "a"
    ) as file:
        file.write(
            json.dumps(result)
            + "\n"
        )

    return result