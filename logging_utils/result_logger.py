import json 
from pathlib import Path
from datetime import datetime
import uuid

RESULTS_DIR = Path("/mnt/ai-ssd/firewall-llm/results")
RESULTS_FILE = RESULTS_DIR / "qwen3_results.jsonl"

def log_result(
        request,
        final_config,
        attempts,
        final_status,
        syntax_pass,
        batfish_pass,
        attempt_history,
        test_case_id=None,
        category = None,
        expected_flows = None,
        duration_seconds=None,
        error = None
):
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    result = {
        "test_id": str(uuid.uuid4()),
        "test_case_id": test_case_id,
        "category": category,
        "timestamp": datetime.now().isoformat(),
        "model": "Qwen3-4B",
        "request": request,
        "expected_flows": expected_flows,
        "final_config": final_config,
        "attempts": attempts,
        "syntax_pass": syntax_pass,
        "batfish_pass": batfish_pass,
        "final_status": final_status,
        "attempt_history": attempt_history,
        "duration_seconds": duration_seconds,
        "error": error
    }

    with open(RESULTS_FILE, "a") as file:
        file.write(json.dumps(result) + "\n")

    return result