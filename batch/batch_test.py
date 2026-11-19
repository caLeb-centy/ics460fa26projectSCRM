import json
from pathlib import Path

from pybatfish.client.session import Session

from pipeline.main import process_prompt


DATASETS_DIR = Path("/mnt/ai-ssd/firewall-llm/datasets")


def load_test_cases(path):
    test_cases = []

    with path.open("r") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            test_cases.append(json.loads(line))

    return test_cases


def run_batch(dataset_name, bf):
    dataset_name = dataset_name.strip().lower()

    if not dataset_name.endswith(".jsonl"):
        dataset_name += ".jsonl"

    dataset_path = DATASETS_DIR / dataset_name

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    test_cases = load_test_cases(dataset_path)

    print(
        f"\nLoaded {len(test_cases)} test cases "
        f"from {dataset_name}."
    )

    passed = 0
    failed = 0

    for test_case in test_cases:
        print("\n" + "=" * 60)
        print(f"Running test case: {test_case['test_case_id']}")
        print(f"Category: {test_case['category']}")
        print(f"Prompt: {test_case['prompt']}")

        config, job_id = process_prompt(
            prompt=test_case["prompt"],
            bf=bf,
            test_case_id=test_case["test_case_id"],
            category=test_case["category"],
            reference_rule=test_case["reference_rule"],
        )

        if config is None:
            failed += 1
        else:
            passed += 1

    return {
        "dataset": dataset_name,
        "total": len(test_cases),
        "passed": passed,
        "failed": failed,
    }


def main():
    dataset_name = input(
        "Enter dataset name: "
    ).strip()

    bf = Session(host="localhost")
    bf.set_network("firewall-llm")

    try:
        summary = run_batch(
            dataset_name=dataset_name,
            bf=bf,
        )
    except FileNotFoundError as error:
        print(error)
        return

    print("\n" + "=" * 60)
    print("Batch complete")
    print(f"Dataset: {summary['dataset']}")
    print(f"Total: {summary['total']}")
    print(f"Passed: {summary['passed']}")
    print(f"Failed: {summary['failed']}")


if __name__ == "__main__":
    main()