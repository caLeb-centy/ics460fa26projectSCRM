import json
from pathlib import Path

project_dir = Path(__file__).resolve().parent.parent
data_dir = project_dir / "data"
files = ["servicePortRules.json","trafficAllowRules.json"]
all_dataSet = []
for name in files:
    file_path = data_dir / name
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

        for item in data:
            all_dataSet.append(
                {
                    "messages": [
                        {"role": "user", "content": item["requirement"]},
                        {"role": "assistant", "content": item["rule"]}
                    ]
                }
            )
with open("processedDataSet.json", "w", encoding="utf-8") as out_data:
    json.dump(all_dataSet, out_data, indent=2)


