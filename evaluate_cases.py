import json
from collections import Counter
from pathlib import Path


DATASET_PATH = Path("structured_logs.json")
CASES_PATH = Path("evaluation_cases.json")


def load_json(path: Path):
    with path.open() as f:
        return json.load(f)


def expected_reason(case):
    action = case["action"]
    risk = case["expected_risk"]
    user = case["user"]

    if risk == "HIGH":
        anomaly = f"Sensitive cloud action detected for user {user}"
        reason = f"The action '{action}' is categorized as HIGH risk by the preprocessing logic."
    elif risk == "MEDIUM":
        anomaly = f"Potential suspicious behavior detected for user {user}"
        reason = f"The action '{action}' or its associated error state is categorized as MEDIUM risk."
    else:
        anomaly = f"No major anomaly detected for user {user}"
        reason = f"The action '{action}' is currently categorized as LOW risk based on the pipeline rules."

    return anomaly, reason


def match_case(case, dataset):
    for row in dataset:
        if (
            row.get("timestamp") == case["timestamp"]
            and row.get("user") == case["user"]
            and row.get("ip") == case["ip"]
            and row.get("action") == case["action"]
            and row.get("service") == case["service"]
            and row.get("region") == case["region"]
            and row.get("error") == case["error"]
        ):
            return row
    return None


def main():
    dataset = load_json(DATASET_PATH)
    cases = load_json(CASES_PATH)

    results = []
    for case in cases:
        matched = match_case(case, dataset)
        anomaly, reason_prefix = expected_reason(case)

        if matched is None:
            results.append(
                {
                    "id": case["id"],
                    "status": "MISSING",
                    "expected_risk": case["expected_risk"],
                    "predicted_risk": None,
                    "match": False,
                    "note": "Case not found in structured_logs.json",
                }
            )
            continue

        predicted_risk = matched["risk_level"]
        results.append(
            {
                "id": case["id"],
                "status": "FOUND",
                "expected_risk": case["expected_risk"],
                "predicted_risk": predicted_risk,
                "match": predicted_risk == case["expected_risk"],
                "action": case["action"],
                "user": case["user"],
                "expected_anomaly": anomaly,
                "expected_reason_prefix": reason_prefix,
            }
        )

    total = len(results)
    comparable = [r for r in results if r["status"] == "FOUND"]
    correct = sum(1 for r in comparable if r["match"])
    accuracy = (correct / len(comparable) * 100.0) if comparable else 0.0

    print("Evaluation Summary")
    print("==================")
    print(f"Total curated cases: {total}")
    print(f"Found in dataset: {len(comparable)}")
    print(f"Correct risk matches: {correct}")
    print(f"Accuracy on curated cases: {accuracy:.2f}%")
    print()

    print("Breakdown")
    print("=========")
    breakdown = Counter((r["expected_risk"], r["predicted_risk"]) for r in comparable)
    for pair, count in sorted(breakdown.items()):
        print(f"{pair[0]} -> {pair[1]}: {count}")
    print()

    print("Case Details")
    print("============")
    for result in results:
        print(
            json.dumps(
                result,
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
