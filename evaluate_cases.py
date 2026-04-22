import json
from collections import Counter, defaultdict
from pathlib import Path

from risk_engine import analyze_with_graph, baseline_risk, build_graph_summary, no_context_summary


DATASET_PATH = Path("structured_logs.json")
CASES_PATH = Path("evaluation_cases.json")


def load_json(path: Path):
    with path.open() as f:
        return json.load(f)


MATCH_FIELDS = ("timestamp", "user", "ip", "action", "service", "region", "error")


def case_key(row):
    return tuple(row.get(field) for field in MATCH_FIELDS)


def build_case_lookup(cases):
    lookup = defaultdict(list)
    for case in cases:
        lookup[case_key(case)].append(case)
    return lookup


def build_case_result(case, base, graph_result):
    return {
        "id": case["id"],
        "status": "FOUND",
        "action": case["action"],
        "user": case["user"],
        "expected_baseline_risk": case["expected_baseline_risk"],
        "predicted_baseline_risk": base,
        "baseline_match": base == case["expected_baseline_risk"],
        "expected_graph_risk": case["expected_graph_risk"],
        "predicted_graph_risk": graph_result["risk"],
        "graph_match": graph_result["risk"] == case["expected_graph_risk"],
        "graph_impact": graph_result["graph_impact"],
        "expected_attack_chain": case.get("expected_attack_chain"),
        "predicted_attack_chain": graph_result["attack_chain"],
        "attack_chain_match": (
            graph_result["attack_chain"] == case.get("expected_attack_chain")
            if case.get("expected_attack_chain") is not None
            else None
        ),
        "predicted_primary_tactic": graph_result["primary_tactic"],
        "predicted_primary_mitre": graph_result.get("primary_mitre_label"),
        "counterfactual": graph_result["counterfactual"],
        "recommendation": graph_result["recommendation"],
    }


def summarize_full_dataset(dataset, cases=None):
    baseline_counts = Counter()
    graph_counts = Counter()
    changed = []
    prior_histories = defaultdict(list)
    prior_ip_histories = defaultdict(list)
    case_lookup = build_case_lookup(cases or [])
    curated_results = []
    matched_case_ids = set()

    for event_index, row in enumerate(dataset):
        base = baseline_risk(row)
        current_row = dict(row)
        current_row["event_index"] = event_index
        user = current_row["user"]
        current_ip = current_row.get("ip", "Unknown")
        prior_events = prior_histories[user]
        shared_ip_events = [
            event for event in prior_ip_histories[current_ip]
            if event.get("user") != user
        ] if current_ip != "Unknown" else []
        summary = (
            build_graph_summary(
                user,
                prior_events=prior_events,
                shared_ip_events=shared_ip_events,
                retrieval_state="USED",
            )
            if prior_events or shared_ip_events
            else no_context_summary(user)
        )
        graph_result = analyze_with_graph(row, summary)
        baseline_counts[base] += 1
        graph_counts[graph_result["risk"]] += 1
        if graph_result["graph_impact"] != "NONE":
            changed.append(
                {
                    "timestamp": current_row["timestamp"],
                    "user": current_row["user"],
                    "action": current_row["action"],
                    "service": current_row["service"],
                    "baseline_risk": base,
                    "graph_risk": graph_result["risk"],
                    "graph_impact": graph_result["graph_impact"],
                    "attack_chain": graph_result["attack_chain"],
                    "primary_tactic": graph_result["primary_tactic"],
                }
            )

        for case in case_lookup.get(case_key(current_row), []):
            curated_results.append(build_case_result(case, base, graph_result))
            matched_case_ids.add(case["id"])

        prior_histories[user].append(current_row)
        prior_ip_histories[current_ip].append(current_row)

    for case in cases or []:
        if case["id"] not in matched_case_ids:
            curated_results.append(
                {
                    "id": case["id"],
                    "status": "MISSING",
                    "note": "Case not found in structured_logs.json",
                }
            )

    return baseline_counts, graph_counts, changed, curated_results


def evaluate_curated_cases(cases, dataset, summaries=None):
    _, _, _, curated_results = summarize_full_dataset(dataset, cases=cases)
    return curated_results


def main():
    dataset = load_json(DATASET_PATH)
    cases = load_json(CASES_PATH)

    baseline_counts, graph_counts, changed, curated_results = summarize_full_dataset(
        dataset,
        cases=cases,
    )

    print("Baseline vs Temporal Graph-Aware Evaluation")
    print("===========================================")
    print(f"Dataset size: {len(dataset)} events")
    print()

    print("Full Dataset Risk Distribution")
    print("=============================")
    print("Baseline:", dict(baseline_counts))
    print("Graph-aware (temporal):", dict(graph_counts))
    print(f"Events changed by temporal graph context: {len(changed)}")
    print()

    print("Sample Graph-Changed Events")
    print("===========================")
    for item in changed[:10]:
        print(json.dumps(item, indent=2))
    print()

    print("Curated Case Results")
    print("====================")
    baseline_correct = sum(1 for r in curated_results if r.get("baseline_match"))
    graph_correct = sum(1 for r in curated_results if r.get("graph_match"))
    chain_cases = [r for r in curated_results if r.get("attack_chain_match") is not None]
    chain_correct = sum(1 for r in chain_cases if r.get("attack_chain_match"))
    found = sum(1 for r in curated_results if r["status"] == "FOUND")
    print(f"Found cases: {found}/{len(curated_results)}")
    print(f"Baseline accuracy on curated cases: {(baseline_correct / found * 100) if found else 0:.2f}%")
    print(f"Graph-aware accuracy on curated cases: {(graph_correct / found * 100) if found else 0:.2f}%")
    if chain_cases:
        print(f"Attack-chain label accuracy on curated cases: {(chain_correct / len(chain_cases) * 100):.2f}%")
    print()

    for result in curated_results:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
