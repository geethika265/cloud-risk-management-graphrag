from collections import Counter
from datetime import datetime, timedelta


HIGH_RISK_ACTIONS = {
    "CreateAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachRolePolicy",
    "CreateUser",
    "DeleteUser",
    "AssumeRole",
    "PutBucketPolicy",
    "CreateSecurityGroup",
}

MEDIUM_RISK_ACTIONS = {
    "RunInstances",
    "StopInstances",
    "CreateVolume",
    "GetObject",
    "PutObject",
    "ListAccessKeys",
    "ListUsers",
    "ListRoles",
}

RECON_PREFIXES = ("List", "Get", "Describe")
IAM_LIKE_SERVICES = {"iam.amazonaws.com", "sts.amazonaws.com", "signin.amazonaws.com"}
IAM_RELEVANT_KEYWORDS = (
    "User",
    "Role",
    "Policy",
    "AccessKey",
    "AccessKeys",
    "AccountAlias",
    "AssumeRole",
    "LoginProfile",
)
SUSPICIOUS_ERROR_MARKERS = (
    "AccessDenied",
    "Unauthorized",
    "NoSuchEntity",
    "NoSuchBucketPolicy",
    "Client.UnauthorizedOperation",
    "NotFound",
)

ACTION_STAGE_OVERRIDES = {
    "CreateAccessKey": ("CREDENTIAL_ACCESS", "PERSISTENCE"),
    "ListAccessKeys": ("CREDENTIAL_ACCESS",),
    "GetLoginProfile": ("CREDENTIAL_ACCESS",),
    "ConsoleLogin": ("INITIAL_ACCESS",),
    "AttachUserPolicy": ("PRIVILEGE_ESCALATION",),
    "PutUserPolicy": ("PRIVILEGE_ESCALATION",),
    "AttachRolePolicy": ("PRIVILEGE_ESCALATION",),
    "AssumeRole": ("PRIVILEGE_ESCALATION",),
    "CreateUser": ("PERSISTENCE",),
    "DeleteUser": ("IMPACT",),
    "PutBucketPolicy": ("PRIVILEGE_ESCALATION", "EXFILTRATION"),
    "GetBucketPolicy": ("COLLECTION",),
    "GetBucketAcl": ("COLLECTION",),
    "GetBucketCors": ("COLLECTION",),
    "GetBucketWebsite": ("COLLECTION",),
    "GetBucketTagging": ("COLLECTION",),
    "GetObject": ("COLLECTION",),
    "PutObject": ("EXFILTRATION",),
    "RunInstances": ("RESOURCE_MANIPULATION",),
    "StopInstances": ("IMPACT",),
    "CreateVolume": ("RESOURCE_MANIPULATION",),
    "CreateSecurityGroup": ("PRIVILEGE_ESCALATION", "RESOURCE_MANIPULATION"),
}

TEMPORAL_LOOKBACKS = {
    "short_days": 30,
    "medium_days": 120,
    "long_days": 240,
}

MITRE_ATTACK_TACTICS = {
    "RECONNAISSANCE": {
        "id": "TA0043",
        "name": "Reconnaissance",
        "url": "https://attack.mitre.org/tactics/TA0043/",
        "description": "The adversary is trying to gather information they can use to plan future operations.",
    },
    "INITIAL_ACCESS": {
        "id": "TA0001",
        "name": "Initial Access",
        "url": "https://attack.mitre.org/tactics/TA0001/",
        "description": "The adversary is trying to get into your environment.",
    },
    "PERSISTENCE": {
        "id": "TA0003",
        "name": "Persistence",
        "url": "https://attack.mitre.org/tactics/TA0003/",
        "description": "The adversary is trying to maintain their foothold.",
    },
    "PRIVILEGE_ESCALATION": {
        "id": "TA0004",
        "name": "Privilege Escalation",
        "url": "https://attack.mitre.org/tactics/TA0004/",
        "description": "The adversary is trying to gain higher-level permissions.",
    },
    "CREDENTIAL_ACCESS": {
        "id": "TA0006",
        "name": "Credential Access",
        "url": "https://attack.mitre.org/tactics/TA0006/",
        "description": "The adversary is trying to steal account names and passwords.",
    },
    "DISCOVERY": {
        "id": "TA0007",
        "name": "Discovery",
        "url": "https://attack.mitre.org/tactics/TA0007/",
        "description": "The adversary is trying to figure out your environment.",
    },
    "COLLECTION": {
        "id": "TA0009",
        "name": "Collection",
        "url": "https://attack.mitre.org/tactics/TA0009/",
        "description": "The adversary is trying to gather data of interest to their goal.",
    },
    "EXFILTRATION": {
        "id": "TA0010",
        "name": "Exfiltration",
        "url": "https://attack.mitre.org/tactics/TA0010/",
        "description": "The adversary is trying to steal data.",
    },
    "IMPACT": {
        "id": "TA0040",
        "name": "Impact",
        "url": "https://attack.mitre.org/tactics/TA0040/",
        "description": "The adversary is trying to manipulate, interrupt, or destroy your systems and data.",
    },
}


def baseline_risk(log_data):
    action = log_data.get("action", "Unknown")
    error = log_data.get("error", "NoError")

    if action in HIGH_RISK_ACTIONS:
        return "HIGH"
    if error != "NoError":
        return "MEDIUM"
    if action in MEDIUM_RISK_ACTIONS:
        return "MEDIUM"
    return "LOW"


def risk_rank(risk):
    return {"LOW": 1, "MEDIUM": 2, "HIGH": 3}.get(risk, 1)


def rank_to_risk(rank):
    return {1: "LOW", 2: "MEDIUM", 3: "HIGH"}.get(rank, "LOW")


def is_recon_action(action):
    return any(action.startswith(prefix) for prefix in RECON_PREFIXES)


def is_iam_related(action, service):
    return service in IAM_LIKE_SERVICES or any(keyword in action for keyword in IAM_RELEVANT_KEYWORDS)


def _recent_unique(values, limit=8):
    seen = set()
    ordered = []
    for value in reversed(values):
        if not value or value in seen:
            continue
        seen.add(value)
        ordered.append(value)
        if len(ordered) == limit:
            break
    return ordered


def parse_timestamp(value):
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def is_suspicious_error(error):
    if not error or error == "NoError":
        return False
    return any(marker in error for marker in SUSPICIOUS_ERROR_MARKERS)


def classify_attack_stages(log_data):
    action = log_data.get("action", "Unknown")
    service = log_data.get("service", "Unknown")
    error = log_data.get("error", "NoError")
    stages = list(ACTION_STAGE_OVERRIDES.get(action, ()))

    if not stages and is_recon_action(action):
        stages.append("RECONNAISSANCE")

    if service == "s3.amazonaws.com" and action.startswith("Get") and "COLLECTION" not in stages:
        stages.append("COLLECTION")

    if is_iam_related(action, service) and is_suspicious_error(error) and "CREDENTIAL_ACCESS" not in stages:
        stages.append("CREDENTIAL_ACCESS")

    if action in {"ListUsers", "ListRoles", "GetUser"} and "RECONNAISSANCE" not in stages:
        stages.append("RECONNAISSANCE")

    if service == "signin.amazonaws.com" and "INITIAL_ACCESS" not in stages:
        stages.append("INITIAL_ACCESS")

    if not stages:
        stages.append("BENIGN_ACTIVITY")

    return stages


def normalize_event(log_data):
    stages = classify_attack_stages(log_data)
    primary_mitre = mitre_tactic_for_stage(stages[0])
    return {
        "timestamp": log_data.get("timestamp", ""),
        "timestamp_dt": parse_timestamp(log_data.get("timestamp")),
        "time_window": log_data.get("time_window", ""),
        "user": log_data.get("user", "Unknown"),
        "ip": log_data.get("ip", "Unknown"),
        "action": log_data.get("action", "Unknown"),
        "service": log_data.get("service", "Unknown"),
        "region": log_data.get("region", "Unknown"),
        "error": log_data.get("error", "NoError"),
        "event_index": log_data.get("event_index"),
        "stages": stages,
        "primary_stage": stages[0],
        "primary_mitre": primary_mitre,
        "baseline_risk": baseline_risk(log_data),
        "suspicious_error": is_suspicious_error(log_data.get("error", "NoError")),
    }


def _dedupe_events(events):
    deduped = []
    seen = set()
    for event in events:
        key = (
            event.get("event_index"),
            event.get("timestamp"),
            event.get("user"),
            event.get("action"),
            event.get("ip"),
            event.get("service"),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(event)
    return deduped


def _sort_events(events):
    return sorted(
        events,
        key=lambda event: (
            event.get("timestamp_dt") or datetime.min,
            event.get("event_index") if event.get("event_index") is not None else -1,
            event.get("action", ""),
        ),
    )


def _history_window(events, current_time, lookback_days, stages=None):
    if current_time is None:
        filtered = list(events)
    else:
        cutoff = current_time - timedelta(days=lookback_days)
        filtered = []
        for event in events:
            event_time = event.get("timestamp_dt")
            if event_time is None or cutoff <= event_time <= current_time:
                filtered.append(event)

    if not stages:
        return filtered

    required = set(stages)
    return [event for event in filtered if required.intersection(event.get("stages", []))]


def _stage_counts(events):
    counts = Counter()
    for event in events:
        counts.update(event.get("stages", []))
    return counts


def _service_diversity(events):
    return len({event.get("service", "Unknown") for event in events if event.get("service")})


def _format_stage_names(stage_names):
    pretty = []
    for stage in stage_names:
        pretty.append(stage.replace("_", " ").title())
    return ", ".join(pretty)


def mitre_tactic_for_stage(stage):
    tactic = MITRE_ATTACK_TACTICS.get(stage)
    if tactic:
        return {
            "stage": stage,
            "mapped": True,
            "id": tactic["id"],
            "name": tactic["name"],
            "url": tactic["url"],
            "description": tactic["description"],
        }

    return {
        "stage": stage,
        "mapped": False,
        "id": "N/A",
        "name": "No Direct MITRE Mapping",
        "url": "",
        "description": "This internal detection label does not have a direct MITRE ATT&CK Enterprise tactic mapping.",
    }


def mitre_tactics_for_stages(stages):
    ordered = []
    seen = set()
    for stage in stages:
        if not stage or stage in seen:
            continue
        seen.add(stage)
        ordered.append(mitre_tactic_for_stage(stage))
    return ordered


def format_mitre_label(tactic):
    if not tactic:
        return "N/A"
    if tactic.get("mapped"):
        return f"{tactic['id']} - {tactic['name']}"
    return tactic.get("name", "No Direct MITRE Mapping")


def _evidence_actions(events, limit=4):
    return ", ".join(_recent_unique([event.get("action", "Unknown") for event in events], limit=limit))


def _snapshot_events(events, limit=60):
    normalized = _sort_events(_dedupe_events(events))
    return normalized[-limit:]


def build_graph_summary(user_name, prior_events=None, shared_ip_events=None, retrieval_state="USED"):
    prior_events = prior_events or []
    shared_ip_events = shared_ip_events or []
    normalized_prior = _snapshot_events([normalize_event(event) for event in prior_events], limit=120)
    normalized_shared_ip = _snapshot_events([normalize_event(event) for event in shared_ip_events], limit=40)

    action_names = [event.get("action", "Unknown") for event in normalized_prior if event.get("action")]
    ip_addresses = [event.get("ip", "Unknown") for event in normalized_prior if event.get("ip")]
    services = [event.get("service", "Unknown") for event in normalized_prior if event.get("service")]
    service_counts = Counter(services)
    action_counts = Counter(action_names)

    sensitive_events = [
        event for event in normalized_prior if event.get("action") in HIGH_RISK_ACTIONS
    ]
    iam_sensitive_events = [
        event
        for event in sensitive_events
        if is_iam_related(event.get("action", "Unknown"), event.get("service", "Unknown"))
    ]
    suspicious_events = [
        event
        for event in normalized_prior
        if event.get("baseline_risk") in {"MEDIUM", "HIGH"}
        or event.get("suspicious_error")
        or event.get("primary_stage") != "BENIGN_ACTIVITY"
    ]
    recon_events = [
        event for event in normalized_prior if "RECONNAISSANCE" in event.get("stages", [])
    ]
    stage_counts = _stage_counts(suspicious_events)
    recent_stage_sequence = [event.get("primary_stage", "BENIGN_ACTIVITY") for event in suspicious_events[-8:]]
    recent_suspicious_actions = _recent_unique(
        [event.get("action", "Unknown") for event in suspicious_events],
        limit=8,
    )
    shared_ip_users = sorted(
        {
            event.get("user", "Unknown")
            for event in normalized_shared_ip
            if event.get("user", "Unknown") != user_name
        }
    )
    shared_ip_sensitive_events = [
        event
        for event in normalized_shared_ip
        if event.get("baseline_risk") in {"MEDIUM", "HIGH"} or event.get("suspicious_error")
    ]

    return {
        "user": user_name,
        "state": retrieval_state,
        "prior_event_count": len(normalized_prior),
        "shared_ip_prior_event_count": len(normalized_shared_ip),
        "known_actions": _recent_unique(action_names, limit=8),
        "known_ips": _recent_unique(ip_addresses, limit=8),
        "sensitive_actions": _recent_unique(
            [event.get("action", "Unknown") for event in sensitive_events],
            limit=5,
        ),
        "sensitive_action_count": len(sensitive_events),
        "iam_sensitive_history_count": len(iam_sensitive_events),
        "suspicious_event_count": len(suspicious_events),
        "reconnaissance_action_count": len(recon_events),
        "distinct_ip_count": len(set(ip_addresses)),
        "distinct_service_count": len(set(services)),
        "service_counts": dict(service_counts),
        "action_counts": dict(action_counts),
        "stage_counts": dict(stage_counts),
        "recent_stage_sequence": recent_stage_sequence,
        "recent_suspicious_actions": recent_suspicious_actions,
        "history_events": suspicious_events[-80:],
        "shared_ip_users": shared_ip_users,
        "shared_ip_user_count": len(shared_ip_users),
        "shared_ip_sensitive_count": len(shared_ip_sensitive_events),
    }


def no_context_summary(user_name, state="NO_CONTEXT_FOUND"):
    return {
        "user": user_name,
        "state": state,
        "prior_event_count": 0,
        "shared_ip_prior_event_count": 0,
        "known_actions": [],
        "known_ips": [],
        "sensitive_actions": [],
        "sensitive_action_count": 0,
        "iam_sensitive_history_count": 0,
        "suspicious_event_count": 0,
        "reconnaissance_action_count": 0,
        "distinct_ip_count": 0,
        "distinct_service_count": 0,
        "service_counts": {},
        "action_counts": {},
        "stage_counts": {},
        "recent_stage_sequence": [],
        "recent_suspicious_actions": [],
        "history_events": [],
        "shared_ip_users": [],
        "shared_ip_user_count": 0,
        "shared_ip_sensitive_count": 0,
    }


def format_graph_summary(summary):
    state = summary.get("state", "USED")
    if state == "DISABLED":
        return "Graph retrieval disabled for this run."
    if state == "UNAVAILABLE":
        return summary.get("message", "Graph retrieval unavailable.")
    if (
        state == "NO_CONTEXT_FOUND"
        and summary.get("shared_ip_prior_event_count", 0) == 0
        and summary.get("prior_event_count", 0) == 0
    ):
        return "No prior historical behavior found in the local knowledge graph."

    parts = []
    actions = summary.get("known_actions", [])
    ips = summary.get("known_ips", [])
    sensitive = summary.get("sensitive_actions", [])
    stages = summary.get("recent_stage_sequence", [])

    if actions:
        parts.append("Known actions: " + ", ".join(actions))
    if ips:
        parts.append("Known IPs: " + ", ".join(ips))
    if sensitive:
        parts.append("Sensitive history: " + ", ".join(sensitive))
    if stages:
        parts.append("Recent stages: " + _format_stage_names(stages))
    if summary.get("distinct_service_count"):
        parts.append(f"Distinct services: {summary['distinct_service_count']}")
    if summary.get("prior_event_count"):
        parts.append(f"Prior event count: {summary['prior_event_count']}")
    if summary.get("distinct_ip_count"):
        parts.append(f"Distinct IP count: {summary['distinct_ip_count']}")
    if summary.get("shared_ip_user_count"):
        parts.append(
            "Shared IP context users: " + ", ".join(summary.get("shared_ip_users", []))
        )
    return " | ".join(parts) if parts else "No prior historical behavior found in the local knowledge graph."


def graph_usage_status(summary):
    return summary.get("state", "USED")


def _legacy_graph_adjustments(log_data, summary):
    base_risk = baseline_risk(log_data)
    action = log_data.get("action", "Unknown")
    service = log_data.get("service", "Unknown")
    graph_sensitive_count = summary.get("sensitive_action_count", 0)
    iam_sensitive_count = summary.get("iam_sensitive_history_count", 0)
    same_service_prior_count = summary.get("service_counts", {}).get(service, 0)
    same_action_prior_count = summary.get("action_counts", {}).get(action, 0)
    suspicious_event_count = summary.get("suspicious_event_count", 0)
    iam_related = is_iam_related(action, service)
    recon_action = is_recon_action(action)

    rank = risk_rank(base_risk)
    reasons = []

    if base_risk == "LOW":
        if (
            iam_related
            and recon_action
            and iam_sensitive_count >= 2
            and same_service_prior_count >= 2
        ):
            rank = max(rank, 2)
            reasons.append(
                "prior IAM-sensitive history makes this low-risk IAM reconnaissance action more concerning"
            )

    if base_risk == "MEDIUM":
        repeated_suspicious_pattern = (
            same_action_prior_count >= 2
            or (iam_related and same_service_prior_count >= 3)
        )
        related_scope = iam_related or service in IAM_LIKE_SERVICES
        if (
            graph_sensitive_count >= 2
            and iam_sensitive_count >= 2
            and related_scope
            and repeated_suspicious_pattern
            and suspicious_event_count >= 3
        ):
            rank = max(rank, 3)
            reasons.append(
                "prior sensitive history plus repeated activity in the same service or IAM scope raised the risk"
            )

    return rank, reasons


def _build_match(name, escalate_to, reason, evidence, supporting_stages):
    return {
        "name": name,
        "escalate_to": escalate_to,
        "reason": reason,
        "evidence": _sort_events(_dedupe_events(evidence)),
        "supporting_stages": sorted(supporting_stages),
    }


def detect_recon_burst(log_data, summary, current_time, current_stages):
    relevant_stages = {"RECONNAISSANCE", "CREDENTIAL_ACCESS", "INITIAL_ACCESS"}
    if not relevant_stages.intersection(current_stages):
        return None

    action = log_data.get("action", "Unknown")
    service = log_data.get("service", "Unknown")
    medium_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["medium_days"],
        stages={"RECONNAISSANCE"},
    )
    distinct_services = _service_diversity(medium_window)
    has_sensitive_context = (
        is_iam_related(action, service)
        or summary.get("iam_sensitive_history_count", 0) >= 1
        or summary.get("stage_counts", {}).get("CREDENTIAL_ACCESS", 0) >= 1
    )
    if (
        has_sensitive_context
        and len(medium_window) >= 4
        and (summary.get("distinct_ip_count", 0) >= 4 or distinct_services >= 3)
    ):
        return _build_match(
            name="Recon Burst Before Sensitive Access",
            escalate_to="MEDIUM",
            reason="repeated reconnaissance across multiple IPs or services indicates a temporal probing pattern",
            evidence=medium_window[-6:],
            supporting_stages={"RECONNAISSANCE"},
        )

    return None


def detect_recon_to_credential_access(log_data, summary, current_time, current_stages):
    if not {"CREDENTIAL_ACCESS", "INITIAL_ACCESS"}.intersection(current_stages):
        return None

    recon_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["medium_days"],
        stages={"RECONNAISSANCE"},
    )
    probing_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["medium_days"],
        stages={"CREDENTIAL_ACCESS", "INITIAL_ACCESS"},
    )
    evidence = recon_window[-4:] + probing_window[-2:]
    if len(recon_window) >= 2 and (len(probing_window) >= 1 or summary.get("reconnaissance_action_count", 0) >= 4):
        escalate_to = "HIGH" if baseline_risk(log_data) == "MEDIUM" else "MEDIUM"
        return _build_match(
            name="Reconnaissance to Credential Access",
            escalate_to=escalate_to,
            reason="ordered reconnaissance followed by credential-oriented activity matches an attack-chain pattern",
            evidence=evidence,
            supporting_stages={"RECONNAISSANCE", "CREDENTIAL_ACCESS"},
        )

    return None


def detect_credential_to_privilege_escalation(log_data, summary, current_time, current_stages):
    if not {"PRIVILEGE_ESCALATION", "PERSISTENCE"}.intersection(current_stages):
        return None

    credential_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["long_days"],
        stages={"CREDENTIAL_ACCESS", "INITIAL_ACCESS"},
    )
    recon_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["long_days"],
        stages={"RECONNAISSANCE"},
    )
    evidence = credential_window[-3:] + recon_window[-3:]
    if credential_window and len(recon_window) >= 2:
        return _build_match(
            name="Credential Access to Privilege Escalation",
            escalate_to="HIGH",
            reason="previous credential-access behavior plus reconnaissance makes the current privilege-sensitive action part of a stronger attack chain",
            evidence=evidence,
            supporting_stages={"RECONNAISSANCE", "CREDENTIAL_ACCESS", "PRIVILEGE_ESCALATION"},
        )

    return None


def detect_recon_to_data_access(log_data, summary, current_time, current_stages):
    if not {"COLLECTION", "EXFILTRATION"}.intersection(current_stages):
        return None

    recon_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["medium_days"],
        stages={"RECONNAISSANCE"},
    )
    credential_window = _history_window(
        summary.get("history_events", []),
        current_time,
        TEMPORAL_LOOKBACKS["medium_days"],
        stages={"CREDENTIAL_ACCESS", "INITIAL_ACCESS"},
    )
    if len(recon_window) >= 2 and (_service_diversity(recon_window) >= 2 or credential_window):
        evidence = recon_window[-4:] + credential_window[-2:]
        escalate_to = "HIGH" if baseline_risk(log_data) != "LOW" else "MEDIUM"
        return _build_match(
            name="Reconnaissance to Data Access",
            escalate_to=escalate_to,
            reason="prior reconnaissance across services makes this data-access event look like the next step of a cloud discovery chain",
            evidence=evidence,
            supporting_stages={"RECONNAISSANCE", "COLLECTION"},
        )

    return None


def detect_shared_ip_sensitive_reuse(log_data, summary, current_stages):
    current_ip = log_data.get("ip", "Unknown")
    if current_ip == "Unknown":
        return None
    if summary.get("shared_ip_sensitive_count", 0) < 2 and summary.get("shared_ip_user_count", 0) < 2:
        return None
    if "BENIGN_ACTIVITY" in current_stages and len(current_stages) == 1:
        return None

    evidence = []
    for event in summary.get("history_events", [])[-4:]:
        evidence.append(event)
    return _build_match(
        name="Shared IP Reuse With Suspicious History",
        escalate_to="HIGH" if baseline_risk(log_data) == "HIGH" else "MEDIUM",
        reason="the current IP overlaps with prior suspicious activity, increasing confidence that this event is not isolated",
        evidence=evidence,
        supporting_stages={"SHARED_IP_CONTEXT"},
    )


def build_counterfactual(base_risk, final_risk, matches):
    if not matches or final_risk == base_risk:
        return f"Counterfactual: without historical attack-chain context, this event would remain {base_risk}."

    strongest = max(matches, key=lambda match: risk_rank(match["escalate_to"]))
    evidence_actions = _evidence_actions(strongest.get("evidence", []), limit=5)
    stage_names = _format_stage_names(strongest.get("supporting_stages", []))
    if evidence_actions:
        return (
            f"Counterfactual: without the prior {stage_names.lower()} evidence "
            f"({evidence_actions}), this event would remain {base_risk} instead of {final_risk}."
        )
    return (
        f"Counterfactual: without the prior {stage_names.lower()} pattern, "
        f"this event would remain {base_risk} instead of {final_risk}."
    )


def graph_aware_risk(log_data, summary):
    base_risk = baseline_risk(log_data)
    state = summary.get("state", "USED")
    usable_context = (
        state == "USED"
        and (
            summary.get("prior_event_count", 0) > 0
            or summary.get("shared_ip_prior_event_count", 0) > 0
        )
    )
    current_stages = classify_attack_stages(log_data)
    current_time = parse_timestamp(log_data.get("timestamp"))

    details = {
        "risk": base_risk,
        "graph_impact": "NONE",
        "reasons": [],
        "attack_chains": [],
        "counterfactual": f"Counterfactual: without historical attack-chain context, this event would remain {base_risk}.",
        "primary_tactic": current_stages[0],
        "primary_mitre": mitre_tactic_for_stage(current_stages[0]),
        "supporting_tactics": [],
        "supporting_mitre": [],
        "matched_rules": [],
    }

    if not usable_context:
        return details

    final_rank, legacy_reasons = _legacy_graph_adjustments(log_data, summary)
    reasons = list(legacy_reasons)
    matches = []

    for detector in (
        detect_recon_burst,
        detect_recon_to_credential_access,
        detect_credential_to_privilege_escalation,
        detect_recon_to_data_access,
    ):
        match = detector(log_data, summary, current_time, current_stages)
        if match:
            matches.append(match)

    shared_ip_match = detect_shared_ip_sensitive_reuse(log_data, summary, current_stages)
    if shared_ip_match:
        matches.append(shared_ip_match)

    for match in matches:
        final_rank = max(final_rank, risk_rank(match["escalate_to"]))
        reasons.append(match["reason"])

    final_risk = rank_to_risk(final_rank)
    graph_impact = "NONE"
    if final_rank > risk_rank(base_risk):
        graph_impact = f"ESCALATED_{base_risk}_TO_{final_risk}"

    supporting_tactics = sorted(
        {
            tactic
            for match in matches
            for tactic in match.get("supporting_stages", [])
        }
    )
    attack_chains = [match.get("name") for match in matches]
    details.update(
        {
            "risk": final_risk,
            "graph_impact": graph_impact,
            "reasons": reasons,
            "attack_chains": attack_chains,
            "counterfactual": build_counterfactual(base_risk, final_risk, matches),
            "supporting_tactics": supporting_tactics,
            "supporting_mitre": mitre_tactics_for_stages(supporting_tactics),
            "matched_rules": [match.get("name") for match in matches],
        }
    )
    return details


def recommended_response(risk, log_data, attack_chains=None, primary_tactic="BENIGN_ACTIVITY"):
    service = log_data.get("service", "Unknown")
    attack_chains = attack_chains or []

    if risk == "HIGH":
        if "Credential Access to Privilege Escalation" in attack_chains:
            return "Escalate immediately: revoke or rotate exposed credentials, inspect recent IAM changes, and validate whether a privilege-escalation chain is active."
        if "Reconnaissance to Data Access" in attack_chains:
            return "Escalate immediately: review recent storage access, inspect bucket policies, and validate whether reconnaissance has progressed into data exposure."
        if service in IAM_LIKE_SERVICES or primary_tactic in {"PRIVILEGE_ESCALATION", "PERSISTENCE"}:
            return "Escalate immediately: review IAM permissions, disable suspicious credentials if needed, and investigate the user's recent activity."
        return "Escalate immediately: investigate the event, validate intent, and contain any affected resources."

    if risk == "MEDIUM":
        if "Recon Burst Before Sensitive Access" in attack_chains:
            return "Investigate: review recent reconnaissance activity across services and confirm whether this user normally performs broad discovery behavior."
        if log_data.get("error", "NoError") != "NoError":
            return "Investigate: review failed access attempts, validate user intent, and monitor closely for escalation."
        return "Investigate: inspect recent related activity and confirm whether this behavior is expected."

    return "Monitor: record the event and continue observing future activity for correlated suspicious behavior."


def analyze_with_graph(log_data, summary):
    base_risk = baseline_risk(log_data)
    graph_details = graph_aware_risk(log_data, summary)
    final_risk = graph_details["risk"]
    graph_impact = graph_details["graph_impact"]
    graph_reasons = graph_details["reasons"]
    user = log_data.get("user", "Unknown")
    action = log_data.get("action", "Unknown")
    summary_text = format_graph_summary(summary)
    rag_status = graph_usage_status(summary)
    attack_chains = graph_details.get("attack_chains", [])
    primary_tactic = graph_details.get("primary_tactic", "BENIGN_ACTIVITY")
    primary_mitre = graph_details.get("primary_mitre")
    supporting_mitre = graph_details.get("supporting_mitre", [])
    mitre_text = f" Primary MITRE ATT&CK tactic: {format_mitre_label(primary_mitre)}."

    if final_risk == "HIGH" and attack_chains:
        anomaly = f"Potential cloud attack chain detected for user {user}"
    elif final_risk == "HIGH":
        anomaly = f"Sensitive cloud action detected for user {user}"
    elif final_risk == "MEDIUM" and attack_chains:
        anomaly = f"Suspicious temporal pattern detected for user {user}"
    elif final_risk == "MEDIUM":
        anomaly = f"Potential suspicious behavior detected for user {user}"
    else:
        anomaly = f"No major anomaly detected for user {user}"

    if graph_impact == "NONE":
        reason = (
            f"The action '{action}' is categorized as {final_risk} risk after checking the current event "
            f"and temporal graph context.{mitre_text} Graph retrieval status: {rag_status}. Retrieved graph context: {summary_text}"
        )
    else:
        chain_text = ", ".join(attack_chains) if attack_chains else "temporal graph escalation"
        reason = (
            f"The baseline risk for '{action}' was {base_risk}, but temporal graph history changed it to {final_risk}. "
            f"Matched chain signals: {chain_text}. Why: {', '.join(graph_reasons)}. "
            f"{mitre_text} Graph retrieval status: {rag_status}. Retrieved temporal context: {summary_text}"
        )

    recommendation = recommended_response(
        final_risk,
        log_data,
        attack_chains=attack_chains,
        primary_tactic=primary_tactic,
    )

    return {
        "baseline_risk": base_risk,
        "risk": final_risk,
        "graph_impact": graph_impact,
        "anomaly": anomaly,
        "reason": reason,
        "recommendation": recommendation,
        "rag_status": rag_status,
        "graph_context": summary_text,
        "attack_chain": ", ".join(attack_chains) if attack_chains else "NONE",
        "primary_tactic": primary_tactic,
        "primary_mitre": primary_mitre,
        "primary_mitre_label": format_mitre_label(primary_mitre),
        "counterfactual": graph_details.get("counterfactual"),
        "supporting_tactics": graph_details.get("supporting_tactics", []),
        "supporting_mitre": supporting_mitre,
    }
