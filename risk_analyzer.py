import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime
from kafka import KafkaConsumer
from neo4j import GraphDatabase
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from risk_engine import (
    analyze_with_graph,
    build_graph_summary,
    format_graph_summary,
    graph_usage_status,
    no_context_summary,
    risk_rank,
)

# ==========================================
# 1. LOCAL CONFIGURATION
# ==========================================
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687")
NEO4J_USERNAME = os.getenv("NEO4J_USERNAME", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
GITHUB_MODELS_TOKEN = os.getenv("GITHUB_MODELS_TOKEN") or os.getenv("GITHUB_TOKEN")
GITHUB_MODELS_MODEL = os.getenv("GITHUB_MODELS_MODEL", "openai/gpt-4.1-mini")
GITHUB_MODELS_ENDPOINT = os.getenv(
    "GITHUB_MODELS_ENDPOINT",
    "https://models.github.ai/inference/chat/completions",
)
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "auto").strip().lower()
LLM_REQUEST_TIMEOUT = float(os.getenv("LLM_REQUEST_TIMEOUT", "12"))
LLM_RETRIES = int(os.getenv("LLM_RETRIES", "1"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "180"))

KAFKA_TOPIC = "raw_logs"
KAFKA_SERVER = "localhost:9092"
USE_LLM = os.getenv("USE_LLM", "false").lower() == "true"
LIVE_FEED_PATH = "live_feed.json"
MAX_LIVE_EVENTS = 8
PROCESSING_DELAY_SECONDS = float(os.getenv("PROCESSING_DELAY_SECONDS", "0"))
DISABLE_GRAPH_RETRIEVAL = os.getenv("DISABLE_GRAPH_RETRIEVAL", "false").lower() == "true"

# ==========================================
# 2. LOCAL GRAPHRAG RETRIEVER
# ==========================================
class GraphRetriever:
    def __init__(self):
        self.driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USERNAME, NEO4J_PASSWORD))
        self.cache = {}

    def close(self):
        self.driver.close()

    def get_user_behavior_context(self, user_name, current_ip=None, current_event_index=None):
        cache_key = (user_name, current_ip, current_event_index)
        if cache_key in self.cache:
            return self.cache[cache_key]

        user_query = """
        MATCH (u:User {name: $user})<-[:ACTOR]-(e:Event)
        WHERE $current_event_index IS NOT NULL AND e.event_index < $current_event_index
        WITH e
        ORDER BY e.event_index ASC
        RETURN collect({
            action: e.action,
            ip: e.ip,
            service: e.service,
            error: e.error,
            timestamp: e.timestamp,
            user: e.user,
            event_index: e.event_index
        }) AS prior_events
        """
        ip_query = """
        MATCH (ip:IP {address: $ip})<-[:SOURCE_IP]-(e:Event)
        WHERE $current_event_index IS NOT NULL AND e.event_index < $current_event_index
        WITH e
        ORDER BY e.event_index ASC
        RETURN collect({
            action: e.action,
            ip: e.ip,
            service: e.service,
            error: e.error,
            timestamp: e.timestamp,
            user: e.user,
            event_index: e.event_index
        }) AS prior_events
        """
        try:
            with self.driver.session() as session:
                user_result = session.run(
                    user_query,
                    user=user_name,
                    current_event_index=current_event_index,
                )
                user_record = user_result.single()
                prior_events = user_record["prior_events"] if user_record else []

                shared_ip_events = []
                if current_ip and current_ip != "Unknown":
                    ip_result = session.run(
                        ip_query,
                        ip=current_ip,
                        current_event_index=current_event_index,
                    )
                    ip_record = ip_result.single()
                    shared_ip_events = ip_record["prior_events"] if ip_record else []
                    shared_ip_events = [
                        event for event in shared_ip_events if event.get("user") != user_name
                    ]

                if not prior_events and not shared_ip_events:
                    summary = no_context_summary(user_name)
                    self.cache[cache_key] = summary
                    return summary

                summary = build_graph_summary(
                    user_name,
                    prior_events=prior_events,
                    shared_ip_events=shared_ip_events,
                    retrieval_state="USED",
                )
                self.cache[cache_key] = summary
                return summary
        except Exception as e:
            summary = no_context_summary(user_name, state="UNAVAILABLE")
            summary["message"] = f"Error retrieving local graph context: {str(e)}"
            return summary

# ==========================================
# 3. AI REASONING SETUP
# ==========================================
risk_template = """
You are a Cloud Security Expert. Use the GraphRAG-retrieved history and the supporting temporal graph signals to make the final prediction for the current cloud event.

Your job is to decide the final:
- ANOMALY
- RISK
- REASON
- RECOMMENDATION

Important rules:
- Use the graph context and supporting signals as evidence, then make the final judgment yourself.
- RISK must be exactly one of: LOW, MEDIUM, HIGH.
- Do not reduce the event below the baseline risk.
- Keep the answer concise and operational.
- Output exactly four lines and nothing else.

[HISTORICAL CONTEXT FROM NEO4J]:
{graph_context}

[CURRENT EVENT]:
{current_log}

[SUPPORTING TEMPORAL GRAPH SIGNALS]:
{graph_signals}

Output Format:
ANOMALY: ...
RISK: LOW/MEDIUM/HIGH
REASON: ...
RECOMMENDATION: ...
"""

prompt_ctrl = ChatPromptTemplate.from_template(risk_template)


def _selected_llm_provider():
    if not USE_LLM:
        return None
    if LLM_PROVIDER == "github" and GITHUB_MODELS_TOKEN:
        return "github"
    if LLM_PROVIDER == "gemini" and GOOGLE_API_KEY:
        return "gemini"
    if GITHUB_MODELS_TOKEN:
        return "github"
    if GOOGLE_API_KEY:
        return "gemini"
    return None


SELECTED_LLM_PROVIDER = _selected_llm_provider()
llm = (
    ChatGoogleGenerativeAI(
        model=GEMINI_MODEL,
        google_api_key=GOOGLE_API_KEY,
        temperature=0,
        retries=LLM_RETRIES,
        request_timeout=LLM_REQUEST_TIMEOUT,
        max_tokens=LLM_MAX_TOKENS,
    )
    if SELECTED_LLM_PROVIDER == "gemini"
    else None
)
chain = prompt_ctrl | llm if llm else None
LLM_ENABLED = SELECTED_LLM_PROVIDER is not None
ACTIVE_MODE = (
    "github-models"
    if SELECTED_LLM_PROVIDER == "github"
    else "gemini-llm"
    if SELECTED_LLM_PROVIDER == "gemini"
    else "graph-rule-engine"
)


def parse_analysis_output(output):
    parsed = {"ANOMALY": "", "RISK": "", "REASON": "", "RECOMMENDATION": ""}
    for line in output.splitlines():
        line = line.strip().lstrip("-* ").strip()
        for key in parsed:
            prefix = f"{key}:"
            if line.startswith(prefix):
                parsed[key] = line[len(prefix):].strip()
    return parsed


def _analysis_output_text(analysis):
    return (
        f"ANOMALY: {analysis['anomaly']}\n"
        f"RISK: {analysis['risk']}\n"
        f"REASON: {analysis['reason']}\n"
        f"RECOMMENDATION: {analysis['recommendation']}"
    )


def _llm_supporting_signals(graph_analysis):
    return json.dumps(
        {
            "baseline_risk": graph_analysis.get("baseline_risk", "LOW"),
            "graph_rule_suggested_risk": graph_analysis.get("risk", "LOW"),
            "graph_impact": graph_analysis.get("graph_impact", "NONE"),
            "attack_chain": graph_analysis.get("attack_chain", "NONE"),
            "primary_tactic": graph_analysis.get("primary_tactic", "BENIGN_ACTIVITY"),
            "primary_mitre": graph_analysis.get("primary_mitre_label", "N/A"),
            "counterfactual": graph_analysis.get("counterfactual", ""),
            "recommendation_hint": graph_analysis.get("recommendation", ""),
        },
        indent=2,
    )


def _normalize_risk_label(raw_risk, fallback_risk, minimum_risk):
    risk = (raw_risk or "").strip().upper()
    if risk not in {"LOW", "MEDIUM", "HIGH"}:
        risk = fallback_risk
    if risk_rank(risk) < risk_rank(minimum_risk):
        return minimum_risk
    return risk


def _graph_impact_from_risks(base_risk, final_risk):
    if risk_rank(final_risk) > risk_rank(base_risk):
        return f"ESCALATED_{base_risk}_TO_{final_risk}"
    return "NONE"


def _build_llm_prompt_payload(log_data, context, graph_analysis):
    return prompt_ctrl.format_messages(
        graph_context=format_graph_summary(context),
        current_log=json.dumps(log_data, indent=2),
        graph_signals=_llm_supporting_signals(graph_analysis),
    )


def _github_role_for_message(message):
    role = getattr(message, "type", "user")
    return {
        "human": "user",
        "ai": "assistant",
        "system": "system",
        "user": "user",
        "assistant": "assistant",
    }.get(role, "user")


def predict_with_github_models(log_data, context, graph_analysis):
    messages = _build_llm_prompt_payload(log_data, context, graph_analysis)
    payload = {
        "model": GITHUB_MODELS_MODEL,
        "messages": [
            {
                "role": _github_role_for_message(message),
                "content": message.content,
            }
            for message in messages
        ],
        "temperature": 0,
        "max_tokens": LLM_MAX_TOKENS,
    }
    request = urllib.request.Request(
        GITHUB_MODELS_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {GITHUB_MODELS_TOKEN}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=LLM_REQUEST_TIMEOUT) as response:
        body = json.loads(response.read().decode("utf-8"))
    llm_output = (
        body.get("choices", [{}])[0]
        .get("message", {})
        .get("content", "")
    )
    parsed = parse_analysis_output(llm_output)

    final_risk = _normalize_risk_label(
        parsed.get("RISK"),
        fallback_risk=graph_analysis["risk"],
        minimum_risk=graph_analysis["baseline_risk"],
    )

    analysis = dict(graph_analysis)
    analysis.update(
        {
            "risk": final_risk,
            "graph_impact": _graph_impact_from_risks(graph_analysis["baseline_risk"], final_risk),
            "anomaly": parsed.get("ANOMALY") or graph_analysis["anomaly"],
            "reason": parsed.get("REASON") or graph_analysis["reason"],
            "recommendation": parsed.get("RECOMMENDATION") or graph_analysis["recommendation"],
            "prediction_source": "llm",
        }
    )
    return analysis


def predict_with_llm(log_data, context, graph_analysis):
    if SELECTED_LLM_PROVIDER == "github":
        return predict_with_github_models(log_data, context, graph_analysis)

    response = chain.invoke(
        {
            "graph_context": format_graph_summary(context),
            "current_log": json.dumps(log_data, indent=2),
            "graph_signals": _llm_supporting_signals(graph_analysis),
        }
    )
    llm_output = response.content if hasattr(response, "content") else str(response)
    parsed = parse_analysis_output(llm_output)

    final_risk = _normalize_risk_label(
        parsed.get("RISK"),
        fallback_risk=graph_analysis["risk"],
        minimum_risk=graph_analysis["baseline_risk"],
    )

    analysis = dict(graph_analysis)
    analysis.update(
        {
            "risk": final_risk,
            "graph_impact": _graph_impact_from_risks(graph_analysis["baseline_risk"], final_risk),
            "anomaly": parsed.get("ANOMALY") or graph_analysis["anomaly"],
            "reason": parsed.get("REASON") or graph_analysis["reason"],
            "recommendation": parsed.get("RECOMMENDATION") or graph_analysis["recommendation"],
            "prediction_source": "llm",
        }
    )
    return analysis


def initialize_live_feed():
    feed = {
        "status": "waiting",
        "mode": ACTIVE_MODE,
        "graph_retrieval_mode": "disabled" if DISABLE_GRAPH_RETRIEVAL else "enabled",
        "topic": KAFKA_TOPIC,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "total_processed": 0,
        "risk_counts": {"LOW": 0, "MEDIUM": 0, "HIGH": 0},
        "events": [],
    }
    write_live_feed(feed)


def write_live_feed(feed):
    temp_path = f"{LIVE_FEED_PATH}.tmp"
    with open(temp_path, "w") as f:
        json.dump(feed, f, indent=2)
    os.replace(temp_path, LIVE_FEED_PATH)


def update_live_feed(log_data, graph_context, output):
    try:
        with open(LIVE_FEED_PATH, "r") as f:
            feed = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        feed = {
            "status": "waiting",
            "mode": ACTIVE_MODE,
            "graph_retrieval_mode": "disabled" if DISABLE_GRAPH_RETRIEVAL else "enabled",
            "topic": KAFKA_TOPIC,
            "updated_at": datetime.now().isoformat(timespec="seconds"),
            "total_processed": 0,
            "risk_counts": {"LOW": 0, "MEDIUM": 0, "HIGH": 0},
            "events": [],
        }

    parsed = parse_analysis_output(output)
    risk = parsed["RISK"] or "LOW"

    feed["status"] = "live"
    feed["updated_at"] = datetime.now().isoformat(timespec="seconds")
    feed["total_processed"] = feed.get("total_processed", 0) + 1
    feed.setdefault("risk_counts", {"LOW": 0, "MEDIUM": 0, "HIGH": 0})
    feed["risk_counts"][risk] = feed["risk_counts"].get(risk, 0) + 1
    feed["mode"] = ACTIVE_MODE
    feed["graph_retrieval_mode"] = "disabled" if DISABLE_GRAPH_RETRIEVAL else "enabled"

    event = {
        "processed_at": feed["updated_at"],
        "timestamp": log_data.get("timestamp", ""),
        "user": log_data.get("user", "Unknown"),
        "action": log_data.get("action", "Unknown"),
        "service": log_data.get("service", "Unknown"),
        "region": log_data.get("region", "Unknown"),
        "ip": log_data.get("ip", "Unknown"),
        "error": log_data.get("error", "NoError"),
        "baseline_risk": log_data.get("baseline_risk", "LOW"),
        "risk": risk,
        "graph_impact": log_data.get("graph_impact", "NONE"),
        "anomaly": parsed["ANOMALY"],
        "reason": parsed["REASON"],
        "recommendation": log_data.get("recommendation", ""),
        "rag_status": graph_usage_status(graph_context),
        "graph_context": format_graph_summary(graph_context),
        "attack_chain": log_data.get("attack_chain", "NONE"),
        "primary_tactic": log_data.get("primary_tactic", "BENIGN_ACTIVITY"),
        "primary_mitre": log_data.get("primary_mitre"),
        "primary_mitre_label": log_data.get("primary_mitre_label", "N/A"),
        "counterfactual": log_data.get("counterfactual", ""),
        "supporting_tactics": log_data.get("supporting_tactics", []),
        "supporting_mitre": log_data.get("supporting_mitre", []),
        "prediction_source": log_data.get("prediction_source", "graph-rule-engine"),
    }

    existing = feed.get("events", [])
    feed["events"] = [event] + existing[: MAX_LIVE_EVENTS - 1]
    write_live_feed(feed)

# ==========================================
# 4. MAIN EXECUTION LOOP
# ==========================================
def main():
    global ACTIVE_MODE, LLM_ENABLED
    graph = GraphRetriever()
    initialize_live_feed()
    
    try:
        consumer = KafkaConsumer(
            KAFKA_TOPIC,
            bootstrap_servers=KAFKA_SERVER,
            value_deserializer=lambda m: json.loads(m.decode("utf-8")),
            auto_offset_reset='latest'
        )
    except Exception as e:
        print(f"❌ Kafka Connection Error: {e}")
        return

    if USE_LLM and not LLM_ENABLED:
        print("⚠️ USE_LLM=true was requested, but no active LLM client is available. Falling back to graph-rule-engine mode.")

    print(f"🚀 Local Intelligence Layer Active. Monitoring Kafka...")

    try:
        for message in consumer:
            log_data = message.value
            user = log_data.get("user", "Unknown")
            current_ip = log_data.get("ip", "Unknown")
            event_index = log_data.get("event_index")
            
            print(f"\n[SCANNING] User: {user}")

            # GraphRAG Retrieval
            if DISABLE_GRAPH_RETRIEVAL:
                context = no_context_summary(user, state="DISABLED")
            else:
                context = graph.get_user_behavior_context(
                    user,
                    current_ip=current_ip,
                    current_event_index=event_index,
                )

            # Prediction
            graph_analysis = analyze_with_graph(log_data, context)

            if LLM_ENABLED:
                try:
                    analysis = predict_with_llm(log_data, context, graph_analysis)
                except Exception as exc:
                    print(f"LLM prediction failed for action {log_data.get('action', 'Unknown')}: {exc}")
                    if "RESOURCE_EXHAUSTED" in str(exc) or "429" in str(exc) or "rate limit" in str(exc).lower():
                        print("Disabling LLM mode for the rest of this run because the model provider quota or rate limit is exhausted.")
                        LLM_ENABLED = False
                        ACTIVE_MODE = "graph-rule-engine-fallback"
                    analysis = dict(graph_analysis)
                    analysis["prediction_source"] = "graph-rule-engine-fallback"
            else:
                analysis = dict(graph_analysis)
                analysis["prediction_source"] = "graph-rule-engine"

            output = _analysis_output_text(analysis)

            log_data["baseline_risk"] = analysis["baseline_risk"]
            log_data["graph_impact"] = analysis["graph_impact"]
            log_data["recommendation"] = analysis["recommendation"]
            log_data["attack_chain"] = analysis.get("attack_chain", "NONE")
            log_data["primary_tactic"] = analysis.get("primary_tactic", "BENIGN_ACTIVITY")
            log_data["primary_mitre"] = analysis.get("primary_mitre")
            log_data["primary_mitre_label"] = analysis.get("primary_mitre_label", "N/A")
            log_data["counterfactual"] = analysis.get("counterfactual", "")
            log_data["supporting_tactics"] = analysis.get("supporting_tactics", [])
            log_data["supporting_mitre"] = analysis.get("supporting_mitre", [])
            log_data["prediction_source"] = analysis.get("prediction_source", "graph-rule-engine")

            print("="*50)
            print(output)
            print(f"BASELINE_RISK: {analysis['baseline_risk']}")
            print(f"GRAPH_IMPACT: {analysis['graph_impact']}")
            print(f"ATTACK_CHAIN: {analysis.get('attack_chain', 'NONE')}")
            print(f"PRIMARY_TACTIC: {analysis.get('primary_tactic', 'BENIGN_ACTIVITY')}")
            print(f"PRIMARY_MITRE: {analysis.get('primary_mitre_label', 'N/A')}")
            print(f"COUNTERFACTUAL: {analysis.get('counterfactual', '')}")
            print(f"PREDICTION_SOURCE: {analysis.get('prediction_source', 'graph-rule-engine')}")
            print(f"RAG_STATUS: {graph_usage_status(context)}")
            print("="*50)
            update_live_feed(log_data, context, output)
            
            if PROCESSING_DELAY_SECONDS > 0:
                time.sleep(PROCESSING_DELAY_SECONDS)

    except KeyboardInterrupt:
        print("\n🛑 Shutting down...")
    finally:
        graph.close()

if __name__ == "__main__":
    main()
