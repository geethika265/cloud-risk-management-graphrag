import json
import os
import time
from datetime import datetime
from kafka import KafkaConsumer
from neo4j import GraphDatabase
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from risk_engine import analyze_with_graph, build_graph_summary, format_graph_summary, graph_usage_status, no_context_summary

# ==========================================
# 1. LOCAL CONFIGURATION
# ==========================================
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687")
NEO4J_USERNAME = os.getenv("NEO4J_USERNAME", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")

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
You are a Cloud Security Expert. Analyze this log using the Local Graph History.

[HISTORICAL CONTEXT FROM NEO4J]:
{graph_context}

[CURRENT EVENT]:
{current_log}

Output Format:
- ANOMALY: (Identify threat)
- RISK: (LOW/MEDIUM/HIGH)
- REASON: (Why is this risky based on the graph?)
"""

prompt_ctrl = ChatPromptTemplate.from_template(risk_template)
llm = ChatGoogleGenerativeAI(model=GEMINI_MODEL, google_api_key=GOOGLE_API_KEY) if USE_LLM and GOOGLE_API_KEY else None
chain = prompt_ctrl | llm if llm else None


def parse_analysis_output(output):
    parsed = {"ANOMALY": "", "RISK": "", "REASON": "", "RECOMMENDATION": ""}
    for line in output.splitlines():
        for key in parsed:
            prefix = f"{key}:"
            if line.startswith(prefix):
                parsed[key] = line[len(prefix):].strip()
    return parsed


def initialize_live_feed():
    feed = {
        "status": "waiting",
        "mode": "llm" if USE_LLM else "graph-rule-engine",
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
            "mode": "llm" if USE_LLM else "graph-rule-engine",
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
    feed["mode"] = "llm" if USE_LLM else "graph-rule-engine"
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
    }

    existing = feed.get("events", [])
    feed["events"] = [event] + existing[: MAX_LIVE_EVENTS - 1]
    write_live_feed(feed)

# ==========================================
# 4. MAIN EXECUTION LOOP
# ==========================================
def main():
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

            # AI Analysis
            if USE_LLM:
                try:
                    response = chain.invoke({
                        "graph_context": format_graph_summary(context),
                        "current_log": json.dumps(log_data, indent=2)
                    })
                    llm_output = response.content
                    analysis = analyze_with_graph(log_data, context)
                    output = (
                        f"ANOMALY: {analysis['anomaly']}\n"
                        f"RISK: {analysis['risk']}\n"
                        f"REASON: {llm_output}\n"
                        f"RECOMMENDATION: {analysis['recommendation']}"
                    )
                except Exception:
                    analysis = analyze_with_graph(log_data, context)
                    output = (
                        f"ANOMALY: {analysis['anomaly']}\n"
                        f"RISK: {analysis['risk']}\n"
                        f"REASON: {analysis['reason']}\n"
                        f"RECOMMENDATION: {analysis['recommendation']}"
                    )
            else:
                analysis = analyze_with_graph(log_data, context)
                output = (
                    f"ANOMALY: {analysis['anomaly']}\n"
                    f"RISK: {analysis['risk']}\n"
                    f"REASON: {analysis['reason']}\n"
                    f"RECOMMENDATION: {analysis['recommendation']}"
                )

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

            print("="*50)
            print(output)
            print(f"BASELINE_RISK: {analysis['baseline_risk']}")
            print(f"GRAPH_IMPACT: {analysis['graph_impact']}")
            print(f"ATTACK_CHAIN: {analysis.get('attack_chain', 'NONE')}")
            print(f"PRIMARY_TACTIC: {analysis.get('primary_tactic', 'BENIGN_ACTIVITY')}")
            print(f"PRIMARY_MITRE: {analysis.get('primary_mitre_label', 'N/A')}")
            print(f"COUNTERFACTUAL: {analysis.get('counterfactual', '')}")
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
