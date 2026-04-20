import json
import os
import time
from datetime import datetime
from kafka import KafkaConsumer
from neo4j import GraphDatabase
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate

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

    def close(self):
        self.driver.close()

    def get_user_behavior_context(self, user_name):
        query = """
        MATCH (u:User {name: $user})-[:PERFORMED]->(a:Action)
        WITH u, collect(DISTINCT a.name)[0..5] AS actions
        OPTIONAL MATCH (u)-[:LOGGED_FROM]->(ip:IP)
        RETURN actions, collect(DISTINCT ip.address)[0..5] AS ips
        """
        try:
            with self.driver.session() as session:
                result = session.run(query, user=user_name)
                record = result.single()
                if not record:
                    return "No historical behavior found in the local knowledge graph."

                actions = record["actions"] or []
                ips = record["ips"] or []

                if not actions and not ips:
                    return "No historical behavior found in the local knowledge graph."

                parts = []
                if actions:
                    parts.append("Known actions: " + ", ".join(actions))
                if ips:
                    parts.append("Known IPs: " + ", ".join(ips))
                return " | ".join(parts)
        except Exception as e:
            return f"Error retrieving local graph context: {str(e)}"

# ==========================================
# 3. AI REASONING SETUP
# ==========================================
llm = ChatGoogleGenerativeAI(model=GEMINI_MODEL, google_api_key=GOOGLE_API_KEY)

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
chain = prompt_ctrl | llm


def assess_risk(log_data, graph_context):
    action = log_data.get("action", "Unknown")
    error = log_data.get("error", "NoError")

    high_risk_actions = {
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

    medium_risk_actions = {
        "RunInstances",
        "StopInstances",
        "CreateVolume",
        "GetObject",
        "PutObject",
        "ListAccessKeys",
        "ListUsers",
        "ListRoles",
    }

    if action in high_risk_actions:
        return "HIGH"

    if error != "NoError":
        return "MEDIUM"

    if action in medium_risk_actions:
        return "MEDIUM"

    sensitive_history_markers = (
        "CreateAccessKey",
        "DeleteUser",
        "AssumeRole",
        "AttachUserPolicy",
        "PutUserPolicy",
        "CreateUser",
    )
    if any(marker in graph_context for marker in sensitive_history_markers):
        return "MEDIUM"

    return "LOW"


def graph_usage_status(graph_context):
    if DISABLE_GRAPH_RETRIEVAL:
        return "DISABLED"
    if graph_context.startswith("Error retrieving"):
        return "UNAVAILABLE"
    if graph_context.startswith("No historical behavior"):
        return "NO_CONTEXT_FOUND"
    return "USED"


def fallback_analysis(log_data, graph_context):
    action = log_data.get("action", "Unknown")
    user = log_data.get("user", "Unknown")
    risk = assess_risk(log_data, graph_context)
    rag_status = graph_usage_status(graph_context)

    if risk == "HIGH":
        anomaly = f"Sensitive cloud action detected for user {user}"
        reason = (
            f"The action '{action}' is categorized as HIGH risk by the analyzer's cloud security rules. "
            f"Graph retrieval status: {rag_status}. Retrieved graph context: {graph_context}"
        )
    elif risk == "MEDIUM":
        anomaly = f"Potential suspicious behavior detected for user {user}"
        reason = (
            f"The action '{action}', its error state, or the user's prior graph history caused the analyzer to mark it as MEDIUM risk. "
            f"Graph retrieval status: {rag_status}. Retrieved graph context: {graph_context}"
        )
    else:
        anomaly = f"No major anomaly detected for user {user}"
        reason = (
            f"The action '{action}' is currently categorized as LOW risk by the analyzer after checking the current event and graph context. "
            f"Graph retrieval status: {rag_status}. Retrieved graph context: {graph_context}"
        )

    return (
        f"ANOMALY: {anomaly}\n"
        f"RISK: {risk}\n"
        f"REASON: {reason}"
    )


def parse_analysis_output(output):
    parsed = {"ANOMALY": "", "RISK": "", "REASON": ""}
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
    risk = parsed["RISK"] or assess_risk(log_data, graph_context)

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
        "risk": risk,
        "anomaly": parsed["ANOMALY"],
        "reason": parsed["REASON"],
        "rag_status": graph_usage_status(graph_context),
        "graph_context": graph_context,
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
            
            print(f"\n[SCANNING] User: {user}")

            # GraphRAG Retrieval
            if DISABLE_GRAPH_RETRIEVAL:
                context = "Graph retrieval disabled for this run."
            else:
                context = graph.get_user_behavior_context(user)

            # AI Analysis
            if USE_LLM:
                try:
                    response = chain.invoke({
                        "graph_context": context,
                        "current_log": json.dumps(log_data, indent=2)
                    })
                    output = response.content
                except Exception:
                    output = fallback_analysis(log_data, context)
            else:
                output = fallback_analysis(log_data, context)

            print("="*50)
            print(output)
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
