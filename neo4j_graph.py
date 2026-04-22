import json
import os
from neo4j import GraphDatabase
from risk_engine import classify_attack_stages, mitre_tactic_for_stage

# --- Local Neo4j Connection ---
URI = os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687")
USERNAME = os.getenv("NEO4J_USERNAME", "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD")

# Local setup usually doesn't need TrustAll()
driver = GraphDatabase.driver(URI, auth=(USERNAME, PASSWORD))

def insert_graph(tx, log):
    tx.run("""
        MERGE (u:User {name: $user})
        MERGE (ip:IP {address: $ip})
        MERGE (a:Action {name: $action})
        MERGE (s:Service {name: $service})
        MERGE (r:Region {name: $region})
        MERGE (e:Event {event_index: $event_index})
        SET e.timestamp = $timestamp,
            e.error = $error,
            e.service = $service,
            e.action = $action,
            e.user = $user,
            e.ip = $ip,
            e.region = $region,
            e.primary_tactic = $primary_tactic,
            e.all_tactics = $all_tactics,
            e.mitre_tactic_id = $mitre_tactic_id,
            e.mitre_tactic_name = $mitre_tactic_name,
            e.mitre_tactic_url = $mitre_tactic_url,
            e.mitre_mapped = $mitre_mapped

        MERGE (u)-[:LOGGED_FROM]->(ip)
        MERGE (u)-[:PERFORMED]->(a)
        MERGE (a)-[:BELONGS_TO]->(s)
        MERGE (a)-[:OCCURRED_IN]->(r)
        MERGE (e)-[:ACTOR]->(u)
        MERGE (e)-[:SOURCE_IP]->(ip)
        MERGE (e)-[:TARGET_ACTION]->(a)
        MERGE (e)-[:USES_SERVICE]->(s)
        MERGE (e)-[:IN_REGION]->(r)
    """, 
    user=log.get("user", "unknown"),
    ip=log.get("ip", "unknown"),
    action=log.get("action", "unknown"),
    service=log.get("service", "unknown"),
    region=log.get("region", "unknown"),
    timestamp=log.get("timestamp", ""),
    error=log.get("error", "NoError"),
    event_index=log.get("event_index"),
    primary_tactic=log.get("primary_tactic", "BENIGN_ACTIVITY"),
    all_tactics=log.get("all_tactics", []),
    mitre_tactic_id=log.get("mitre_tactic_id", "N/A"),
    mitre_tactic_name=log.get("mitre_tactic_name", "No Direct MITRE Mapping"),
    mitre_tactic_url=log.get("mitre_tactic_url", ""),
    mitre_mapped=log.get("mitre_mapped", False))

def main():
    try:
        with open("structured_logs.json", "r") as f:
            logs = json.load(f)
        
        print(f"🚀 Connecting to LOCAL Neo4j. Populating {len(logs)} logs...")
        
        with driver.session() as session:
            for i, log in enumerate(logs):
                log["event_index"] = i
                tactics = classify_attack_stages(log)
                primary_mitre = mitre_tactic_for_stage(tactics[0])
                log["all_tactics"] = tactics
                log["primary_tactic"] = tactics[0]
                log["mitre_tactic_id"] = primary_mitre["id"]
                log["mitre_tactic_name"] = primary_mitre["name"]
                log["mitre_tactic_url"] = primary_mitre["url"]
                log["mitre_mapped"] = primary_mitre["mapped"]
                session.execute_write(insert_graph, log)
                if i % 100 == 0:
                    print(f"✅ Progress: {i} logs inserted...")

        print("✨ Local Graph population complete!")
    except Exception as e:
        print(f"❌ Error: {e}")
    finally:
        driver.close()

if __name__ == "__main__":
    main()
