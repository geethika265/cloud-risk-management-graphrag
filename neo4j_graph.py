import json
import os
from neo4j import GraphDatabase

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

        MERGE (u)-[:LOGGED_FROM]->(ip)
        MERGE (u)-[:PERFORMED]->(a)
        MERGE (a)-[:BELONGS_TO]->(s)
        MERGE (a)-[:OCCURRED_IN]->(r)
    """, 
    user=log.get("user", "unknown"),
    ip=log.get("ip", "unknown"),
    action=log.get("action", "unknown"),
    service=log.get("service", "unknown"),
    region=log.get("region", "unknown"))

def main():
    try:
        with open("structured_logs.json", "r") as f:
            logs = json.load(f)
        
        print(f"🚀 Connecting to LOCAL Neo4j. Populating {len(logs)} logs...")
        
        with driver.session() as session:
            for i, log in enumerate(logs):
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
