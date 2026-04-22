# Cloud Risk Management Using Temporal GraphRAG

This project builds a real-time cloud security monitoring pipeline for AWS CloudTrail logs. It streams events through Kafka, stores historical relationships in Neo4j, and performs temporal graph-aware risk analysis to detect suspicious cloud attack progression instead of judging each log in isolation.

## Problem Statement

How can we detect risky cloud behavior in real time by combining live log ingestion with graph-based historical reasoning, so that suspicious sequences such as reconnaissance, credential access, and privilege escalation are identified earlier and explained more clearly than single-event risk scoring?

## What The System Does

- ingests CloudTrail-derived structured logs
- streams events through Kafka in near real time
- stores users, IPs, actions, services, and events in Neo4j
- computes baseline event risk (`LOW`, `MEDIUM`, `HIGH`)
- adds temporal graph context from prior user and shared-IP history
- detects attack-chain patterns such as:
  - reconnaissance burst
  - reconnaissance to credential access
  - credential access to privilege escalation
  - reconnaissance to data access
- maps detected tactics to MITRE ATT&CK tactics
- generates counterfactual explanations and recommendations
- visualizes live results in the dashboard

## Key Novelty

The main novelty is not just graph-aware escalation, but temporal attack-chain reasoning over live cloud events.

Compared with a simple rule engine, this project:

- uses historical graph context to interpret the current event
- detects ordered suspicious behavior across time
- adds shared-IP context across users
- explains why the risk changed using counterfactual reasoning
- aligns tactic labels with MITRE ATT&CK for practical SOC interpretation

## Architecture

1. `preprocess_logs.py`
   Converts the raw CSV into filtered CSV and structured JSON logs.
2. `neo4j_graph.py`
   Loads structured events into Neo4j as graph entities and relationships.
3. `send_to_kafka.py`
   Streams selected logs into the Kafka topic `raw_logs`.
4. `risk_analyzer.py`
   Consumes Kafka events, retrieves graph context, runs temporal risk analysis, and writes a live feed.
5. `risk_engine.py`
   Contains baseline scoring, temporal attack-chain logic, MITRE mapping, and explanations.
6. `demo_dashboard.html`
   Displays live risk output, attack chain, MITRE alignment, and explanations.
7. `evaluate_cases.py`
   Runs offline evaluation on curated benchmark cases.

## Main Files

- `risk_engine.py`
- `risk_analyzer.py`
- `neo4j_graph.py`
- `send_to_kafka.py`
- `evaluate_cases.py`
- `evaluation_cases.json`
- `demo_dashboard.html`

## Tech Stack

- Python
- Kafka
- Neo4j
- HTML/CSS
- optional LangChain + Gemini integration for LLM-assisted reasoning

## Dataset

The repo includes:

- `dec12_18features.csv`
- `filtered_logs.csv`
- `structured_logs.json`

The live analyzer works on `structured_logs.json`, which is replayed through Kafka.

## Environment Variables

Create a local `.env` using `.env.example`, or export these variables manually:

- `NEO4J_URI`
- `NEO4J_USERNAME`
- `NEO4J_PASSWORD`
- `GOOGLE_API_KEY`
- `GEMINI_MODEL`

## Setup

Create and activate the virtual environment if needed:

```bash
cd /Users/geethika/Downloads/llm_mini_final
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install langchain-google-genai langchain neo4j kafka-python
```

Load the environment variables in `zsh`:

```bash
set -a
source .env
set +a
```

If you want rule-engine-only mode during demo, disable the LLM path:

```bash
export USE_LLM=false
```

## Running The Full Live Demo

1. Start Neo4j locally.
2. Start Kafka locally.
3. Load graph history into Neo4j:

```bash
cd /Users/geethika/Downloads/llm_mini_final
source venv/bin/activate
set -a
source .env
set +a
python3 neo4j_graph.py
```

4. Start the analyzer in another terminal:

```bash
cd /Users/geethika/Downloads/llm_mini_final
source venv/bin/activate
set -a
source .env
set +a
export USE_LLM=false
python3 risk_analyzer.py
```

5. Start the dashboard server in another terminal:

```bash
cd /Users/geethika/Downloads/llm_mini_final
python3 -m http.server 8000
```

6. Open the dashboard:

- [http://localhost:8000/demo_dashboard.html](http://localhost:8000/demo_dashboard.html)

7. Stream logs in another terminal:

```bash
cd /Users/geethika/Downloads/llm_mini_final
source venv/bin/activate
MAX_LOGS=20 SEND_INTERVAL_SECONDS=1 python3 send_to_kafka.py
```

## Focused Novelty Tests

These are the clearest targeted live tests.

### Reconnaissance

```bash
FILTER_ACTION=ListBuckets MAX_LOGS=1 python3 send_to_kafka.py
```

Expected:

- primary tactic: `RECONNAISSANCE`
- MITRE: `TA0043 - Reconnaissance`

### Credential Access

```bash
FILTER_ACTION=ListAccessKeys MAX_LOGS=1 python3 send_to_kafka.py
```

Expected:

- primary tactic: `CREDENTIAL_ACCESS`
- MITRE: `TA0006 - Credential Access`
- graph-driven escalation may occur
- attack chain should show credential-oriented behavior

### Privilege Escalation

```bash
FILTER_ACTION=AssumeRole MAX_LOGS=1 python3 send_to_kafka.py
```

Expected:

- primary tactic: `PRIVILEGE_ESCALATION`
- MITRE: `TA0004 - Privilege Escalation`
- attack chain can show `Reconnaissance -> Credential Access -> Privilege Escalation`

## Evaluation

Run the offline benchmark:

```bash
cd /Users/geethika/Downloads/llm_mini_final
source venv/bin/activate
python3 evaluate_cases.py
```

This reports:

- baseline risk distribution
- temporal graph-aware risk distribution
- graph-changed events
- curated case accuracy
- attack-chain label checks
- MITRE-enriched predictions for curated cases

## Interpreting Output

Important fields in analyzer and dashboard output:

- `baseline_risk`
- `risk`
- `graph_impact`
- `attack_chain`
- `primary_tactic`
- `primary_mitre`
- `counterfactual`
- `rag_status`

Useful interpretation notes:

- `GRAPH_IMPACT: NONE` does not mean the graph logic failed. It can still detect an attack chain even if the baseline was already `HIGH`.
- `RAG_STATUS: NO_CONTEXT_FOUND` means the event had no prior graph history for that user or IP at that point.
- `RAG_STATUS: USED` means historical graph context was retrieved and applied.

## Current Limitations

- Neo4j history is preloaded from `structured_logs.json`; live Kafka analysis reasons over that historical graph.
- The dataset is cloud-log focused, not a general financial or SQL-log dataset.
- Some dashboard text outside the live event cards may still reflect older demo wording.

## GitHub Repository

Remote:

- [https://github.com/geethika265/cloud-risk-management-graphrag](https://github.com/geethika265/cloud-risk-management-graphrag)
