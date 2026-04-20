# Cloud Risk Management Using GraphRAG

This project presents a cloud risk management pipeline for AWS CloudTrail logs using Kafka, Neo4j, and graph-aware risk analysis.

## Features

- CloudTrail log preprocessing
- Kafka-based log streaming
- Neo4j knowledge graph construction
- Graph-context-aware risk analysis
- Live dashboard for risk visualization

## Tech Stack

- Python
- Kafka
- Neo4j
- HTML/CSS dashboard

## Current Status

This repository contains the current working prototype with:

- structured log preprocessing
- graph population
- live analyzer feed
- dashboard-based visualization

## Environment Variables

Create a local `.env` or export these in your shell before running the project:

- `NEO4J_URI`
- `NEO4J_USERNAME`
- `NEO4J_PASSWORD`
- `GOOGLE_API_KEY`
- `GEMINI_MODEL`

## Run

1. Start Neo4j
2. Start Kafka
3. Run:
   - `python neo4j_graph.py`
   - `python risk_analyzer.py`
   - `python send_to_kafka.py`
4. Open dashboard:
   - `python3 -m http.server 8000`
   - visit `http://localhost:8000/demo_dashboard.html`
