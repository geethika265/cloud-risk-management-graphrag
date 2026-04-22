from kafka import KafkaProducer
import json
import os
import time

JSON_FILE = "structured_logs.json"
TOPIC = "raw_logs"
BOOTSTRAP_SERVERS = "localhost:9092"
MAX_LOGS = int(os.getenv("MAX_LOGS", "0"))
FILTER_RISK = os.getenv("FILTER_RISK", "").strip().upper()
FILTER_ACTION = os.getenv("FILTER_ACTION", "").strip()
FILTER_USER = os.getenv("FILTER_USER", "").strip()
START_INDEX = int(os.getenv("START_INDEX", "0"))
END_INDEX = int(os.getenv("END_INDEX", "0"))
SEND_INTERVAL_SECONDS = float(os.getenv("SEND_INTERVAL_SECONDS", "0"))
STRIP_PRECOMPUTED_RISK = os.getenv("STRIP_PRECOMPUTED_RISK", "true").lower() == "true"

def load_logs(filepath: str):
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"{filepath} not found. Run preprocess_logs.py first.")

    with open(filepath, "r") as f:
        logs = json.load(f)

    if not isinstance(logs, list):
        raise ValueError("structured_logs.json must contain a list of log objects.")

    return logs


def select_logs(logs):
    selected = list(enumerate(logs))

    if FILTER_RISK:
        selected = [
            (index, log)
            for index, log in selected
            if log.get("risk_level", "").upper() == FILTER_RISK
        ]

    if FILTER_ACTION:
        selected = [
            (index, log)
            for index, log in selected
            if log.get("action") == FILTER_ACTION
        ]

    if FILTER_USER:
        selected = [
            (index, log)
            for index, log in selected
            if log.get("user") == FILTER_USER
        ]

    if START_INDEX > 0:
        selected = selected[START_INDEX:]

    if END_INDEX > 0:
        selected = selected[:END_INDEX]

    if MAX_LOGS > 0:
        selected = selected[:MAX_LOGS]

    return selected


def prepare_log_for_stream(index, log):
    outgoing = dict(log)
    outgoing["event_index"] = index
    if STRIP_PRECOMPUTED_RISK:
        outgoing.pop("risk_level", None)
    return outgoing

def main():
    logs = load_logs(JSON_FILE)
    selected_logs = select_logs(logs)
    print(f"Loaded {len(logs)} structured logs.")
    print(f"Selected {len(selected_logs)} logs for topic '{TOPIC}'.")
    if FILTER_USER:
        print(f"User filter applied: {FILTER_USER}")
    if START_INDEX > 0 or END_INDEX > 0:
        print(f"Selection window: start={START_INDEX}, end={'all' if END_INDEX <= 0 else END_INDEX}")
    if SEND_INTERVAL_SECONDS > 0:
        print(f"Realtime replay enabled: sending one log every {SEND_INTERVAL_SECONDS:.1f} seconds.")
    if STRIP_PRECOMPUTED_RISK:
        print("Streaming mode: producer will not send precomputed risk_level; analyzer will generate risk live.")

    producer = KafkaProducer(
        bootstrap_servers=BOOTSTRAP_SERVERS,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        linger_ms=5,
        acks="all",
        retries=3
    )

    sent_count = 0

    try:
        for i, log in enumerate(selected_logs, start=1):
            event_index, raw_log = log
            outgoing_log = prepare_log_for_stream(event_index, raw_log)
            future = producer.send(TOPIC, outgoing_log)
            future.get(timeout=10)  # ensures message was sent
            sent_count += 1

            # Print only some messages, not huge streams
            if i <= 10 or i % 1000 == 0:
                print(f"Sent {i}: {outgoing_log}")

            if SEND_INTERVAL_SECONDS > 0 and i < len(selected_logs):
                time.sleep(SEND_INTERVAL_SECONDS)

        producer.flush()
        print(f"\nAll logs sent successfully. Total sent: {sent_count}")

    except Exception as e:
        print(f"Error while sending logs: {e}")

    finally:
        producer.close()

if __name__ == "__main__":
    main()
