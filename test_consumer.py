from kafka import KafkaConsumer
import json

consumer = KafkaConsumer(
    "raw_logs",
    bootstrap_servers="localhost:9092",
    value_deserializer=lambda m: json.loads(m.decode("utf-8"))
)

print("Listening to Kafka...")

count = 0

for msg in consumer:
    print("Received:", msg.value)
    count += 1

    if count == 10:
        break