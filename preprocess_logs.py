import pandas as pd
import json

# -----------------------------
# Step 1: Load dataset
# -----------------------------
file_path = "dec12_18features.csv"
df = pd.read_csv(file_path)

print("Original shape:", df.shape)
print("Columns:", df.columns.tolist())

# -----------------------------
# Step 2: Keep only useful columns
# -----------------------------
required_cols = [
    "eventTime",
    "sourceIPAddress",
    "userIdentityuserName",
    "eventName",
    "eventSource",
    "awsRegion",
    "errorCode"
]

df = df[required_cols]

# Rename columns
df = df.rename(columns={
    "eventTime": "timestamp",
    "sourceIPAddress": "ip",
    "userIdentityuserName": "user",
    "eventName": "action",
    "eventSource": "service",
    "awsRegion": "region",
    "errorCode": "error"
})

# -----------------------------
# Step 3: Clean basic missing data
# -----------------------------
df = df.dropna(subset=["ip", "action", "service"])

df["user"] = df["user"].fillna("Unknown")
df["error"] = df["error"].fillna("NoError")
df["region"] = df["region"].fillna("UnknownRegion")

print("After cleaning:", df.shape)

# -----------------------------
# Step 4: Filter relevant logs
# -----------------------------
important_actions = [
    "AssumeRole",
    "CreateAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachRolePolicy",
    "CreateUser",
    "DeleteUser",
    "ListUsers",
    "ListRoles",
    "ListAccessKeys",
    "GetUser",
    "GetBucketPolicy",
    "PutBucketPolicy",
    "GetBucketAcl",
    "GetBucketCors",
    "GetBucketLifecycle",
    "GetObject",
    "PutObject",
    "ListBuckets",
    "RunInstances",
    "StopInstances",
    "DescribeInstances",
    "DescribeSnapshots",
    "CopySnapshot",
    "CreateVolume",
    "ConsoleLogin",
    "CreateSecurityGroup",
    "DescribeInstanceStatus"
]

filtered_actions = df[df["action"].isin(important_actions)]
filtered_errors = df[df["error"] != "NoError"]

filtered_df = pd.concat([filtered_actions, filtered_errors]).drop_duplicates()

# If less than 10k, add extra rows from cleaned data
if len(filtered_df) < 10000:
    extra_needed = 10000 - len(filtered_df)
    remaining_df = df[~df.index.isin(filtered_df.index)]
    extra_df = remaining_df.sample(
        n=min(extra_needed, len(remaining_df)),
        random_state=42
    )
    filtered_df = pd.concat([filtered_df, extra_df]).drop_duplicates()

print("After relevance filtering:", filtered_df.shape)

# -----------------------------
# Step 5: Limit to 10,000 rows
# -----------------------------
if len(filtered_df) > 10000:
    filtered_df = filtered_df.sample(n=10000, random_state=42)

print("Final filtered shape:", filtered_df.shape)

# -----------------------------
# Step 6: Convert timestamp and sort
# -----------------------------
filtered_df["timestamp"] = pd.to_datetime(filtered_df["timestamp"], errors="coerce")
filtered_df = filtered_df.dropna(subset=["timestamp"])
filtered_df = filtered_df.sort_values("timestamp")

# -----------------------------
# Step 7: Add time window (5 min)
# -----------------------------
filtered_df["time_window"] = filtered_df["timestamp"].dt.floor("5min")

# -----------------------------
# Step 8: Clean / normalize IP
# -----------------------------
def clean_ip(ip_value):
    """
    Normalize unusual IP-like strings into a safer dotted format.
    Examples:
      '9.145' -> '9.145.0.0'
      '255.253' -> '255.253.0.0'
      'Unknown' -> 'Unknown'
    """
    ip_str = str(ip_value).strip()

    if ip_str.lower() == "unknown" or ip_str == "":
        return "Unknown"

    parts = ip_str.split(".")
    cleaned_parts = []

    for p in parts:
        try:
            # Handle numeric strings safely
            num = int(float(p))
            # Clamp into valid octet range
            num = max(0, min(255, num))
            cleaned_parts.append(str(num))
        except ValueError:
            cleaned_parts.append("0")

    while len(cleaned_parts) < 4:
        cleaned_parts.append("0")

    return ".".join(cleaned_parts[:4])

filtered_df["ip"] = filtered_df["ip"].apply(clean_ip)

# -----------------------------
# Step 9: Add risk level
# -----------------------------
def detect_risk(row):
    high_risk_actions = {
        "CreateAccessKey",
        "AttachUserPolicy",
        "PutUserPolicy",
        "AttachRolePolicy",
        "CreateUser",
        "DeleteUser",
        "AssumeRole",
        "PutBucketPolicy",
        "CreateSecurityGroup"
    }

    medium_risk_actions = {
        "RunInstances",
        "StopInstances",
        "CreateVolume",
        "GetObject",
        "PutObject",
        "ListAccessKeys",
        "ListUsers",
        "ListRoles"
    }

    if row["action"] in high_risk_actions:
        return "HIGH"

    if row["error"] != "NoError":
        return "MEDIUM"

    if row["action"] in medium_risk_actions:
        return "MEDIUM"

    return "LOW"

filtered_df["risk_level"] = filtered_df.apply(detect_risk, axis=1)

# -----------------------------
# Step 10: Reorder columns
# -----------------------------
filtered_df = filtered_df[
    [
        "timestamp",
        "time_window",
        "user",
        "ip",
        "action",
        "service",
        "region",
        "error",
        "risk_level"
    ]
]

# -----------------------------
# Step 11: Save filtered CSV
# -----------------------------
filtered_df.to_csv("filtered_logs.csv", index=False)
print("Saved filtered_logs.csv")

# -----------------------------
# Step 12: Convert to structured JSON
# -----------------------------
structured_logs = []

for _, row in filtered_df.iterrows():
    log = {
        "timestamp": str(row["timestamp"]),
        "time_window": str(row["time_window"]),
        "user": str(row["user"]),
        "ip": str(row["ip"]),
        "action": str(row["action"]),
        "service": str(row["service"]),
        "region": str(row["region"]),
        "error": str(row["error"]),
        "risk_level": str(row["risk_level"])
    }
    structured_logs.append(log)

with open("structured_logs.json", "w") as f:
    json.dump(structured_logs, f, indent=2)

print("Saved structured_logs.json")

# -----------------------------
# Step 13: Show sample output
# -----------------------------
print("\nSample structured log:")
print(structured_logs[0] if structured_logs else "No logs found")

print("\nRisk level distribution:")
print(filtered_df["risk_level"].value_counts())

print("\nPreview of filtered dataframe:")
print(filtered_df.head())