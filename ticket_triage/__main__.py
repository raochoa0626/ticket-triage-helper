
import argparse
import pandas as pd

RULES = {
    "network": ["router", "switch", "latency", "packet", "vlan", "ospf", "eigrp", "nat", "acl"],
    "security": ["mfa", "iam", "firewall", "blocked", "threat", "malware", "phish", "siem", "sentinel"],
    "access": ["password", "account", "login", "unlock", "group", "permission", "okta", "azure ad"]
}

def classify(text):
    t = text.lower()
    scores = {k:0 for k in RULES}
    for cat, keys in RULES.items():
        for k in keys:
            if k in t:
                scores[cat] += 1
    # pick best category or unknown
    best = max(scores, key=scores.get)
    return best if scores[best] > 0 else "unknown"

def main(argv=None):
    p = argparse.ArgumentParser(description="Ticket triage rules engine")
    p.add_argument("--input", required=True, help="CSV with a 'description' column")
    p.add_argument("--output", required=True, help="Output CSV path")
    args = p.parse_args(argv)

    df = pd.read_csv(args.input)
    if "description" not in df.columns:
        raise SystemExit("Input CSV must include a 'description' column")
    df["category"] = df["description"].astype(str).map(classify)
    df.to_csv(args.output, index=False)

if __name__ == "__main__":
    main()
