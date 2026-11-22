"""Drop the researcher's own sessions from a GenShells log.
Usage: python analysis/filter_own_sessions.py IN.jsonl OUT.jsonl [exclude_tokens.txt]
A session is dropped if its username is a marker username or its ip_token is listed."""
import json, sys

MARKER_USERS = {"veeratest"}

def main():
    src, dst = sys.argv[1], sys.argv[2]
    tokens = set()
    if len(sys.argv) > 3:
        with open(sys.argv[3]) as f:
            tokens = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    kept = dropped = 0
    with open(src) as fin, open(dst, "w") as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d.get("username") in MARKER_USERS or d.get("ip_token") in tokens:
                dropped += 1
                continue
            fout.write(line + "\n")
            kept += 1
    print(f"kept {kept}, dropped {dropped}")

if __name__ == "__main__":
    main()
