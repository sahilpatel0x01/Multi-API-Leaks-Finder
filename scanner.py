import os
import re
import time
import math
import requests
from dotenv import load_dotenv
from collections import deque, Counter

# ──────────────────────────────────────────────
# LOAD ENV
# ──────────────────────────────────────────────

load_dotenv()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

VALIDATE_KEYS = os.getenv("VALIDATE_KEYS", "false").lower() == "true"
MIN_ENTROPY = float(os.getenv("MIN_ENTROPY", "3.6"))

OUTPUT_FILE = "leaked2.txt"
SEEN_EVENTS = deque(maxlen=3000)

# ──────────────────────────────────────────────
# HEADERS
# ──────────────────────────────────────────────

HEADERS = {
    "User-Agent": "GitHub-Secret-Scanner",
    "Accept": "application/vnd.github+json",
}

if GITHUB_TOKEN:
    HEADERS["Authorization"] = f"Bearer {GITHUB_TOKEN}"

# ──────────────────────────────────────────────
# PATTERNS
# ──────────────────────────────────────────────

PATTERNS = [
    (r"sk-[a-zA-Z0-9]{45,55}", "OpenAI"),
    (r"sk-proj-[a-zA-Z0-9_-]{100,170}", "OpenAI Project"),
    (r"sk-ant-[a-zA-Z0-9_-]{70,110}", "Anthropic"),
    (r"AIzaSy[A-Za-z0-9_-]{33}", "Google"),
    (r"gsk_[a-zA-Z0-9]{45,60}", "Groq"),
]

ALLOWED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java",
    ".go", ".rb", ".php", ".sh", ".env",
    ".yml", ".yaml", ".json", ".ini",
    ".cfg", ".conf", ".toml", ".md", ".txt"
}

# ──────────────────────────────────────────────
# UTILITIES
# ──────────────────────────────────────────────

def calculate_entropy(s: str) -> float:
    if len(s) < 20:
        return 0.0
    counter = Counter(s)
    probs = [c / len(s) for c in counter.values()]
    return -sum(p * math.log2(p) for p in probs if p > 0)


def send_telegram(message: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
    }

    try:
        requests.post(url, data=payload, timeout=7)
    except Exception:
        pass


def validate_key(service: str, key: str):
    if not VALIDATE_KEYS:
        return "Validation disabled"

    try:
        if service == "OpenAI":
            r = requests.get(
                "https://api.openai.com/v1/models",
                headers={"Authorization": f"Bearer {key}"},
                timeout=7,
            )
            return r.status_code == 200

        if service == "Anthropic":
            r = requests.get(
                "https://api.anthropic.com/v1/models",
                headers={"x-api-key": key},
                timeout=7,
            )
            return r.status_code == 200

        if service == "Groq":
            r = requests.get(
                "https://api.groq.com/openai/v1/models",
                headers={"Authorization": f"Bearer {key}"},
                timeout=7,
            )
            return r.status_code == 200

        if service == "Google":
            r = requests.get(
                f"https://generativelanguage.googleapis.com/v1beta/models?key={key}",
                timeout=7,
            )
            return r.status_code == 200

    except Exception:
        return "Validation error"

    return "Unknown service"

# ──────────────────────────────────────────────
# SCANNING LOGIC
# ──────────────────────────────────────────────

def scan_diff(diff_text, filename, commit_url):
    if not any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS):
        return []

    findings = []

    for line in diff_text.splitlines():
        if not line.startswith("+"):
            continue

        content = line[1:].strip()

        for pattern, service in PATTERNS:
            matches = re.findall(pattern, content)
            for key in matches:

                if len(key) < 32:
                    continue

                if re.match(r"^[0-9a-fA-F]{40,}$", key):
                    continue

                entropy = calculate_entropy(key)
                if entropy < MIN_ENTROPY:
                    continue

                valid = validate_key(service, key)

                findings.append({
                    "service": service,
                    "key": key,
                    "file": filename,
                    "commit": commit_url,
                    "entropy": entropy,
                    "valid": valid,
                })

    return findings


def process_push_event(event):
    payload = event.get("payload", {})
    if "head" not in payload or "before" not in payload:
        return

    repo = event["repo"]["name"]
    head = payload["head"]
    before = payload["before"]

    compare_url = f"https://api.github.com/repos/{repo}/compare/{before}...{head}"

    r = requests.get(compare_url, headers=HEADERS, timeout=10)
    if r.status_code != 200:
        return

    data = r.json()

    for file in data.get("files", []):
        if "patch" not in file:
            continue

        findings = scan_diff(
            file["patch"],
            file["filename"],
            data.get("html_url", ""),
        )

        for item in findings:
            log_line = (
                f"{repo} | {item['file']} | {item['service']} | "
                f"{item['key']} | Entropy:{item['entropy']:.2f} | "
                f"Valid:{item['valid']} | {item['commit']}\n"
            )

            with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
                f.write(log_line)

            send_telegram(
                f"<b>Leak Detected</b>\n\n"
                f"Service: {item['service']}\n"
                f"Key: <code>{item['key']}</code>\n"
                f"Repo: {repo}\n"
                f"File: {item['file']}\n"
                f"Valid: {item['valid']}\n"
                f"{item['commit']}"
            )


# ──────────────────────────────────────────────
# MAIN LOOP
# ──────────────────────────────────────────────

def main():
    print("GitHub Public Push Secret Scanner")
    print(f"Validation: {VALIDATE_KEYS}")
    print("Scanning...\n")

    while True:
        try:
            r = requests.get(
                "https://api.github.com/events",
                params={"per_page": 100},
                headers=HEADERS,
                timeout=12,
            )

            if r.status_code != 200:
                time.sleep(30)
                continue

            events = r.json()

            for event in reversed(events):
                eid = event.get("id")
                if eid in SEEN_EVENTS:
                    continue
                SEEN_EVENTS.append(eid)

                if event.get("type") == "PushEvent":
                    process_push_event(event)

            time.sleep(8)

        except KeyboardInterrupt:
            break
        except Exception:
            time.sleep(30)


if __name__ == "__main__":
    main()
