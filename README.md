# leaksfinder - GitHub Public Push API Key Leak Scanner
A real-time monitoring tool that scans GitHub public push events for accidentally exposed API keys and secrets.
It detects high-entropy credential patterns, validates them (optional), logs findings, and sends Telegram alerts instantly.
🔍 What It Does
Monitors GitHub public push events (/events API)
Fetches commit diffs
Scans only relevant file types
Uses:
Regex pattern matching
Entropy scoring
Git hash filtering
Optionally validates detected keys against provider APIs
Logs results to file
Sends Telegram alert for each detection
🛠 Supported Services
Provider
Key Pattern
OpenAI
sk-..., sk-proj-...
Anthropic
sk-ant-..., sk-ant-api03-...
Google
AIzaSy...
Groq
gsk_...
🧠 Detection Logic
Pull latest 100 public GitHub events
Filter for PushEvent
Compare commits (before...head)
Scan added lines only (+)
Apply:
Regex matching
Minimum entropy threshold
Hash exclusion
Validate key (optional)
Log & notify
📦 Features
Entropy-based filtering (MIN_ENTROPY)
Smart pattern matching
Context-aware detection (OPENAI_API_KEY=...)
Git hash exclusion
Telegram notifications
Rate-limit handling
Live key validation toggle
⚙ Configuration
Edit the CONFIG section:
Python
Copy code
MIN_ENTROPY = 3.6
VALIDATE_KEYS = False  # Recommended OFF
TELEGRAM_BOT_TOKEN = "YOUR_TOKEN"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"
🚀 Installation
Bash
Copy code
git clone https://github.com/sahilpatel0x01/leaksfinder.git
cd leaksfinder
pip install requests
python scanner.py
📄 Output Example
Copy code

[Scan: 14-02 1:30PM] [Detected: 2026-03-03 11:42:18]
owner/repo | File: config.py | Service: OpenAI |
Key: sk-xxxx | Entropy: 4.12 | Valid: True
🔐 Security Notice
Intended for research and defensive monitoring
Only validate keys if you have permission
Avoid abusing provider APIs
Respect GitHub API rate limits
📊 Architecture Overview
Copy code

GitHub Public Events API
        ↓
PushEvent Filter
        ↓
Commit Compare API
        ↓
Patch Extraction
        ↓
Regex + Entropy Analysis
        ↓
Optional Validation
        ↓
Log + Telegram Alert
🧪 Recommended Improvements
If you want this to look serious:
Add multiprocessing
Add SQLite storage
Add webhook mode
Add GitHub Enterprise support
Add Slack/Discord alerts
Dockerize it
Add dashboard (FastAPI + React)
Add historical scanning mode
