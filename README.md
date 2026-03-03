# 🔐 API leaks finder — GitHub Public Push API Key Leak Scanner

**API leaks finder** is a real-time monitoring tool that scans GitHub public push events to detect accidentally exposed API keys and secrets in newly pushed commits.

It combines regex-based detection, entropy analysis, and optional live validation — then logs findings and sends instant Telegram alerts.

🔗 Repository:  
https://github.com/sahilpatel0x01/Multi-API-Leaks-Finder

---

## 🚀 What It Does

- Monitors GitHub public push events (`/events` API)
- Fetches commit diffs using GitHub Compare API
- Scans only added lines in commits
- Filters by relevant file extensions
- Detects secrets using:
  - Regex pattern matching
  - Entropy scoring
  - Git hash exclusion
- Optionally validates detected keys
- Logs findings to file
- Sends Telegram alerts instantly

---

## 🛠 Supported Services

| Provider   | Key Patterns |
|------------|-------------|
| OpenAI     | `sk-...`, `sk-proj-...` |
| Anthropic  | `sk-ant-...`, `sk-ant-api03-...` |
| Google     | `AIzaSy...` |
| Groq       | `gsk_...` |

---

## 🧠 Detection Logic

1. Pull latest 100 public GitHub events  
2. Filter for `PushEvent`  
3. Compare commits (`before...head`)  
4. Extract file patches  
5. Scan added lines only (`+`)  
6. Apply:
   - Regex matching  
   - Minimum entropy threshold  
   - Git hash exclusion  
7. Optionally validate detected keys  
8. Log results & notify  

---

## 📦 Features

- Entropy-based filtering (`MIN_ENTROPY`)
- Smart regex-based detection
- Context-aware matching (`OPENAI_API_KEY=...`)
- Git hash exclusion
- Telegram notifications
- GitHub API rate-limit handling
- Optional live validation
- Lightweight & real-time architecture

---

## ⚙ Configuration

Use `.env` file (recommended):

```env
GITHUB_TOKEN=your_github_token
TELEGRAM_BOT_TOKEN=your_telegram_bot_token
TELEGRAM_CHAT_ID=your_chat_id
VALIDATE_KEYS=false
MIN_ENTROPY=3.6
```

If using direct config:

```python
MIN_ENTROPY = 3.6
VALIDATE_KEYS = False  # Recommended OFF
TELEGRAM_BOT_TOKEN = "YOUR_TOKEN"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"
```

⚠ Enable `VALIDATE_KEYS` only if you have permission to validate keys.

---

## 🚀 Installation

```bash
git clone https://github.com/sahilpatel0x01/Multi-API-Leaks-Finder.git
cd Multi-API-Leaks-Finder
pip install -r requirements.txt
python scanner.py
```

If requirements.txt does not exist:

```bash
pip install requests python-dotenv
```

---

## 📄 Output Example

```text
[Scan: 14-02 1:30PM] [Detected: 2026-03-03 11:42:18]
owner/repo | File: config.py | Service: OpenAI |
Key: sk-xxxx | Entropy: 4.12 | Valid: True
```

---

## 📊 Architecture Overview

```text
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
```

---

## 🔐 Security Notice

- Intended for research and defensive monitoring
- Validate keys only with explicit permission
- Avoid abusing provider APIs
- Respect GitHub API rate limits
- Never commit real tokens or credentials

---

## 🧪 Roadmap / Improvements

- Async version (high performance)
- SQLite / PostgreSQL logging
- Webhook-based ingestion
- GitHub Enterprise support
- Slack / Discord alerts
- Docker container
- Dashboard (FastAPI + React)
- Historical repository scanning mode

---

## 🏷 Suggested GitHub Topics

```
security
infosec
github
secret-scanner
api-keys
osint
cybersecurity
entropy-analysis
telegram-bot
```

---

## 📜 License

MIT License
