# Threat Intel Brief

Personal cyber threat intel dashboard for **FinTech** and **ITSM**. It pulls open-source intel
(security news RSS, CISA KEV, NVD, TweetFeed, abuse.ch ThreatFox and Feodo Tracker, Wiz Research), scores each
bulletin by risk and relevance into Critical / High / Medium / Low, and works as an installable phone app.

## Phone app
Open the GitHub Pages site in Safari → Share → **Add to Home Screen**.
A GitHub Actions job rebuilds the data every 3 hours.

## Change what it tracks
Edit [`profile.json`](profile.json) (vendors, products, threat actors, keywords, industries,
thresholds). Pushing the change rebuilds the site.

## Refresh now
Actions tab → **Update threat intel** → Run workflow, or `gh workflow run update.yml`.

## Run locally (live refresh, editable profile)
```bash
python3 server.py
```
Then open http://127.0.0.1:8765. Standard library only, Python 3.7+.
Malware data comes from TweetFeed (no key needed). ThreatFox is added when a free abuse.ch Auth-Key is set (https://auth.abuse.ch/) in `ABUSECH_AUTH_KEY`.
Optional: set `NVD_API_KEY` (locally, or as a repository secret) for higher NVD rate limits.
