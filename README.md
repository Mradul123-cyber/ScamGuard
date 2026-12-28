<p align="center"><img src="logo.png" alt="ScamGuard" width="126"></p>

# ScamGuard

I kept seeing fake MrBeast giveaways in Discord servers. The pitch was often inside a screenshot. A text filter could miss the entire offer, and another account could repost a resized copy.

ScamGuard is a Python Discord bot that checks images, reports the evidence to moderators and responds according to risk.

## Try the resized-image demo

Use Python 3.11 in a fresh virtual environment. No Discord token, real server, Tesseract executable or live data is needed for this demo.

```sh
python -m venv .venv
# Activate with .venv/Scripts/Activate.ps1 on Windows PowerShell
# On macOS or Linux use source .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
```

The demo creates an image in memory, marks it as a known scam, halves its dimensions and runs the repost through the [detection pipeline](detection/pipeline.py). The file comparison returns false. The perceptual match still triggers a critical result. The example tests recognition of an already flagged image. It skips first-time classification and sends no Discord messages.

## How a post is handled

1. The [image queue](detection/queue_worker.py) passes the attachment to the [matching logic](detection/deduplicator.py). An exact match or a close visual match can avoid repeating image analysis.
2. For new images the bot combines [OCR and visual checks](detection/image_analyzer.py) with [posting behaviour](detection/behavioral_scorer.py).
3. The [moderation code](bot/moderation.py) uses the risk level to log, notify moderators or remove a message. A critical match can trigger a ten-minute timeout. Repeated strikes can lead to a ban.
4. Moderators can use the event ID to flag a false positive. Similar-looking graphics can be legitimate. A score is a rule-based signal, not a measured probability of fraud.

## Testing and live setup

Run `python -m pytest -q` to exercise the detection rules and pipeline. Install Tesseract OCR with English language data for text extraction on new images.

For an isolated Discord test server, copy `.env.example` to `.env`, set a bot token and an independent dashboard secret, and enable Message Content and Server Members intents. Review [commands](bot/commands.py) and the moderation permissions first. Run `python main.py` only when ready to allow real moderation actions.

The dashboard at `http://127.0.0.1:8080` displays recent events. Keep it local because the HTML view can show server data without authentication. Keep tokens, databases and message logs private.
