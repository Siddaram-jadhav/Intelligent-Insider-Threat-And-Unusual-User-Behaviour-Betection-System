import json
import os
import smtplib
import threading
import urllib.request
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
INSTANCE_DIR = BASE_DIR / 'instance'
SETTINGS_FILE = INSTANCE_DIR / 'notification_settings.json'
LOGS_FILE = INSTANCE_DIR / 'notification_logs.jsonl'


def get_notification_settings():
    """Load notification channel settings from runtime JSON with .env fallbacks."""
    defaults = {
        'alarm_enabled': True,
        'webhook_url': os.getenv('ALERT_WEBHOOK_URL', ''),
        'telegram_bot_token': os.getenv('TELEGRAM_BOT_TOKEN', ''),
        'telegram_chat_id': os.getenv('TELEGRAM_CHAT_ID', ''),
        'email_enabled': os.getenv('ALERT_EMAIL_ENABLED', 'False').lower() in ('true', '1', 'yes'),
        'smtp_host': os.getenv('SMTP_HOST', 'smtp.gmail.com'),
        'smtp_port': int(os.getenv('SMTP_PORT', 587)),
        'smtp_user': os.getenv('SMTP_USER', ''),
        'smtp_password': os.getenv('SMTP_PASSWORD', ''),
        'recipient_email': os.getenv('ALERT_RECIPIENT_EMAIL', ''),
    }
    if SETTINGS_FILE.exists():
        try:
            saved = json.loads(SETTINGS_FILE.read_text(encoding='utf-8'))
            defaults.update({k: v for k, v in saved.items() if v is not None})
        except Exception:
            pass
    return defaults


def save_notification_settings(new_settings):
    """Persist notification channel settings to instance/notification_settings.json."""
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    current = get_notification_settings()
    current.update(new_settings)
    SETTINGS_FILE.write_text(json.dumps(current, indent=2), encoding='utf-8')
    return current


def _append_log(entry):
    """Append a notification dispatch record (keeping most recent 100 entries)."""
    try:
        INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
        lines = []
        if LOGS_FILE.exists():
            lines = LOGS_FILE.read_text(encoding='utf-8').splitlines()
        lines.append(json.dumps(entry))
        if len(lines) > 100:
            lines = lines[-100:]
        LOGS_FILE.write_text("\n".join(lines) + "\n", encoding='utf-8')
    except Exception:
        pass


def get_recent_notification_logs(limit=15):
    """Return latest notification dispatch logs newest-first."""
    if not LOGS_FILE.exists():
        return []
    try:
        lines = [ln for ln in LOGS_FILE.read_text(encoding='utf-8').splitlines() if ln.strip()]
        parsed = [json.loads(ln) for ln in lines]
        return list(reversed(parsed[-limit:]))
    except Exception:
        return []


def _send_webhook(webhook_url, title, message_text, payload_meta):
    """Send alert message to ntfy.sh, Discord, Slack, or generic JSON webhook."""
    try:
        lower = webhook_url.lower()
        if 'ntfy.sh' in lower:
            req = urllib.request.Request(
                webhook_url,
                data=message_text.encode('utf-8'),
                headers={
                    'Title': title,
                    'Priority': 'urgent' if payload_meta.get('risk_category') in ('Critical', 'High') else 'default',
                    'Tags': 'rotating_light,shield'
                },
                method='POST'
            )
        elif 'discord.com/api/webhooks' in lower or 'discordapp.com/api/webhooks' in lower:
            body = json.dumps({'content': f"**{title}**\n```{message_text}```"}).encode('utf-8')
            req = urllib.request.Request(webhook_url, data=body, headers={'Content-Type': 'application/json'}, method='POST')
        else:
            body = json.dumps({
                'text': f"{title}\n{message_text}",
                'title': title,
                'message': message_text,
                **payload_meta
            }).encode('utf-8')
            req = urllib.request.Request(webhook_url, data=body, headers={'Content-Type': 'application/json'}, method='POST')

        with urllib.request.urlopen(req, timeout=8) as resp:
            return True, f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)


def _send_telegram(bot_token, chat_id, title, message_text):
    """Send alert message via Telegram Bot API."""
    try:
        api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = json.dumps({
            'chat_id': chat_id,
            'text': f"🚨 {title}\n\n{message_text}"
        }).encode('utf-8')
        req = urllib.request.Request(api_url, data=payload, headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=8) as resp:
            return True, f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)


def _send_email(cfg, subject, message_text):
    """Send alert message via SMTP email."""
    try:
        msg = MIMEText(message_text, 'plain', 'utf-8')
        msg['Subject'] = subject
        msg['From'] = cfg['smtp_user']
        msg['To'] = cfg['recipient_email']

        port = int(cfg.get('smtp_port', 587))
        if port == 465:
            with smtplib.SMTP_SSL(cfg['smtp_host'], port, timeout=10) as server:
                server.login(cfg['smtp_user'], cfg['smtp_password'])
                server.send_message(msg)
        else:
            with smtplib.SMTP(cfg['smtp_host'], port, timeout=10) as server:
                server.starttls()
                server.login(cfg['smtp_user'], cfg['smtp_password'])
                server.send_message(msg)
        return True, "Email sent"
    except Exception as exc:
        return False, str(exc)


def _dispatch_external(cfg, title, message_text, payload_meta):
    """Dispatch configured external messages in background thread."""
    results = []

    if cfg.get('webhook_url'):
        ok, info = _send_webhook(cfg['webhook_url'].strip(), title, message_text, payload_meta)
        results.append({'channel': 'Webhook', 'ok': ok, 'info': info})

    if cfg.get('telegram_bot_token') and cfg.get('telegram_chat_id'):
        ok, info = _send_telegram(
            cfg['telegram_bot_token'].strip(),
            cfg['telegram_chat_id'].strip(),
            title,
            message_text
        )
        results.append({'channel': 'Telegram', 'ok': ok, 'info': info})

    if cfg.get('email_enabled') and cfg.get('smtp_user') and cfg.get('smtp_password') and cfg.get('recipient_email'):
        ok, info = _send_email(cfg, title, message_text)
        results.append({'channel': 'Email', 'ok': ok, 'info': info})

    for res in results:
        _append_log({
            'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            'channel': res['channel'],
            'status': 'SENT' if res['ok'] else 'FAILED',
            'detail': res['info'],
            'summary': title,
            'username': payload_meta.get('username', '-')
        })


def send_anomaly_notification(activity, anomaly_result, risk_result, alert=None):
    """
    Triggers Admin SOC alarm logging and dispatches external messages (Webhook/Telegram/Email)
    whenever an anomaly or security alert is detected.
    """
    cfg = get_notification_settings()
    if not cfg.get('alarm_enabled', True):
        return

    username = activity.user.username if activity.user else 'Unknown'
    department = activity.user.department if activity.user else 'General'
    risk_score = risk_result.get('risk_score', 0.0)
    risk_category = risk_result.get('risk_category', 'Medium')
    reasons = risk_result.get('reasons', [])
    reason_str = "; ".join(reasons) if reasons else "Statistical anomaly isolated by ML model"

    title = f"[INSIDER THREAT ALARM] {risk_category.upper()} Risk ({risk_score:.1f}/100) - {username}"
    message_text = (
        f"User: {username} ({department})\n"
        f"Event: {activity.activity_type} on '{activity.resource_name or '-'}'\n"
        f"Risk Score: {risk_score:.1f}/100 ({risk_category})\n"
        f"IP Address: {activity.ip_address}\n"
        f"Time: {activity.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC') if activity.timestamp else 'Now'}\n"
        f"Reason: {reason_str}"
    )

    # Always log the in-app SOC Alarm & Toast broadcast
    _append_log({
        'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
        'channel': 'SOC Alarm & Popup',
        'status': 'TRIGGERED',
        'detail': f"Alert #{alert.id}" if alert else f"Activity #{activity.id}",
        'summary': title,
        'username': username
    })

    payload_meta = {
        'username': username,
        'department': department,
        'activity_type': activity.activity_type,
        'resource_name': activity.resource_name,
        'risk_score': risk_score,
        'risk_category': risk_category,
        'alert_id': alert.id if alert else None,
        'activity_id': activity.id
    }

    has_external = bool(
        cfg.get('webhook_url')
        or (cfg.get('telegram_bot_token') and cfg.get('telegram_chat_id'))
        or (cfg.get('email_enabled') and cfg.get('smtp_user') and cfg.get('recipient_email'))
    )
    if has_external:
        t = threading.Thread(target=_dispatch_external, args=(cfg, title, message_text, payload_meta), daemon=True)
        t.start()


def send_test_notification(admin_username='admin'):
    """Dispatches a manual test message across all configured notification channels."""
    cfg = get_notification_settings()
    now_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    title = "[TEST ALARM] Insider Threat Notification Check"
    message_text = (
        f"Triggered by: {admin_username}\n"
        f"Time: {now_str}\n"
        f"Message: Real-time anomaly alarm & external messaging pipeline is active."
    )
    _append_log({
        'timestamp': now_str,
        'channel': 'SOC Alarm & Popup (Test)',
        'status': 'TRIGGERED',
        'detail': 'Manual test alarm',
        'summary': title,
        'username': admin_username
    })

    payload_meta = {
        'username': admin_username,
        'risk_category': 'High',
        'risk_score': 75.0
    }
    _dispatch_external(cfg, title, message_text, payload_meta)
    return True
