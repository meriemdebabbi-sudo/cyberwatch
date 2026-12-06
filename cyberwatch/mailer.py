"""SMTP delivery. Credentials come from environment variables (or a .env file), never from config.yaml.

Gmail:   SMTP_HOST=smtp.gmail.com  SMTP_PORT=587  + an App Password (Google account > Security > App passwords)
Outlook: SMTP_HOST=smtp.office365.com SMTP_PORT=587
Port 465 uses implicit TLS, anything else uses STARTTLS.
"""
from __future__ import annotations

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path


class MailConfigError(RuntimeError):
    pass


def _env(name: str, required: bool = True, default: str | None = None) -> str | None:
    v = os.getenv(name, default)
    if required and not v:
        raise MailConfigError(f"missing environment variable {name}")
    return v


def send(subject: str, html: str, text: str, attachments: list[Path] | None = None) -> list[str]:
    host = _env("SMTP_HOST")
    port = int(_env("SMTP_PORT", default="587"))
    user = _env("SMTP_USER", required=False)
    password = _env("SMTP_PASSWORD", required=False)
    sender = _env("MAIL_FROM", required=False) or user
    recipients = [r.strip() for r in (_env("MAIL_TO") or "").split(",") if r.strip()]
    if not sender:
        raise MailConfigError("set MAIL_FROM or SMTP_USER")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1])
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    for p in attachments or []:
        p = Path(p)
        maintype, subtype = {"html": ("text", "html"), "json": ("application", "json"),
                             "txt": ("text", "plain")}.get(p.suffix.lstrip("."), ("application", "octet-stream"))
        msg.add_attachment(p.read_bytes(), maintype=maintype, subtype=subtype, filename=p.name)

    ctx = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=60)
    else:
        server = smtplib.SMTP(host, port, timeout=60)
        server.ehlo()
        server.starttls(context=ctx)
        server.ehlo()
    try:
        if user and password:
            server.login(user, password)
        server.send_message(msg)
    finally:
        server.quit()
    return recipients
