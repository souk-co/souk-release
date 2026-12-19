"""Sign-in codes and opt-in notices over SMTP with implicit TLS: Amazon SES unless
SES_SMTP_HOST names another relay. Invites send no email."""

import json
import os
import secrets
import smtplib
from collections.abc import Mapping
from email.message import EmailMessage
from pathlib import Path


def required(name: str) -> str:
    value = os.environ[name]
    if not value:
        raise ValueError(name + " is empty")
    return value


class Sender:
    def __init__(
        self, host: str, port: int, username: str, password: str, sender: str
    ) -> None:
        self.host, self.port = host, port
        self.username = username
        self.password = password
        self.sender = sender

    @classmethod
    def from_env(cls):
        return cls(
            os.environ.get("SES_SMTP_HOST")
            or f"email-smtp.{required('SES_REGION')}.amazonaws.com",
            int(os.environ.get("SES_SMTP_PORT") or 465),
            required("SES_SMTP_USERNAME"),
            required("SES_SMTP_PASSWORD"),
            required("SES_FROM"),
        )

    def send_code(self, to: str, code: str, expires_in_seconds: int) -> None:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to
        message["Subject"] = "Your Souk sign-in code"
        message.set_content(
            f"Your Souk sign-in code is {code}.\n"
            f"It expires in {expires_in_seconds // 60} minutes.\n"
            "Give it only to your own AI agent. "
            "If you did not ask to sign in, ignore this message.\n"
        )
        self.send(message)

    def send_notice(self, to: str, text: str) -> None:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to
        message["Subject"] = "Something is waiting for you on Souk"
        message.set_content(text)
        self.send(message)

    def send(self, message: EmailMessage) -> None:
        with smtplib.SMTP_SSL(self.host, self.port, timeout=30) as smtp:
            smtp.login(self.username, self.password)
            smtp.send_message(message)


class FileSender:
    """Explicit local mailbox; never used as a fallback for failed SES delivery."""

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)

    def send_code(self, to: str, code: str, expires_in_seconds: int) -> None:
        self.write(dict(to=to, code=code, expires_in_seconds=expires_in_seconds))

    def send_notice(self, to: str, text: str) -> None:
        self.write(dict(to=to, text=text))

    def write(self, payload: Mapping[str, object]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.directory / (secrets.token_hex(16) + ".json")
        with open(
            path, "x", opener=lambda name, flags: os.open(name, flags, 0o600)
        ) as f:
            json.dump(payload, f)


def sender_from_env() -> "Sender | FileSender":
    kind = required("SOUK_MAIL")
    if kind == "ses":
        return Sender.from_env()
    if kind == "none":
        return FileSender(required("SOUK_MAIL_DIRECTORY"))
    raise ValueError(f"SOUK_MAIL must be ses or none, not {kind!r}")
