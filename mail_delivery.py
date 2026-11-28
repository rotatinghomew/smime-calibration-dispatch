"""在本地构造 S/MIME 信封、记录发件端并在本机演练投递与解密。

每个收件人一个信封，同一邮箱上的两个具명接收人不会共享访问范围。真正的
投递观察由本地邮件端记录；交付台读取这些观测，而不推断“应该已经收到”。
"""
from __future__ import annotations

import hashlib
import json
import random
import subprocess
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path


class MailError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


def _openssl(*args):
    result = subprocess.run(["openssl", *map(str, args)],
                            check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise MailError("openssl_failed", (result.stderr or result.stdout).strip())
    return result


def encrypt_payload(payload: bytes, certificate_paths: list[Path], workdir: Path) -> bytes:
    """用多个收件证书生成一个 CMS enveloped-data，返回 MIME 头与 base64 体。"""
    if not certificate_paths:
        raise MailError("no_recipient_certificate")
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    body = workdir / "payload.bin"
    body.write_bytes(payload)
    envelope = workdir / "envelope.smime"
    _openssl("cms", "-encrypt", "-binary", "-aes256", "-in", body,
             "-outform", "SMIME", "-out", envelope, *certificate_paths)
    body.unlink()
    return envelope.read_bytes()


def wrap_message(encrypted: bytes, *, sender: str, to: list[str], subject: str,
                 message_id: str, date: str) -> bytes:
    """把 CMS 信封包装成可投递的 application/pkcs7-mime 邮件。"""
    message = BytesParser(policy=policy.default).parsebytes(encrypted)
    header = EmailMessage(policy=policy.SMTP)
    header["From"] = sender
    for address in to:
        header["To"] = address
    header["Subject"] = subject
    header["Date"] = date
    header["Message-ID"] = message_id
    header["MIME-Version"] = "1.0"
    for name, value in message.items():
        if name.lower() in {"content-type", "content-transfer-encoding",
                            "content-disposition"}:
            header[name] = value
    header.set_payload(message.get_payload())
    return header.as_bytes(policy=policy.SMTP)


def envelope_digest(envelope: bytes) -> str:
    return hashlib.sha256(envelope).hexdigest()


def inbox_recipients(message_bytes: bytes) -> list[str]:
    """邮件端可见的信封收件地址；只含信封头，不含正文或附件内容。"""
    message = BytesParser(policy=policy.default).parsebytes(message_bytes)
    return [address for address in message.get_all("To", [])]


def build_notice(*, sender: str, to: str, subject: str, body: str,
                 date: str, message_id: str) -> bytes:
    """普通通知邮件；正文不得含受控内容，调用方负责核对。"""
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = sender
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = date
    message["Message-ID"] = message_id
    message.set_content(body, subtype="plain", charset="utf-8")
    return message.as_bytes(policy=policy.SMTP)


# ------------------------------------------------------------------- 演练收件端


@dataclass
class Inbox:
    """本机收件端。目录保存收到的原始邮件，私钥只在演练收件人手中。"""

    root: Path
    keys_dir: Path
    ca_file: Path

    def __post_init__(self):
        self.root = Path(self.root)
        self.keys_dir = Path(self.keys_dir)
        self.ca_file = Path(self.ca_file)
        self.root.mkdir(parents=True, exist_ok=True)

    def deliver(self, message_bytes: bytes, mail_id: str) -> Path:
        """把邮件写入本机收件目录；返回该演练收到的原始邮件路径。"""
        target = self.root / (mail_id + ".eml")
        target.write_bytes(message_bytes)
        return target

    def decrypt(self, mail_id: str, certificate: str) -> bytes:
        mail = self.root / (mail_id + ".eml")
        cert = self.keys_dir / (certificate + ".pem")
        key = self.keys_dir / (certificate + ".key")
        if not mail.is_file():
            raise MailError("mail_not_found", str(mail))
        if not cert.is_file() or not key.is_file():
            raise MailError("key_not_available", f"{certificate} 的演练私钥不在本机")
        result = _openssl("cms", "-decrypt", "-inform", "SMIME", "-in", mail,
                          "-recip", cert, "-inkey", key)
        return result.stdout.encode("utf-8")

    def keyowner_can_open(self, mail_id: str, certificate: str) -> bool:
        try:
            self.decrypt(mail_id, certificate)
        except MailError:
            return False
        return True

    def path(self, mail_id: str) -> Path:
        return self.root / (mail_id + ".eml")


# ------------------------------------------------------------------- 投递演练端


@dataclass
class MailRelay:
    """模拟邮件端的投递状态；结果以 ``dispatch`` 与秒数写入本地观测。"""

    path: Path
    inbox: Inbox
    rng: random.Random = field(default_factory=random.Random)

    def __post_init__(self):
        self.path = Path(self.path)

    def _events(self) -> dict:
        if not self.path.exists():
            return {}
        with self.path.open(encoding="utf-8") as stream:
            return json.load(stream)

    def record(self, key: str, event: dict) -> None:
        events = self._events()
        if key in events:
            raise MailError("duplicate_observation", key)
        events[key] = event
        with self.path.open("w", encoding="utf-8") as stream:
            json.dump(events, stream, ensure_ascii=False, indent=2)
            stream.write("\n")

    def deliver(self, message_bytes: bytes, *, dispatch: str, at: int,
                outcome: str, mail_id: str) -> dict:
        """登记邮件端的实际接收结果。

        ``accepted`` 必须在收件端留下原始邮件；``rejected_unseen`` 表示明确
        没有接收，可以按同一份仍然有效的批准重新准备；``unknown`` 只表示当前
        查询没有确证，必须暂停重发。
        """
        if outcome not in {"accepted", "rejected_unseen", "unknown"}:
            raise MailError("invalid_outcome", outcome)
        if outcome == "accepted":
            self.inbox.deliver(message_bytes, mail_id)
        event = {"dispatch": dispatch, "at": at, "state": outcome}
        key = f"{dispatch}-reply-{at}-{mail_id}"
        self.record(key, event)
        return event
