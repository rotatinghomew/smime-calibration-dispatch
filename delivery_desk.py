"""本地交付台：组包、获准发信、投递观察和撤回后的重新判断。

状态只写入交付台自己的状态目录，``inputs/`` 保持只读。发件端记录和邮件端
观测可能来自其他来源，因此判断投递状态时会把来源记录与本地记录合并。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from certificates import CertificateProblem, verify_recipient
from delivery_model import Identity, ModelError, Sources
from delivery_plan import (DeliveryPlan, Recipient, build_plan, controlled_tokens,
                           notice_payload, resolve_contract)
from mail_delivery import (Inbox, MailError, MailRelay, build_notice, envelope_digest,
                           encrypt_payload, inbox_recipients, wrap_message)

DESK_SENDER = "calibration-desk@local.invalid"
DRILL_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)


class DeskError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


def _iso(at: int) -> str:
    return (DRILL_EPOCH + timedelta(seconds=at)).strftime("%a, %d %b %Y %H:%M:%S +0000")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_person(person: str) -> str:
    return "".join(char if char.isalnum() or char in "-_." else "_" for char in person)


def _cleanup_workdir(workdir: Path) -> None:
    """删除组包过程中的临时明文与 CMS 中间文件。"""
    import shutil
    if Path(workdir).is_dir():
        shutil.rmtree(workdir, ignore_errors=True)


def _atomic_json(path: Path, value) -> None:
    path = Path(path)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(temp, 0o600)
    os.replace(temp, path)


@dataclass
class Desk:
    sources: Sources
    keys_dir: Path
    ca_file: Path
    state_dir: Path
    inbox: Inbox | None = None

    def __post_init__(self):
        self.keys_dir = Path(self.keys_dir)
        self.ca_file = Path(self.ca_file)
        self.state_dir = Path(self.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._state_path = self.state_dir / "desk.json"
        self._envelope_dir = self.state_dir / "envelopes"
        self._envelope_dir.mkdir(mode=0o700, exist_ok=True)
        self._state = self._load_state()

    # ------------------------------------------------------------------ 状态
    def _load_state(self) -> dict:
        if not self._state_path.exists():
            return {"version": 1, "approvals": {}, "dispatches": {},
                    "notifications": {}, "notices": {}, "counter": 0}
        with self._state_path.open(encoding="utf-8") as stream:
            state = json.load(stream)
        for key, default in (("approvals", {}), ("dispatches", {}),
                             ("notifications", {}), ("notices", {}), ("counter", 0)):
            state.setdefault(key, default)
        return state

    def _save(self) -> None:
        _atomic_json(self._state_path, self._state)

    def state(self) -> dict:
        return json.loads(json.dumps(self._state, ensure_ascii=False))

    # ------------------------------------------------------------------ 计划
    def plan(self, package_key: str, at: int, contract_key: str | None = None,
             customer: str | None = None) -> DeliveryPlan:
        return build_plan(self.sources, package_key, at, self.keys_dir,
                          self.ca_file, contract_key, customer)

    def plan_dict(self, package_key: str, at: int, contract_key: str | None = None,
                  customer: str | None = None) -> dict:
        return self.plan(package_key, at, contract_key, customer).to_dict()

    # ------------------------------------------------------------------ 批准
    def approve(self, *, case: str, revision: int, part: str, recipients: Iterable[str],
                at: int, customer: str, contract_key: str | None = None,
                code: str | None = None) -> dict:
        """登记一张仅覆盖单个部分和版次的发信批准。

        批准只记录当时实际任命的具名接收人；证书是否可用由发信时重新判断。
        接收人清单必须覆盖合同要求的每个角色，否则不能形成完整批准。
        """
        recipients = list(dict.fromkeys(str(person) for person in recipients))
        if not recipients:
            raise DeskError("no_recipients")
        contract = resolve_contract(self.sources, case, contract_key, customer)
        if part not in contract.parts:
            raise DeskError("part_not_in_contract", part)
        appointment = self.sources.appointment(case, contract.customer, at)
        package = self.sources.package_for_part(case, revision, part)

        seen_roles = set()
        for person in recipients:
            roles = [role for role in contract.parts[part]
                     if person in appointment.allowed.get(role, ())]
            identities = [item for item in self.sources.identities(contract.customer, at, person)
                          if item.role in contract.parts[part]]
            if not roles or not any(item.role in roles for item in identities):
                raise DeskError("recipient_not_approved",
                                f"{person} 不在当前任命或目录身份中")
            seen_roles.update(roles)
        missing = [role for role in contract.parts[part] if role not in seen_roles]
        if missing:
            raise DeskError("approval_missing_roles",
                            "批准未覆盖角色 " + ", ".join(missing))

        code = code or f"send-{self._state['counter'] + 1:02d}"
        if code in self._state["approvals"] or any(
                row.get("approval") == code for row in self.sources.mail.values()):
            raise DeskError("approval_exists", code)
        approval = {
            "approval": code, "case": case, "customer": contract.customer,
            "revision": revision, "part": part, "recipients": recipients,
            "at": at, "contract": contract.key, "package": package.key,
            "origin": "desk",
        }
        self._state["counter"] += 1
        self._state["approvals"][code] = approval
        self._save()
        return approval

    def _approval(self, code: str) -> dict:
        if code in self._state["approvals"]:
            return self._state["approvals"][code]
        for key, row in self.sources.mail.items():
            if "approval" in row and row.get("approval") == code:
                return {"key": key, **row}
        raise DeskError("no_approval", code)

    # -------------------------------------------------------- 发信前重新判断
    def _recipient_now(self, approval: dict, role: str, person: str,
                       at: int) -> tuple[Identity | None, str | None]:
        """返回该具名接收人当前对应合同角色的身份，或授权变化原因。"""
        contract = resolve_contract(self.sources, approval["case"],
                                    approval.get("contract"), approval["customer"])
        if contract.customer != approval["customer"]:
            return None, "customer_changed"
        appointment = self.sources.appointment(approval["case"], contract.customer, at)
        identities = [item for item in self.sources.identities(contract.customer, at, person)
                      if item.role == role]
        if not identities:
            # 该人已不再持有这个角色：如果换了角色，必须重新获准。
            others = self.sources.identities(contract.customer, at, person)
            return None, ("role_changed" if others else "identity_changed")
        if person not in appointment.allowed.get(role, ()):
            return None, "appointment_changed"
        return identities[0], None

    def _coverage(self, approval: dict, at: int) -> dict:
        """重新判断该批准当前覆盖的接收人、缺失角色和授权变化。"""
        contract = resolve_contract(self.sources, approval["case"],
                                    approval.get("contract"), approval["customer"])
        if approval.get("customer") != contract.customer:
            return {"ok": False, "reason": "customer_changed", "recipients": [],
                    "missing_roles": {}, "authorization_changes": []}
        if approval.get("case") != contract.case:
            return {"ok": False, "reason": "case_changed", "recipients": [],
                    "missing_roles": {}, "authorization_changes": []}
        revision = approval["revision"]
        part = approval["part"]
        if part not in contract.parts:
            return {"ok": False, "reason": "part_not_in_contract", "recipients": [],
                    "missing_roles": {}, "authorization_changes": []}
        try:
            package = self.sources.package_for_part(contract.case, revision, part)
        except ModelError as error:
            return {"ok": False, "reason": error.reason, "recipients": [],
                    "missing_roles": {}, "authorization_changes": []}
        if at < int(approval.get("at", 0)):
            return {"ok": False, "reason": "approval_not_yet_effective", "recipients": [],
                    "missing_roles": {}, "authorization_changes": []}

        appointment = self.sources.appointment(contract.case, contract.customer, at)
        recipients, skipped, missing, auth_changes = [], [], {}, []
        for role in contract.parts[part]:
            approved = [person for person in approval["recipients"]
                        if person in appointment.allowed.get(role, ())]
            unappointed = [person for person in approval["recipients"]
                           if person not in appointment.allowed.get(role, ())
                           and any(item.role == role for item in
                                   self.sources.identities(contract.customer, at, person))]
            if unappointed:
                auth_changes.append({"role": role, "persons": unappointed,
                                     "reason": "appointment_changed"})
            if not approved:
                missing[role] = ("approval_recipient_not_appointed" if unappointed
                                 else "approval_does_not_cover_role")
                continue
            valid = []
            for person in approved:
                identity, change = self._recipient_now(approval, role, person, at)
                if change is not None:
                    auth_changes.append({"role": role, "persons": [person], "reason": change})
                    continue
                if self.sources.is_withdrawn(contract.customer, person,
                                             identity.certificate, at):
                    skipped.append({"person": person, "role": role,
                                    "certificate": identity.certificate,
                                    "reason": "certificate_withdrawn"})
                    continue
                try:
                    path = (self.keys_dir / (identity.certificate + ".pem")).resolve()
                    if self.keys_dir.resolve() not in path.parents:
                        raise CertificateProblem("certificate_missing", identity.certificate)
                    facts = verify_recipient(
                        path, self.ca_file, email=identity.email,
                        organization=contract.customer, role=role, person=person)
                except CertificateProblem as problem:
                    skipped.append({"person": person, "role": role,
                                    "certificate": identity.certificate,
                                    "reason": problem.reason,
                                    "detail": problem.detail})
                    continue
                valid.append(Recipient(person=person, role=role, email=identity.email,
                                       certificate=identity.certificate,
                                       fingerprint=facts.fingerprint,
                                       certificate_path=str(path)))
            if not valid:
                reasons = sorted({item["reason"] for item in skipped if item["role"] == role})
                missing[role] = reasons[0] if len(reasons) == 1 else "no_usable_certificate"
            else:
                recipients.extend(valid)

        unique = {}
        for recipient in recipients:
            unique.setdefault(recipient.person, recipient)
        return {
            "ok": not missing and not auth_changes and bool(unique),
            "reason": None if not missing and not auth_changes else "coverage_incomplete",
            "contract": contract,
            "appointment": appointment,
            "package": package,
            "recipients": list(unique.values()),
            "missing_roles": missing,
            "authorization_changes": auth_changes,
            "skipped": skipped,
            "part": part,
            "revision": revision,
            "required_roles": list(contract.parts[part]),
        }

    # ------------------------------------------------------------------ 历史
    def _source_dispatch_state(self, dispatch: str, at: int | None = None) -> dict | None:
        events = self.sources.dispatch_events(dispatch, at)
        if not events:
            return None
        latest = max(events, key=lambda item: item.get("at", 0))
        return {"state": latest["state"], "at": latest.get("at", 0),
                "key": latest["key"], "origin": "mail_service"}

    def _dispatch_history(self, approval_code: str, at: int | None = None) -> list[dict]:
        history = []
        for dispatch, row in self._state["dispatches"].items():
            if row.get("approval") != approval_code:
                continue
            if row.get("state") in {"superseded", "held"}:
                # 已被新信封取代或扣留的旧记录只保留审计，不再参与重发判断。
                continue
            if at is not None and row.get("prepared_at", 0) > at:
                continue
            history.append({"dispatch": dispatch, "origin": "desk",
                            "state": row.get("state", "prepared"),
                            "at": row.get("state_at", row.get("prepared_at", 0)),
                            "revision": row.get("revision"), "part": row.get("part"),
                            "recipients": [item["person"] for item in row.get("recipients", [])]})
        for key, row in self.sources.mail.items():
            if "dispatch" not in row or row.get("approval") != approval_code:
                continue
            if at is not None and row.get("at", 0) > at:
                continue
            state = self._source_dispatch_state(row["dispatch"], at)
            if state is None or (at is not None and state["at"] > at):
                # 发件端已有出站记录但此刻还没有邮件端回执：不能当作可重发。
                history.append({"dispatch": row["dispatch"], "origin": "mail_service",
                                "state": "prepared", "at": row.get("at", 0),
                                "revision": row.get("revision"), "part": row.get("part"),
                                "recipients": [item.get("person")
                                               for item in row.get("recipients", [])]})
                continue
            history.append({"dispatch": row["dispatch"], "origin": "mail_service",
                            "state": state["state"], "at": state["at"],
                            "revision": row.get("revision"), "part": row.get("part"),
                            "recipients": [item.get("person") for item in row.get("recipients", [])]})
        return sorted(history, key=lambda item: item["at"])

    @staticmethod
    def _retry_block(history: list[dict]) -> str | None:
        if not history:
            return None
        states = {item["state"] for item in history}
        if "accepted" in states:
            return "already_accepted"
        if "unknown" in states:
            return "unknown_destination_pause"
        if "held" in states:
            return "held_requires_review"
        if "prepared" in states:
            return "dispatch_pending"
        return None

    # ------------------------------------------------------------------ 准备
    def prepare(self, approval_code: str, at: int) -> dict:
        approval = self._approval(approval_code)
        block = self._retry_block(self._dispatch_history(approval_code, at))
        if block:
            raise DeskError(block)

        coverage = self._coverage(approval, at)
        if not coverage.get("recipients") and coverage.get("reason") not in {
                None, "coverage_incomplete"}:
            raise DeskError(coverage["reason"])
        if coverage.get("authorization_changes"):
            raise DeskError("recipient_changed_new_approval_needed",
                            "; ".join(f"{item['role']}:{item['reason']}"
                                      for item in coverage["authorization_changes"]))
        if coverage.get("missing_roles"):
            raise DeskError("part_withheld",
                            "缺少可用接收人: " + json.dumps(coverage["missing_roles"],
                                                          ensure_ascii=False))
        recipients = coverage["recipients"]
        if not recipients:
            raise DeskError("no_recipients")
        package = coverage["package"]
        part = coverage["part"]

        # 重试只允许同一版次。版次改变必须重新获准。
        if int(approval["revision"]) != package.revision:
            raise DeskError("revision_changed_new_approval_needed")

        # 发信批准列出的具名接收人与当前实际发送集合需保持同一人，证书轮换不算换人。
        approved_persons = set(approval["recipients"])
        current_persons = {item.person for item in recipients}
        if not current_persons <= approved_persons:
            raise DeskError("recipient_changed_new_approval_needed")
        skipped_people = {item["person"] for item in coverage["skipped"]}
        if approved_persons - current_persons - skipped_people:
            raise DeskError("recipient_changed_new_approval_needed")

        dispatch_id = f"{approval_code}-{package.revision}-{self._state['counter'] + 1:02d}"
        if dispatch_id in self._state["dispatches"]:
            raise DeskError("dispatch_exists", dispatch_id)
        # 同一批准下被放弃的“明确未接收”旧信封不再参与重新判断。
        for old_id, old in self._state["dispatches"].items():
            if old.get("approval") == approval_code and old.get("state") == "rejected_unseen" \
                    and old_id != dispatch_id:
                old["state"] = "superseded"
                old["superseded_at"] = at
                self._drop_envelopes(old_id)
        self._state["counter"] += 1
        envelope_dir = self._envelope_dir / dispatch_id
        envelope_dir.mkdir(mode=0o700)

        payload = "\n".join(f"{key}: {package.pieces[key]}"
                            for key in sorted(package.pieces) if key == part).encode("utf-8")
        sent = []
        for recipient in recipients:
            workdir = Path(envelope_dir) / ("work-" + _safe_person(recipient.person))
            encrypted = encrypt_payload(payload, [Path(recipient.certificate_path)], workdir)
            message = wrap_message(
                encrypted,
                sender=DESK_SENDER,
                to=[recipient.email],
                subject=f"校准资料交付 r{package.revision}",
                message_id=f"<{dispatch_id}.{_safe_person(recipient.person)}@local.invalid>",
                date=_iso(at),
            )
            message_path = envelope_dir / (_safe_person(recipient.person) + ".eml")
            message_path.write_bytes(message)
            os.chmod(message_path, 0o600)
            _cleanup_workdir(workdir)
            sent.append({
                "person": recipient.person,
                "role": recipient.role,
                "email": recipient.email,
                "certificate": recipient.certificate,
                "fingerprint": recipient.fingerprint,
                "content_sha256": _sha256(payload),
                "message": str(message_path),
                "message_sha256": envelope_digest(message),
                "recipients_header": inbox_recipients(message),
            })

        dispatch = {
            "dispatch": dispatch_id,
            "approval": approval_code,
            "case": approval["case"],
            "customer": approval["customer"],
            "contract": approval.get("contract"),
            "revision": package.revision,
            "part": part,
            "package": package.key,
            "required_roles": coverage["required_roles"],
            "content_sha256": _sha256(payload),
            "prepared_at": at,
            "state": "prepared",
            "state_at": at,
            "origin": "desk",
            "skipped": coverage["skipped"],
            "recipients": sent,
        }
        self._state["dispatches"][dispatch_id] = dispatch
        self._save()
        return dispatch

    # ------------------------------------------------------------------ 投递
    def deliver(self, dispatch_id: str, at: int, outcome: str,
                relay: MailRelay | None = None, inbox_tag: str | None = None) -> dict:
        if outcome not in {"accepted", "rejected_unseen", "unknown"}:
            raise DeskError("invalid_outcome", outcome)
        dispatch = self._state["dispatches"].get(dispatch_id)
        if dispatch is None:
            raise DeskError("no_dispatch", dispatch_id)
        if dispatch["state"] != "prepared":
            raise DeskError("dispatch_already_settled", dispatch["state"])
        if outcome == "accepted":
            if relay is None:
                raise DeskError("mail_end_required",
                                "只有本机邮件端实际接收后才能登记 accepted")
            for entry in dispatch["recipients"]:
                message = Path(entry["message"]).read_bytes()
                mail_id = f"{dispatch_id}-{_safe_person(entry['person'])}"
                relay.deliver(message, dispatch=dispatch_id, at=at,
                              outcome="accepted", mail_id=mail_id)
                entry["mail_id"] = mail_id
        elif relay is not None:
            relay.deliver(b"", dispatch=dispatch_id, at=at, outcome=outcome,
                          mail_id=f"{dispatch_id}-none")
        dispatch["state"] = outcome
        dispatch["state_at"] = at
        dispatch["inbox_tag"] = inbox_tag
        self._save()
        return dispatch

    def record_reply(self, dispatch_id: str, at: int, outcome: str,
                     relay: MailRelay | None = None) -> dict:
        """登记同一信封的后续邮件端回执。

        邮件端可以晚于发件端给出确证。``accepted`` 表示该首次投递已实际到达，
        不重发；``rejected_unseen`` 保持原有的明确未接收事实。
        """
        if outcome not in {"accepted", "rejected_unseen", "unknown"}:
            raise DeskError("invalid_outcome", outcome)
        dispatch = self._state["dispatches"].get(dispatch_id)
        if dispatch is None:
            raise DeskError("no_dispatch", dispatch_id)
        current = dispatch["state"]
        rank = {"prepared": 0, "rejected_unseen": 1, "unknown": 2, "accepted": 3}
        if rank[outcome] < rank[current] and outcome != "unknown":
            raise DeskError("reply_conflicts", f"{current} -> {outcome}")
        if outcome == "accepted" and relay is not None:
            for entry in dispatch["recipients"]:
                if entry.get("mail_id"):
                    continue
                mail_id = f"{dispatch_id}-{_safe_person(entry['person'])}"
                relay.deliver(Path(entry["message"]).read_bytes(), dispatch=dispatch_id,
                              at=at, outcome="accepted", mail_id=mail_id)
                entry["mail_id"] = mail_id
        dispatch["state"] = outcome
        dispatch["state_at"] = at
        survey = dispatch.setdefault("survey", [])
        survey.append({"at": at, "state": outcome})
        self._save()
        return dispatch

    def send(self, approval_code: str, at: int, outcome: str,
             relay: MailRelay | None = None) -> dict:
        dispatch = self.prepare(approval_code, at)
        return self.deliver(dispatch["dispatch"], at, outcome, relay)

    def retry(self, approval_code: str, at: int, outcome: str,
              relay: MailRelay | None = None) -> dict:
        """退回压带重试。只有明确没收件且批准仍覆盖同一版次/接收人才会组包。"""
        return self.send(approval_code, at, outcome, relay)

    def resolve_unknown(self, dispatch_id: str, at: int,
                        relay: MailRelay | None = None) -> dict:
        """向首次投递的邮件端查询去向；不重发新信封。

        只有首次投递仍是“去向不明”时才查询。邮件端给出确证前，该批准继续
        暂停重发。
        """
        if dispatch_id in self._state["dispatches"]:
            dispatch = self._state["dispatches"][dispatch_id]
            if dispatch["state"] != "unknown":
                raise DeskError("dispatch_not_unknown", dispatch["state"])
        source = self._source_dispatch_state(dispatch_id, at)
        event = source if source and source["at"] <= at else None
        if relay is not None:
            events = relay._events()
            candidates = [row for row in events.values()
                          if row.get("dispatch") == dispatch_id and row.get("at", 0) <= at]
            if candidates:
                latest = max(candidates, key=lambda row: row.get("at", 0))
                if event is None or latest["at"] > event["at"]:
                    event = {"state": latest["state"], "at": latest["at"],
                             "origin": "relay", "key": ""}
        if event is None or event["state"] == "unknown":
            return {"dispatch": dispatch_id, "state": "unknown", "query_at": at,
                    "resolved": False, "reason": "no_new_observation"}
        if dispatch_id in self._state["dispatches"]:
            dispatch = self._state["dispatches"][dispatch_id]
            dispatch["state"] = event["state"]
            dispatch["state_at"] = event["at"]
            dispatch["query_at"] = at
            if event["state"] == "accepted":
                # 已经实际到达的首次信封补记本机收到的副本，便于核对版次。
                for entry in dispatch["recipients"]:
                    if entry.get("mail_id"):
                        continue
                    entry["mail_id"] = f"{dispatch_id}-{_safe_person(entry['person'])}"
            self._save()
        return {"dispatch": dispatch_id, "state": event["state"],
                "query_at": at, "resolved": True, "observed_at": event["at"],
                "origin": event["origin"]}

    # ------------------------------------------------------ 撤回后的重新判断
    def recheck(self, at: int) -> dict:
        """重新判断仍留在交付台、尚未受理的信封。

        已明确没收件、仍可按同一批准重发的，证书轮换后按当前证书重做信封；
        去向不明的投递不重做、不重发，先查询首次去向。已受理交付不能作为
        “被撤回”收回，由撤回通知流程处理。
        """
        reports = []
        for dispatch_id, dispatch in list(self._state["dispatches"].items()):
            if dispatch["state"] not in {"prepared", "rejected_unseen", "unknown"}:
                continue
            approval = self._approval(dispatch["approval"])
            coverage = self._coverage(approval, at)
            used = {item["person"]: item for item in dispatch["recipients"]}
            changes = []
            withdraw = self.sources.withdrawals(dispatch["customer"], at)
            withdrawn_certs = {(item.person, item.certificate) for item in withdraw}
            for person, entry in used.items():
                if (person, entry["certificate"]) in withdrawn_certs:
                    changes.append({"person": person, "reason": "certificate_withdrawn"})
            if coverage.get("authorization_changes") or coverage.get("missing_roles") \
                    or not coverage.get("recipients"):
                action = "held_requires_review"
                if coverage.get("authorization_changes"):
                    action = "held_new_approval_needed"
                report = {"dispatch": dispatch_id, "part": dispatch["part"],
                          "action": action, "changes": changes,
                          "missing_roles": coverage.get("missing_roles", {}),
                          "authorization_changes": coverage.get("authorization_changes", [])}
                self._drop_envelopes(dispatch_id)
                dispatch["state"] = "held"
                dispatch["state_at"] = at
                dispatch["hold_reason"] = action
                reports.append(report)
                continue
            if dispatch["state"] in {"unknown", "rejected_unseen"} and changes:
                # 这些信封已经离开交付台或可能已到达，不能仅换信封重试。
                self._drop_envelopes(dispatch_id)
                dispatch["stale_envelopes_dropped"] = changes
                reports.append({"dispatch": dispatch_id, "part": dispatch["part"],
                                "action": "stale_envelopes_dropped", "changes": changes,
                                "note": "暂停重发，先查询首次去向" if dispatch["state"] == "unknown"
                                        else "明确未接收，可按当前仍有效的批准重新准备"})
                continue
            new_fingerprints = {item.person: item for item in coverage["recipients"]}
            if not changes and all(used[person]["fingerprint"] == new_fingerprints[person].fingerprint
                                   for person in new_fingerprints):
                reports.append({"dispatch": dispatch_id, "part": dispatch["part"],
                                "action": "unchanged", "changes": []})
                continue
            # 同一具名接收人的证书轮换：按当前证书重做信封，保留同一批准与版次。
            reports.append(self._rebuild(dispatch, coverage, at, changes))
        self._save()
        return {"rechecked_at": at, "dispatches": reports}

    def _drop_envelopes(self, dispatch_id: str) -> None:
        directory = self._envelope_dir / dispatch_id
        if directory.is_dir():
            for path in directory.iterdir():
                if path.is_file():
                    path.unlink()

    def _rebuild(self, dispatch: dict, coverage: dict, at: int, changes: list) -> dict:
        payload = "\n".join(f"{key}: {coverage['package'].pieces[key]}"
                            for key in sorted(coverage["package"].pieces)
                            if key == coverage["part"]).encode("utf-8")
        envelope_dir = self._envelope_dir / dispatch["dispatch"]
        self._drop_envelopes(dispatch["dispatch"])
        envelope_dir.mkdir(mode=0o700, exist_ok=True)
        sent = []
        for recipient in coverage["recipients"]:
            workdir = Path(envelope_dir) / ("work-" + _safe_person(recipient.person))
            encrypted = encrypt_payload(payload, [Path(recipient.certificate_path)], workdir)
            message = wrap_message(
                encrypted, sender=DESK_SENDER, to=[recipient.email],
                subject=f"校准资料交付 r{coverage['revision']}",
                message_id=f"<{dispatch['dispatch']}.{_safe_person(recipient.person)}@local.invalid>",
                date=_iso(at))
            path = envelope_dir / (_safe_person(recipient.person) + ".eml")
            path.write_bytes(message)
            os.chmod(path, 0o600)
            _cleanup_workdir(workdir)
            sent.append({"person": recipient.person, "role": recipient.role,
                         "email": recipient.email,
                         "certificate": recipient.certificate,
                         "fingerprint": recipient.fingerprint,
                         "content_sha256": _sha256(payload),
                         "message": str(path), "message_sha256": envelope_digest(message),
                         "recipients_header": inbox_recipients(message)})
        dispatch["recipients"] = sent
        dispatch["prepared_at"] = at
        dispatch["ready_at"] = at
        dispatch["rebuilds"] = dispatch.get("rebuilds", []) + [
            {"at": at, "changes": changes}]
        return {"dispatch": dispatch["dispatch"], "part": dispatch["part"],
                "action": "rebuilt", "changes": changes,
                "certificates": {item.person: item.certificate for item in coverage["recipients"]}}

    # ------------------------------------------------------ 撤回通知与普通通知
    def _accepted_dispatches(self, at: int) -> list[dict]:
        accepted = []
        for dispatch_id, row in self._state["dispatches"].items():
            if row.get("state") == "accepted" and row.get("state_at", 0) <= at:
                accepted.append(row)
        for key, row in self.sources.mail.items():
            if "dispatch" not in row or "recipients" not in row:
                continue
            state = self._source_dispatch_state(row["dispatch"])
            if state and state["state"] == "accepted" and state["at"] <= at:
                approval = self._approval(row["approval"])
                accepted.append({
                    "dispatch": row["dispatch"], "approval": row.get("approval"),
                    "case": row.get("case") or approval.get("case"),
                    "customer": row.get("customer") or approval.get("customer"),
                    "revision": row.get("revision", approval.get("revision")),
                    "part": row.get("part", approval.get("part")),
                    "state_at": state["at"], "origin": "mail_service",
                    "recipients": [{"person": item.get("person"),
                                    "certificate": item.get("certificate")}
                                   for item in row["recipients"]],
                })
        return accepted

    def withdrawal_notices(self, at: int, deliver: bool = False,
                           relay: MailRelay | None = None) -> dict:
        """按受影响的信封、接收人和内容定位通知对象。

        只通知已受理交付中、其收件证书后来被撤回的具名接收人。通知本身加密
        到该人当前可用证书，正文不列出校准内容、扣留部分或其他收件人。邮件
        端明确没有接收的投递不在此列；去向不明的投递先按查询流程处理。
        """
        reports = set()
        targets = {}
        for dispatch in self._accepted_dispatches(at):
            case = dispatch.get("case")
            customer = dispatch.get("customer")
            if not case or not customer:
                continue
            withdrawal_records = self.sources.withdrawals(customer, at)
            for entry in dispatch.get("recipients", []):
                person = entry.get("person")
                certificate = entry.get("certificate")
                matching = [item for item in withdrawal_records
                            if item.person == person and item.certificate == certificate]
                if not matching:
                    continue
                key = f"{dispatch['dispatch']}:{person}:{certificate}"
                targets[key] = (dispatch, person, certificate, matching[0])
                if key in self._state["notifications"]:
                    reports.add(key)
        results = []
        for key, (dispatch, person, certificate, withdrawal) in targets.items():
            existing = self._state["notifications"].get(key)
            if existing is not None:
                if deliver and existing.get("status") in {"queued", "delivered"} \
                        and relay is not None:
                    existing["status"] = "delivered"
                    relay.inbox.deliver(Path(existing["message"]).read_bytes(),
                                        f"{dispatch['dispatch']}-notice-{_safe_person(person)}")
                results.append(existing)
                continue
            case, customer = dispatch.get("case"), dispatch.get("customer")
            report = {
                "notification": key,
                "dispatch": dispatch["dispatch"],
                "person": person,
                "part": dispatch.get("part"),
                "revision": dispatch.get("revision"),
                "content_sha256": _sha256(
                    json.dumps([case, dispatch.get("revision"), dispatch.get("part")],
                               sort_keys=True).encode()),
                "withdrawn_certificate": certificate,
                "withdrawal_at": withdrawal.at,
                "status": "pending",
            }
            try:
                identity = self.sources.identity(customer, person, None, at)
                if identity is None:
                    raise CertificateProblem("no_identity")
                if self.sources.is_withdrawn(customer, person,
                                             identity.certificate, at):
                    raise CertificateProblem("certificate_withdrawn")
                path = (self.keys_dir / (identity.certificate + ".pem")).resolve()
                if self.keys_dir.resolve() not in path.parents:
                    raise CertificateProblem("certificate_missing")
                facts = verify_recipient(path, self.ca_file, email=identity.email,
                                         organization=customer, role=identity.role,
                                         person=person)
            except CertificateProblem as problem:
                report.update(status="cannot_notify", reason=problem.reason,
                              detail=problem.detail)
                self._state["notifications"][key] = report
                results.append(report)
                continue
            body = ("此前给你的一次校准资料交付使用了已报告撤回的收件证书。\n"
                    "该证书不再用于后续交付。请联系校准台核对后续接收方式。\n"
                    "此通知不包含校准资料、附件内容或其他收件人信息。\n")
            payload = body.encode("utf-8")
            notice_dir = self._envelope_dir / "notices"
            notice_dir.mkdir(mode=0o700, exist_ok=True)
            workdir = notice_dir / ("work-" + _safe_person(dispatch["dispatch"])
                                    + "-" + _safe_person(person))
            message = wrap_message(
                encrypt_payload(payload, [path], workdir),
                sender=DESK_SENDER, to=[identity.email],
                subject="校准交付收件证书状态通知",
                message_id=f"<notice.{dispatch['dispatch']}.{_safe_person(person)}@local.invalid>",
                date=_iso(at))
            _cleanup_workdir(workdir)
            notification_path = notice_dir / (
                f"{_safe_person(dispatch['dispatch'])}-{_safe_person(person)}.eml")
            notification_path.write_bytes(message)
            os.chmod(notification_path, 0o600)
            report.update(status="queued",
                          recipient={"person": person, "email": identity.email,
                                     "certificate": identity.certificate,
                                     "fingerprint": facts.fingerprint},
                          message=str(notification_path))
            if deliver and relay is not None:
                relay.inbox.deliver(message,
                                    f"{dispatch['dispatch']}-notice-{_safe_person(person)}")
                report["status"] = "delivered"
            self._state["notifications"][key] = report
            results.append(report)
        self._save()
        return {"at": at, "notifications": results}

    def send_notice(self, package_key: str, at: int, deliver: bool = False,
                    relay: MailRelay | None = None) -> dict:
        """按合同独立联络地址发出不含受控内容的普通复检通知。"""
        plan = self.plan(package_key, at)
        if not plan.notices:
            raise DeskError("no_notice")
        if plan.parts or plan.unclassified:
            raise DeskError("notice_package_contains_controlled_parts")
        label = sorted(plan.notices)[0]
        payload = notice_payload(plan, label)
        # 通知正文不能包含该案件任何已登记受控部分的片段，包括型号编号与测量数值。
        controlled = self.sources.controlled_pieces(plan.package.case, plan.contract)
        tokens = controlled_tokens(piece for _, piece in controlled)
        leaks = [token for token in tokens if token in plan.notices[label]]
        if leaks:
            raise DeskError("notice_contains_controlled_content",
                            "通知含受控片段: " + ", ".join(sorted(leaks)))
        contract = plan.contract
        if not contract.contact_mail:
            raise DeskError("no_contact_mail")
        record_key = f"{package_key}:{label}:{at}"
        if record_key in self._state["notices"]:
            return self._state["notices"][record_key]
        message = build_notice(
            sender=DESK_SENDER, to=contract.contact_mail,
            subject="校准复检通知",
            body=payload.decode("utf-8"),
            date=_iso(at),
            message_id=f"<notice.{package_key}.{at}@local.invalid>")
        record = {"notice": record_key, "package": package_key, "part": label,
                  "case": plan.package.case, "revision": plan.package.revision,
                  "contact_mail": contract.contact_mail,
                  "content_sha256": _sha256(payload),
                  "status": "queued"}
        if deliver:
            if relay is None:
                raise DeskError("mail_end_required")
            mail_id = f"notice-{package_key}-{at}"
            relay.inbox.deliver(message, mail_id)
            record["status"] = "delivered"
            record["mail_id"] = mail_id
        self._state["notices"][record_key] = record
        self._save()
        return record

    # ------------------------------------------------------------------ 核对
    def verify_received(self, dispatch_id: str, person: str, inbox: Inbox) -> dict:
        """解密本机收到的原始邮件，核对实际到达的附件版次。"""
        if dispatch_id in self._state["dispatches"]:
            dispatch = self._state["dispatches"][dispatch_id]
        else:
            dispatch = None
            for key, row in self.sources.mail.items():
                if row.get("dispatch") == dispatch_id and "recipients" in row:
                    dispatch = row
                    break
        if dispatch is None:
            raise DeskError("no_dispatch", dispatch_id)
        entry = next((item for item in dispatch["recipients"]
                      if item.get("person") == person), None)
        if entry is None:
            raise DeskError("recipient_not_in_dispatch", person)
        if not entry.get("mail_id"):
            raise DeskError("no_received_copy")
        try:
            plaintext = inbox.decrypt(entry["mail_id"], entry["certificate"])
        except MailError as error:
            raise DeskError(error.reason, error.detail) from error
        actual = _sha256(plaintext)
        expected = dispatch.get("content_sha256")
        return {"dispatch": dispatch_id, "person": person,
                "certificate": entry["certificate"],
                "revision": dispatch.get("revision"), "part": dispatch.get("part"),
                "content_sha256": actual, "expected_sha256": expected,
                "matches": bool(expected) and actual == expected,
                "plaintext": plaintext.decode("utf-8", "replace")}

    def status(self, at: int) -> dict:
        history = {}
        for code in list(self._state["approvals"]) + sorted(
                row["approval"] for row in self.sources.mail.values() if "approval" in row):
            history.setdefault(code, self._dispatch_history(code))
        return {"at": at, "approvals": history,
                "dispatches": {
                    key: {field: row.get(field) for field in
                          ("approval", "case", "customer", "revision", "part", "state",
                           "state_at", "prepared_at")}
                    for key, row in self._state["dispatches"].items()},
                "notices": self._state["notices"],
                "notifications": self._state["notifications"]}
