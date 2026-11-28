"""解析校准包的交付计划。

计划只存在于本地交付台。每个附件部分按合同要求的角色、该校准单的当前任命
和目录中的具名身份计算接收人。只有在该部分所有必需角色都至少有一个
“实际批准且证书可用”的接收人时才可转交；同一角色中证书不合格的人只进入
本地跟进清单，不进入任何邮件。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from certificates import CertificateProblem, verify_recipient
from delivery_model import Appointment, Contract, ModelError, Package, Sources

NOTICE_LABELS = frozenset({"notice"})


@dataclass(frozen=True)
class Recipient:
    person: str
    role: str
    email: str
    certificate: str
    fingerprint: str
    certificate_path: str


@dataclass
class PartPlan:
    label: str
    required_roles: tuple[str, ...]
    pieces: dict[str, str]
    recipients: list[Recipient] = field(default_factory=list)
    missing_roles: dict[str, str] = field(default_factory=dict)
    skipped: list[dict] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return bool(self.recipients) and not self.missing_roles

    @property
    def content_sha256(self) -> str:
        return hashlib.sha256(self._payload().encode("utf-8")).hexdigest()

    def _payload(self) -> str:
        # 同一部分的多个片段按合同标签拼接；顺序固定，便于核对实际收到的版次。
        return "\n".join(f"{key}: {self.pieces[key]}" for key in sorted(self.pieces))

    def payload(self) -> bytes:
        return self._payload().encode("utf-8")


@dataclass
class DeliveryPlan:
    package: Package
    contract: Contract
    appointment: Appointment
    at: int
    parts: dict[str, PartPlan]
    notices: dict[str, str] = field(default_factory=dict)
    unclassified: list[str] = field(default_factory=list)

    @property
    def withheld_parts(self) -> list[str]:
        return [label for label, part in self.parts.items() if not part.ready]

    def to_dict(self):
        return {
            "package": self.package.key,
            "case": self.package.case,
            "revision": self.package.revision,
            "customer": self.contract.customer,
            "contract": self.contract.key,
            "appointment": self.appointment.key,
            "at": self.at,
            "parts": {
                label: {
                    "required_roles": list(part.required_roles),
                    "ready": part.ready,
                    "recipients": [
                        {"person": item.person, "role": item.role, "email": item.email,
                         "certificate": item.certificate,
                         "fingerprint": item.fingerprint}
                        for item in part.recipients
                    ],
                    "missing_roles": dict(part.missing_roles),
                    "skipped": list(part.skipped),
                    "content_sha256": part.content_sha256,
                }
                for label, part in self.parts.items()
            },
            "withheld_parts": self.withheld_parts,
            "notices": dict(self.notices),
            "unclassified_parts": list(self.unclassified),
        }


def _safe_certificate_path(keys_dir: Path, name: str) -> Path:
    if not name or any(char in name for char in ("/", "\\", ":", "..")):
        raise CertificateProblem("certificate_missing", f"不安全的证书材料名称 {name!r}")
    path = (Path(keys_dir) / (name + ".pem")).resolve()
    base = Path(keys_dir).resolve()
    if base not in path.parents:
        raise CertificateProblem("certificate_missing", f"证书材料不在本地目录 {name!r}")
    return path


def _usable_identity(sources: Sources, contract: Contract, role: str, person: str,
                     at: int, keys_dir: Path, ca_file: Path) -> tuple[Recipient | None, dict | None]:
    identity = sources.identity(contract.customer, person, role, at)
    if identity is None:
        return None, {"person": person, "role": role, "reason": "no_identity"}
    if sources.is_withdrawn(contract.customer, person, identity.certificate, at):
        return None, {"person": person, "role": role, "certificate": identity.certificate,
                      "reason": "certificate_unavailable", "detail": "目录记录该证书已撤回"}
    try:
        path = _safe_certificate_path(keys_dir, identity.certificate)
        facts = verify_recipient(
            path, ca_file,
            email=identity.email,
            organization=contract.customer,
            role=role,
            person=person,
        )
    except CertificateProblem as problem:
        return None, {"person": person, "role": role, "certificate": identity.certificate,
                      "reason": problem.reason, "detail": problem.detail}
    return Recipient(
        person=person,
        role=role,
        email=identity.email,
        certificate=identity.certificate,
        fingerprint=facts.fingerprint,
        certificate_path=str(path),
    ), None


def _part_plan(sources: Sources, contract: Contract, appointment: Appointment, package: Package,
               label: str, at: int, keys_dir: Path, ca_file: Path) -> PartPlan:
    required = tuple(contract.parts[label])
    pieces = {label: package.pieces[label]} if label in package.pieces else {}
    plan = PartPlan(label=label, required_roles=required, pieces=pieces)
    if not pieces:
        plan.missing_roles["__content__"] = "no_package_content"
        return plan
    if not required:
        plan.missing_roles["__contract__"] = "no_requirement"
        return plan

    candidates: list[Recipient] = []
    for role in required:
        approved = appointment.allowed.get(role, ())
        if not approved:
            plan.missing_roles[role] = "role_not_appointed"
            continue
        valid_for_role = []
        for person in approved:
            recipient, skipped = _usable_identity(
                sources, contract, role, person, at, keys_dir, ca_file)
            if recipient is None:
                plan.skipped.append(skipped)
                continue
            valid_for_role.append(recipient)
        if not valid_for_role:
            # 角色的批准接收人全部不可用：该角色缺失，整部分扣留。
            reasons = sorted({item["reason"] for item in plan.skipped
                              if item["role"] == role})
            plan.missing_roles[role] = reasons[0] if len(reasons) == 1 else "no_usable_certificate"
            continue
        candidates.extend(valid_for_role)

    # 同一人可能因多个角色被选中；同一部分只给他一个信封。证书必须仍对应角色。
    unique: dict[str, Recipient] = {}
    for recipient in candidates:
        unique.setdefault(recipient.person, recipient)
    plan.recipients = list(unique.values())
    return plan


def resolve_contract(sources: Sources, case: str, contract_key: str | None = None,
                     customer: str | None = None) -> Contract:
    if contract_key is not None:
        row = sources.contracts.get(contract_key)
        if row is None or "parts" not in row:
            raise ModelError("no_contract", f"找不到合同 {contract_key}")
        if row.get("case") != case:
            raise ModelError("contract_case_mismatch",
                             f"合同 {contract_key} 不覆盖 {case}")
        return sources.contract(case, row["customer"])
    if customer is not None:
        return sources.contract(case, customer)
    matches = [sources.contract(case, row["customer"])
               for key, row in sources.contracts.items()
               if "parts" in row and row.get("case") == case]
    if not matches:
        raise ModelError("no_contract", f"没有覆盖 {case} 的合同")
    if len(matches) > 1:
        raise ModelError("ambiguous_contract", f"{case} 对应多份合同，需要指定")
    return matches[0]


def build_plan(sources: Sources, package_key: str, at: int, keys_dir: Path, ca_file: Path,
               contract_key: str | None = None, customer: str | None = None) -> DeliveryPlan:
    package = sources.package(package_key)
    contract = resolve_contract(sources, package.case, contract_key, customer)
    appointment = sources.appointment(package.case, contract.customer, at)

    parts: dict[str, PartPlan] = {}
    notices: dict[str, str] = {}
    unclassified: list[str] = []
    for label in package.pieces:
        if label in contract.parts:
            parts[label] = _part_plan(sources, contract, appointment, package,
                                      label, at, keys_dir, ca_file)
        elif label in NOTICE_LABELS:
            # 普通复检通知不含受控内容，按合同单独联络地址发出，不需要收件证书。
            notices[label] = package.pieces[label]
        else:
            # 未在合同 parts 中登记的内容不能作为附件转交，也不能冒充通知。
            unclassified.append(label)
    return DeliveryPlan(package=package, contract=contract, appointment=appointment,
                        at=at, parts=parts, notices=notices, unclassified=unclassified)


CONTROLLED_MODEL = re.compile(r"[A-Za-z]{1,4}[- ]?\d{1,4}(?:-\d{1,4})?")
CONTROLLED_NUMBER = re.compile(r"\d{1,4}\.\d{1,4}")


def controlled_tokens(pieces: Iterable[str]) -> set[str]:
    """受控内容中可识别的最小片段（型号编号与带小数的测量数值）。"""
    tokens = set()
    for piece in pieces:
        tokens.update(CONTROLLED_MODEL.findall(piece))
        tokens.update(CONTROLLED_NUMBER.findall(piece))
    return tokens


def notice_payload(plan: DeliveryPlan, label: str) -> bytes:
    text = plan.notices[label]
    forbidden = []
    for part in plan.parts.values():
        for piece in part.pieces.values():
            if piece and piece in text:
                forbidden.append(part.label)
    for label_other, piece in plan.notices.items():
        if label_other != label and piece and piece in text:
            forbidden.append(label_other)
    if forbidden:
        raise ValueError(f"普通通知 {label} 含受控内容 {forbidden}")
    return text.encode("utf-8")
