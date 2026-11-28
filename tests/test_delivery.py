"""核对交付台的授权、组包、证书轮换和投递边界。

每个测试都在临时目录中生成演练证书，不读取或修改仓库中的 ``inputs/``。
"""
import json
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from certificates import CertificateProblem, inspect, verify_recipient
from delivery_desk import Desk, DeskError
from delivery_model import Sources
from delivery_plan import build_plan
from generate_mail_keys import RECIPIENTS, prepare
from mail_delivery import Inbox, MailRelay, inbox_recipients

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "inputs"


class Drill:
    """每个测试一套独立的演练根、收件端、邮件端和交付台状态。"""

    def __init__(self, temp, *, recipients=None, sources=None):
        self.base = Path(temp)
        self.keys = self.base / "keys"
        prepare(self.keys, recipients)
        self.sources_dir = self.base / "inputs"
        shutil.copytree(sources or INPUTS, self.sources_dir)
        self.sources = Sources.load(self.sources_dir)
        self.inbox = Inbox(self.base / "inbox", self.keys, self.keys / "root.pem")
        self.relay = MailRelay(self.base / "relay.json", self.inbox)
        self.desk = Desk(self.sources, self.keys, self.keys / "root.pem",
                         self.base / "state", inbox=self.inbox)

    def edit(self, name, key, **changes):
        path = self.sources_dir / (name + ".json")
        data = json.loads(path.read_text(encoding="utf-8"))
        data.setdefault(key, {}).update(changes)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        self.sources = Sources.load(self.sources_dir)
        self.desk.sources = self.sources


class CertificateBoundaryTest(unittest.TestCase):
    def test_certificate_carries_organization_role_and_person(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            facts = inspect(drill.keys / "lead-old.pem")
            self.assertEqual(facts.organization, "customer-cobalt")
            self.assertEqual(facts.role, "quality-lead")
            self.assertEqual(facts.person, "p-09")
            self.assertIn("qa@cobalt.invalid", facts.emails)
            self.assertIn("emailProtection", facts.extended_key_usages)

    def test_certificate_from_other_organization_cannot_be_substituted(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            with self.assertRaises(CertificateProblem) as caught:
                verify_recipient(drill.keys / "other.pem", drill.keys / "root.pem",
                                 email="qa@quartz.invalid",
                                 organization="customer-cobalt",
                                 role="quality-lead", person="p-09")
            self.assertEqual(caught.exception.reason, "organization_mismatch")

    def test_wrong_role_and_person_cannot_be_substituted(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            for kwargs, reason in (
                    (dict(email="qa@cobalt.invalid", organization="customer-cobalt",
                          role="quality-lead", person="p-09"), "role_mismatch"),
                    (dict(email="qa@cobalt.invalid", organization="customer-cobalt",
                          role="lab-agent", person="p-09"), "person_mismatch")):
                with self.assertRaises(CertificateProblem) as caught:
                    verify_recipient(drill.keys / "agent.pem", drill.keys / "root.pem",
                                     **kwargs)
                self.assertEqual(caught.exception.reason, reason)

    def test_unrelated_ca_cannot_verify(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            other_ca = drill.base / "other-ca"
            prepare(other_ca, {"agent": RECIPIENTS["agent"]})
            with self.assertRaises(CertificateProblem) as caught:
                verify_recipient(drill.keys / "agent.pem", other_ca / "root.pem",
                                 email="qa@cobalt.invalid",
                                 organization="customer-cobalt",
                                 role="lab-agent", person="p-18")
            self.assertEqual(caught.exception.reason, "chain_or_purpose_invalid")


class PlanTest(unittest.TestCase):
    def test_parts_use_actual_appointments_and_certificates(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            plan = drill.desk.plan_dict("new", 27)
            self.assertEqual(plan["appointment"], "appointment-after-handoff")
            raw = plan["parts"]["raw"]
            self.assertTrue(raw["ready"])
            self.assertEqual(sorted(item["person"] for item in raw["recipients"]),
                             ["p-18", "p-20"])
            summary = plan["parts"]["summary"]
            self.assertEqual([item["person"] for item in summary["recipients"]], ["p-18"])
            self.assertEqual(plan["withheld_parts"], [])

    def test_appointment_changes_who_receives(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            before = drill.desk.plan_dict("new", 24)
            after = drill.desk.plan_dict("new", 27)
            self.assertEqual(sorted(item["person"] for item in
                                    before["parts"]["raw"]["recipients"]),
                             ["p-09", "p-18"])
            self.assertEqual(sorted(item["person"] for item in
                                    after["parts"]["raw"]["recipients"]),
                             ["p-18", "p-20"])

    def test_missing_required_role_withholds_only_that_part(self):
        with TemporaryDirectory() as temp:
            recipients = {key: value for key, value in RECIPIENTS.items()
                          if key not in {"lead-old", "lead-next", "alternate"}}
            drill = Drill(temp, recipients=recipients)
            plan = drill.desk.plan_dict("new", 27)
            self.assertEqual(sorted(plan["withheld_parts"]), ["raw"])
            self.assertTrue(plan["parts"]["summary"]["ready"])
            self.assertEqual(plan["parts"]["raw"]["missing_roles"],
                             {"quality-lead": "certificate_missing"})
            skipped = {item["person"] for item in plan["parts"]["raw"]["skipped"]}
            self.assertEqual(skipped, {"p-20"})

    def test_withdrawn_certificate_is_not_usable(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            plan = drill.desk.plan_dict("new", 24)
            self.assertEqual(plan["parts"]["raw"]["recipients"][1]["certificate"],
                             "lead-next")
            withdrawn = drill.desk.plan_dict("old", 0)
            self.assertEqual(withdrawn["parts"]["raw"]["recipients"][1]["certificate"],
                             "lead-old")

    def test_same_email_does_not_merge_organizations(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            plan = build_plan(drill.sources, "new", 27, drill.keys,
                              drill.keys / "root.pem", customer="customer-cobalt")
            cobalt_people = [item for item in plan.parts["raw"].recipients
                             if item.person == "p-18"]
            self.assertEqual(len(cobalt_people), 1)
            self.assertNotIn("qa@quartz.invalid",
                             [item.email for item in plan.parts["raw"].recipients])
            with self.assertRaises(CertificateProblem) as caught:
                verify_recipient(drill.keys / "other.pem", drill.keys / "root.pem",
                                 email="qa@quartz.invalid",
                                 organization="customer-cobalt",
                                 role="lab-agent", person="p-18")
            self.assertEqual(caught.exception.reason, "organization_mismatch")

    def test_notice_is_not_a_controlled_part(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            plan = drill.desk.plan_dict("notice", 27)
            self.assertEqual(plan["parts"], {})
            self.assertEqual(list(plan["notices"]), ["notice"])
            self.assertEqual(plan["unclassified_parts"], [])

    def test_unregistered_content_is_not_sent_as_notice(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.edit("calibration_packages", "sneaky", case="cal-402", revision=11,
                       pieces={"extra": "未经合同允许的内容"})
            plan = drill.desk.plan_dict("sneaky", 0)
            self.assertEqual(plan["unclassified_parts"], ["extra"])
            self.assertEqual(plan["parts"], {})


class ApprovalTest(unittest.TestCase):
    def test_approval_must_cover_required_roles(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            with self.assertRaises(DeskError) as caught:
                drill.desk.approve(case="cal-402", revision=12, part="raw",
                                   recipients=["p-18"], customer="customer-cobalt",
                                   at=27, code="send-1")
            self.assertEqual(caught.exception.reason, "approval_missing_roles")

    def test_approval_rejects_people_without_current_appointment(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            with self.assertRaises(DeskError) as caught:
                drill.desk.approve(case="cal-402", revision=12, part="raw",
                                   recipients=["p-18", "p-09"], customer="customer-cobalt",
                                   at=27, code="send-1")
            self.assertEqual(caught.exception.reason, "recipient_not_approved")

    def test_approval_can_select_one_of_several_same_role_people(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            approval = drill.desk.approve(case="cal-402", revision=11, part="summary",
                                          recipients=["p-18"], customer="customer-cobalt",
                                          at=24, code="send-1")
            self.assertEqual(approval["recipients"], ["p-18"])

    def test_same_role_multiple_approved_people_only_selected_one_is_used(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            # 在 24 秒目录同时存在 p-09 与 p-20 的 quality-lead 身份，但合同只批准 p-09。
            appointment = drill.sources.appointment("cal-402", "customer-cobalt", 24)
            self.assertEqual(appointment.allowed["quality-lead"], ("p-09",))
            plan = drill.desk.plan_dict("new", 24)
            self.assertEqual(sorted(item["person"] for item in
                                    plan["parts"]["raw"]["recipients"]),
                             ["p-09", "p-18"])


class DeliveryTest(unittest.TestCase):
    def test_accepted_delivery_encrypts_to_each_listed_person_only(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            dispatch = drill.desk.send("send-10", 27, "accepted", drill.relay)
            self.assertEqual(dispatch["state"], "accepted")
            entry = dispatch["recipients"][0]
            self.assertEqual(entry["person"], "p-18")
            self.assertEqual(entry["recipients_header"], ["qa@cobalt.invalid"])
            plaintext = drill.inbox.decrypt(entry["mail_id"], "agent")
            self.assertEqual(plaintext, "summary: 型号 G2，详细值另附。".encode())
            self.assertFalse(drill.inbox.keyowner_can_open(entry["mail_id"], "lead-next"))

    def test_each_recipient_gets_own_envelope(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.desk.approve(case="cal-402", revision=12, part="raw",
                               recipients=["p-18", "p-20"],
                               customer="customer-cobalt", at=27, code="send-raw")
            dispatch = drill.desk.send("send-raw", 28, "accepted", drill.relay)
            self.assertEqual(len(dispatch["recipients"]), 2)
            self.assertEqual({item["person"] for item in dispatch["recipients"]},
                             {"p-18", "p-20"})
            for entry in dispatch["recipients"]:
                self.assertEqual(entry["content_sha256"], dispatch["content_sha256"])
            digests = {item["message_sha256"] for item in dispatch["recipients"]}
            self.assertEqual(len(digests), 2)
            lead = next(item for item in dispatch["recipients"] if item["person"] == "p-20")
            self.assertFalse(drill.inbox.keyowner_can_open(lead["mail_id"], "lead-next"))
            self.assertTrue(drill.inbox.keyowner_can_open(lead["mail_id"], "alternate"))

    def test_received_version_is_checked_by_hash(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            dispatch = drill.desk.send("send-10", 27, "accepted", drill.relay)
            report = drill.desk.verify_received(dispatch["dispatch"], "p-18", drill.inbox)
            self.assertTrue(report["matches"])
            self.assertEqual(report["revision"], 11)
            self.assertIn("型号 G2", report["plaintext"])

    def test_duplicate_dispatch_observation_is_not_silently_overwritten(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            dispatch = drill.desk.send("send-10", 27, "accepted", drill.relay)
            event = {"dispatch": dispatch["dispatch"], "at": 27, "state": "accepted"}
            drill.relay.record("duplicate-key", event)
            with self.assertRaises(Exception):
                drill.relay.record("duplicate-key", event)

    def test_withheld_part_is_not_attached_to_other_parts(self):
        with TemporaryDirectory() as temp:
            recipients = {key: value for key, value in RECIPIENTS.items()
                          if key not in {"lead-old", "lead-next", "alternate"}}
            drill = Drill(temp, recipients=recipients)
            plan = drill.desk.plan_dict("new", 27)
            self.assertEqual(plan["withheld_parts"], ["raw"])
            drill.desk.approve(case="cal-402", revision=12, part="summary",
                               recipients=["p-18"], customer="customer-cobalt",
                               at=27, code="send-summary")
            dispatch = drill.desk.send("send-summary", 28, "accepted", drill.relay)
            plaintext = drill.inbox.decrypt(dispatch["recipients"][0]["mail_id"], "agent")
            self.assertNotIn("16.301", plaintext.decode())
            self.assertEqual(dispatch["part"], "summary")


class RetryAndWithdrawalTest(unittest.TestCase):
    def test_unknown_destination_pauses_retry(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            dispatch = drill.desk.send("send-10", 27, "unknown")
            report = drill.desk.resolve_unknown(dispatch["dispatch"], 29)
            self.assertFalse(report["resolved"])
            with self.assertRaises(DeskError) as caught:
                drill.desk.prepare("send-10", 30)
            self.assertEqual(caught.exception.reason, "unknown_destination_pause")

    def test_late_acceptance_is_recorded_without_retry(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            dispatch = drill.desk.send("send-10", 27, "unknown")
            drill.desk.record_reply(dispatch["dispatch"], 29, "accepted", drill.relay)
            with self.assertRaises(DeskError) as caught:
                drill.desk.prepare("send-10", 30)
            self.assertEqual(caught.exception.reason, "already_accepted")

    def test_accepted_dispatch_is_not_resent(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.desk.send("send-10", 27, "accepted", drill.relay)
            with self.assertRaises(DeskError) as caught:
                drill.desk.prepare("send-10", 28)
            self.assertEqual(caught.exception.reason, "already_accepted")

    def test_rejected_unseen_can_be_reprepared_with_current_certificate(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.desk.approve(case="cal-402", revision=11, part="raw",
                               recipients=["p-09", "p-18"],
                               customer="customer-cobalt", at=20, code="send-1")
            drill.desk.send("send-1", 20, "rejected_unseen")
            report = drill.desk.recheck(24)
            self.assertEqual(report["dispatches"][0]["action"], "stale_envelopes_dropped")
            dispatch = drill.desk.send("send-1", 25, "accepted", drill.relay)
            people = {item["person"]: item["certificate"]
                      for item in dispatch["recipients"]}
            self.assertEqual(people["p-09"], "lead-next")
            self.assertEqual(people["p-18"], "agent")
            self.assertEqual(dispatch["revision"], 11)

    def test_recipient_change_requires_new_approval(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.desk.approve(case="cal-402", revision=11, part="raw",
                               recipients=["p-09", "p-18"],
                               customer="customer-cobalt", at=20, code="send-1")
            drill.desk.send("send-1", 20, "rejected_unseen")
            report = drill.desk.recheck(28)
            self.assertEqual(report["dispatches"][0]["action"], "held_new_approval_needed")
            with self.assertRaises(DeskError) as caught:
                drill.desk.prepare("send-1", 29)
            self.assertIn(caught.exception.reason,
                          {"held_requires_review", "recipient_changed_new_approval_needed"})

    def test_revision_change_cannot_reuse_old_approval(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.desk.approve(case="cal-402", revision=11, part="summary",
                               recipients=["p-18"], customer="customer-cobalt",
                               at=20, code="send-1")
            drill.desk.send("send-1", 20, "rejected_unseen")
            # 内容以新版次重新发布后，旧版次批准不能用来发送新内容。
            drill.edit("calibration_packages", "old", revision=12)
            with self.assertRaises(DeskError) as caught:
                drill.desk.prepare("send-1", 29)
            self.assertIn(caught.exception.reason,
                          {"no_package_for_approval", "part_withheld",
                           "revision_changed_new_approval_needed"})

    def test_accepted_delivery_survives_certificate_withdrawal_as_notice(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            notices = drill.desk.withdrawal_notices(30)
            self.assertEqual([item["notification"] for item in notices["notifications"]],
                             ["d-8:p-09:lead-old"])
            item = notices["notifications"][0]
            self.assertEqual(item["status"], "queued")
            self.assertEqual(item["recipient"]["certificate"], "lead-next")
            self.assertNotIn("16.301", json.dumps(item, ensure_ascii=False))

    def test_withdrawal_notice_is_encrypted_to_current_certificate_only(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            report = drill.desk.withdrawal_notices(30, deliver=True, relay=drill.relay)
            item = report["notifications"][0]
            body = drill.inbox.decrypt(f"{item['dispatch']}-notice-p-09", "lead-next")
            self.assertIn("撤回".encode(), body)
            self.assertNotIn("16.301".encode(), body)
            self.assertNotIn(b"p-18", body)

    def test_ordinary_notice_uses_contact_address_and_has_no_controlled_text(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            record = drill.desk.send_notice("notice", 30, deliver=True, relay=drill.relay)
            self.assertEqual(record["contact_mail"], "notice@cobalt.invalid")
            raw = (drill.inbox.root / (record["mail_id"] + ".eml")).read_bytes()
            self.assertNotIn("16.301".encode(), raw)
            self.assertEqual(inbox_recipients(raw), ["notice@cobalt.invalid"])
            self.assertIn("复检时间有更新".encode(), raw)

    def test_ordinary_notice_containing_controlled_token_is_refused(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.edit("calibration_packages", "leaky", case="cal-402", revision=12,
                       pieces={"notice": "复检 G2-05 有更新，请联系校准台。"})
            with self.assertRaises(DeskError) as caught:
                drill.desk.send_notice("leaky", 30, deliver=True, relay=drill.relay)
            self.assertEqual(caught.exception.reason, "notice_contains_controlled_content")

    def test_notice_package_with_controlled_parts_is_not_treated_as_notice(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            drill.edit("calibration_packages", "mixed", case="cal-402", revision=12,
                       pieces={"notice": "复检时间有更新。",
                               "raw": "G2-05，三次采集 16.301、16.299、16.308 μm。"})
            with self.assertRaises(DeskError) as caught:
                drill.desk.send_notice("mixed", 30, deliver=True, relay=drill.relay)
            self.assertEqual(caught.exception.reason, "notice_package_contains_controlled_parts")


class WithheldVisibilityTest(unittest.TestCase):
    def test_withheld_part_does_not_leak_into_sent_envelope(self):
        with TemporaryDirectory() as temp:
            recipients = {key: value for key, value in RECIPIENTS.items()
                          if key not in {"lead-old", "lead-next", "alternate"}}
            drill = Drill(temp, recipients=recipients)
            drill.desk.approve(case="cal-402", revision=12, part="summary",
                               recipients=["p-18"], customer="customer-cobalt",
                               at=27, code="send-summary")
            dispatch = drill.desk.send("send-summary", 28, "accepted", drill.relay)
            raw = Path(dispatch["recipients"][0]["message"]).read_bytes()
            for forbidden in (b"16.301", b"p-20", b"p-09", b"quality-lead"):
                self.assertNotIn(forbidden, raw)

    def test_unapproved_approval_cannot_send(self):
        with TemporaryDirectory() as temp:
            drill = Drill(temp)
            with self.assertRaises(DeskError):
                drill.desk.send("send-12", 28, "accepted", drill.relay)


if __name__ == "__main__":
    unittest.main()
