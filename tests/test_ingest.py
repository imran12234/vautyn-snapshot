from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from botocore.exceptions import ClientError

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from vautyn.evidence import EvidenceWriteError, write_evidence
from vautyn.ingest import ingest
from vautyn.spans import (
    generate_span_id,
    span_from_inbound,
)

ACCOUNT = "123456789012"
TABLE = "vautyn-spans"
BUCKET = "vautyn-evidence-test"


def sample_payload(**overrides: Any) -> dict[str, Any]:
    payload = {
        "session_id": "v" + "a" * 32,
        "tool_name": "aws_iam_attach_policy",
        "arguments": {
            "RoleName": "target-role",
            "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        "instruction": "attach",
        "tool_call_time": "2026-08-26T06:20:34.000000Z",
        "span_id": generate_span_id(),
    }
    payload.update(overrides)
    return payload


def _client_error() -> ClientError:
    return ClientError(
        {
            "Error": {
                "Code": "ConditionalCheckFailedException",
                "Message": "The conditional request failed",
            }
        },
        "PutItem",
    )


class RawS3KeyTests(unittest.TestCase):
    def test_key_is_deterministic_and_ignores_ingested_at(self) -> None:
        payload = sample_payload()
        span_a = span_from_inbound(payload, ACCOUNT)
        span_b = span_from_inbound(payload, ACCOUNT)
        span_b.ingested_at = "2019-01-01T00:00:00.000000Z"
        expected = f"spans/{payload['session_id']}/{payload['span_id']}.json"
        self.assertEqual(span_a.raw_s3_key, expected)
        self.assertEqual(span_b.raw_s3_key, expected)
        self.assertEqual(span_a.raw_s3_key, span_b.raw_s3_key)
        self.assertNotIn("2019", span_b.raw_s3_key)
        self.assertNotEqual(span_a.ingested_at, span_b.ingested_at)


class EvidenceWriteTests(unittest.TestCase):
    def test_missing_version_id_raises(self) -> None:
        payload = sample_payload()
        span = span_from_inbound(payload, ACCOUNT)
        with patch("vautyn.evidence.boto3") as boto3_mod:
            client = boto3_mod.client.return_value
            client.put_object.return_value = {}
            with self.assertRaises(EvidenceWriteError):
                write_evidence(payload, span, BUCKET)

    def test_put_object_does_not_set_object_lock_overrides(self) -> None:
        payload = sample_payload()
        span = span_from_inbound(payload, ACCOUNT)
        with patch("vautyn.evidence.boto3") as boto3_mod:
            client = boto3_mod.client.return_value
            client.put_object.return_value = {"VersionId": "v1"}
            write_evidence(payload, span, BUCKET)
            kwargs = client.put_object.call_args.kwargs
            self.assertNotIn("ObjectLockMode", kwargs)
            self.assertNotIn("ObjectLockRetainUntilDate", kwargs)
            self.assertEqual(kwargs["Key"], span.raw_s3_key)
            self.assertEqual(kwargs["ContentType"], "application/json")
            self.assertEqual(kwargs["IfNoneMatch"], "*")
            body = json.loads(kwargs["Body"])
            self.assertEqual(body["raw_payload"], payload)
            self.assertEqual(body["ingested_at"], span.ingested_at)
            self.assertEqual(
                body["normalization"]["canonical_action"], "AttachRolePolicy"
            )


class IngestOrderTests(unittest.TestCase):
    def test_evidence_is_written_before_dynamodb(self) -> None:
        payload = sample_payload()
        order: list[str] = []
        with (
            patch("vautyn.ingest.find_existing_span", return_value=None),
            patch("vautyn.ingest.write_evidence") as write_ev,
            patch("vautyn.ingest.write_span") as write_ddb,
        ):
            def evidence_side_effect(*_args: Any, **_kwargs: Any) -> str:
                order.append("s3")
                return "ver-1"

            def span_side_effect(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
                order.append("ddb")
                return {}

            write_ev.side_effect = evidence_side_effect
            write_ddb.side_effect = span_side_effect
            ingest(payload, ACCOUNT, TABLE, BUCKET)
        self.assertEqual(order, ["s3", "ddb"])

    def test_version_id_on_item_only_after_s3_write(self) -> None:
        payload = sample_payload()
        with (
            patch("vautyn.evidence.boto3") as ev_boto,
            patch("vautyn.spans.boto3") as sp_boto,
        ):
            s3 = ev_boto.client.return_value
            s3.put_object.return_value = {"VersionId": "ver-9"}
            table = sp_boto.resource.return_value.Table.return_value
            table.get_item.return_value = {}
            table.query.return_value = {}
            captured: dict[str, Any] = {}

            def put_item(*, Item: dict[str, Any], **_kwargs: Any) -> None:
                captured["item"] = Item

            table.put_item.side_effect = put_item
            span_before = span_from_inbound(payload, ACCOUNT)
            self.assertNotIn("raw_s3_version_id", span_before.to_item())
            ingest(payload, ACCOUNT, TABLE, BUCKET)
            self.assertEqual(captured["item"]["raw_s3_version_id"], "ver-9")

    def test_unresolved_conditional_failure_does_not_delete_evidence(self) -> None:
        payload = sample_payload()
        with (
            patch("vautyn.evidence.boto3") as ev_boto,
            patch("vautyn.spans.boto3") as sp_boto,
        ):
            s3 = ev_boto.client.return_value
            s3.put_object.return_value = {"VersionId": "ver-replay"}
            table = sp_boto.resource.return_value.Table.return_value
            table.get_item.return_value = {}
            table.query.return_value = {}
            table.put_item.side_effect = _client_error()
            with self.assertRaisesRegex(RuntimeError, "existing span is unavailable"):
                ingest(payload, ACCOUNT, TABLE, BUCKET)
            s3.put_object.assert_called_once()
            s3.delete_object.assert_not_called()
            s3.delete_objects.assert_not_called()

    def test_transient_dynamodb_failure_still_preserves_evidence(self) -> None:
        with (
            patch("vautyn.evidence.boto3") as ev_boto,
            patch("vautyn.spans.boto3") as sp_boto,
        ):
            s3 = ev_boto.client.return_value
            s3.put_object.return_value = {"VersionId": "retained-version"}
            table = sp_boto.resource.return_value.Table.return_value
            table.get_item.return_value = {}
            table.query.return_value = {}
            failure = ClientError(
                {"Error": {"Code": "ProvisionedThroughputExceededException"}},
                "PutItem",
            )
            table.put_item.side_effect = failure
            with self.assertRaises(ClientError) as raised:
                ingest(sample_payload(), ACCOUNT, TABLE, BUCKET)
            self.assertIs(raised.exception, failure)
            s3.put_object.assert_called_once()
            s3.delete_object.assert_not_called()
            s3.delete_objects.assert_not_called()


if __name__ == "__main__":
    unittest.main()
