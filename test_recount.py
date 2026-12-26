"""Regression tests against the saved archive. Corruption tests change in-memory copies."""

import json
import subprocess
import sys
import unittest
from contextlib import contextmanager
from copy import deepcopy
from unittest.mock import patch

import block_sample as sample
import recount
from wire import proto


@contextmanager
def edit_response(name):
    """Substitute one response after file integrity checks."""
    original = recount.load
    copy = original(name)

    def load(key):
        return copy if key == name else original(key)

    with patch.object(recount, "load", side_effect=load):
        yield copy


class RecountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commits, partials, refs = recount.setup()
        cls.parts = partials[recount.ABSTAIN]
        cls.ref = refs[recount.ABSTAIN]
        cls.rows = list(recount.txs(recount.ABSTAIN))
        cls.option = recount.published_options()[recount.ABSTAIN]

    def verify(self, **changes):
        args = dict(records=self.rows, summary=self.option, ref=self.ref, partials=self.parts)
        args.update(changes)
        return recount.verify_one(
            recount.ABSTAIN, **args, commits=self.commits, nulls=set(), slots=set()
        )

    def test_control_and_order(self):
        self.assertEqual(self.verify(records=reversed(self.rows))["units"], 13_795)

    def test_omit_share(self):
        with self.assertRaisesRegex(ValueError, "rebuilt ciphertext"):
            self.verify(records=self.rows[:1])

    def test_duplicate_position(self):
        with self.assertRaisesRegex(ValueError, "duplicate transaction"):
            self.verify(records=self.rows * 2)

    def test_duplicate_nullifier_distinct_position(self):
        duplicate = dict(self.rows[0], height="7957217")
        with self.assertRaisesRegex(ValueError, "nullifier"):
            self.verify(records=self.rows + [duplicate])

    def test_failed_execution(self):
        rows = deepcopy(self.rows)
        rows[0]["tx_result"]["code"] = 1
        with self.assertRaisesRegex(ValueError, "failed transaction"):
            self.verify(records=rows)

    def test_substitute_other_option(self):
        with self.assertRaisesRegex(ValueError, "question or option"):
            self.verify(records=[next(recount.txs(recount.REJECT))])

    def test_corrupt_raw(self):
        rows = deepcopy(self.rows)
        rows[0]["tx"] = "AA" + rows[0]["tx"][2:]
        with self.assertRaisesRegex(ValueError, "digest"):
            self.verify(records=rows)

    def test_tamper_path(self):
        rows = deepcopy(self.rows)
        siblings = rows[0]["proof"]["proof"]["aunts"]
        siblings[0] = siblings[1]
        with self.assertRaisesRegex(ValueError, "inclusion path"):
            self.verify(records=rows)

    def test_change_aggregate(self):
        with self.assertRaisesRegex(ValueError, "rebuilt ciphertext"):
            self.verify(ref=self.ref[::-1])

    def test_missing_quorum(self):
        parts = self.parts.copy()
        parts.pop(next(iter(parts)))
        with self.assertRaisesRegex(ValueError, "insufficient partial"):
            self.verify(partials=parts)

    def test_partial_proof(self):
        parts = self.parts.copy()
        index = next(iter(parts))
        parts[index] = (parts[index][0], bytes(64))
        with self.assertRaisesRegex(ValueError, "proof mismatch"):
            self.verify(partials=parts)

    def test_wrong_weight(self):
        changed = dict(self.option, total_value=self.option["total_value"] + 1)
        with self.assertRaisesRegex(ValueError, "weight mismatch"):
            self.verify(summary=changed)

    def test_wrong_count(self):
        with self.assertRaisesRegex(ValueError, "count mismatch"):
            self.verify(summary=dict(self.option, ballot_count=3))

    def test_corrupt_second_source(self):
        with edit_response("zf0") as mirror:
            mirror["block"]["data"]["txs"][0] = "AAAA"
            with self.assertRaisesRegex(ValueError, "mirror body"):
                self.verify()

    def test_unrelated_execution_changed(self):
        with edit_response("results0") as response:
            response["result"]["txs_results"][0]["code"] = 1
            with self.assertRaisesRegex(ValueError, "next header"):
                self.verify()


class BlockTests(unittest.TestCase):
    def test_block_interval(self):
        reports, found = sample.scan()
        self.assertEqual([count for _, count in reports], [9, 5, 10, 6, 6])
        self.assertEqual(len(found), 2)
        self.assertEqual(sample.indexed_records(), found)

    def test_interval_omitted_in_index(self):
        _, found = sample.scan()
        indexed = sample.indexed_records()
        indexed.pop(next(iter(found)))
        with self.assertRaisesRegex(ValueError, "index disagrees"):
            sample.compare(indexed, found)

    def test_interval_gap(self):
        with edit_response("blocks") as response:
            response["result"]["block_metas"].pop(2)
            with self.assertRaisesRegex(ValueError, "header gap"):
                sample.scan()

    def test_header_alteration(self):
        with edit_response("blocks") as response:
            response["result"]["block_metas"][1]["header"]["app_hash"] = "00" * 32
            with self.assertRaisesRegex(ValueError, "header digest"):
                sample.scan()

    def test_interval_result_alteration(self):
        with edit_response("exec7957218") as response:
            response["result"]["txs_results"][0]["code"] = 1
            with self.assertRaisesRegex(ValueError, "result root"):
                sample.scan()

    def test_interval_modified_block(self):
        with edit_response("mirror7957219") as mirror:
            mirror["block"]["data"]["txs"].pop()
            with self.assertRaisesRegex(ValueError, "transaction root"):
                sample.scan()


class InputTests(unittest.TestCase):
    def test_json_replays_all_choices(self):
        command = [sys.executable, str(recount.BASE / "recount.py"), "--json"]
        result = subprocess.run(command, check=True, capture_output=True, cwd=recount.BASE.parent)
        rows = json.loads(result.stdout)
        self.assertEqual(rows, json.loads((recount.BASE / "results.json").read_bytes()))
        self.assertEqual([r["option"] for r in rows], [0, 1, 2, 3])
        self.assertEqual([r["units"] for r in rows], [17_419_986, 2, 58, 13_795])
        self.assertEqual([r["shares"] for r in rows], [3_885, 16, 64, 2])
        self.assertEqual(sum(r["decryption_proofs"] for r in rows), 28)
        self.assertEqual(sum(r["paths"] for r in rows), 82)
        self.assertEqual(sum(r["header_pairs"] for r in rows), 2)

    def test_incomplete_index_page(self):
        with edit_response("tx3") as page:
            page["result"]["txs"].pop()
            with self.assertRaisesRegex(ValueError, "incomplete index"):
                list(recount.txs(recount.ABSTAIN))

    def test_duplicate_proposal(self):
        with edit_response("summary") as summary:
            proposals = summary["proposals"]
            proposals.append(next(p for p in proposals if p["id"] == recount.QID))
            with self.assertRaisesRegex(ValueError, "repeated proposal"):
                recount.published_options()

    def test_duplicate_option(self):
        with edit_response("summary") as summary:
            question = next(p for p in summary["proposals"] if p["id"] == recount.QID)
            question["options"][1]["index"] = 0
            with self.assertRaisesRegex(ValueError, "invalid summary options"):
                recount.published_options()

    def test_bad_protobuf(self):
        for raw in (b"\x80", b"\x0a\x05abc", b"\x08" + b"\xff" * 10):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                proto(raw)

    def test_quorum_boundary(self):
        units = {0: 3, 1: 1, 2: 1, 3: recount.QUORUM - 5}
        self.assertTrue(recount.passes_rule(units))
        units[3] -= 1
        self.assertFalse(recount.passes_rule(units))

    def test_tie_excludes_abstain(self):
        units = {0: 2, 1: 1, 2: 1, 3: recount.QUORUM}
        self.assertFalse(recount.passes_rule(units))


if __name__ == "__main__":
    recount.verify_files()
    unittest.main(verbosity=2)
