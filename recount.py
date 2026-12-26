"""Recount Q3 2026 Zcash coinholder proposal 33 from the bundled public records."""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from pallas import add, combine, mul, pack, solve_weight, unpack
from wire import b64, encode_result, inclusion, merkle, one, proto, require, sha

BASE = Path(__file__).resolve().parent
ROUND = bytes.fromhex("2cba66eb16c7581a1692cb0b033785da0131059f645a0d2fb4dc2a5131505e01")
QID = 33
STATE_HEIGHT = 8_550_050
ACCEPT, REJECT, LOWER, ABSTAIN = OPTIONS = (0, 1, 2, 3)
UNITS_PER_ZEC = 8
QUORUM = 420_000 * UNITS_PER_ZEC
# The original mirror files use numbered names for the two Abstain blocks.
PAIRED_FILES = {7_957_216: ("zf0", "results0"), 7_957_220: ("zf1", "results1")}
INPUT_ERRORS = (ValueError, OSError, KeyError, IndexError, TypeError)


def verify_files():
    manifest = json.loads((BASE / "SHA256.json").read_bytes())
    sources = json.loads((BASE / "SOURCES.json").read_bytes())
    require(len(manifest) == 58, "expected 58 entries in SHA256.json")
    require(set(manifest) == set(sources), "SHA256.json and SOURCES.json list different files")
    for name, expected in manifest.items():
        require(Path(name).name == name and name.endswith(".json"), "invalid manifest entry")
        actual = sha((BASE / "data" / name).read_bytes()).hex()
        require(actual == expected, f"file digest mismatch for {name}")


def load(name):
    return json.loads((BASE / "data" / f"{name}.json").read_bytes())


def state(name):
    response = load(name)["result"]["response"]
    require(int(response["height"]) == STATE_HEIGHT, f"{name} has the wrong archive height")
    require(response["code"] == 0, f"archive query failed for {name}")
    return proto(b64(response["value"]))


def setup():
    """Read the round public key, partial decryptions and four stored ciphertexts."""
    info = proto(one(state("round"), 1))
    require(one(info, 1) == ROUND and one(info, 9) == 3, "wrong or unfinalized round")
    commitments = [unpack(point) for point in info[24]]
    require(one(info, 23) == len(commitments) >= 2, "invalid decryption threshold")
    require(one(info, 10) == pack(commitments[0]), "round key mismatch")

    partials = defaultdict(dict)
    for raw in state("partials")[1]:
        message = proto(raw)
        if one(message, 2) != QID:
            continue
        validator = one(message, 1)
        option = one(message, 3, 0)
        require(validator not in partials[option], "duplicate validator")
        partials[option][validator] = (unpack(one(message, 4)), one(message, 5))

    reference = {}
    for raw in state("tally")[1]:
        entry = proto(raw)
        option = one(entry, 1, 0)
        require(option not in reference, "duplicate tally")
        reference[option] = one(entry, 2)
    require(set(reference) == set(partials) == set(OPTIONS), "unexpected tally options")
    return commitments, partials, reference


def published_options():
    summary = load("summary")
    require(b64(summary["vote_round_id"]) == ROUND, "summary round mismatch")
    require(summary["status"] == 3, "summary is not final")
    matches = [p for p in summary["proposals"] if p["id"] == QID]
    require(len(matches) == 1, f"missing or repeated proposal {QID}")
    choices = matches[0]["options"]
    by_index = {choice.get("index", 0): choice for choice in choices}
    require(len(choices) == 4 and set(by_index) == set(OPTIONS), "invalid summary options")
    return by_index


def txs(option):
    """Stream the indexed reveals one page at a time."""
    pages = [f"accept{i:02d}" for i in range(1, 40)] if option == ACCEPT else [f"tx{option}"]
    total = None
    count = 0
    for page in pages:
        result = load(page)["result"]
        reported = int(result["total_count"])
        if total is None:
            total = reported
        require(total == reported, f"index total changed at {page}")
        count += len(result["txs"])
        yield from result["txs"]
    require(count == total, f"incomplete index pages for option {option}")


def check_path(tx, digest):
    proof = tx["proof"]
    require(proof["data"] == tx["tx"], "transaction differs from proof")
    path = proof["proof"]
    require(int(path["index"]) == tx["index"], "inconsistent proof index")
    leaf = sha(b"\x00" + digest)
    require(leaf == b64(path["leaf_hash"]), "leaf mismatch")
    siblings = [b64(item) for item in path["aunts"]]
    root = inclusion(tx["index"], int(path["total"]), leaf, siblings)
    require(root.hex().upper() == proof["root_hash"], "invalid inclusion path")


def headers_by_height():
    records = load("blocks")["result"]["block_metas"]
    headers = {int(item["header"]["height"]): item for item in records}
    require(len(headers) == len(records), "duplicate header height")
    return headers


def read_block(height, headers):
    """Check one mirror block against the archive and the next header's results root."""
    current = headers[height]
    header = current["header"]
    following = headers[height + 1]["header"]
    require(header["chain_id"] == following["chain_id"] == "zvote-1", "chain mismatch")
    require(current["block_id"] == following["last_block_id"], "broken header link")

    mirror_name, results_name = PAIRED_FILES.get(height, (f"mirror{height}", f"exec{height}"))
    mirror = load(mirror_name)
    mirror_header = mirror["block"]["header"]
    require(int(mirror_header["height"]) == height, "mirror height mismatch")
    require(mirror_header["chain_id"] == "zvote-1", "mirror chain mismatch")
    require(b64(mirror["block_id"]["hash"]) == bytes.fromhex(current["block_id"]["hash"]),
            "mirror block ID mismatch")

    data = [b64(tx) for tx in mirror["block"]["data"]["txs"]]
    tx_root = merkle([sha(raw) for raw in data])
    require(tx_root == b64(mirror_header["data_hash"]) == bytes.fromhex(header["data_hash"]),
            "mirror body transaction root mismatch")

    results = load(results_name)["result"]
    require(int(results["height"]) == height, "wrong execution height")
    rows = results["txs_results"]
    require(len(rows) == len(data) == int(current["num_txs"]), "block lengths disagree")
    root = merkle([encode_result(row) for row in rows])
    require(root == bytes.fromhex(following["last_results_hash"]),
            f"next header result root mismatch at {height}")
    return data, rows


def check_block_pair(tx):
    height = int(tx["height"])
    require(height in PAIRED_FILES, "unexpected Abstain block")
    headers = headers_by_height()
    require(tx["proof"]["root_hash"] == headers[height]["header"]["data_hash"],
            "wrong header transaction root")
    data, rows = read_block(height, headers)
    require(len(rows) == int(tx["proof"]["proof"]["total"]), "block width mismatch")
    index = tx["index"]
    require(data[index] == b64(tx["tx"]), "mirror transaction mismatch")
    require(encode_result(rows[index]) == encode_result(tx["tx_result"]), "execution mismatch")


def recompute(option, records, nullifiers, slots):
    """Sum both Pallas points of each encrypted share for one choice."""
    c1 = c2 = None
    count = paths = pairs = 0
    for tx in records:
        require(tx["tx_result"]["code"] == 0, "failed transaction")
        slot = (int(tx["height"]), tx["index"])
        require(slot not in slots, "duplicate transaction position")
        slots.add(slot)

        raw = b64(tx["tx"])
        digest = sha(raw)
        require(digest.hex().upper() == tx["hash"], "transaction digest mismatch")
        require(raw[:1] == b"\x04", "expected a single reveal")
        message = proto(raw[1:])
        require(one(message, 6) == ROUND and one(message, 3) == QID
                and one(message, 4, 0) == option, "wrong round, question or option")
        nullifier = one(message, 1)
        require(len(nullifier) == 32 and nullifier not in nullifiers,
                "duplicate or malformed share nullifier")
        nullifiers.add(nullifier)
        # Execution status comes from the archive. We only check that a proof is present.
        require(len(one(message, 5)) > 0, "missing reveal proof")

        if option != ACCEPT:  # Only these three queries included Merkle paths.
            check_path(tx, digest)
            paths += 1
        if option == ABSTAIN:
            check_block_pair(tx)
            pairs += 1
        ciphertext = one(message, 2)
        require(len(ciphertext) == 64, "invalid ciphertext length")
        c1 = add(c1, unpack(ciphertext[:32]))
        c2 = add(c2, unpack(ciphertext[32:]))
        count += 1
    return count, c1, c2, paths, pairs


def verify_one(option, records, summary, ref, partials, commits, nulls, slots):
    count, c1, c2, paths, pairs = recompute(option, records, nulls, slots)
    rebuilt = pack(c1) + pack(c2)
    require(rebuilt == ref, "rebuilt ciphertext differs from stored aggregate")
    decryption = combine(c1, partials, commits)
    value = solve_weight(add(c2, mul(-1, decryption)))
    require(count == summary["ballot_count"], "published share count mismatch")
    require(value == summary["total_value"], "published option weight mismatch")
    return {
        "option": option,
        "shares": count,
        "units": value,
        "weight_ZEC": f"{value / UNITS_PER_ZEC:,.3f}",
        "decryption_proofs": len(partials),
        "paths": paths,
        "header_pairs": pairs,
        "aggregate_hex": rebuilt.hex(),
    }


def run(options=OPTIONS):
    summary = published_options()
    commitments, partials, reference = setup()
    nullifiers, slots = set(), set()
    return [
        verify_one(
            option, txs(option), summary[option], reference[option],
            partials[option], commitments, nullifiers, slots,
        )
        for option in options
    ]


def passes_rule(units):
    return sum(units.values()) >= QUORUM and units[ACCEPT] > units[REJECT] + units[LOWER]


def print_report(rows):
    labels = ("Accept", "Reject", "Reconsider at a lower amount", "Abstain")
    for row in rows:
        print(
            f"{labels[row['option']]:<30} {row['shares']:>5,} shares  "
            f"{row['weight_ZEC']:>13} ZEC"
        )
    units = {row["option"]: row["units"] for row in rows}
    count = sum(row["shares"] for row in rows)
    weight = sum(units.values()) / UNITS_PER_ZEC
    outcome = "PASS" if passes_rule(units) else "FAIL"
    print(f"\nQ3 #33 | {count:,} distinct shares | {weight:,.3f} ZEC weight | ballot rule {outcome}")
    print(f"Validator decryption proofs checked: {sum(r['decryption_proofs'] for r in rows)}")
    print(f"Merkle paths checked against supplied roots: {sum(r['paths'] for r in rows)}")
    print(f"Records checked against mirror blocks: {sum(r['header_pairs'] for r in rows)}")
    print("All four totals match the archived summary. Index completeness is unverified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--json", action="store_true", help="print only the four JSON records")
    args = parser.parse_args()
    try:
        verify_files()
        rows = run()
    except INPUT_ERRORS as exc:
        print(f"Recount failed: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_report(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
