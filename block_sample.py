"""Compare five consecutive blocks with the Q3 proposal 33 index."""

import argparse
import datetime
import sys

import recount
from wire import b64, bytes_field, merkle, one, proto, require, sha, uint_field

START = 7_957_216
END = 7_957_221  # The next header commits the last block's execution results.
EXPECTED = "9A174398F3D268B8152A7E4CFB91654E9D875EC48F28A6CAE8F675D0334E6B7F"


def header_hash(header):
    """Reproduce CometBFT's header field order and protobuf encodings."""
    version = header["version"]
    seconds, _, fraction = header["time"].removesuffix("Z").partition(".")
    time = datetime.datetime.fromisoformat(seconds + "+00:00")
    nanos = fraction.ljust(9, "0")
    previous = header["last_block_id"]
    parts = previous["parts"]
    part_set = uint_field(1, parts["total"]) + bytes_field(2, bytes.fromhex(parts["hash"]))
    fields = [
        uint_field(1, version["block"]) + uint_field(2, version.get("app", 0)),
        bytes_field(1, header["chain_id"].encode()),
        uint_field(1, header["height"]),
        uint_field(1, int(time.timestamp())) + uint_field(2, nanos),
        bytes_field(1, bytes.fromhex(previous["hash"])) + bytes_field(2, part_set),
    ]
    for key in (
        "last_commit_hash", "data_hash", "validators_hash", "next_validators_hash",
        "consensus_hash", "app_hash", "last_results_hash", "evidence_hash", "proposer_address",
    ):
        fields.append(bytes_field(1, bytes.fromhex(header[key])))
    return merkle(fields).hex().upper()


def scan():
    """Discover accepted records from block bodies before reading the index."""
    headers = recount.headers_by_height()
    require(sorted(headers) == list(range(START, END + 1)), "header gap or unexpected height")
    for height, item in headers.items():
        header = item["header"]
        require(header["chain_id"] == "zvote-1", f"unexpected chain at {height}")
        require(header_hash(header) == item["block_id"]["hash"], f"header digest at {height}")

    final_hash = headers[END]["block_id"]["hash"]
    mirror = recount.load(f"mirror{END}")
    require(final_hash == EXPECTED, "unexpected end header")
    require(b64(mirror["block_id"]["hash"]) == bytes.fromhex(final_hash), "end block ID mismatch")

    reports = []
    found = {}
    for height in range(START, END):
        data, results = recount.read_block(height, headers)
        reports.append((height, len(data)))
        for index, (raw, result) in enumerate(zip(data, results, strict=True)):
            if result["code"] != 0:
                continue
            require(raw[:1] == b"\x04", f"unexpected message in sample at {height}/{index}")
            message = proto(raw[1:])
            if one(message, 6) == recount.ROUND and one(message, 3) == recount.QID:
                found[height, index] = (one(message, 4, 0), sha(raw).hex().upper())
    return reports, found


def indexed_records():
    indexed = {}
    for option in recount.OPTIONS:
        for tx in recount.txs(option):
            height = int(tx["height"])
            if START <= height < END and tx["tx_result"]["code"] == 0:
                key = (height, tx["index"])
                require(key not in indexed, "duplicate index entry")
                digest = sha(b64(tx["tx"])).hex().upper()
                require(digest == tx["hash"], f"index transaction digest at {key}")
                indexed[key] = (option, digest)
    return indexed


def compare(indexed, found):
    if indexed != found:
        keys = set(indexed) | set(found)
        changed = sorted(key for key in keys if indexed.get(key) != found.get(key))
        raise ValueError(f"index disagrees with block scan at {changed}")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        recount.verify_files()
        reports, found = scan()
        compare(indexed_records(), found)
    except recount.INPUT_ERRORS as exc:
        print(f"Block check failed: {exc}", file=sys.stderr)
        return 1

    for height, count in reports:
        print(f"{height:,} | {count} transactions | data and execution roots matched")
    total = sum(count for _, count in reports)
    print(f"{len(reports)} blocks | {total} transactions | "
          f"{len(reports) + 1} header hashes matched both providers")
    print(f"Q3 #33 | {len(found)} accepted reveals in this interval | exact agreement with index")
    print("The script uses a saved final header hash. It does not verify consensus signatures.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
