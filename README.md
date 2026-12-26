# Zcash coinholder recount for Q3 2026, proposal 33

Can the encrypted shares for [Ironwood zk-SNARK Formal Verification (Project Tachyon)](https://openzcash.org/coinholders/verify?round=q3-2026) reproduce the four published voting weights?

Yes, for the **3,967 indexed shares** in this archive. The script rebuilds each encrypted sum, checks 28 validator decryption proofs and recovers the four weights. All four match the published summary.

The archive comes from a filtered transaction index. A separate check compares that index with five consecutive blocks. It covers two of the 3,967 shares, so it cannot establish that the index contains every share for proposal 33.

## Run the recount

Use Python 3.10 or later. The scripts run offline with the standard library. If you downloaded a ZIP, extract it first. Open a terminal in the folder that contains `recount.py` and `data/`.

**Windows PowerShell**

```powershell
py -3 recount.py
```

**Linux or macOS**

```sh
python3 recount.py
```

The [saved output](replay.txt) includes this line.

```text
Q3 #33 | 3,967 distinct shares | 2,179,230.125 ZEC weight | ballot rule PASS
```

## What the numbers mean

| Choice | Encrypted shares | Voting weight (ZEC) |
| --- | ---: | ---: |
| Accept | 3,885 | 2,177,498.250 |
| Reject | 16 | 0.250 |
| Reject, would reconsider at a lower amount | 64 | 7.250 |
| Abstain | 2 | 1,724.375 |
| **Total** | **3,967** | **2,179,230.125** |

One vote can produce several shares. The share counts cannot tell you how many people voted.

`PASS` means the proposal met the [Q3 voting rule](https://forum.zcashcommunity.com/t/q3-coinholder-directed-retroactive-grants-program-results/57909/15). All four choices count toward the 420,000 ZEC quorum. Accept had 2,177,498.250 ZEC against 7.500 ZEC for both rejection choices combined. Abstentions count toward quorum only.

## Inspect the results

| Task | Windows | Linux or macOS | Sample output |
| --- | --- | --- | --- |
| Export the four choices | `py -3 recount.py --json` | `python3 recount.py --json` | [results.json](results.json) |
| Check five blocks | `py -3 block_sample.py` | `python3 block_sample.py` | [coverage.txt](coverage.txt) |
| Run the tests | `py -3 test_recount.py` | `python3 test_recount.py` | [tests.txt](tests.txt) |

For calculations, use the integer `units` field in the JSON output. Eight units equal one ZEC of voting weight. The `weight_ZEC` string is for display.

If a file is missing or a checksum fails, extract a fresh copy into an empty folder. Reformatting an archived response changes its checksum.

## Scope

This is a fixed replay of one proposal. It uses the archived round commitments and transaction execution results. It does not verify consensus signatures or rerun the proof attached to each individual share. The code has not had an independent cryptographic review.

[How the recount works](METHOD.md) explains the calculations, the five-block sample and the JSON fields. [SOURCES.json](SOURCES.json) lists the original URL for each of the 58 [archived responses](data/).
