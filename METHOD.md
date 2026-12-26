# How the recount works

[Run the example](README.md#run-the-recount) · [Source URLs](SOURCES.json) · [SHA-256 digests](SHA256.json)

## Inputs

The 58 responses in [data/](data/) were captured on 12 December 2026. The voting chain is `zvote-1`. The round ID is `2cba66eb16c7581a1692cb0b033785da0131059f645a0d2fb4dc2a5131505e01`.

| Files | Contents |
| --- | --- |
| `accept01.json` through `accept39.json` | 39 pages of indexed Accept transactions |
| `tx1.json`, `tx2.json`, `tx3.json` | Reject, reconsider and abstain transactions with inclusion paths |
| `round.json`, `partials.json`, `tally.json` | Public commitments, partial decryptions and stored ciphertexts at height 8,550,050 |
| `summary.json` | Published results for the round, fetched from the Zcash Foundation mirror |
| `blocks.json` | Six block headers from Valar |
| `zf0.json`, `zf1.json`, `mirror*.json` | Blocks from the Zcash Foundation mirror |
| `results0.json`, `results1.json`, `exec*.json` | Execution results from Valar for the five sample blocks |

The summary’s SHA-256 digest is `9b858326b8149de92ea6788314a714b521fb2f57215e3742ec9b35b67c6639b5`. Compare it with the digest on [OpenZcash](https://openzcash.org/coinholders/verify?round=q3-2026). The local manifest checks each response against its saved digest. It cannot authenticate the source of the archive.

## From encrypted shares to a weight

1. [recount.py](recount.py) checks each indexed transaction’s hash, reported execution status, round, proposal and option. A repeated block position or share nullifier fails the recount. The script checks that each reveal carries a proof. It relies on the chain’s execution status for proof validity.
2. Each ciphertext contains two compressed Pallas points. For each choice, the script sums the first points and the second points separately, then compares those two sums with the stored ciphertext.
3. [pallas.py](pallas.py) derives each validator’s verification key from the round commitments. For each choice it checks seven partial decryption proofs against the rebuilt sum and combines the verified contributions by Lagrange interpolation at zero.
4. Subtracting the combined decryption from the second point leaves the public weight times the generator. A bounded baby-step/giant-step search recovers the integer in the range `0 <= units < 2^28`. The search does not use the published weight.
5. The script compares the recovered weight and share count with the summary. It evaluates the quorum and majority tests in integer units. A passing result describes the voting rule only. It does not determine administrative eligibility.

## Reading the JSON output

The [result array](results.json) contains one object per choice, in ballot order.

| Field | Meaning |
| --- | --- |
| `option` | 0 for Accept, 1 for Reject, 2 for rejection at the requested amount, 3 for Abstain |
| `shares` | Number of indexed shares included for this choice |
| `units` | Integer voting weight, in eighths of a ZEC |
| `weight_ZEC` | Formatted voting weight, with thousands separators |
| `decryption_proofs` | Number of validator proofs checked for this choice |
| `paths` | Number of Merkle inclusion paths checked against the supplied roots |
| `header_pairs` | Number of records checked against a mirror block and the next header’s execution commitment |
| `aggregate_hex` | The two compressed points of the rebuilt encrypted sum, concatenated in hexadecimal |

A verification error exits with status 1 and writes a diagnostic to standard error. A proposal that fails the voting rule can still have a valid recount.

## Why the block check is separate

The three non-Accept queries requested inclusion proofs and returned 82 Merkle paths. The Accept queries used `prove=false`, so the replay has no inclusion paths for those 3,885 shares. [wire.py](wire.py) reconstructs each path against the root returned with that proof. For the two Abstain transactions, the recount also checks the mirror blocks at heights 7,957,216 and 7,957,220 and their execution commitments.

[block_sample.py](block_sample.py) reads all 36 transactions in blocks 7,957,216 through 7,957,220 before consulting the index. Each block’s execution results are committed in the following header, so it needs six headers for five blocks. It rebuilds the six header hashes, checks their links and compares the hashes with the mirror’s block IDs.

Both matching records were Abstain shares. The scan compares their block positions, choice indices and transaction digests with the index. The last header hash is fixed in the script for repeatability. Establishing completeness would require an independently trusted checkpoint and coverage of the entire voting interval.

## Implementation references

- [Valar message schema](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/proto/svote/v1/tx.proto#L119-L130), [query schema](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/proto/svote/v1/query.proto#L96-L136) and [round metadata](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/proto/svote/v1/types.proto#L35-L68)
- [Vote accumulation](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/x/vote/keeper/msg_server_tally_decrypt.go#L19-L67), [decryption proof](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/crypto/elgamal/dleq.go#L82-L145), [generator](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/crypto/elgamal/elgamal.go#L27-L56) and [existing full-node command](https://github.com/valargroup/vote-sdk/blob/d51f67bbc0b8a776d011469b0091cba3a899b456/x/vote/client/cli/query.go#L118-L277)
- [Pallas scalar hashing](https://github.com/mikelodder7/curvey/blob/v1.1.1/pallas_curve.go#L190-L199), [XMD expansion](https://github.com/mikelodder7/curvey/blob/v1.1.1/native/hash2field.go#L46-L84), [transaction tree](https://github.com/cometbft/cometbft/blob/v0.38.21/types/tx.go), [header hashing](https://github.com/cometbft/cometbft/blob/v0.38.21/types/block.go) and [execution results](https://github.com/cometbft/cometbft/blob/v0.38.21/types/results.go)
- [OpenZcash methodology and source summary](https://github.com/Michae2xl/openzcash/blob/766d51cf823531429ada60b62402bd040fd56cd2/docs/coinholder-analytics-reveals.md)
