# Checking a change

Run the recount, block sample and tests with the [commands in the README](README.md#run-the-recount). Compare the output of `recount.py --json` with [results.json](results.json). A formatting change should leave the four integer weights and encrypted sums unchanged.

For a regression test, use `edit_response` in [test_recount.py](test_recount.py) to change an in-memory copy. Leave the archived responses intact.

If a result changes, include the affected choice, the old and new values, and the source record that explains the difference.
