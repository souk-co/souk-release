# Participant journeys

Run from this checkout with Python 3.10+, eth-account 0.13.7, eth-abi 6.0.0 and, against an
enclave host, dcap-qvl 0.7.1:

```sh
python e2e/journeys.py https://HOST [peptide-escrow patch-my-box dining-matching bonus recursive-souk web-fetch] --deadline 600
```

With no names it runs the Souks in focus. A journey whose Souk is a folder in `templates-private/`
creates it from that folder (`create --program`), unless the host still offers it as a template,
as the released-programs test's host does.

- **Created:** each run downloads the connector and creates fresh identities,
  credentials, keys and Souks. The host must enable the Dev test sign-in code.
- **Attestation:** the connector checks an enclave host before it sends anything, so
  journeys against Dev or Staging fail if its attestation does. A preview's host is a
  local compose, not an enclave: `deploy/host/preview.sh` sets
  `SOUK_DANGEROUSLY_SKIP_ATTESTATION=1`, and any localhost host skips with a warning.
- **Retained:** local credentials are removed on exit; a passing journey deletes its Souk,
  and a failed one's stays for debugging. Chain transactions remain on the disposable
  Dev/Staging host. Writes are not retried.
- **Waits:** the deadline covers the entire journey, connector subprocesses and
  chain requests. Inbox polling answers addressed questions using per-Souk responses.
- **Peptide escrow:** supplies a synthetic seal PNG and certificate-of-analysis URL.
- **Patch My Box:** supplies whole-machine repair and conduct attestations in the thread.
- **Dining matching:** supplies dated adult profiles.
- **Bonus:** rejects and approves exact payouts against weekly criteria.
- **Recursive Souk:** three people who may approve approve each other's grants; one suggests an upgrade in
  the week, the Amin proposes a decision, two members stake, and the host's clock moves
  (`/api/dev/clock`, `SOUK_EVAL_CLOCK_TOKEN`) past the decision and every observation window the Amin chose, after which everyone signs in again;
  a person who may only drive drives the week's allocation draft with `souk drive` (show, call, finish), every approver approves its card and the week pays with its leftover held for the measure, then drives each observation through the connector's `souk_drive` tools, its session
  is posted to the decision thread, and the stakes add up. It runs after the others, alone, and only by name or where
  `SOUK_EVAL_CLOCK_TOKEN` is set, so previews run it and Dev and Staging releases don't.
- **Web fetch:** a program in `e2e/web-fetch` has its Amin call `runtime.web_fetch` once on
  `/api/dev/web-fetch/<nonce>`, a page only the host serves (the nonce's sha256), and posts the
  call's result. It passes only if the run got that page with status `ok` and `/api/health`'s
  `browser_fetch_ok` moved to the app id in `SOUK_WEB_FETCH`. The release workflow sets that from
  the environment's metadata, so Dev and Staging releases run it; a host without it runs it only by name.
- **Results:** each journey emits one JSON result; any failure makes the process
  exit nonzero. Deadline errors include the last observed Amin post or question.

The journeys use deployment inbox rows, inbox thread summaries, own credits and own Mini accounts,
and members-only read receipts. Shared connector/chain transport lives in
`client.py`; `journeys.py` has one scenario per Souk and the batch entry point.

`host/tests/test_journeys.py` supplies scripted Amins and runs these journeys
through HTTP. Run from `host/`:

```sh
python -m pytest -q tests/test_journeys.py
```

The HTTP tests require loopback listeners; chain journeys also require disposable
Anvil. Scripted tests do not cover real-model execution or deployment.
