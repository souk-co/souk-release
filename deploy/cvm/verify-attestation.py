#!/usr/bin/env python3
"""Check fetched dstack evidence against a rendered compose and the app's DstackApp on Base.

adapted from the runtime upstream's deploy/test/verify-public-attestation.py @46a32b92
usage: verify-attestation.py <work-dir> <rendered-compose> <app-owner>
The rendered compose and metadata arrive as environment variables (load_env).
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# keccak256 of each signature (selectors keep 4 bytes); stdlib has no keccak.
# Recompute with `cast keccak '<signature>'`.
SIGS = {
    "allowedComposeHashes(bytes32)": "2f6622e5",
    "owner()": "8da5cb5b",
    "allowAnyDevice()": "3440a16a",
    "ComposeHashAdded(bytes32)": "fecb34306dd9d8b785b54d65489d06afc8822a0893ddacedff40c50a4942d0af",
    "ComposeHashRemoved(bytes32)": "755b79bd4b0eeab344d032284a99003b2ddc018b646752ac72d681593a6e8947",
    "Upgraded(address)": "bc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b",
}
LOG_WINDOW = 2000  # publicnode answers HTTP 400 above a few thousand blocks; blastapi and drpc allow more


def fail(message):
    sys.exit(f"FAILED: {message}")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def rpc(method, params, url=None):
    """One JSON-RPC call against the verification endpoints in BASE_VERIFY_RPC_URLS (comma
    separated), rotating to the next on a throttling answer (403, 429, 5xx) with backoff. Public
    Base endpoints throttle eth_getLogs in different ways; after eight attempts the error is raised."""
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    urls = (
        [url]
        if url
        else [u for u in os.environ["BASE_VERIFY_RPC_URLS"].split(",") if u]
    )
    for attempt in range(8):
        url = urls[attempt % len(urls)]
        request = urllib.request.Request(
            url, body, {"Content-Type": "application/json", "User-Agent": "souk-verify"}
        )
        try:
            response = json.load(urllib.request.urlopen(request, timeout=30))
            break
        except urllib.error.HTTPError as error:
            detail = error.read()[:300].decode(errors="replace")
            if error.code not in (403, 429) and error.code < 500 or attempt == 7:
                fail(f"{method} via {url}: HTTP {error.code} {detail}")
            time.sleep(2**attempt)
    if "error" in response:
        fail(f"{method} via {url}: {response['error']}")
    time.sleep(0.3)  # public RPCs throttle bursts
    return response["result"]


def call(contract, signature, arg=""):
    return rpc(
        "eth_call",
        [{"to": contract, "data": "0x" + SIGS[signature][:8] + arg}, "latest"],
    )


def check_evidence(work, domain):
    cert = f"cert-{domain}.pem"
    listed = dict(
        reversed(line.split("  ", 1))
        for line in (work / "sha256sum.txt").read_text().splitlines()
    )
    if not {"acme-account.json", cert} <= set(listed):
        fail(f"sha256sum.txt lists {sorted(listed)}")
    for name, digest in listed.items():
        if sha256((work / name).read_bytes()) != digest:
            fail(f"sha256sum.txt does not match /evidences/{name}")
    quote = json.loads((work / "quote.json").read_text())
    expected = sha256((work / "sha256sum.txt").read_bytes()).ljust(128, "0")
    if quote["report_data"] != expected:
        fail(
            f"quote.json report_data {quote['report_data']}"
            f" != sha256(sha256sum.txt) padded {expected}"
        )
    print(
        f"quote report_data == sha256(sha256sum.txt) = {expected[:64]},"
        f" covering {', '.join(sorted(listed))}"
    )
    return expected


def check_quote(work, report_data, app_id):
    result = json.loads(
        (work / "verifier" / "quote.json.verification.json").read_text()
    )
    details = result["details"]
    for flag in ("quote_verified", "event_log_verified", "os_image_hash_verified"):
        if details[flag] is not True:
            fail(f"dstack-verifier {flag} = {details[flag]}: {result['reason']}")
    if result["is_valid"] is not True or details["report_data"] != report_data:
        fail(
            f"dstack-verifier is_valid={result['is_valid']} report_data={details['report_data']}"
        )
    info = details["app_info"]
    if info["app_id"] != app_id:
        fail(f"quote app_id {info['app_id']} != APP_ID {app_id}")
    print(
        f"dstack-verifier: valid TDX quote, TCB {details['tcb_status']},"
        f" advisories {details['advisory_ids']}"
    )
    for key in (
        "app_id",
        "compose_hash",
        "os_image_hash",
        "mr_aggregated",
        "device_id",
        "instance_id",
    ):
        print(f"  {key} = {info[key]}")
    return details


def check_compose(work, compose_hash, compose_path):
    app_compose = (work / "app-compose.json").read_text()
    if sha256(app_compose.encode()) != compose_hash:
        fail("sha256 of /api/sealing app_compose != attested compose_hash")
    document = json.loads(app_compose)
    if document["docker_compose_file"] != Path(compose_path).read_text():
        fail(f"app_compose.docker_compose_file != {compose_path}")
    # Phala may keep or drop a final newline; nothing else may differ.
    if document["pre_launch_script"].rstrip("\n") != Path(
        os.environ["EXPECTED_PRE_LAUNCH"]
    ).read_text().rstrip("\n"):
        fail("app_compose.pre_launch_script != the repository's pre-launch script")
    if sorted(document["allowed_envs"]) != sorted(
        json.loads(os.environ["EXPECTED_ALLOWED_ENVS"])
    ):
        fail("app_compose.allowed_envs != the secrets the rendered compose takes")
    if document["public_logs"] != (os.environ["EXPECTED_PUBLIC_LOGS"] == "1"):
        fail("app_compose.public_logs != metadata PHALA_PUBLIC_LOGS")
    if compose_hash != os.environ["CVM_COMPOSE_HASH"]:
        fail(
            f"attested compose_hash != record CVM_COMPOSE_HASH {os.environ['CVM_COMPOSE_HASH']}"
        )
    images = re.findall(
        r"^\s*image:\s*(\S+(?:\s+\S+)?)\s*$",
        document["docker_compose_file"],
        re.MULTILINE,
    )
    unpinned = [i for i in images if i != "*image" and "@sha256:" not in i]
    if unpinned:
        fail(f"compose has images without a digest: {unpinned}")
    souk = f"ghcr.io/souk-co/souk-host@{os.environ['IMAGE_DIGEST']}"
    if souk not in images and f"&image {souk}" not in images:
        fail(f"compose does not pin {souk}")
    print(
        "app_compose sha256 == compose_hash;"
        f" docker_compose_file == {os.environ['RENDERED_COMPOSE']}"
        f" (sha256 {os.environ['COMPOSE_SHA256']})"
    )
    for image in sorted(set(images) - {"*image"}):
        print(f"  image {image.removeprefix('&image ')}")
    print(
        "  pre_launch_script, allowed_envs and public_logs == the repository's;"
        f" pre_launch_script sha256 {sha256(document['pre_launch_script'].encode())},"
        f" {len(document['allowed_envs'])} allowed_envs, public_logs={document['public_logs']}"
    )


def check_chain(app_id, compose_hash, owner):
    if shutil.which("cast"):
        for signature, digest in SIGS.items():
            out = subprocess.run(
                ["cast", "keccak", signature],
                capture_output=True,
                text=True,
                check=True,
            )
            if not out.stdout.startswith("0x" + digest):
                fail(f"hardcoded keccak for {signature} != cast keccak")
    contract = "0x" + app_id
    if call(contract, "allowedComposeHashes(bytes32)", compose_hash)[-1] != "1":
        fail(f"DstackApp {contract} does not allow {compose_hash}")
    actual_owner = "0x" + call(contract, "owner()")[-40:]
    if actual_owner.lower() != owner.lower():
        fail(f"DstackApp owner {actual_owner} != {owner}")
    any_device = call(contract, "allowAnyDevice()")[-1] == "1"
    # The event scan (every hash ever allowed, so a reader sees what else the owner could boot)
    # needs eth_getLogs, which public Base RPCs refuse or throttle (publicnode 403, blastapi a
    # 10-block limit, mainnet.base.org "request limit reached"). It runs when BASE_LOGS_RPC_URL
    # names an endpoint that serves it; otherwise this check stops at the state reads above and
    # says so. The state reads are the ones the trust claim rests on.
    logs_url = os.environ.get("BASE_LOGS_RPC_URL")
    if not logs_url:
        print(
            f"DstackApp {contract} on Base: owner {actual_owner}, allowAnyDevice={any_device};"
            f" allowedComposeHashes({compose_hash}) is true (state read)."
        )
        print(
            "Not verified: the contract's full allowlist history (which other composes the owner"
            " has allowed); set BASE_LOGS_RPC_URL to an endpoint that serves eth_getLogs."
        )
        return []
    head = int(rpc("eth_blockNumber", [], logs_url), 16)
    # The deployment block is pinned in metadata (APP_DEPLOY_BLOCK, written by create-cvm.sh) so the
    # scan starts there: discovering it costs ~27 archive calls, which public RPCs refuse or throttle.
    # The pin is checked below against the events themselves, with no archive call.
    high = int(os.environ["APP_DEPLOY_BLOCK"])
    topics = {
        SIGS[s]: s
        for s in (
            "ComposeHashAdded(bytes32)",
            "ComposeHashRemoved(bytes32)",
            "Upgraded(address)",
        )
    }
    allowed, history = {}, []
    for start in range(high, head + 1, LOG_WINDOW):
        logs = rpc(
            "eth_getLogs",
            [
                {
                    "address": contract,
                    "fromBlock": hex(start),
                    "toBlock": hex(min(start + LOG_WINDOW - 1, head)),
                    "topics": [["0x" + t for t in topics]],
                }
            ],
            logs_url,
        )
        for log in logs:
            event = topics[log["topics"][0][2:]]
            value = (
                log["topics"][1][-40:]
                if event.startswith("Upgraded")
                else log["data"][2:]
            )
            history.append(
                f"block {int(log['blockNumber'], 16)} {event.split('(')[0]} {value}"
            )
            if event.startswith("ComposeHashAdded"):
                allowed[value] = True
            elif event.startswith("ComposeHashRemoved"):
                allowed.pop(value, None)
    # dstack's deployApp registers the first compose hash in the deployment transaction itself, so
    # the earliest event must sit exactly at the pinned block; otherwise the pin is wrong or late.
    first = min((int(line.split()[1]) for line in history), default=None)
    if first != high:
        fail(
            f"earliest DstackApp event at block {first}, APP_DEPLOY_BLOCK={high}: the pin is wrong"
        )
    print(
        f"DstackApp {contract} on Base: owner {actual_owner}, allowAnyDevice={any_device},"
        f" deployed at block {high}, events scanned to {head}"
    )
    for line in history:
        print(f"  {line}")
    for value in allowed:
        if call(contract, "allowedComposeHashes(bytes32)", value)[-1] != "1":
            fail(f"events say {value} is allowed but allowedComposeHashes says not")
        print(f"  allowed {value}")
    if compose_hash not in allowed:
        fail(f"{compose_hash} is allowed but no ComposeHashAdded event was found")
    return None


def main():
    work, compose_path, owner = (
        Path(sys.argv[1]),
        sys.argv[2],
        sys.argv[3],
    )
    domain, app_id = os.environ["SOUK_DOMAIN"], os.environ["APP_ID"]
    report_data = check_evidence(work, domain)
    details = check_quote(work, report_data, app_id)
    info = details["app_info"]
    check_compose(work, info["compose_hash"], compose_path)
    check_chain(app_id, info["compose_hash"], owner)
    print(
        f"Verified: a TDX CVM (Intel DCAP quote, TCB {details['tcb_status']})"
        f" booted dstack OS image {info['os_image_hash']}"
        " (the verifier rebuilt MRTD/RTMR0-2 from the"
        f" image dstack publishes) with compose {info['compose_hash']} (RTMR3 replay), which is"
        f" {os.environ['RENDERED_COMPOSE']} with souk image {os.environ['IMAGE_DIGEST']};"
        f" that CVM put the TLS certificate {domain} serves now into its quote;"
        f" DstackApp 0x{app_id}"
        f" on Base allows this compose and is owned by {owner}."
    )
    print(
        "Not verified: freshness (the quote was taken when the ingress last wrote /evidences/,"
        " so it"
        " says this compose held the certificate then, not that no other compose has run since; any"
        " compose the owner allows gets the same app keys, disk and TLS key);"
        " the browser checks nothing; the OS image is dstack's published build, not rebuilt here;"
        " the encrypted env values (allowed_envs) are the operator's; the owner can allow another"
        " compose or upgrade the contract at any time" + "."
    )


if __name__ == "__main__":
    main()
