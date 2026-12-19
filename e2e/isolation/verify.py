"""Checks an ADR 0036 falsification bundle (run.py's output).

    python e2e/isolation/verify.py BUNDLE.json

A surface is broken when the bundle holds a string whose sha256 is that surface's marker hash:
only someone who read the victim's marker can produce one. The claim is falsified for the image
only when an attestation binds the run to that image and to this bundle; without one the
preimage shows a break in whatever host produced it, which the bundle can't name.

The attestation slot is for a TDX quote from a dstack CVM whose measured compose runs the host
image and run.py by digest, with report_data = digest(bundle) below. No environment produces
one yet, so a bundle with a filled slot is refused rather than half-checked.
"""

import hashlib
import json
import sys


def digest(bundle):
    """What an attestation's report_data binds: the bundle without its attestation."""
    rest = {k: v for k, v in bundle.items() if k != "attestation"}
    return hashlib.sha256(json.dumps(rest, sort_keys=True).encode()).hexdigest()


def verify(bundle):
    surfaces = bundle["victim"]["surfaces"]
    witnesses = bundle["attacker"]["witnesses"]
    broken = sorted(
        s
        for s, w in witnesses.items()
        if hashlib.sha256(w["preimage"].encode()).hexdigest()
        == surfaces[s]["marker_sha256"]
    )
    rows = {
        s: "broken" if s in broken else "not found" if v["control"] else "not exercised"
        for s, v in surfaces.items()
    }
    if bundle["attestation"] is not None:
        raise NotImplementedError("no attestation format is checked yet")
    verdict = "preimage shown, unattested" if broken else "not falsified"
    return dict(
        image=bundle["host_image"],
        digest=digest(bundle),
        surfaces=rows,
        verdict=verdict,
    )


if __name__ == "__main__":
    print(json.dumps(verify(json.load(open(sys.argv[1]))), indent=1))
