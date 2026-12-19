import copy
import importlib.util
from pathlib import Path

from records import Records
from store import Store

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("souk_cli", ROOT / "connector/souk.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)


def test_a_changed_dropped_or_reordered_record_fails(tmp_path):
    records = Records(Store(tmp_path / "host.sqlite"), bytes(range(32)))
    for digest in ("sha256:a", "sha256:b", "sha256:c"):
        records.append("container", {"digest": digest})
    kept = records.since()["records"]
    assert connector.check_records(kept, key=records.public)[1] == []
    changed = copy.deepcopy(kept)
    changed[1]["body"]["digest"] = "sha256:evil"
    for altered in (changed, [kept[0], kept[2]], [kept[0], kept[2], kept[1]]):
        assert connector.check_records(altered, key=records.public)[1]
