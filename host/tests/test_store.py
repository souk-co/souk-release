"""The store's lock."""

import logging

import store as store_module
from store import Store


def test_a_long_store_lock_hold_logs_its_holder(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(store_module, "LONG_HOLD", 0.0)
    store = Store(tmp_path / "s.sqlite3")
    with caplog.at_level(logging.WARNING), store.lock:
        pass
    assert "souk_store_lock_held" in caplog.text
    assert "test_a_long_store_lock_hold_logs_its_holder" in caplog.text
