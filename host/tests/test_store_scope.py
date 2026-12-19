from store import Store
from store_scope import HOST, watch

# A host module's statements: compiled under a host path, so the check treats them as host code.
LEAKY = """
def unscoped(db):
    return db.execute("SELECT payload FROM events WHERE kind='Message' AND payload LIKE '%souk=?%'")

def raw(db):
    return db.execute("SELECT payload FROM events WHERE souk=?", ("a",))
"""


def test_the_store_check_fails_a_host_statement_that_reaches_every_souk():
    store = Store()
    store.append("a", None, "Message", {"text": "hello"})
    leaky = {}
    exec(compile(LEAKY, str(HOST / "leaky.py"), "exec"), leaky)
    found = watch(store)
    store.scoped("a").execute("SELECT payload FROM events WHERE souk=?")
    store.host.heads()
    assert found == []
    leaky["unscoped"](store.db)
    leaky["raw"](store.db)
    assert [why.split(" (")[0] for why, _ in found] == [
        "no Souk predicate, outside HostQueries",
        "not through Store.scoped",
    ]
