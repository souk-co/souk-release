from souk_sdk import (
    Member,
    Souk,
    Thread,
    admit,
    approve_by,
    ask,
    call,
    open_thread,
    post,
    reply,
    set_roles,
    set_timer,
)


def test_actions_accept_members_and_threads():
    member = Member("person")
    thread = Thread("thread", {})
    assert admit(member, ("member",), referred_by=member) == admit(
        "person", ("member",), referred_by="person"
    )
    assert set_roles(member, ("member",)) == set_roles("person", ("member",))
    assert reply(member, "private") == reply("person", "private")
    assert ask([member], "question") == ask(["person"], "question")
    assert approve_by([member]) == approve_by(["person"])
    assert open_thread(members=[member]) == open_thread(members=["person"])
    assert post(thread, "shared") == post("thread", "shared")
    assert set_timer(1, "timer", thread=thread) == set_timer(
        1, "timer", thread="thread"
    )
    assert call("record", thread=thread, finding="f") == call(
        "record", thread="thread", finding="f"
    )


def test_state_accessors_preserve_message_scope_and_order():
    def row(id, thread, text):
        return dict(
            souk="s", thread=thread, id=id, sender=dict(person="person"), text=text
        )

    s = Souk(
        dict(
            members={"person": dict(person="person")},
            threads={"a": dict(key="key"), "b": dict(key=None)},
            messages={
                "9": row(9, "a", "first"),
                "10": row(10, "b", "private"),
                "11": row(11, "a", "second"),
            },
            questions={},
        )
    )
    assert s.member("person") == Member("person")
    assert s.member("missing") is None
    assert tuple(t.id for t in s.threads()) == ("a", "b")
    assert s.thread("a").key == "key"
    first, second = s.messages(s.thread("a"))
    assert (first.id, first.text, second.text) == (9, "first", "second")
    assert first.sender == Member("person")
    assert s.message(11) == second
    assert s.message(12) is None
    assert s.messages("missing") == ()
    assert s.answers("missing") is None


def test_program_reads_back_the_message_it_was_handed(tmp_path):
    from test_host import BASE, engine, message

    e = engine(
        tmp_path,
        BASE.replace(
            "return []",
            """
    if isinstance(e, Message):
        assert s.messages(e.thread)[-1] == e == s.message(e.id)
        return [reply(e.sender, "same")]
    return []""",
        ),
    )
    message(e, e.open_thread(["alice"]))
    e.deliver()
    assert [
        r["payload"]["text"] for r in e.store.events(e.souk) if r["kind"] == "Output"
    ] == ["same"]
    e.store.db.close()


def test_reference_smallest_program_runs(tmp_path):
    import souk_sdk
    from test_host import engine, message

    doc = souk_sdk.__doc__
    source = doc[
        doc.index("    from souk import") : doc.index("allow() for everything")
    ]
    e = engine(tmp_path, "\n".join(line[4:] for line in source.splitlines()))
    message(e, None)
    e.deliver()
    assert [
        r["payload"]["text"] for r in e.store.events(e.souk) if r["kind"] == "Output"
    ] == ["Received."]
    e.store.db.close()


def test_a_program_changes_a_members_roles_and_keeps_their_name(tmp_path):
    from test_host import BASE, engine, message

    e = engine(
        tmp_path,
        'ROLES = ("buyer", "warehouse", "vendor")\n'
        + BASE.replace(
            'ROLES = ("member",)\nCREATOR_ROLES = ("member",)\n', ""
        ).replace(
            "return []",
            """
    if isinstance(e, Message):
        return [set_roles("bob", e.text.split())]
    return []""",
            1,
        ),
    )
    name = e.rows("members")["bob"]["name"]
    message(e, None, "buyer warehouse")
    e.deliver()
    message(e, None, "lead")
    e.deliver()
    e.store.rebuild()
    bob = e.rows("members")["bob"]
    assert (bob["roles"], bob["name"]) == (["buyer", "warehouse"], name)
    assert [r["kind"] for r in e.store.events(e.souk)].count("ActionError") == 1
    e.store.db.close()
