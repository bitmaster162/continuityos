"""All stores and model doubles are local. No real profile or downloads."""
import io
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from continuityos import ask, cli
from continuityos.grounded import GroundedSearch
from continuityos.memory import Memory


class Models:
    pair_value = 6
    span_value = 8
    entailment_value = 3

    def __init__(self, *_):
        self.calls = []

    def encode(self, text, *, query):
        self.calls.append(("b", text, query))
        return [0, 1] if text.startswith("other") else [1, 0]

    def secondary(self, text, *, query):
        self.calls.append(("q", text, query))
        return self.encode(text, query=query)

    def pair(self, query, passage):
        self.calls.append(("pair", passage, False))
        return self.pair_value

    def evidence(self, query, passage):
        self.calls.append(("span", passage, False))
        return self.span_value

    def entailment(self, query, passage):
        self.calls.append(("nli", passage, False))
        return self.entailment_value


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "facts.sqlite"
    writer = Memory(str(path), embedder=lambda _: [1.0, 0.0])
    try:
        yield str(path), writer
    finally:
        writer.store.con.close()


def check_absent(result, *hidden):
    assert set(result) == {"status", "answer", "message", "reason"}
    assert result["status"] == "no_answer"
    assert result["answer"] is None
    assert result["reason"] and result["message"]
    for text in hidden:
        assert text not in json.dumps(result, ensure_ascii=False)


def test_quotes_one_exact_source_and_does_not_write(db):
    path, m = db
    text = "The front desk is open on Sundays."
    rid = m.remember(text)
    before = Path(path).read_bytes()
    with GroundedSearch(path, Models()) as s:
        with pytest.raises(sqlite3.OperationalError):
            s._store.con.execute("DELETE FROM items WHERE 0")
        assert s.ask("When is the front desk open?", namespace="notes") == {
            "status": "found", "source_id": rid, "answer": text,
        }
        check_absent(s.ask("When is the desk open?", namespace="other"), text)
    assert Path(path).read_bytes() == before
    assert not s._secondary and not s._vectors


@pytest.mark.parametrize("question,text", [
    ("Why was the order delayed?", "The order was delayed on Thursday."),
    ("What is the phone number of the desk?", "The desk is in room 314."),
    ("Какую сумму потратили на поездку?", "Проезд отмечен в строке 19 отчёта."),
    ("Какого числа пройдет семинар?", "Семинар состоится в апреле."),
    ("How many tickets were printed?", "The tickets were printed."),
    ("Which year did the bank open?", "The bank opens at 10."),
    ("Где находится склад 27?", "Склад 28 находится в Омске."),
    ("What is the largest available size?", "Size 31 is available."),
    ("What is the email address of the lab?", "The lab replies by email."),
    ("What is the fee?", "The fee is unknown."),
    ("What is the tracking number?", "The tracking number is pending."),
    ("What is the tracking number?", "There is 1 letter in bin 9."),
    ("Какой номер для отслеживания?", "Отправление на полке А1."),
    ("Какой номер для отслеживания?", "Номер для отслеживания — А1--Б2."),
    ("Какой номер для отслеживания?", "Номер для отслеживания — А1-Б-В2."),
    ("Where is the entrance?", "Where is the entrance?"),
])
def test_high_similarity_cannot_supply_a_missing_detail(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        assert s.search(question, namespace="notes")[0].text == text
        result = s.ask(question, namespace="notes")
        check_absent(result, text)
        if "склад" in question:
            assert "не нашёл" in result["message"]


@pytest.mark.parametrize("attr,value", [
    ("pair_value", -9), ("span_value", None), ("span_value", -20),
])
def test_low_support_or_truncation_is_not_a_quote(db, attr, value):
    path, m = db
    text = "Квартира расположена в центре."
    m.remember(text)
    models = Models()
    setattr(models, attr, value)
    with GroundedSearch(path, models) as s:
        check_absent(s.ask("Где квартира?", namespace="notes"), text)


@pytest.mark.parametrize("attr", ["pair_value", "span_value"])
def test_model_failure_is_not_absence(db, attr):
    path, m = db
    m.remember("The depot is in Rome.")
    models = Models()
    setattr(models, attr, float("nan"))
    with GroundedSearch(path, models) as s:
        with pytest.raises(ValueError):
            s.ask("Where is the depot?", namespace="notes")


def test_ambiguous_values_and_weak_single_neighbor(db):
    path, m = db
    m.remember("The boxes arrive on Friday.")
    m.remember("The boxes arrive on Monday.")
    m.remember("other irrelevant record", namespace="extra")
    with GroundedSearch(path, Models()) as s:
        result = s.ask("When do the boxes arrive?", namespace="notes")
        check_absent(result, "Monday", "Friday")
        assert result["reason"] == "ambiguous"
        check_absent(s.ask("Where is the depot?", namespace="extra"), "irrelevant")


def test_scope_time_and_withdrawal_on_warm_index(db):
    path, m = db
    opts = {"project": "garden", "subject": "seeds"}
    old = m.remember("The office is in Paris.", meta=opts, mtype="fact", valid_from=2)
    m.remember("hidden-other", meta={"project": "garden", "subject": "shop"})
    m.remember("hidden-review", meta={**opts, "review_status": "UNREVIEWED"})
    m.remember("hidden-global")
    m.remember("hidden-type", meta=opts, mtype="goal")
    models = Models()
    with GroundedSearch(path, models) as s:
        q = "Where is the office?"
        args = dict(namespace="notes", scope=opts, mtype="fact")
        assert s.ask(q, **args)["source_id"] == old
        new = m.supersede(old, "The office is in Prague.", valid_from=10, meta={**opts, "type": "fact"})
        assert s.ask(q, **args)["source_id"] == new
        assert old not in s._vectors and old not in s._secondary
        assert s.ask(q, **args, as_of=9)["source_id"] == old
        assert s.ask(q, **args, as_of=10)["source_id"] == new
        m.store.con.execute("UPDATE items SET meta=json_set(meta,'$.status','REVOKED') WHERE id=?",
                            (new,))
        m.store.con.commit()
        check_absent(s.ask(q, **args), "Paris", "Prague")
        check_absent(s.ask(q, **args, as_of=11), "Prague")
        assert not s._vectors and not s._secondary
        assert all("hidden" not in value for _, value, _ in models.calls)


@pytest.mark.parametrize("status", ["deleted", "REVOKED", ""])
def test_expired_or_withdrawn_correction_does_not_reinstate_a_stale_fact(db, status):
    path, m = db
    old = m.remember("The office is in Lima.", valid_from=1)
    new = m.supersede(old, "The office is in Quito.", valid_from=4, valid_to=6,
                      meta={"status": status})
    with GroundedSearch(path, Models()) as s:
        q = "Where is the office?"
        assert s.ask(q, namespace="notes", as_of=3)["source_id"] == old
        at_start = s.ask(q, namespace="notes", as_of=4)
        if status:
            check_absent(at_start, "Lima", "Quito")
        else:
            assert at_start["source_id"] == new
        check_absent(s.ask(q, namespace="notes", as_of=6), "Lima", "Quito")


def test_candidate_bounds_and_bad_arguments(db):
    path, m = db
    for i in range(16):
        m.remember("other entry " + str(i))
    with GroundedSearch(path, Models(), max_rows=15) as s:
        with pytest.raises(ValueError, match="partial"):
            s.ask("Where?", namespace="notes")
    with GroundedSearch(path, Models()) as s:
        for q in ("", None, True, "q" * 1025):
            with pytest.raises(ValueError):
                s.ask(q, namespace="notes")
        with pytest.raises(ValueError):
            s.ask("q", namespace="notes", as_of=False)
        with pytest.raises(TypeError):
            s.ask("q", namespace="notes", history=True)
        assert len(s.search("q", namespace="notes")) == 5


def test_cos_and_batch_cli_use_same_contract(db, monkeypatch, capsys):
    path, m = db
    rid = m.remember("Станция открыта по пятницам.")
    monkeypatch.setattr(ask, "Models", Models)
    flags = ["--models", "offline", "--namespace", "notes"]
    assert cli.main(["--db", path, "ask", *flags, "Когда открыта станция?"]) == 0
    assert json.loads(capsys.readouterr().out)["source_id"] == rid
    monkeypatch.setattr(sys, "stdin", io.StringIO("Почему станция открыта?\nКогда открыта станция?\n"))
    assert ask.main(["--db", path, *flags]) == 0
    results = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    check_absent(results[0], "пятницам")
    assert results[1]["source_id"] == rid
    ask.main(["--db", path, *flags, "--candidates", "Почему станция открыта?"])
    assert json.loads(capsys.readouterr().out)["status"] == "candidates"


def test_mcp_reader_only_accepts_one_query_and_never_falls_back(db, monkeypatch, capsys):
    path, m = db
    rid = m.remember("The printer is on the ground floor.")
    m.remember("Do not emit this text.", namespace="other")
    monkeypatch.setattr(ask, "Models", Models)
    query = "Where is the printer?"
    frames = [("initialize", {}), ("tools/list", {})]
    for name, opts in [
        ("ask", {"query": query}), ("ask", {"query": "Why is the printer there?"}),
        ("ask", {"query": query, "namespace": "other"}),
        ("ask", {"query": query, "history": True}), ("ask", {"query": True}),
        ("remember", {"text": "no writes"}), ("recall", {"query": query}),
    ]:
        frames.append(("tools/call", {"name": name, "arguments": opts}))
    payload = "".join(json.dumps({"id": i, "jsonrpc": "2.0", "method": method, "params": params}) + "\n"
                      for i, (method, params) in enumerate(frames))
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    ask.main(["--db", path, "--models", "offline", "--namespace", "notes", "--mcp"])
    replies = [json.loads(x)["result"] for x in capsys.readouterr().out.splitlines()]
    assert replies[0]["serverInfo"]["name"] == "continuityos-ask"
    assert [t["name"] for t in replies[1]["tools"]] == ["ask"]
    assert json.loads(replies[2]["content"][0]["text"])["source_id"] == rid
    check_absent(json.loads(replies[3]["content"][0]["text"]), "ground floor")
    assert len(replies) == len(frames) and all(r["isError"] for r in replies[4:])
    assert "Do not emit" not in str(replies)
    assert m.store.con.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 2


@pytest.mark.parametrize("kind", ["withdraw", "insert", "edit", "unrelated"])
def test_recheck_eligibility_after_inference(db, kind):
    path, m = db
    text = "The service desk is at the north entrance."
    rid = m.remember(text)
    models = Models()

    def change(*_):
        if kind == "withdraw":
            m.store.con.execute("UPDATE items SET meta=json_set(meta,'$.accepted',0,"
                                "'$.status','revoked') WHERE id=?", (rid,))
        elif kind == "edit":
            m.store.con.execute("UPDATE items SET text='New location' WHERE id=?", (rid,))
        else:
            ns = "other" if kind == "unrelated" else "notes"
            m.remember("The service desk is at the south entrance.", namespace=ns)
        m.store.con.commit()
        return 5

    models.evidence = change
    with GroundedSearch(path, models) as s:
        result = s.ask("Where is the service desk?", namespace="notes")
        if kind == "unrelated":
            assert result["source_id"] == rid
        else:
            check_absent(result, "north", "south", "New location")
            assert result["reason"] == "changed"
            assert not s._vectors and not s._secondary


@pytest.mark.parametrize("question,text", [
    ("Where are the originals?", "The originals are retained for a month."),
    ("Сколько стоит доставка?", "Доставка занимает два дня."),
    ("Во сколько открывается склад?", "Вход в склад с четвёртого подъезда."),
    ("Сколько машин помещается в вагон?", "Вагон вмещает 42 пассажира."),
    ("How often do we rotate stock?", "We store stock for three years."),
    ("How long are the raw recordings kept?", "Published recordings stay online for six months."),
    ("When is the winter service?", "The summer service departs daily at 9."),
    ("What time does the bus arrive?", "The bus arrives at platform 8."),
    ("Сколько стоит абонемент?", "Цена абонемента указана на сайте."),
    ("How many printers need repairs?", "Printers need repairs."),
    ("Which room is reserved for «Team A»?", "Team B booked room B32."),
])
def test_high_similarity_never_substitutes_another_condition(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("Какова цена билета?", "Цена билета 50 рублей."),
    ("What is the price?", "Pricing starts at 45 per month."),
    ("Где отразить оплату телефона?", "Расходы на телефон отражают в строке 18."),
    ("Who approves cost estimates?", "The finance team approves all estimates."),
    ("How often do we review requests?", "We review them every other day."),
    ("Сколько машин помещается в вагон?", "В вагоне помещается шесть автомобилей."),
    ("Сколько дней хранится посылка?", "Посылку хранят пять суток."),
])
def test_supported_detail_does_not_trigger_a_spurious_veto(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        assert s.ask(question, namespace="notes")["answer"] == text


def test_models_preflight_and_defer_inference(tmp_path, monkeypatch):
    from continuityos import grounded_models as gm

    monkeypatch.setattr(gm, "_PINS", {"required": (3, "bad-checksum")})
    with pytest.raises(ValueError, match="Missing model"):
        gm.Models(tmp_path)
    (tmp_path / "required").write_bytes(b"123")
    m = gm.Models(tmp_path)
    assert set(vars(m)) == {"root"}
    with pytest.raises(ValueError, match="checksum"):
        from continuityos.local_models import _verified

        _verified(tmp_path, "required", gm._PINS)


def test_mcp_never_reports_tool_error_as_missing_fact(db):
    path, m = db
    m.remember("untrusted fact")
    model = Models()
    model.pair_value = float("nan")
    with GroundedSearch(path, model) as s:
        reader = ask._Reader(s, {"namespace": "notes"})
        with pytest.raises(ValueError, match="could not be evaluated"):
            reader.call("ask", {"query": "sensitive"})



@pytest.mark.parametrize("question,text", [
    ("How many doors open on Friday?", "The doors open Friday."),
    ("Сколько коробок передали?", "Коробки передали в пятницу."),
    ("Сколько мест в зале?", "Дверь в зал закрыта."),
    ("How many requests did we receive last year?", "Next year we expect 15 requests."),
    ("Что купили на прошлой неделе?", "В прошлом месяце купили стол."),
    ("What is the maximum stay?", "The minimum stay is three nights."),
    ("Какой минимум нужен?", "Максимальный срок два года."),
    ("What is the exact price?", "Price is not specified."),
    ("Во сколько открывается бассейн?", "Бассейн расположен в здании рядом с входом."),
])
def test_similar_words_and_different_periods_cannot_fill_slots(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("field,value", [
    ("accepted", 0), ("accepted", "false"), ("admission_status", " rejected "),
    ("review_status", "REVOKED"), ("review_status", "Pending"), ("status", "quarantined"),
])
def test_unapproved_correction_cannot_enter_the_visible_history(db, field, value):
    path, m = db
    old = m.remember("The desk is in Lima.", valid_from=1)
    m.supersede(old, "The desk is in Quito.", valid_from=2, meta={field: value})
    models = Models()
    with GroundedSearch(path, models) as s:
        check_absent(s.ask("Where is the desk?", namespace="notes"))
        assert models.calls == []
        # An unapproved change outside the visible history is not a valid
        # correction. As-of follows the existing reader's visibility policy.
        for when in (1, 3):
            assert s.ask("Where is the desk?", namespace="notes", as_of=when)["source_id"] == old
        assert all("Quito" not in value for _, value, _ in models.calls)


def test_candidate_withdrawn_during_ranking_is_not_displayed(db):
    path, m = db
    rid = m.remember("The service desk is in London.")
    models = Models()

    def withdraw(text, *, query):
        if query:
            m.store.con.execute(
                "UPDATE items SET meta=json_set(meta,'$.status','revoked') WHERE id=?", (rid,)
            )
            m.store.con.commit()
        return [1, 0]

    models.secondary = withdraw
    with GroundedSearch(path, models) as s:
        assert s.search("Where is the service desk?", namespace="notes") == []
        assert not s._secondary and not s._vectors


def test_mixed_shortlist_uses_multilingual_pairs(db):
    path, m = db
    m.remember("Station news.")
    rid = m.remember("Станция открыта по выходным.")
    models = Models()

    def pair(query, text):
        return 4 if text.startswith("С") else -3

    models.pair = pair
    with GroundedSearch(path, models) as s:
        answer = s.ask("When is the station open?", namespace="notes")
        assert answer["source_id"] == rid
        assert not any(kind == "q" for kind, *_ in models.calls)


def test_inspection_does_not_authorize_a_weak_or_expanded_match(db):
    path, m = db
    for word in "amber blue coral dove elm fir green hazel indigo jade".split():
        m.remember("The catalogue shows a " + word + " entry.")
    extra = m.remember("A separate note lists workshop stores.")
    models = Models()

    def encode(text, *, query):
        return [1, 0] if query else [0.4, 1]

    def pair(query, passage):
        models.calls.append(("pair", passage, False))
        return -7.5 if passage.startswith("A separate") else -11

    models.encode = encode
    models.pair = pair
    with GroundedSearch(path, models) as s:
        q = "Where can I obtain supplies?"
        narrow = s.search(q, namespace="notes", expand=False)
        assert extra not in [h.id for h in narrow]
        broad = s.search(q, namespace="notes")
        assert len({h.id for h in broad}) == 5
        assert broad[0].id == extra
        assert s.search(q, namespace="notes", k=1) == broad[:1]
        assert broad[1] == narrow[0]
        models.entailment_value = -4
        conservative = s.search(q, namespace="notes")
        assert conservative[0] == narrow[0]
        assert conservative[1].id == extra
        models.entailment_value = 4
        models.calls.clear()
        check_absent(s.ask(q, namespace="notes"), "catalogue", "separate")
        assert not any(kind == "pair" and value.startswith("A separate")
                       for kind, value, _ in models.calls)


def test_passage_reader_can_break_a_close_tie_without_inventing_a_quote(db):
    path, m = db
    m.remember("Расписание обновляют раз в неделю.")
    rid = m.remember("Оплата поступает в понедельник.")
    models = Models()
    models.pair_value = -5
    models.evidence = lambda q, d: 1 if "понедельник" in d else -8
    with GroundedSearch(path, models) as s:
        query = "Когда поступает оплата?"
        hits = s.search(query, namespace="notes")
        assert hits[0].id == rid
        assert hits[0].span == 1
        check_absent(s.ask(query, namespace="notes"), "понедельник", "неделю")


@pytest.mark.parametrize("question,text", [
    ("Which format is used for the translation?", "The original book is a PDF."),
    ("When is the interview?", "The interview is in London."),
    ("What is the deposit?", "Deposit to be confirmed."),
    ("Какая стоимость услуги?", "Стоимость услуги пока не определена."),
    ("Как зовут мастера?", "Имя мастера требует уточнения."),
    ("Кто одобрил заявку?", "Нет данных о том, кто одобрил заявку."),
    ("Когда забирают посылки?", "По пятницам водитель привозит пакеты."),
    ("When did we collect the uniforms?", "Uniforms were delivered on Friday."),
    ("Where are the spare parts?", "The broken parts are in the basement."),
    ("When is the revised meeting?", "The original date is Friday."),
    ("How many people actually attended?", "The expected attendance is 45."),
    ("Which lab did the 2.5 mg test?", "Lab 7 tested doses of 2 and 5 mg."),
    ("Which room is for «Lake»?", "Room 24 is reserved for the town hall."),
])
def test_different_actions_estimates_and_unset_values(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("Where are final translations?", "Final translations are in the library."),
    ("What is the minimum?", "Minimum stay is five nights."),
    ("Сколько заявок принимают?", "Принимают пятьсот заявок."),
    ("Что купили на прошлой неделе?", "На прошлой неделе купили доски."),
    ("When did we collect the crates?", "We collected the crates in July."),
    ("When is the revised departure?", "The revised departure is on 4 May."),
    ("When is equipment replaced?", "Two days after approval."),
])
def test_corroborated_conditions(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        assert s.ask(question, namespace="notes")["answer"] == text


def test_too_little_identity_for_a_keyword_lookup(db):
    path, m = db
    m.remember("Склады у вокзала работают по пятницам.")
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask("Склады на набережной цена", namespace="notes"), "вокзала")


def test_short_keyword_query_is_not_a_question_about_an_omitted_detail(db):
    path, m = db
    m.remember("The entry pass is collected at the reception desk.")
    with GroundedSearch(path, Models()) as s:
        assert s.ask("reception pass", namespace="notes")["status"] == "found"
        check_absent(s.ask("What is the price of the entry pass?", namespace="notes"),
                     "reception")


@pytest.mark.parametrize("second,expected", [
    ("The coastal library has 12 desks.", True),
    ("The coastal library has 11 desks.", False),
    ("The coastal library has no more than 12 desks.", False),
    ("The coastal library has 12 desks on Sunday.", False),
    ("The coastal library annex has 12 desks.", False),
    ("The coastal library has 12 desks and 10 chairs.", False),
])
def test_count_agreement_needs_a_shared_subject_and_value(second, expected):
    from continuityos.support import _same_count

    assert _same_count("how many desks does the coastal library have?",
                       "the coastal library has twelve desks.", second.lower()) is expected


def test_a_changed_sign_is_not_a_duplicate(db):
    path, m = db
    m.remember("The required temperature is -5 degrees.")
    m.remember("The required temperature is +5 degrees.")
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask("What temperature is required?", namespace="notes"), "degrees")


def test_match_to_the_specific_condition_can_change_the_first_result(db):
    path, m = db
    m.remember("Взрослый билет стоит 140 рублей.")
    child = m.remember("Детский билет стоит 70 рублей.")
    with GroundedSearch(path, Models()) as s:
        query = "Сколько стоит детский билет?"
        assert s.search(query, namespace="notes", k=1)[0].id == child
        assert s.ask(query, namespace="notes")["source_id"] == child


@pytest.mark.parametrize("question,text", [
    ("Who takes the Tuesday workshop?", "The Thursday workshop is run by Ann."),
    ("Куда зайти в воскресенье?", "По средам гостей ждут в зале 6."),
    ("When can guests check in?", "Employees can check in at noon."),
    ("Где посетителям оставлять вещи?", "Персонал оставляет вещи в шкафу."),
    ("How many seats are in the hall?", "The hall opens at eleven."),
    ("Сколько мест в павильоне?", "Павильон открывают в десять часов."),
    ("What is the delay between checks?", "The program checks twice."),
    ("Какой интервал между событиями?", "Приложение показывает три события."),
    ("How do I delete a note?", "Click Save to archive a note."),
    ("Как очистить корзину?", "Кнопка помещает покупку в список."),
])
def test_answer_needs_the_requested_role_action_and_interval(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("When can staff check in?", "Employees can check in at noon."),
    ("Как удалить личный список?", "Чтобы удалить список, выберите пункт «Стереть»."),
    ("How many times should I confirm?", "Confirm twice before starting."),
    ("What is the interval between exports?", "The interval between exports is 45 minutes."),
    ("Во сколько открывается галерея?", "The gallery opens at noon."),
    ("Where is the Wednesday meeting?", "По средам совещание проходит в зале 5."),
    ("What is the seating capacity?", "The hall seats 250 people."),
])
def test_matching_details_remain_answerable(db, question, text):
    path, m = db
    rid = m.remember(text)
    with GroundedSearch(path, Models()) as s:
        assert s.ask(question, namespace="notes") == {
            "status": "found", "source_id": rid, "answer": text,
        }


@pytest.mark.parametrize("question,text", [
    ("What version of DataSync runs here?", "The DataStore service runs version 5."),
    ("Можно ли указать --local?", "Ключ --locale выбирает язык."),
    ("Which service is used to compose messages?", "Messages are sent daily."),
    ("Is a support account required?", "Support works without a remote server."),
    ("What is the size of the output?", "The program requires Python 3.12+."),
    ("What is the name of the file?", "The script writes a local log."),
    ("What is the file name?", "Stored in a temporary directory."),
    ("How many checks are enabled?", "1. **Feature** — review enabled checks."),
    ("How many reports are kept?", "Reports are kept for 3 days."),
    ("Сколько ящиков проверяют?", "Ящики проверяют в 10:30."),
    ("Какой месяц чаще всего выбирают?", "В календаре перечислены все месяцы."),
    ("How do I disable updates?", "Updates are enabled by default."),
    ("Who approves this?", "The approver is unknown."),
    ("What happens for unknown keys?", "The handling of unknown keys is unknown."),
])
def test_missing_attribute_is_not_enough_even_in_a_related_record(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("What happens for unknown keys?", "Unknown keys trigger an exception."),
    ("Какая минимальная версия SolverX?", "Requires SolverX 2.4+."),
    ("How many reports are kept?", "2. Reports are kept for 30 days, up to 100 reports."),
    ("Which format is used for books?", "Books are available as EPUB files."),
    ("How many hours are needed?", "5 hours are enough."),
    ("What is the file name?", "The logs are in task.txt."),
    ("What is the account policy?", "Use a separate support account."),
    ("Where is the login form?", "The login form is at the top of each page."),
])
def test_structured_values_in_records(db, question, text):
    path, m = db
    rid = m.remember(text)
    with GroundedSearch(path, Models()) as s:
        assert s.ask(question, namespace="notes") == {
            "status": "found", "source_id": rid, "answer": text,
        }


def test_equally_plausible_values_do_not_answer_an_unqualified_question(db):
    path, m = db
    a = "Store opens at 9 on Tuesday."
    b = "Store opens at 10 on Saturday."
    m.remember(a)
    m.remember(b)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask("When does the store open?", namespace="notes"), a, b)


def test_exact_field_can_promote_the_direct_source(db):
    path, m = db
    m.remember("Local storage works without a network connection.")
    answer = "Local storage works without a user account."
    rid = m.remember(answer)
    with GroundedSearch(path, Models()) as s:
        assert s.ask("Do I need an account for local storage?", namespace="notes") == {
            "status": "found", "source_id": rid, "answer": answer,
        }


def test_close_pair_requires_an_independent_check(db):
    path, m = db
    target = "Deployment goes to a hosted service."
    rid = m.remember(target)
    m.remember("This machine has a Linux desktop.")
    models = Models()
    with GroundedSearch(path, models) as s:
        question = "Where do deployment builds go?"
        check_absent(s.ask(question, namespace="notes"), target)
        models.pair = lambda q, t: 1 if t == target else -7
        assert s.ask(question, namespace="notes")["source_id"] == rid


@pytest.mark.parametrize("question,text", [
    ("When did the archive receive the package?", "The package was mailed on the 16th."),
    ("Когда бухгалтерия получила чек?", "Чек отправили в бухгалтерию в четверг."),
    ("Когда придёт посылка?", "Магазин высылает посылки в течение недели."),
    ("When did Mary post the envelope?", "The envelope was prepared for dispatch yesterday."),
    ("Who approved the trip?", "Jon submitted the trip for approval."),
    ("Who granted the exception?", "The exception request came from operations."),
    ("Кто утвердил бюджет?", "План бюджета передали на утверждение директору."),
    ("Кем утверждён бюджет?", "Утверждение бюджета поручили Олегу."),
    ("Кто согласовал отчёт?", "Отчёт отправили Анне на согласование."),
    ("Кто одобрил заявку?", "Директора попросили одобрить заявку."),
    ("Кто утвердил план?", "Олег не утвердил план."),
    ("Who approved the budget?", "The chair has the right to approve the budget."),
    ("Who approved the request?", "The director approves requests every Friday."),
    ("Who approved the request?", "The director never approved the request."),
    ("Who approved the request?", "Заявку передали на утверждение Анне."),
    ("Кто утвердил бюджет?", "Бюджет утверждён."),
    ("Кем утверждён бюджет?", "Бюджет был утверждён в апреле."),
    ("Кто одобрил заявку?", "Заявка будет одобрена комиссией завтра."),
    ("Who approved the request?", "The request was approved on Monday."),
    ("Who approved the request?", "The request will be approved by Alice next week."),
    ("Who approved the request?", "The request has been approved."),
    ("Who approved the request?", "The request was approved by Tuesday."),
    ("Who approved the budget?", "The treasurer approved the timetable."),
    ("Who approved the report?", "The finance team approved the trip."),
    ("Кем одобрена смета?", "Заявка одобрена руководителем отдела."),
    ("Кто утвердил заявку?", "Директор утвердил командировку."),
    ("Кто одобрил проект?", "The project was approved."),
    ("When was the final timetable published?", "The timetable is scheduled for publication in June."),
    ("Has the assistant already published the notice?", "The assistant can publish the notice."),
    ("Удалось ли развернуть приложение?", "Все проверки приложения прошли успешно."),
    ("When did the supplier get paid?", "The supplier sent an invoice this morning."),
    ("Сколько заплатили за билет?", "Предварительная цена билета — 30 рублей."),
    ("Was the backup restored?", "A backup was created."),
    ("Когда проверили восстановление?", "Снимок данных сделан в среду."),
    ("Кто прочитал письмо?", "Письмо отправлено Марии."),
    ("Has the project already finished?", "The project is expected to finish in July."),
    ("When did the intern start working?", "The intern was selected on Wednesday."),
    ("Когда клиент расписался за заказ?", "Заказ упаковали на складе во вторник."),
    ("Which format does the program import?", "The program exports to JSON."),
    ("В каком формате выгрузить отчёт?", "Приложение позволяет загрузить отчёт в формате CSV."),
    ("What time was the production release completed?", "The release on the test server completed at 09:15."),
    ("When was the order delivered?", "The order was not delivered on Tuesday."),
    ("Сколько уже потратили?", "В бюджет заложили предварительно 10 евро."),
    ("When was the alarm last serviced?", "The manual recommends servicing the alarm every March."),
    ("How should I keep the report so nobody receives it?", "Saving the report does not notify anyone."),
    ("Как сделать так, чтобы файл никто не получил?", "Можно сохранить файл без оповещения подписчиков."),
    ("How many companies filed?", "We have five company reports."),
    ("How many accounts are there?", "The log lists 150 account updates."),
])
def test_a_prerequisite_or_related_quantity_is_not_an_outcome(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as search:
        check_absent(search.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("When did the archive receive the package?", "The package was received on Tuesday."),
    ("Когда бухгалтерия получила чек?", "В понедельник чек получили в бухгалтерии."),
    ("When was the parcel prepared for shipping?", "The parcel was prepared for shipping on Friday."),
    ("Who approved the trip?", "The director approved the trip."),
    ("Кто утвердил финальный план?", "План утверждён начальником отдела."),
    ("Кто согласовал отчёт?", "Отчёт согласовала Анна."),
    ("Кто одобрил заявку?", "Заявку одобрили члены совета."),
    ("Кем утвержден бюджет?", "Бюджет утвержден финансовым директором."),
    ("Who approved the request?", "Заявку утвердила Анна."),
    ("Кто утвердил заявку?", "The director approved the request."),
    ("Кто одобрил заявку?", "Заявка одобрена комиссией в мае."),
    ("Кто утвердил бюджет?", "Директором утверждён бюджет."),
    ("Who approved the request?", "The request was approved by Alice on Friday."),
    ("Was the request approved?", "The request has been approved."),
    ("Кем утверждён бюджет?", "The budget was approved by the board."),
    ("Has the notice been published?", "The notice was published."),
    ("When can a worker apply?", "Workers can apply in May."),
    ("When was the upgrade scheduled?", "The upgrade was scheduled for July."),
    ("Where can I deploy a test?", "You can deploy a test to the sandbox."),
    ("How is the payment receipt delivered?", "The office sends the receipt via email."),
    ("When was the invoice paid?", "The invoice was paid on Friday."),
    ("What is the preliminary cost?", "The preliminary cost is 70 dollars."),
    ("What format does the importer support?", "The importer accepts JSON."),
    ("When was the backup restored?", "The backup was restored in May."),
    ("When was the equipment inspected?", "The technician inspected it in winter."),
    ("Когда подают документы на согласование?", "Документы подают по пятницам."),
    ("How many library cards were issued?", "The library issued seven cards."),
    ("How many companies applied?", "Five companies applied."),
])
def test_outcomes_and_plans_with_their_own_evidence(db, question, text):
    path, m = db
    rid = m.remember(text)
    with GroundedSearch(path, Models()) as search:
        assert search.ask(question, namespace="notes") == {
            "status": "found", "source_id": rid, "answer": text,
        }


@pytest.mark.parametrize("question,text", [
    ("When was project Orion signed off?", "Project Vega was signed off on Monday."),
    ("Когда закрыли проект Ветер?", "Проект Река закрыли в среду."),
    ("When did the Maple project launch?", "The Birch project launched last week."),
    ("When will JOB-56 finish?", "The scheduled TASK-56 will finish tomorrow."),
    ("When will patch #42 arrive?", "Patch #420 arrives on Tuesday."),
    ("Is the configured value -8?", "The configured value is +8."),
    ("Кто меняет client_key?", "Ключ client_id меняет администратор."),
    ("Как часто калибруют измерительный блок?", "Измерительный блок выдаёт показания каждый час."),
    ("Where are unfinished drafts stored?", "Final reports are stored in a shared folder."),
    ("When is the instrument calibrated?", "An instrument reading is taken every Friday."),
    ("Какие форматы принимает клиент?", "Клиент присылает квитанции в CSV."),
    ("What day does the airport bus depart?", "The airport bus arrives on Friday."),
    ("С какой платформы уходит электричка?", "Электричка прибывает на четвёртую платформу."),
    ("How do I book a guided walk?", "To cancel the guided walk call the reception."),
    ("How much is a fare in the high season?", "Low season fares are 60 dollars."),
    ("Где работает консультант по будням?", "По воскресеньям консультант работает в торговом зале."),
    ("Where are weekday tickets sold?", "Saturday tickets are sold at the booth."),
    ("Как долго доступна аудиозапись?", "Бронь на запись открывают за пять дней."),
])
def test_distinct_entities_and_opposing_actions_are_not_interchangeable(db, question, text):
    path, m = db
    m.remember(text)
    with GroundedSearch(path, Models()) as search:
        check_absent(search.ask(question, namespace="notes"), text)


@pytest.mark.parametrize("question,text", [
    ("When did project Orion end?", "Project Orion ended in July."),
    ("Когда закрыли проект Ветер?", "Проект Ветер закрыли в среду."),
    ("Сколько пользователь ждёт сигнала?", "Пауза ограничена тридцатью секундами."),
    ("Как долго хранятся черновики?", "Черновики хранятся пять дней."),
    ("What day does the airport bus arrive?", "The bus arrives at the airport on Saturday."),
    ("How long is the abstract?", "The abstract is 150 words."),
    ("Где работает консультант по будням?", "По будням консультант работает в холле."),
    ("Какой год указывается в описании?", "В описании указывается год выпуска."),
    ("What is the tracking number?", "The tracking number is AB1XY6."),
    ("What is the tracking number?", "The tracking number is 23."),
    ("What is the tracking number?", "The tracking number is 1A_Ж-xy١T."),
    ("Какой номер для отслеживания?", "Номер для отслеживания — А1-Р2."),
])
def test_specific_details_match_the_requested_subject(db, question, text):
    path, m = db
    rid = m.remember(text)
    with GroundedSearch(path, Models()) as search:
        assert search.ask(question, namespace="notes") == {
            "status": "found", "source_id": rid, "answer": text,
        }


def test_short_definitions_must_name_the_term(db):
    path, m = db
    text = "- **Compass** — locates the active directory."
    rid = m.remember(text)
    models = Models()
    models.pair_value = -4
    models.span_value = -7
    with GroundedSearch(path, models) as s:
        assert s.ask("Зачем нужен Compass?", namespace="notes")["source_id"] == rid
        for query in ("Как отключить Compass?", "Зачем нужен Atlas?", "Зачем нужен Compass ночью?"):
            check_absent(s.ask(query, namespace="notes"), text)


def test_conflicting_value_behind_five_matching_records(db):
    path, m = db
    text = "The afternoon shuttle has 14 seats."
    for i in range(6):
        m.remember(text, meta={"source": str(i)})
    conflicting = "The afternoon shuttle has 12 seats."
    rid = m.remember(conflicting)
    models = Models()
    models.secondary = lambda t, **kw: [0, 1] if t == conflicting else [1, 0]
    with GroundedSearch(path, models) as s:
        q = "How many seats does the afternoon shuttle have?"
        hits = s.search(q, namespace="notes")
        assert len(hits) == 5 and rid not in {h.id for h in hits}
        check_absent(s.ask(q, namespace="notes"), text, conflicting)


def test_competing_value_is_limited_to_the_selected_scope_and_date(db):
    path, m = db
    text = "The roof terrace holds 40 people."
    rid = m.remember(text, valid_from=2, meta={"project": "north"})
    m.remember("The roof terrace holds 36 people.", valid_from=2, meta={"project": "south"})
    m.remember("The roof terrace holds 56 people.", valid_from=8, meta={"project": "north"})
    with GroundedSearch(path, Models()) as s:
        q = "How many people can the roof terrace hold?"
        opts = dict(namespace="notes", scope={"project": "north"})
        assert s.ask(q, **opts, as_of=5)["source_id"] == rid
        check_absent(s.ask(q, **opts, as_of=9), text)


@pytest.mark.parametrize("question,matched,near", [
    ("Did build 1.2.3 pass?",
     "Build 1.2.3 passed all checks.",
     "Build 1.2.4 passed 3 checks."),
    ("Is 09:30 the opening time?",
     "The store opens at 09:30 and closes at 15:00.",
     "The store opens at 09:00 and closes at 15:30."),
    ("Когда был выпуск 2026-04-05?",
     "Выпуск 2026-04-05 вышел в воскресенье.",
     "Выпуск 2026-05-04 вышел в понедельник."),
    ("Does PR #124 have a review?",
     "PR #124 has one review.",
     "PR #1240 has one review and issue 124 is open."),
    ("Кто одобрил проект «Лес»?",
     "Проект «Лес» одобрила Аня.",
     "Проект «Лесной» одобрила Аня."),
    ("Who can set --enable?",
     "Only the project owner can set --enable.",
     "Only the project owner can set --enable-all."),
    ("Which file is status.json?",
     "The manifest file is status.json.",
     "The status file is state.json."),
    ("Did release 0.8 ship?",
     "Release 0.8 shipped on Monday.",
     "Release 0.8.1 shipped."),
    ("Where do I upload notes.csv?",
     "Use the portal to upload notes.csv.",
     "Use the portal to upload notes.txt files."),
    ("Did the team merge PR #5?",
     "The team merged PR #5 on Tuesday.",
     "The team reviewed PR #5 on Tuesday."),
    ("Когда слили PR #13?",
     "PR #13 слили во вторник.",
     "PR #13 проверили во вторник."),
    ("Когда опубликована заметка?",
     "Заметка опубликована в понедельник.",
     "Материал принят к публикации в понедельник."),
    ("Was the patch installed?",
     "The patch was installed on Tuesday.",
     "The patch passed tests on Tuesday."),
    ("Did the crew finish the work?",
     "The crew finished the work on Monday.",
     "The crew started the work on Monday."),
    ("Какой хеш коммита?",
     "Хеш коммита — 9a2cd17.",
     "Последний коммит датирован 1 декабря."),
    ("Was version 3 rolled out to production?",
     "Version 3 was rolled out to production on Wednesday.",
     "Version 3 passed unit tests in staging."),
    ("Did the customer accept the delivery?",
     "The customer accepted the delivery on Tuesday.",
     "We delivered the parcel on Tuesday."),
    ("Какая цена в долларах?",
     "Цена билета 25 долларов.",
     "Цена билета 25 евро."),
    ("Какие у них номера телефонов?",
     "Их номера телефонов 555-0123 и 555-0144.",
     "Номера кабинетов указаны в справочнике."),
    ("What percentage of orders were filled?",
     "We filled 84% of all orders.",
     "We filled three orders."),
    ("Who opened the office and at what time?",
     "Sam opened the office at 08:30.",
     "Sam opened the office early."),
    ("Кому сообщили и когда?",
     "Результат сообщили директору в понедельник.",
     "Результат сообщили директору."),
    ("Where is the key and who has it?",
     "Pat has the key in the top drawer.",
     "The key is in the drawer."),
    ("What time and where does the train arrive?",
     "The train arrives at Central Station at 14:00.",
     "The train arrives at 14:00."),
    ("When is the deadline for submission?",
     "The deadline for submission is Thursday.",
     "The submission process is online."),
    ("Сколько дней хранится резервная копия?",
     "Резервная копия хранится 5 дней.",
     "Резервная копия создаётся каждые 5 дней."),
    ("Where are encrypted backups kept?",
     "Encrypted backups are kept in the server room.",
     "Backups are kept in the server room."),
    ("Какая версия программы установлена?",
     "Установлена версия программы 3.4.",
     "Программа установлена локально."),
    ("Is the service online?",
     "The service is online.",
     "The service went offline for maintenance two days ago."),
    ("What port does the app use?",
     "The app uses port 8100.",
     "The app uses HTTP."),
    ("Who signed the contract?",
     "Elena signed the contract.",
     "The contract was sent by Elena."),
    ("Когда сервер был перезагружен?",
     "Сервер был перезагружен в среду.",
     "Администратор проверил сервер в среду."),
    ("Who is the owner of this repository?",
     "Kim is the owner of this repository.",
     "Kim maintains a mirror of this repository."),
    ("Was the test a success?",
     "The test was a success.",
     "We ran the test on Monday."),
])
def test_identity_and_requested_details_survive_high_similarity(db, question, matched, near):
    path, m = db
    rid = m.remember(matched, namespace="supported")
    m.remember(near, namespace="unsupported")
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="unsupported"), near)
        assert s.ask(question, namespace="supported") == {
            "answer": matched, "source_id": rid, "status": "found",
        }


def test_single_row_ask_skips_only_the_secondary_ranking(db):
    path, m = db
    rid = m.remember("Spare coats are in the top drawer.")
    models = Models()
    with GroundedSearch(path, models) as s:
        question = "Where are the spare coats?"
        assert s.ask(question, namespace="notes")["source_id"] == rid
        assert {kind for kind, *_ in models.calls} == {"b", "pair", "span", "nli"}
        models.entailment_value = -9
        check_absent(s.ask(question, namespace="notes"))
        assert s.search(question, namespace="notes")[0].id == rid
        assert "q" in {kind for kind, *_ in models.calls}


@pytest.mark.parametrize("query,passage,decoy", [
    ("Как часто калибруют весы?",
     "Весы калибруют перед каждым сезоном.",
     "Весы передают текущее значение каждую секунду."),
    ("How long does the replay remain available?",
     "Запись доступна две недели.",
     "Показ можно забронировать за две недели."),
    ("How do we verify a restore?",
     "Восстановление проверяют на запасной машине.",
     "Восстановление выполняют на запасной машине."),
])
def test_action_can_corroborate_a_span_but_not_substitute_for_it(db, query, passage, decoy):
    path, m = db
    rid = m.remember(passage)
    m.remember(decoy, namespace="unsupported")
    models = Models()
    models.pair_value = -5
    models.span_value = 6
    with GroundedSearch(path, models) as s:
        assert s.ask(query, namespace="notes")["source_id"] == rid
        check_absent(s.ask(query, namespace="unsupported"), decoy)
        models.span_value = -10
        check_absent(s.ask(query, namespace="notes"), passage)


@pytest.mark.parametrize("padding", [" More background." * 20, " A." * 40])
def test_paragraph_requires_both_a_span_and_a_pair_match(db, padding):
    path, m = db
    quote = "The drawing is in the upper cabinet." + padding
    rid = m.remember(quote)
    models = Models()
    with GroundedSearch(path, models) as s:
        for q in ("Where is the drawing?", "drawing upper cabinet"):
            assert s.ask(q, namespace="notes")["source_id"] == rid
            for scores in ((7, -12, 4), (0, 12, 3), (9, 11, -4)):
                models.pair_value, models.span_value, models.entailment_value = scores
                check_absent(s.ask(q, namespace="notes"), quote)
            models.pair_value, models.span_value, models.entailment_value = 6, 8, 3


@pytest.mark.parametrize("question,record", [
    ("Where did people move from?", "People moved to the coast in 2024."),
    ("Where did the teams move to?", "The teams moved from the city in 2025."),
    ("Когда переехали в город?", "Рабочие переехали из города на прошлой неделе."),
    ("What did they base their conclusions on?", "They wrote their conclusions on Tuesday."),
    ("Когда утвердили план?", "Мы планируем утвердить план в среду."),
    ("Was the plan approved?", "We plan to approve the plan on Tuesday."),
    ("How do we verify a repair?", "Repair work is done in a separate room."),
])
def test_topic_alone_cannot_establish_direction_or_verification(db, question, record):
    path, m = db
    m.remember(record)
    with GroundedSearch(path, Models()) as s:
        check_absent(s.ask(question, namespace="notes"), record)


def test_plan_in_another_sentence_does_not_change_a_completed_event(db):
    path, m = db
    old = "The proposal was approved on Friday."
    idea = "We plan to move the reception to the new building on Monday."
    pending = "We plan to approve the proposal on Friday."
    actual = "The team actually moved the reception to the new building on Monday."
    pad = " Additional information about building maintenance." * 5
    finished = old + " " + idea + pad
    waiting = pending + " " + actual + pad
    rid = m.remember(finished)
    m.remember(waiting, namespace="other")
    models = Models()
    models.locate = lambda q, t: (10, t.index("Friday"), t.index("Friday") + 6)
    with GroundedSearch(path, models) as s:
        q = "When was the proposal approved?"
        assert s.ask(q, namespace="notes") == {"status": "found", "answer": finished, "source_id": rid}
        check_absent(s.ask(q, namespace="other"), waiting)
        for invalid in ((8, 5, 5), (8, -1, 2), (8, 0, len(finished) + 1), None):
            models.locate = lambda q, t: invalid
            check_absent(s.ask(q, namespace="notes"), finished)


@pytest.mark.parametrize("query,unrelated", [
    ("In what year did they start to rebuild the ship?",
     "In 1980 the crew boarded the ship. The team started repairs later."),
    ("What did they base the decision on?",
     "The delegates announced their decision on Monday. A later study was based on interviews."),
])
def test_related_event_outside_the_identified_sentence_is_insufficient(db, query, unrelated):
    path, m = db
    passage = unrelated + " The file includes supporting material." * 6
    m.remember(passage)
    models = Models()
    models.locate = lambda q, t: (12, 4, 8)
    with GroundedSearch(path, models) as s:
        check_absent(s.ask(query, namespace="notes"), passage)


def test_sentence_selection_preserves_source_offsets_across_scripts():
    from continuityos.grounded import _answer_sentence

    text = "Запуск перенесли.\nChapters are ready. Приложений нет!"
    pos = text.index("ready")
    assert _answer_sentence(text, pos, pos + 5) == "chapters are ready."
    pos = text.index("нет")
    assert _answer_sentence(text, pos, pos + 3) == "приложений нет!"


def test_synthetic_fixture_pairs_and_readme_pin(tmp_path):
    try:
        from bench import grounded_eval as evaluation
    except ModuleNotFoundError as exc:
        if exc.name != "bench":
            raise
        pytest.skip("Synthetic fixtures are only part of the source checkout")

    class Facts:
        count = 0

        def remember(self, *args, **kwargs):
            self.count += 1
            return self.count

        def supersede(self, *args, **kwargs):
            return self.remember()

    folder = Path(evaluation.__file__).parent / "fixtures" / "grounded"
    suites = ("EN", "RU", "dev2", "blind", "challenge", "reserve", "ice", "states")
    total = 0
    for suite in suites:
        questions = list(evaluation._seed(Facts(), suite, folder))
        withheld = list(evaluation._seed(Facts(), suite + "-without", folder))
        assert sorted(c.query for c in questions if c.target is not None) == sorted(
            c.query for c in withheld
        )
        assert all(c.target is None for c in withheld)
        total += len(questions) + len(withheld)
    assert total == 1272
    wrong = tmp_path / "README.md"
    wrong.write_text("different text", encoding="utf-8")
    with pytest.raises(ValueError, match="tagged"):
        list(evaluation._readme_cases(Facts(), folder, wrong))


@pytest.mark.parametrize("question,text", [
    ("Кто утвердил заявку?", "The director approved the request."),
    ("Кто согласовал график?", "График согласовал старший смены."),
    ("Кто утвердил бюджет?", "Директором утверждён бюджет."),
])
def test_role_can_support_a_weak_name_span_without_lowering_the_pair_gate(db, question, text):
    path, m = db
    target = m.remember(text)
    models = Models()
    models.pair_value = 1.5
    models.span_value = -8
    with GroundedSearch(path, models) as s:
        assert s.ask(question, namespace="notes")["source_id"] == target
        models.pair_value = -1
        check_absent(s.ask(question, namespace="notes"), text)
