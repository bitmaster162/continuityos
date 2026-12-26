"""Conservative checks for questions about actions and outcomes.

A shared activity can corroborate the span reader. Shared words alone
are never sufficient to turn a search hit into a supported answer.
"""
from __future__ import annotations

import re


def _words(body):
    return re.compile(r"\b(?:" + body + r")\b")


_REAL = _words(
    r"actually|already|in fact|in reality|successfully|finally|"
    r"фактическ\w*|уже|на самом деле|по факту|успешно|окончательно"
)
_PRELIMINARY = _words(
    r"plans? to|planned|planning|propos(?:e[ds]?|ing)|preliminary|requested|estimated?|"
    r"scheduled|recommend\w*|permission|permitted|allowed|authorized|expected|"
    r"pending|intends?|intended|aims? to|waiting for|due to be|yet to|"
    r"may (?:be|have|[a-z]+ the)|can|could|would|should|will|must|offered|provisional|"
    r"планиру\w*|в планах|заплан\w*|предварительн\w*|намерен\w*|ожида\w*|предлож\w*|"
    r"рекоменд\w*|совету\w*|разреш\w*|может|могут|вправе|долж(?:ен|н[аыо])|предстоит|"
    r"подготов\w*|намеч\w*|предполага\w*|ориентировочн\w*"
)
_PAST = _words(
    r"did|was|were|(?:has|have|had) (?!to\b)(?:\w+ ){0,4}"
    r"(?:\w+ed|been|sent|done|seen|read|made|paid)|last|completed|"
    r"[а-яё]{2,}[аеёияы]л(?:а|о|и)?(?:сь|ся)?|в последний раз|состоял\w*"
)
_ENABLE = _words(
    r"can|allowed|permission|may|should|plan(?:ned|ning|s? to)|propos(?:e[ds]?|ing)|expected|scheduled|"
    r"мож(?:но|ет|ем|ешь)|могут|планиру\w*|в планах|заплан\w*|долж(?:ен|н[аыо])|ожида\w*|"
    r"предварительн\w*|рекоменду\w*|разреш\w*|имеет право"
)
# Receiving something has different evidence requirements from sending
# it. A transfer method need not imply an arrival or receipt date.
_RECEIVE = _words(
    r"receiv\w*|arriv\w*|получи\w*|получа\w*|получен\w*|прид[её]т|придут|дойд[её]т|приш[её]л"
)
_ARRIVED = _words(
    r"received|receive[sd]?|arriv\w*|delivered|signed for|"
    r"получ\w*|вруч\w*|дош[её]л|достав\w*|приш[её]л|пришл\w*|прид[её]т|выда\w*|выдал\w*"
)
_SENT = _words(
    r"sen[dt]\w*|dispatch\w*|ship(?:s|ped|ping)?|mail(?:s|ed|ing)?|post(?:s|ed|ing)?|"
    r"отправ\w*|рассыла\w*|присыла\w*|присла\w*|разосла\w*|пересла\w*|высыла\w*|выслал\w*"
)
_DATE = _words(
    r"when|how soon|what time|which day|what day|date|how long|(?:which|what) year|"
    r"когда|сколько|дата|дату|срок\w*|день|время"
)
# A request for a decision, general authority and a completed act are
# different events. Check the supporting sentence in either language.
_DECISION_RU = (
    r"(?:утверди|одобри|согласова)л[аои]?|"
    r"(?:утвержд[её]н|одобрен|согласован)[аоы]?"
)
_DECIDED = (
    r"approved|approval (?:was |has been )?(?:given|granted)|"
    r"gave (?:their |his |her )?approval|" + _DECISION_RU
)
_APPROVAL = _words(r"approved|did (?:[\w'-]+ ){0,5}approve|" + _DECISION_RU)
_APPROVAL_RESULT = _words(_DECIDED)
_DENIED = _words(
    r"(?:not|never) (?:yet |been ){0,2}approved|"
    r"(?:did not|didn['’]t) approve|не (?:был[аои]? )?(?:" + _DECISION_RU + r")"
)
# An actor is an extra detail. Reject bare passive status reports even
# when a pair model rates them highly. A yes/no query can use the status.
_UNATTRIBUTED = _words(
    r"(?:was|were|is|are|been) (?:already |just )?approved"
    r"(?! [^.!?\n]*\bby (?![a-z]+day\b|then\b|noon\b|the end\b)[a-zа-яё])|"
    r"(?:утвержд[её]н|одобрен|согласован)[аоы]?"
    r"(?=\s*(?:[.!?,;]|$)|\s+(?:в|во|на|с|уже|вчера|сегодня|\d+)\b)"
)

# Distinguish finished acts from prerequisites. Nouns such as
# 'approval' in 'submitted for approval' do not establish completion.
_ACTIONS = tuple((_words(ask), _words(support)) for ask, support in (
    (r"approv(?:e|ed|es)|grant(?:ed|s)?|authori[sz](?:e|ed|es)|"
     r"утверд\w*|одобри\w*|утвержд[её]н(?:а|о|ы)?|одобрен\w*",
     _DECIDED + r"|approves?|authori[sz](?:ed?|es)|grant(?:s|ed)?|утвердить|утвержда\w*|"
     r"одобрить|одобря\w*|согласовать|согласу\w*|выда[нл]\w*"),
    (r"deployed|deploy (?:it|the)|разверну\w*|разв[её]рнут\w*|задепло\w*",
     r"deployed|deploy(?:s|ing|ment)?|rolled out|went live|разв[её]р\w*|задепло\w*|выкат\w*"),
    (r"restored|restore (?:the|it)|восстановил\w*|восстановлен\w*",
     r"restor\w*|recover\w*|восстанов\w*"),
    (r"published|publish (?:the|it)|опубликова\w*",
     r"publish\w*|made public|опубликова\w*|вылож\w*"),
    (r"issued|выда(?:л[аио]?|н[оыа]?)",
     r"issue[ds]?|granted|выда\w*|предостав\w*|выстав\w*"),
    (r"paid|payment (?:made|received)|оплати\w*|оплачен\w*|заплати\w*|выплати\w*",
     r"paid|pays?|payment (?:made|received|completed)|оплат\w*|заплат\w*|выплат\w*|погаш\w*"),
    (r"spent|spend|потра[тч]\w*|израсход\w*",
     r"spent|spend\w*|expenses?|потра[тч]\w*|израсход\w*|расход\w*|затрат\w*"),
    (r"resolved|resolv(?:e|es)|исправил\w*|разрешил\w*|устрани\w*",
     r"resolv\w*|fixed|closed|исправ\w*|реш[её]н\w*|разреш\w*|устран\w*|закры\w*"),
    (r"sign(?:ed)? for|расписал\w*",
     r"sign\w* for|signature|расписал\w*|подписал\w*|подпись"),
    (r"start(?:ed)? work(?:ing)?|beg[ai]n work|join(?:ed)? the team|"
     r"выш\w* на работ\w*|нача\w* работа\w*|приступи\w* к работ\w*",
     r"start\w*|beg[ai]n\w*|join\w*|выш\w*|нача\w*|приступи\w*"),
    (r"read (?:the|this|my)|прочита\w*|ознакомил\w*",
     r"read|viewed|reviewed|прочита\w*|ознакомил\w*|читал\w*|просмотр\w*"),
    (r"(?:were|was) delivered|delivered to|доставил\w*|доставлен\w*",
     r"deliver\w*|received|arriv\w*|достав\w*|получ\w*|вруч\w*|привез\w*"),
    (r"merg(?:e|ed|ing)|сли(?:л[аио]?|т[аоы]?|ть)|смерж\w*",
     r"merg\w*|сли(?:л\w*|т\w*|ва\w*|яни\w*)|смерж\w*|влит\w*"),
    (r"installed|установил\w*|установлен\w*",
     r"install\w*|установ\w*|инсталлир\w*"),
    (r"restart(?:ed)?|reboot(?:ed)?|перезагру\w*|перезапу\w*",
     r"restart\w*|reboot\w*|перезагру\w*|перезапу\w*"),
    (r"finish|finished (?:the|it|on|at|in)|(?:has|had|have) (?:been )?finished|completed (?:the|it|on|at|in)|завершил\w*|закончил\w*",
     r"finish\w*|complet\w*|ended|done|заверш\w*|закончи\w*|выполн\w*|готов\w*"),
    (r"accept(?:ed)? (?:the |this )?(?:delivery|parcel|work|order)|"
     r"принял\w* (?:поставку|работу|заказ|посылку)",
     r"accept\w*|signed for|прин[яи]\w*|при[её]мк\w*|расписал\w*"),
    (r"signed|sign (?:the|this)|подписал\w*|подписан\w*",
     r"sign\w*|подпис\w*"),
    (r"encrypt(?:ed|ion)?|зашифро\w*|шифрован\w*",
     r"encrypt\w*|unencrypted|cipher\w*|(?:за)?шифр\w*"),
    (r"owner|owns?|владел\w*|принадлеж\w*",
     r"own\w*|belong\w*|влад\w*|принадлеж\w*|собственник\w*"),
    (r"success(?:ful(?:ly)?)?|succeed(?:ed)?|успешн\w*",
     r"success\w*|succeed\w*|pass(?:ed|es)?|fail\w*|успешн\w*|прош[её]л\w*|прошл\w*|"
     r"удалось|не удалось|провал\w*|сбо[яй]\w*|неудач\w*"),
    (r"remove|delete|erase|удалить|стирать|стереть",
     r"remov\w*|delet\w*|eras\w*|purge\w*|discard\w*|удал\w*|стер\w*|очист\w*|корзин\w*"),
))
_PURPOSE = _words(
    r"prepared for|ready for|waiting for|drafted for|intended for|"
    r"для отправки|к отправке|на отправку|готов\w* к|подготов\w* для"
)
_MISMATCH = (
    (_words(r"move(?:d|s)? (?:away |out )?from|moving from|переезж\w* из|перееха\w* из"),
     _words(r"move(?:d|s)? to|moving to|переезж\w* в|перееха\w* в")),
    (_words(r"import(?:s|ing|ed)?|импорт\w*|загрузить"),
     _words(r"export(?:s|ing|ed)?|экспорт\w*|выгрузить")),
    (_words(r"production|prod|live server|боев\w*|продакш\w*|рабоч\w* (?:сред\w*|сервер\w*)"),
     _words(r"staging|sandbox|test(?:ing)? (?:server|environment)|тестов\w*|песочниц\w*")),
    (_words(r"trial|evaluation version|пробн\w*|демоверси\w*"),
     _words(r"paid version|premium|платн\w*")),
    (_words(r"automatically|automatic|автоматическ\w*"),
     _words(r"manual|manually|вручную|ручн\w*")),
)


# Match an action independently of subject overlap. A timestamp or a
# person's name for a different operation does not fill the requested slot.
_ACTIVITY = tuple((_words(ask), _words(evidence)) for ask, evidence in (
    (r"verify|verification|test (?:that|whether|if)|проверить|удостовериться|убедиться",
     r"verif\w*|confirm\w*|check\w*|test\w*|inspect\w*|audit\w*|validate\w*|challenge\w*|"
     r"провер\w*|подтвержд\w*|проинспектир\w*"),
    (r"based? (?:\w+ ){0,5}on|basis for|на ч[её]м (?:основ\w*|базиру\w*)",
     r"based?|basis|rel(?:y|ied|ies)|using|draw\w* (?:on|from)|according to|основ\w*|базир\w*|опир\w*"),
    (r"calibrat\w*|калибр\w*|откалибр\w*|поверк\w*|сверя\w* точност\w*",
     r"calibrat\w*|adjust\w*|калибр\w*|откалибр\w*|поверк\w*|сверя\w* точност\w*"),
    (r"drafts?|unreviewed|чернов\w*|непроверенн\w*",
     r"drafts?|unreviewed|unfinished|work in progress|preliminary|"
     r"чернов\w*|непроверенн\w*|незаверш[её]н\w*|предварительн\w*"),
    (r"open tasks?|unfinished (?:work|tasks?)|"
     r"(?:открыт\w*|незаверш[её]нн\w*) (?:задач\w*|работ\w*|дел\w*)",
     r"tasks?|work|duties|responsibilit\w*|задач\w*|работ\w*|дел[аоу]?|обязанност\w*"),
))

_BOOKING = _words(
    r"reserve\w*|reservations?|(?:book|order) in advance|pre-?order\w*|"
    r"забронирова\w*|бронирова\w*|брон\w*|предзаказ\w*"
)
_ACCESS = _words(
    r"remain available|access\w*|availability|retain\w*|replay\w*|watch\w*|доступ\w*|хран\w*|пересматр\w*"
)


_FOCUS = _ACTIVITY + tuple((_words(ask), _words(support)) for ask, support in (
    (r"access|view|watch|replay|пересматр\w*|просматр\w*|посмотреть",
     r"access\w*|available|replay\w*|watch\w*|view\w*|доступ\w*|просмотр\w*|смотр\w*"),
    (r"receive|accept|принима\w*|принять",
     r"receiv\w*|accept\w*|принима\w*|принят\w*|получ\w*"),
))


_DECIDER = _words(r"кто|кем|who|whom")
# For short questions that name one specific object, require that object
# in the answer. Allow the common case endings of a Russian noun. Do not
# require the spelling of a translated question to appear in the source.
_SINGLE_OBJECT = re.compile(
    r"^(?:who (?:has )?approved (?:the |a |an )?|(?:кто|кем) (?:" + _DECISION_RU + r") )"
    r"([a-zа-яё]{4,})[?!.]*$"
)
_ROLE = _words(
    r"director|chief|manager|officer|chair(?:person)?|supervisor|coordinator|head|"
    r"директор\w*|руководител\w*|начальник\w*|старш(?:ий|ая|им|ей)|председател\w*"
)


def _different_object(q, status):
    match = _SINGLE_OBJECT.match(q)
    if not match or match[1] in ("this", "that", "это", "этот"):
        return False
    term = match[1].replace("ё", "е")
    russian = re.search("[а-я]", term)
    alphabet = "[а-яё]" if russian else "[a-z]"
    if not re.search(alphabet, status):
        return False
    if russian and term.endswith(("у", "ю", "а", "я")):
        term = term[:-1] + ("[уа]" if term[-1] in "ау" else "[юя]")
    return not re.search(r"\b" + term + r"\b", status.replace("ё", "е"))


def approval_actor(q, text):
    """Distinguish a role in a short decision from a role in a general policy."""
    return bool(_DECIDER.search(q) and _APPROVAL.search(q) and not _ENABLE.search(q)
                and _APPROVAL_RESULT.search(text) and _ROLE.search(text)
                and not re.search(r"[.!?;:\n].*\w", text))


def focused(q, d):
    """Look for the specific action in addition to the semantic match."""
    return any(ask.search(q) and support.search(d) for ask, support in _FOCUS)


def missing_event(q, d, sentence=None):
    """Require separate evidence of the requested outcome."""
    if any(a.search(q) and not a.search(d) and b.search(d)
           for pair in _MISMATCH for a, b in (pair, pair[::-1])):
        return True
    if sentence and _DATE.search(q) and re.search(
        r"\b(?:start(?:ed)? to|beg(?:in|an) to|начал[аио]? [а-яё]+ть)\b", q
    ) and not re.search(r"\b(?:start\w*|beg(?:in|an|un)\w*|first|since|нача\w*|впервые|с)\b", sentence):
        return True
    if any(ask.search(q) and not proof.search(sentence or d) for ask, proof in _ACTIVITY):
        return True
    if re.search(r"^(?:is|are|сейчас)\b.*\b(?:online|offline|онлайн|офлайн)\b", q) and re.search(
        r"\b(?:went|was|were|yesterday|ago|last|вчера|был\w*|назад)\b", d
    ) and not re.search(r"\b(?:now|currently|still|сейчас|по-прежнему)\b", d):
        return True
    if _BOOKING.search(d) and not _BOOKING.search(q) and _ACCESS.search(q) and not _ACCESS.search(d):
        return True
    if re.search(r"\b(?:accepts?|should [^?]+ receive|принима\w*)\b", q) and _SENT.search(d) and not re.search(
        r"\b(?:accept\w*|receiv\w*|принима\w*|получ\w*)\b", d
    ):
        return True
    if _RECEIVE.search(q) and (_DATE.search(q) or (_PAST.search(q) and _SENT.search(d))
                               or re.search(r"\b(?:nobody|no one|никто|никому)\b", q)):
        if not _ARRIVED.search(d):
            return True
    completed = (_DATE.search(q) or _PAST.search(q) or _REAL.search(q))
    if completed and re.search(r"\bdelivered\b", q) and not _ARRIVED.search(d):
        return True
    preparing = re.search(r"\b(?:prepar\w*|ready|подготов\w*|готов\w*)\b", q)
    if not preparing and _SENT.search(q) and _DATE.search(q) and _PURPOSE.search(d):
        return True
    if not preparing and re.search(r"\b(?:when|who|когда|кто|во сколько)\b", q) and _SENT.search(q):
        if not (_SENT.search(d) or re.search(
            r"\b(?:circulat\w*|deliver\w*|collect\w*|forward\w*|submission|"
            r"забира\w*|сдач\w*|передал\w*|достав\w*)\b", d
        )):
            return True
    if (_DATE.search(q) or re.search(r"\b(?:who|кто|кем|кому)\b", q)) and re.search(
        r"\b(?:not (?:yet |been )?(?:sent|approved|received|paid|issued|resolved|completed|"
        r"deployed|published|delivered|restored)|"
        r"не (?:был\w* )?(?:отправ\w*|получ\w*|одобр\w*|утвержд\w*|достав\w*|"
        r"оплаче\w*|восстанов\w*|опублик\w*|заверш\w*))\b", d
    ):
        return True
    # A separate intention elsewhere in the passage should not invalidate
    # a recorded outcome. Conversely, an unrelated completed event must
    # not turn a plan in the supporting sentence into an actual outcome.
    status = sentence or d
    decision = _APPROVAL.search(q) and not _ENABLE.search(q)
    if decision:
        if not _APPROVAL_RESULT.search(status) or re.search(r"\bбуд(?:ет|ут)\b", status):
            return True
        actor = _DECIDER.search(q)
        if actor and (_UNATTRIBUTED.search(status) or _different_object(q, status)):
            return True
        if (_DATE.search(q) or actor) and _DENIED.search(status):
            return True
    past = decision or (_PAST.search(q) and not _ENABLE.search(q))
    if re.search(r"\b(?:offer|offered|предложил\w*)\b", q):
        status = re.sub(r"\boffered\b", "", status)
    if (_REAL.search(q) or (past and not preparing)) and (
        _PRELIMINARY.search(status) and not _REAL.search(status)
    ):
        return True
    for request, evidence in _ACTIONS:
        if request.search(q) and not evidence.search(status):
            return True
    return False
