"""Evidence requirements for quoting one short memory. No network or generation."""
from __future__ import annotations

import re

from .support_events import approval_actor, focused, missing_event


_QUESTION = re.compile(
    r"\b(?:who|what|which|why|how|when|where|whose|whom|кто|что|как|каков\w*|где|куда|когда|"
    r"откуда|сколько|почему|зачем|как[оауи]\w*|чем|кому|кого|чего|ли)\b"
    r"|^(?:can|could|do|does|did|would|will|is|are|was|were|has|have|should|may)\b"
)
_NUMBER = re.compile(
    r"\d+|\b(?:once|twice|thrice|однажды|дважды|трижды|zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|"
    r"(?:thir|four|fif|six|seven|eigh|nine)teen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|"
    r"million|нол[ьяюем]|один|одн[оауи]|одной|одному|одного|дв[ае]|двух|три|тр[её]х|"
    r"четыр(?:е|[её]х|ьмя)|пять|пяти|пятью|шесть|шести|шестью|семь|семи|семью|восемь|восьми|девять|"
    r"девяти|десять|десяти|(?:один|две|три|четыр|пят|шест|сем|восем|девят)надцат[ьи]|"
    r"двадцат(?:ью|[ьи])|тридцат(?:ью|[ьи])|сорок(?:а)?|(?:пять|шесть|семь|восемь)десят|девяносто|сто|"
    r"двести|триста|четыреста|(?:пять|шесть|семь|восемь|девять)сот|тысяч\w*|миллион\w*)\b"
)
_CAUSE = re.compile(
    r"\b(?:because|due to|reason|caused|since|in order to|so that|owing to|"
    r"из-за|причин\w*|потому|поскольку|вследствие|чтобы|для того|ради|благодаря|так как)\b"
)
_EXTREME = re.compile(
    r"\b(?:largest|smallest|longest|shortest|heaviest|highest|lowest|greatest|maximum|"
    r"minimum|max|min|сам(?:ый|ая|ое|ые|ого|ой|ых|ую)|наибольш\w*|наименьш\w*|максимальн\w*|максимум\w*|"
    r"чаще всего|реже всего|most (?:often|frequently)|least (?:often|frequently)|"
    r"минимальн\w*|минимум\w*|пиков\w*|peak|at most|up to|at least|не более|не менее|час пик)\b"
)
_DAY = re.compile(
    r"\b(?:mon|tues|wednes|thurs|fri|satur|sun|week)day\w*\b|\bweekends?\b|"
    r"\b(?:понедельник|вторник|сред[ауы]|четверг|пятниц|суббот|воскрес|будн|выходн|праздник)\w*|"
    r"(?<![:.])\b(?:[0-2]?[0-9]|3[01])\b(?![:.]\d)"
)
_MONEY = re.compile(
    r"[$€£₽¥฿]|\b(?:usd|gbp|eur|rub|thb|доллар\w*|руб\w*|евро|бат\w*|стоит|цен[ауые]|"
    r"бесплат\w*|стоим\w*|сумм\w*|cost\w*|pric(?:e\w*|ing)|dollar\w*|euro\w*|free|fee\w*)\b"
)
_DURATION = re.compile(
    r"\b(?:seconds?|minutes?|hours?|days?|months?|weeks?|years?|сут\w*|"
    r"секунд\w*|минут\w*|час\w*|день|дн\w*|недел\w*|месяц\w*|год\w*|лет|until)\b"
)
_FREQUENCY = re.compile(
    r"\b(?:(?:every|each)(?: \w+)? (?:second|hour|day|week|month|season|year|time)\w*|daily|hourly|weekly|monthly|yearly|annually|once|twice|times|"
    r"кажд\w*|еже\w*|раз(?:а|у|ы|ов)?|дважды|трижды|постоянно|по \w+ам|по \w+ям)\b"
)
_PLACE = re.compile(
    r"\b(?:in|at|on|to|by|behind|under|near|from|into|inside|outside|next to|through|"
    r"в|во|на|от|через|у|за|под|около|слева|справа|между|возле|рядом|из|по адресу)\b|[/\\]"
)
_CLOCK = re.compile(
    r"\d{1,2}[:.]\d\d|\b(?:[ap]\.?m|o'clock|midnight|noon|полдень|полудня|полночь|"
    r"полуночи|час\w*)\b|\b(?:at|в) \d{1,2}\b"
)


_TEMPORAL = re.compile(
    r"\b(?:now|today|tomorrow|yesterday|tonight|morning|afternoon|evening|midnight|"
    r"noon|before|after|during|when|until|upon|once|last|next|first|second|third|"
    r"january|february|march|april|may|june|july|august|september|october|november|december|"
    r"winter|spring|summer|autumn|fall|весн\w*|лето|летом|летн\w*|осен\w*|"
    r"сейчас|сегодня|завтра|вчера|утр\w*|вечер\w*|после|перед|пока|до|ночью|зим\w*|"
    r"январ\w*|феврал\w*|март\w*|апрел\w*|ма[йея]|ию[нл]\w*|август\w*|сентябр\w*|"
    r"октябр\w*|ноябр\w*|декабр\w*|позже|раньше|по окончании|с момента)\b|"
    r"\b(?:19|20)\d\d\b"
)
_UNCERTAIN = re.compile(
    r"\b(?:unknown|not (?:known|specified|provided|recorded|listed|available|yet decided)|"
    r"tbd|to be (?:confirmed|determined|decided)|no (?:answer|information|data)|"
    r"неизвестн\w*|не (?:известн|указан|задан|определ[её]н|подтвержд[её]н|решен|решён|"
    r"установлен|зафиксирован)\w*|(?:ответа|данных|сведений|информации) нет|"
    r"нет (?:ответа|данных|сведений|информации)|требует уточнения)\b"
)

_ACCOUNT = re.compile(
    r"\b(?:accounts?|sign[ -]?up|regist\w*|аккаунт\w*|уч[её]тн\w* запис\w*|регистраци\w*)\b"
)
_FILENAME = re.compile(
    r"(?:\b[\w-]+\.[a-z][a-z0-9_-]{0,12}\b|\b(?:named|called|file ?name is|"
    r"имя файла|называется)\s+[^\s.])"
)
_VERSION_BOUND = re.compile(r"(?:\d+(?:\.\d+)+\+|>=\s*\d+|≥\s*\d+|\d+(?:\.\d+)+ or later)")
_TIME_QUESTION = re.compile(
    r"\b(?:how much time|what (?:is the )?duration|сколько времени|сколько (?:дней|часов|минут))\b"
)
_TIMESPAN = re.compile(
    r"\b(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?|"
    r"ms|secs?|mins?|hrs?|секунд\w*|минут\w*|час\w*|дн\w*|сут\w*|"
    r"immediately|without delay|no delay|сразу|без задержки|немедленно)\b"
)
_LIMIT = re.compile(
    r"\b(?:what (?:is )?(?:the )?(?:default|exact)? ?(?:size|weight|capacity|budget)|"
    r"(?:what|which) (?:is the )?(?:default|fixed) [\w-]+ (?:period|budget|limit|timeout)|"
    r"како\w* (?:точн\w* )?(?:размер|вес|объ[её]м|бюджет|лимит)\w*)\b"
)

# Distinguish the requested quantity, unit and condition. A related number
# or a different reference period is not evidence for the requested detail.
_REQUIREMENTS = (
    (r"(?:how many|(?<!во )сколько(?! (?:стоит|времени|длится)))\b", _NUMBER),
    (r"(?:how often|как часто|с какой периодичностью)\b", _FREQUENCY),
    (r"(?:what time|во сколько|в какое время|в котором часу)\b", _CLOCK),
    (r"(?:how soon|сколько времени|как долго|сколько длится)\b", _DURATION),
    (r"how long\b", re.compile(_DURATION.pattern + r"|\b(?:words?|characters?|pages?|"
                               r"meters?|metres?|cm|kilomet(?:res|ers)|слова?|слов|символ\w*|метр\w*)\b")),
    (r"(?:delay between|interval between|backoff|wait time|waiting time|"
     r"интервал\w* между|время ожидания|задержк\w* между|пауз\w* между)\b",
     _TIMESPAN),
    (r"(?:how many seats?|seating capacity|сколько (?:посадочных )?мест|число мест)\b",
     re.compile(r"\b(?:seats?|seating|capacity|people|persons?|мест(?:а|о)?|"
                r"человек\w*|вместим\w*|посетител\w*)\b")),
    (r"(?:how (?:do|can|to|should).{0,24}\b(?:delete|erase|purge)|"
     r"как (?:мне )?(?:удалить|стереть|очистить))\b",
     re.compile(r"\b(?:delet\w*|eras\w*|purge\w*|trash|remov\w*|удал\w*|"
                r"стер\w*|очист\w*|корзин\w*)\b")),
    (r"(?:what|which) (?:tcp |udp )?port\b|(?:на каком|како\w*) порту?\b",
     re.compile(r"\b(?:port|порт\w*)\s*[:#]?\s*\d+\b|:\d{2,5}\b")),
    (r"(?:percentage|what percent|како\w* процент\w*)\b",
     re.compile(r"%|\b(?:percent|процент\w*)\b")),
    (r"(?:what|which) (?:is the )?(?:installed )?version\b|как\w* верси\w*\b",
     re.compile(r"\d+\.\d+|\b(?:version|верси\w*)\s+\d+")),
    (r"(?:commit (?:hash|sha)|х[еэ]ш\w* коммит\w*)\b", re.compile(r"\b[a-f0-9]{7,64}\b")),
    (r"(?:dollars?|usd|доллар\w*)\b", re.compile(r"\$|\b(?:usd|dollars?|доллар\w*)\b")),
    (r"(?:euros?|eur|евро)\b", re.compile(r"€|\b(?:eur|euros?|евро)\b")),
    (r"(?:rubles?|roubles?|rub|рубл\w*)\b", re.compile(r"₽|\b(?:rub|rou?bles?|руб\w*)\b")),
    (r"(?:file ?name|name of (?:the )?file|как называется файл|имя файла)\b", _FILENAME),
    (r"(?:exit (?:status|code)|код (?:завершения|возврата))\b",
     re.compile(r"\b(?:exit (?:code|status)|код (?:возврата|завершения)|exits? with)\b")),
    (r"(?:what is the tracking number|номер для отслеживания)\b",
     # Two digits in a word or across one hyphen. Only the digit atoms
     # consume digits, so runs of word characters cannot overlap.
     re.compile(r"\d[^\W\d]*(?:-[^\W\d]*)?\d")),
    (r"(?:how (?:do|can|to|should).{0,24}\bdisable|как (?:мне )?(?:отключить|выключить))\b",
     re.compile(r"\b(?:disable\w*|turn (?:\w+ )?off|deactivat\w*|отключ\w*|выключ\w*)\b")),
    (r"(?:which|what) (?:days?|night)\b|как\w* (?:числ\w*|день)\b|какие дни\b", _DAY),
    (r"(?:what year|which year|каком году|какой год(?! (?:указыв\w*|указат\w*|писать|ставить)))\b",
     re.compile(r"\b[12]\d{3}\b")),
    (r"какой год (?:указыв\w*|указат\w*|писать|ставить)\b",
     re.compile(r"\b(?:[12]\d{3}|год [а-яё]{4,}|year of \w+)\b")),
    (r"(?:phone number|telephone number|номер\w* телефон\w*|телефон\w* для связи)\b",
     re.compile(r"\d(?:[ ()+.-]*\d){5}")),
    (r"(?:e-?mail address|адрес\w* (?:электронной )?почты)\b", re.compile("@")),
    (r"(?:what|which|access|door)\b.{0,24}\b(?:code|pin)\b|код\w* доступ\w*\b",
     re.compile(r"\b(?:код\w*|code|pin)\b|\d{3,}")),
    (r"(?:what is (?:his|her|their) name|как зовут|имя)\b",
     re.compile(r"\b(?:зовут|имя|named?|called)\b")),
    (r"(?:what temperature|which temperature|какой температур\w*)\b",
     re.compile(r"°|\b(?:degrees?|градус\w*|celsius|fahrenheit)\b")),
)
_UNITS = tuple(re.compile(r"\b(?:" + alternatives + r")\b") for alternatives in (
    r"passengers?|people|persons?|guests?|visitors?|пассажир\w*|человек\w*|людей|гост[яией]\w*",
    r"vehicles?|cars?|автомобил\w*|машин\w*|транспортн\w* средств\w*",
    r"kilograms?|grams?|pounds?|kg|lb|кг|килограмм\w*|грамм\w*",
    r"[kmgt]i?b|bytes?|[кмгт]б|байт\w*",
))

# Check a qualifier only against alternatives from the same semantic group.
# For example, a Tuesday price cannot be substituted for a Monday price.
_CONDITIONS = tuple(
    tuple(re.compile(r"\b(?:" + s + r")\b") for s in group)
    for group in (
        (r"maximum|max|largest|highest|longest|at most|up to|максимальн\w*|максимум\w*|наибольш\w*|не более",
         r"minimum|min|smallest|lowest|shortest|at least|минимальн\w*|минимум\w*|наименьш\w*|не менее"),
        (r"peak season|high season|высок\w* сезон\w*|пик\w* сезон\w*",
         r"low season|off[ -]season|низк\w* сезон\w*|межсезонь\w*"),
        (r"depart\w*|leav\w* from|outbound|отправля\w*|уход\w*|отход\w*|отбыт\w*",
         r"arriv\w*|inbound|прибыт\w*|прибыва\w*|приход\w*"),
        (r"make a reservation|(?:to|can i|do i|we) (?:book|reserve)|забронирова\w*|оформить бронь",
         r"cancel\w*|отмен\w*|аннулир\w*|снять бронь"),
        (r"winter|зим\w*", r"spring|весн\w*|весен\w*", r"summer|лето|летом|летн\w*",
         r"autumn|осен\w*"),
        (r"mondays?|понедельник\w*", r"tuesdays?|вторник\w*", r"wednesdays?|сред(?:а|у|ы|ам|е)",
         r"thursdays?|четверг\w*", r"fridays?|пятниц\w*", r"saturdays?|суббот\w*",
         r"sundays?|воскрес(?:ень|н)\w*"),
        (r"weekdays?|working days?|business days?|будн\w*|рабоч\w* дн\w*",
         r"weekends?|выходн\w*|saturdays?|sundays?|суббот\w*|воскрес(?:ень|н)\w*", r"holidays?|праздни\w*"),
        (r"staff|employees?|workers?|personnel|сотрудник\w*|работник\w*|персонал\w*",
         r"guests?|visitors?|гост(?:ь|и|ей|ям|ю|я|ев\w*)|посетител\w*"),
        (r"east(?:ern)?|восток\w*|восточн\w*", r"west(?:ern)?|запад\w*",
         r"north(?:ern)?|север\w*", r"south(?:ern)?|юг\w*|южн\w*"),
        (r"children|kids?|реб[её]н\w*|дет(?:ей|ям|ск\w*)|дошкольник\w*",
         r"adults?|взросл\w*", r"seniors?|pensioners?|пенсионер\w*|пожил\w*"),
        (r"raw|originals?|unprocessed|untouched|before (?:editing|filtering|processing)|"
         r"до обработки|исходн\w*|оригинал\w*|необработанн\w*",
         r"processed|published|edited|final|temporary|временн\w*|обработанн\w*|готов\w*|"
         r"итогов\w*|опубликованн\w*|вычитанн\w*"),
        (r"source language|originals?|оригинал\w*|язык\w* оригинала",
         r"translated|translations?|перевод\w*|перевед[её]н\w*"),
        (r"collect(?:s|ed|ing|ion)?|pick(?:s|ed|ing)? up|pickup|забира\w*|забер\w*|самовывоз\w*",
         r"deliver(?:s|y|ies|ed|ing)?|достав\w*|привоз\w*|привез\w*"),
        (r"new|spare|replacements?|working|нов(?:ый|ая|ое|ые|ую|ых)|запасн\w*|исправн\w*|замен[ауые]",
         r"broken|faulty|damaged|expired|слом\w*|бракован\w*|неисправн\w*|ист[её]кш\w*"),
        (r"reschedul\w*|amend\w*|postpon\w*|revised|new date|перенес\w*|обновл[её]н\w*|теперь",
         r"unchanged|original date|as usual|без изменений|по-прежнему|как обычно"),
        (r"actual(?:ly)?|observed|attended|worked|фактически|на самом деле|по факту",
         r"expected|estimat\w*|forecast\w*|planned|планов\w*|прогноз\w*|ожида\w*"),
        (r"attendance|worked|фактическ\w*|уч[её]т(?:а|у|ом|е)?|посещаемост\w*|явк\w*",
         r"planned|forecast\w*|schedule\w*|expected|estimat\w*|планов\w*|прогноз\w*|расписан\w*"),
        (r"renew\w*|extend\w*|продл\w*|обновлени\w*",
         r"first|initial|первичн\w*|перв(?:ого|ом|ое|ая|ый|ую)"),
        (r"daytime|дн[её]м|дневн\w*", r"night|overnight|ноч\w*"),
        (r"during|while|until|пока|во время", r"after|following|после"),
    )
)


def _mismatch(q, d, groups):
    return (any(g.search(d) for g in groups)
            and any(g.search(q) and not g.search(d) for g in groups))


_INSTITUTION = re.compile(
    r"\b(?:(?:which|what)(?: [\w-]+)? (?:company|office|bank|school|department|agency|"
    r"organization|organisation|authority|provider)|как\w* (?:банк\w*|компани\w*|"
    r"фирм\w*|организаци\w*|учреждени\w*|ведомств\w*|школ\w*|служб\w*|офис\w*|отдел\w*))\b"
)


def _qualifier_match(query, text):
    return any(term.search(query) and term.search(text)
               for group in _CONDITIONS for term in group)


def _opposed(q, d):
    return any(_mismatch(q, d, group) for group in _CONDITIONS)


def _count_mismatch(q, d):
    """Reject an unrelated timestamp, duration or money amount as a count."""
    requested = re.search(r"\b(?:how many|(?<!во )сколько)\s+([\w-]+)", q)
    if not requested or re.match(
        r"(?:стоит|времени|дл[ия]тся|ждут|ждать|хранят|хранится|занимает|проходит)$",
        requested.group(1),
    ):
        return False
    unit = requested.group(1)
    if re.search(r"\b(?:жд[уёе]т|ожида\w*|занима\w*|дл[ия]тся)\b", q) and _TIMESPAN.search(d):
        return False
    if _DURATION.fullmatch(unit) or _MONEY.fullmatch(unit):
        return False
    # A noun used as a modifier need not be the unit being counted.
    # "Four library cards" does not establish the number of libraries.
    if "how many " in q and unit.endswith("s") and len(unit) > 3:
        singular = unit[:-3] + "y" if unit.endswith("ies") else unit[:-1]
        if not re.search(r"\b" + re.escape(unit) + r"\b", d) and re.search(
            r"\b" + re.escape(singular) + r"\s+[a-z]{2,}s\b", d
        ):
            return True
    values = list(_NUMBER.finditer(d))
    if not values:
        return True
    for number in values:
        rest = d[number.end():].lstrip()
        if (_DURATION.match(rest) or _MONEY.match(rest) or re.match(r":\d\d", rest)
                or re.search(r"(?:\d:|[£$€₽]\s*)$", d[:number.start()])):
            continue
        return False
    return True


def _missing_detail(q, d, sentence=None):
    """Veto common mismatches, even if a source repeats most of the question."""
    # List numbering and markup are not part of the requested value.
    d = re.sub(r"^\s*(?:\d+[.)]|[-*+])\s+", "", d)
    if _count_mismatch(q, d) or missing_event(q, d, sentence):
        return True
    if _ACCOUNT.search(q) and not _ACCOUNT.search(d):
        return True
    if re.search(r"\b(?:how long|how many days|сколько дней|как долго)\b", q) and re.search(
        r"\b(?:stored|retained|kept|хран\w*)\b", q
    ) and _FREQUENCY.search(d) and not re.search(r"\b(?:stored|retained|kept|хран\w*)\b", d):
        return True
    # Versions, list ordinals, and ports are poor evidence of a size.
    quantity_text = re.sub(r"\b\d+(?:\.\d+)+(?:\:\d+)?\+?", "", d)
    if _LIMIT.search(q) and not (_NUMBER.search(quantity_text) or re.search(
        r"\b(?:unlimited|no limit|variable|без ограничений|неограниченн\w*)\b", d
    )):
        return True
    field = re.search(r"\b(?:what|which) (\w{4,}) (?:is|was) used (?:to|for)\b", q)
    if field and not (re.search(r"\b" + re.escape(field.group(1)) + r"s?\b", d)
                      or re.search(r"\b(?:us(?:e|es|ed|ing)|implemented with|available as|stored as|provided as|via)\b", d)):
        return True
    if _TIME_QUESTION.search(q) and not _DURATION.search(d):
        return True
    if any(re.search(r"\b(?:" + cue + ")", q) and not evidence.search(d)
           for cue, evidence in _REQUIREMENTS):
        return True
    if re.search(r"\b(why|почему|зачем|причин\w*)\b", q) and not (
        re.search(r"\bзачем (?:нуж(?:ен|на|но|ны)|предназначен\w*)\b", q) or _CAUSE.search(d)
        or re.search(r"\bto \w+ .+", d)
    ):
        return True
    if re.search(r"(?:^|\b(?:and|и) )(?:when|когда)\b", q) and not any(
        pattern.search(d) for pattern in (_TEMPORAL, _DAY, _CLOCK, _DURATION, _FREQUENCY)
    ):
        return True
    if re.search(r"\b(?:and|и) (?:where|где|куда)\b", q) and not re.search(
        r"\b(?:in|near|under|inside|at|в|возле|рядом с|у|на) (?!\d)\w+", d
    ):
        return True
    if re.search(r"\b(?:and who|и кто)\b", q) and not re.search(
        r"\b(?:has|keeps?|holds?|belongs? to|held by|хранит|владеет|отвечает|у)\b", d
    ):
        return True
    # Do not infer a relative date from a record with no temporal context.
    for direction in (r"last|previous|прошл\w*", r"next|следующ\w*"):
        for unit in (r"year|год\w*", r"month|месяц\w*", r"week|недел\w*"):
            period = rf"\b(?:{direction}) (?:{unit})\b"
            if re.search(period, q) and not re.search(period, d):
                return True
    minimum_version = (re.search(r"\b(?:min|minimum|минимальн\w*)\b", q)
                       and re.search(r"\b(?:version\w*|верси\w*)\b", q)
                       and _VERSION_BOUND.search(d))
    if _EXTREME.search(q) and not (_EXTREME.search(d) or minimum_version):
        return True
    if re.search(r"\b(how much(?! time)|сколько стоит|стоимость\w*|сумм\w*|цен[ауые]|price|fee)\b", q):
        if not _MONEY.search(d) or not (_NUMBER.search(d) or re.search(r"\b(free|бесплат\w*)\b", d)):
            return True
    if re.match(r"(?:where|где|куда|откуда)\b", q) and _DURATION.search(d) and not _PLACE.search(d):
        return True
    if _opposed(q, d) or (sentence and _opposed(q, sentence)):
        return True
    if re.search(r"\b(?:how many|сколько|capacity|вместимость)\b", q) and _mismatch(q, d, _UNITS):
        return True
    # Never silently change a quoted literal, record number, date or precise value.
    if any(not re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", d)
           for term in re.findall(r'["«“]([^"»”]+)["»”]', q)):
        return True
    values = r"\d+(?:[.,]\d+)?"
    if set(re.findall(values, q)) - set(re.findall(values, d)):
        return True
    return False


_SMALL_COUNTS = {
    word: str(number) for number, word in enumerate((
        "zero one two three four five six seven eight nine ten eleven twelve "
        "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty"
    ).split())
}


def _same_count(q, first, other):
    """Allow two ways of writing the same single count on the same subject."""
    match = re.search(r"\bhow many ([a-z]+)\b", q)
    if not match:
        return False
    unit = match.group(1)

    def identity(text):
        if re.search(r"[+\-−±]|\b(?:no|not|never|unless|except|if|only|without|"
                     r"approximately|nearly|almost|about|over|under|least|most)\b", text):
            return None
        if _DAY.search(re.sub(r"\d+", "", text)) or _TEMPORAL.search(text):
            return None
        numbers = list(_NUMBER.finditer(text))
        if len(numbers) != 1 or not re.search(r"\b" + unit + r"\b", text[numbers[0].end():]):
            return None
        n = numbers[0].group()
        count = _SMALL_COUNTS.get(n, n if n.isdecimal() else None)
        prefix = text[:numbers[0].start()]
        words = set(re.findall(r"\w+", prefix)) - _STOP
        words -= {"has", "have", "had", "there", "total", "with", "offers", "exposes", "contains"}
        if count is None or len(words) < 2:
            return None
        return count, words

    key = identity(first)
    return key is not None and key == identity(other)


def competing_value(query, selected, records):
    """Look beyond the shortlist for a different value of the same short fact.

    A low-ranked conflicting assertion must not be hidden by five similar
    copies. Limit this check to identical surrounding text. This is not a
    general contradiction detector.
    """
    def pattern(s):
        s = re.sub(r"(?<!\w)[+−-](?=\d)", "", s)
        return _NUMBER.sub("#", s)

    first = " ".join(selected.casefold().split())
    if not _NUMBER.search(first):
        return False
    shape = pattern(first)
    start = shape.partition("#")[0]
    for text in records:
        if text == selected:
            continue
        alt = " ".join(text.casefold().split())
        if not alt.startswith(start) or alt == first:
            continue
        if pattern(alt) == shape and not _same_count(query.casefold(), first, alt):
            return True
    return False


def _value_template(text):
    # Different values for an otherwise identical fact might both be
    # correct under different conditions. Do not guess which applies.
    text = _NUMBER.sub("#", text)
    for group in _CONDITIONS:
        for term in group:
            text = term.sub("~", text)
    return re.findall(r"\w+|[#~]", text)


def _conflict(q, hits, margin):
    text = hits[0].text.casefold()
    words = re.findall(r"\w+", text)
    shape = _value_template(text)
    for other in hits[1:]:
        alternative = other.text.casefold()
        other_words = re.findall(r"\w+", alternative)
        if text.strip() == alternative.strip() or _same_count(q, text, alternative):
            continue
        if "#" in shape and shape == _value_template(alternative):
            return True
        if words == other_words:
            # Punctuation can change a value (signs, addresses, decimals).
            return True
        # A near-identical template with a different value needs disambiguation.
        if (len(words) == len(other_words) and len(words) >= 3
                and sum(a != b for a, b in zip(words, other_words)) == 1):
            return True
        if focused(q, text) and missing_event(q, alternative):
            continue
        if hits[0].score - other.score < margin:
            return True
    return False


# If the caller uses a terse keyword string there is no requested answer
# span. Confirm literal anchors, including modifiers of the same subject.
_STOP = frozenset("""
a an the of for by from on in to as current latest is are was were
в на для из от и по за до с или текущий текущая сейчас
""".split())


def _action_match(q, d):
    """Check an explicit Russian how-to action, allowing conjugated forms."""
    verbs = re.findall(r"\b[а-яё]{5,}(?:ть|ти)(?:ся)?\b", q)
    if not verbs or not re.search(r"\bкак\b", q):
        return False
    words = re.findall(r"\b[а-яё]{5,}\b", d)
    return all(any(w.startswith(v[:5]) for w in words) for v in verbs)


def _anchors(q, d):
    words = set(re.findall(r"[^\W_]+", q)) - _STOP
    text = set(re.findall(r"[^\W_]+", d))
    if not words:
        return 0.0
    return len(words & text) / len(words)


_FIELD = (
    _ACCOUNT,
    re.compile(r"\b(?:rollback|roll back|revert\w*|откат\w*)\b"),
    re.compile(r"\b(?:licen[cs]e\w*|лицензи\w*|spdx|(?:apache|mpl|epl)-\d+\.\d+|mit|[alm]?gpl|bsd)\b"),
)


def _field_match(question, text):
    """A literal field can distinguish two records about the same topic."""
    return any(pattern.search(question) and pattern.search(text) for pattern in _FIELD)


def _uncertain(q, d):
    # A documented response to unknown input can be a known policy.
    if re.search(r"\b(?:unknown|неизвестн\w*)\b", q):
        d = re.sub(r"\bunknown [\w-]+(?: [\w-]+)? (?=raises?|returns?|causes?|triggers?)", "", d)
        d = re.sub(r"\bнеизвестн\w* [\w-]+ (?=вызыва\w*|возвраща\w*|привод\w*)", "", d)
    return bool(_UNCERTAIN.search(d))


def _explicit_definition(q, d):
    """A direct term definition must name exactly what was asked about."""
    question = re.fullmatch(
        r"(?:(?:what is|what does|what is the purpose of|define|what's)"
        r"(?: the)?(?: term| command| function| module)?|что такое|"
        r"что означает|(?:для чего|зачем) нуж(?:ен|на|но|ны)"
        r"(?: команда| термин| функция| модуль)?) "
        r"[«\x22\x60]?([\w][\w.+-]{2,})[»\x22\x60]?(?: mean| for)?[?!.]*",
        q,
    )
    if not question:
        return False
    # Match an actual definition, not a name mentioned in the body.
    label = re.escape(question.group(1))
    row = re.fullmatch(
        r"(?:[-+*] )?[*\x60]{0,3}" + label + r"[*\x60]{0,3}\s*(?:—|–|:| - )\s*"
        r"([^\r\n?]{6,260})", d,
    )
    return bool(row and len(re.findall(r"\w+", row[1])) >= 2
                and not re.search(r"\b(?:see also|todo|см\.|see|pending|placeholder)\b", row[1]))


def _explicit_ids(question, d):
    # Check complete literals before counts. A date or a version cannot
    # be proved by its parts appearing elsewhere in the same sentence.
    literals = re.findall(
        r"(?<![\w.])(?:v?\d+(?:[.:-]\d+){1,4}|[\w-]+(?:\.[a-z][\w-]{0,14})+)\b",
        question.casefold(),
    )
    if any(not re.search(r"(?<![\w.])" + re.escape(t) + r"(?!\w|[.:-]\w)", d) for t in literals):
        return False
    # Project names can be reused across records about similar actions.
    # Translating a proper name is unsafe without a recorded alias.
    label = r"((?-i:[A-ZА-ЯЁ])[\w-]{1,})"
    names = re.findall(r"(?i)\b(?:project|проект(?:а|у|ом|е)?)\s+" + label, question)
    names += re.findall(r"(?i)\b(?:the|on|in|for)\s+" + label + r"\s+project\b", question)
    if any(not re.search(r"(?<![\w-])" + re.escape(name.casefold()) + r"(?![\w-])", d)
           for name in names):
        return False
    # Preserve the entire ticket / record identifier. Sharing an
    # integer with a different subject is not enough.
    for token in re.findall(
        r"(?<![\w-])(?:[A-Za-zА-Яа-яЁё]{1,15}[-_]\d[\w-]*|[A-ZА-ЯЁ]{2,}\d+|"
        r"\w+_[\w_]+|#\d+)\b", question
    ):
        if not re.search(r"(?<![\w-])" + re.escape(token.casefold()) + r"(?![\w-])", d):
            return False
    for token in re.findall(r"(?<![\w.])[+−-]\d+(?:[.,]\d+)?", question):
        if not re.search(r"(?<![\w.])" + re.escape(token) + r"(?!\d|[.,]\d)", d):
            return False
    # Mixed-case identifiers and explicit command switches are literal.
    for term in re.findall(r"(?<!\w)(?:--[\w-]+|[A-Za-z][A-Za-z0-9_]+)\b", question):
        if term.startswith("--") or re.search(r"[a-z][A-Z]", term):
            if not re.search(r"(?<![\w-])" + re.escape(term.casefold()) + r"(?![\w-])", d):
                return False
    return True


def _strong_location(q, d):
    return re.search(r"\bwhere\b", q) and re.search(
        r"\b(?:inside|under|beside|between|behind|in front of|next to)\b", d
    )


def is_paragraph(text):
    return len(text) > 256 or len(text.split()) > 40


def reject_reason(query, hits, pair, span, relation, *, sentence=None):
    """Return a reason code or None. Thresholds are empirical, not probabilities."""
    best = hits[0]
    q = " ".join(query.casefold().split())
    d = best.text.strip().casefold()
    if (not re.search(r"\w", q) or q.count("?") > 1 or d.endswith("?") or _missing_detail(q, d, sentence)
            or not _explicit_ids(query, d) or _uncertain(q, d)):
        return "missing_detail"
    competitors = [best] + [hit for hit in hits[1:] if not _opposed(q, hit.text.casefold())]
    if _conflict(q, competitors, 0.02):
        return "ambiguous"
    # A topic match is cheap in a paragraph. Require independent pair
    # and span support, even for a literal or definition. A particularly
    # strong span can compensate for a weaker but still positive pair.
    if is_paragraph(best.text):
        if best.cosine < 0.40 or not (span >= 6 and pair >= 2 or span >= 10 and pair >= 1):
            return "insufficient_evidence"
        if relation is not None and relation < -2.5:
            return "insufficient_evidence"
        return None
    if (best.cosine >= 0.45 and pair >= -5 and _explicit_definition(q, d)
            and (len(competitors) == 1 or best.score - competitors[1].score >= 0.09)):
        return None
    if best.cosine < 0.46 or pair < -7:
        # A pair model can miss a paraphrase. Require the independent
        # question classifier and a stronger embedding before overriding it.
        if not (relation is not None and pair >= -8.5 and _QUESTION.search(q)
                and (best.cosine >= 0.58 and relation >= -0.5
                     or best.cosine >= 0.50 and relation >= 0 and _anchors(q, d) > 0)):
            return "weak_match"

    # A keyword lookup can identify an exact record without an answer span.
    if "?" not in q and not _QUESTION.search(q):
        coverage = _anchors(q, d)
        if coverage == 1 and best.cosine >= 0.58:
            return None
        if coverage >= 0.75 and best.cosine >= 0.6 and pair >= -1:
            return None
        if relation is None:
            return "insufficient_evidence"
        if coverage < 0.5 and (pair < 0 or best.cosine < 0.60) and relation < 3:
            return "insufficient_evidence"
        if coverage == 0 and pair < 2 and relation < 3:
            return "insufficient_evidence"
    person = re.search(r"\b(who|whom|whose|which person|what person|кто|кому|кого|зовут|с кем)\b", q)
    if _INSTITUTION.search(q) and not re.search(r"[«\"0-9]|\S.*\b[A-ZА-ЯЁ]", best.text):
        return "missing_detail"
    if re.search(r"\b(?:(?:file )?formats?|формат\w*|в каком виде)\b", q) and pair < -2:
        return "insufficient_evidence"
    if relation is not None:
        # A yes/no question generally repeats the topic even if its
        # predicate is completely absent (e.g. encryption vs storage).
        if re.match(r"(?:is|are|was|were|do|did|does|has|have|can|could|may|will|would|should)\b", q):
            if pair < -4 and relation < 1:
                return "insufficient_evidence"
        if pair < -4 and relation < 0 and re.search(r"\b(?:how|when|where|why)\b", q):
            return "insufficient_evidence"
        if relation < -3 and not (
            relation >= -4 and best.cosine >= 0.7 and pair >= 2
            and (span >= 6 or _strong_location(q, d))
        ):
            return "insufficient_evidence"
        if person and span < 0 and relation < 1:
            # Explicit permission can identify the actor even if the reader
            # fails to extract a name. A grant says nothing about execution.
            permission = (re.match(r"(?:who (?:can|may|is allowed to)|who has permission to)\b", q)
                          and re.search(r"\b(?:has permission to|is allowed to|is authorized to)\b", d))
            if not (permission and best.cosine >= 0.65 and pair >= 2 and relation >= 0):
                return "missing_detail"
        if re.search(r"\b(where|how often|how long|when|why)\b", q) and pair < -4:
            return "weak_match"
        if best.cosine >= 0.75 and pair >= 2 and _strong_location(q, d):
            return None
        if relation + 0.08 * min(pair, 0) >= -2 or (span >= 4 and pair >= -2
                or span >= 8 and pair >= -3 and best.cosine >= 0.65):
            return None
        if span >= -2 and pair >= -4 and (relation >= -2 or _CAUSE.search(d)):
            return None
        return "insufficient_evidence"
    if span < -15:
        return "insufficient_evidence"
    if best.cosine < 0.50 or pair < -6:
        return "weak_match"
    if best.cosine < 0.55 and pair < -2 and not _qualifier_match(q, d):
        return "weak_match"
    # For translations the pair scorer often assigns a low score even to a
    # valid match. Require both an extractable answer and explicit evidence
    # for the requested action. Keep competing assertions in scope.
    if (span >= 3.5 and pair >= -5.5 and focused(q, d)
            and not any(focused(q, hit.text.casefold()) and best.score - hit.score <= 0.12
                        for hit in competitors[1:])):
        return None
    if (pair < 0 and span < 3 and re.search(
        r"\b(?:when|what time|когда|во сколько)\b", q
    ) and _DAY.search(q)):
        return "insufficient_evidence"
    if (pair < -4 and re.search(r"\b(?:which date|what date|како\w* (?:число|дат\w*))\b", q)):
        return "insufficient_evidence"
    if (len(competitors) > 1 and best.score - competitors[1].score < 0.08 and pair < 0
            and span < 4 and competitors[1].pair is not None and competitors[1].pair >= -5
            and competitors[1].pair > pair - 1.5):
        return "ambiguous"
    # A title in a completed decision can identify the actor without a
    # strong name span. Require an independent match and no close rival.
    if (best.cosine >= 0.65 and approval_actor(q, d)
            and (pair >= 1 or (pair >= -2 and span >= 0 and _anchors(q, d) > 0))
            and (len(competitors) == 1 or best.score - competitors[1].score >= 0.12)):
        return None
    # A passage reader can miss a job title or an indirect object.
    # Require strong pair matching plus an explicit assignment of duty.
    if (person and pair >= 2 and best.cosine >= 0.65
            and (len(competitors) == 1 or best.score - competitors[1].score >= 0.12)
            and re.search(r"\b(?:only|assigned to|handled by|contact|responsible|"
                          r"только|принимает|отвечает|назначен\w*|обраща\w* к)\b", d)):
        return None
    if person and (span < -4 or span < 0 and pair < 1
                   or span < 1 and pair < 0 or span < 4.5 and pair < -1):
        return "missing_detail"
    # Timetables and durations often contain correct-looking numbers for
    # different actions. A strong span alone cannot resolve that problem.
    if re.search(r"\b(?:how often|как часто|с какой периодичностью)\b", q):
        if pair < 0.5:
            return "insufficient_evidence"
    if re.search(r"\b(?:how long|сколько времени|как долго|which (?:day|date)|"
                 r"как\w* (?:день|дни|дат\w*))\b", q):
        duration = re.search(r"\b(?:how long|сколько времени|как долго)\b", q)
        if pair < -2 or span < 3 and pair < (0 if duration and not _NUMBER.search(d) else -1):
            return "insufficient_evidence"
    separated = len(competitors) == 1 or best.score - competitors[1].score >= 0.12
    if (separated and not person and _QUESTION.search(q) and pair >= -1
            and best.cosine >= 0.55 and span >= -7):
        return None
    if _qualifier_match(q, d) and pair >= -3 and best.cosine >= 0.55 and span >= -10:
        return None
    if pair >= -2 and (span >= -2 or span >= -5 and best.cosine >= 0.65 and pair >= -1.5):
        return None
    if pair >= 0 and best.cosine >= 0.7 and span >= -7:
        return None
    if pair >= 1 and best.cosine >= 0.58:
        return None
    if pair >= -2.5 and span >= -2 and best.cosine >= 0.55 and separated:
        if re.match(r"(?:where|где|куда)\b", q) and _PLACE.search(d):
            return None
    if pair >= -3 and (span >= 4 or span >= -3 and best.cosine >= 0.65):
        return None
    if pair >= -4 and (best.cosine >= 0.65 and span >= 0 or span >= 3
                       or best.cosine >= 0.6 and span >= 2 and _action_match(q, d)):
        return None
    if span >= 4 and best.cosine >= 0.625:
        return None
    return "insufficient_evidence"
