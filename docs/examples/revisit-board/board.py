"""Show a fictional reading-room board. No network, storage, or actions."""
from dataclasses import dataclass
import json

@dataclass(frozen=True)
class Note:
    key: str
    readers: frozenset
    parents: tuple = ()
    verified: bool = True
    condition: str = ''
    supports: bool = True
    day: int = 1
    expires: int = 7
    edition: str = 'spring'

BOTH = frozenset({'member', 'editor'})
EDITOR = frozenset({'editor'})
REQUIRED = frozenset({'quote', 'venue-letter'})

def view(notes, audience, day=3):
    """Build for one audience before evaluating the fixed, public decision rule."""
    if audience not in BOTH:
        raise ValueError('unknown audience')
    scoped = {}
    for note in notes:
        if audience in note.readers:
            scoped.setdefault(note.key, set()).add(note)
    def admitted(key, visiting=frozenset()):
        choices = scoped.get(key, set())
        if len(choices) != 1 or key in visiting:
            return False
        note = next(iter(choices))
        return (note.verified and note.edition == 'spring' and note.day <= day <= note.expires
                and all(admitted(p, visiting | {key}) for p in note.parents))
    signs = {name: set() for name in REQUIRED}
    for key in scoped:
        if not admitted(key):
            continue
        note = next(iter(scoped[key]))
        if note.condition in REQUIRED:
            signs[note.condition].add(note.supports)
    if any(len(v) > 1 for v in signs.values()):
        message = 'Review conflicting receipts.'
    elif all(v == {True} for v in signs.values()):
        message = 'Revisit the booklet question.'
    else:
        message = 'Keep the booklet question on file.'
    return json.dumps({'question':'Booklet print run', 'status':message},
                      sort_keys=True, separators=(',', ':')).encode('utf-8')

if __name__ == '__main__':
    notes = [Note('sample-quote', BOTH, condition='quote'),
             Note('sample-letter', EDITOR, condition='venue-letter')]
    for audience in ('member', 'editor'):
        print(audience, view(notes, audience).decode('utf-8'))
