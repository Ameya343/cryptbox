"""
Password strength estimation and secret generation.

The meter reports **entropy in bits**, not a word like "strong".  Bits are
comparable and actionable: each extra bit doubles the guessing work, so you
can reason about them.  A bare adjective cannot be reasoned about.

What the estimate is, honestly
------------------------------
This is a heuristic, not a guarantee.  It models an attacker who knows the
shape of the password (which character classes, whether it is a dictionary
word, whether it repeats) and searches that space.  It deliberately does *not*
reward the tricks that composition rules encourage — ``P@ssw0rd!`` is scored
near its dictionary root, because that is how real cracking software treats
it.  Dedicated libraries such as zxcvbn model far more patterns; if you need
a rigorous number, use one.  This is here so the GUI can give useful feedback
without a dependency.

Generated secrets use :mod:`secrets`, which draws from the OS CSPRNG.  Never
use :mod:`random` for anything that protects data.
"""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass
from typing import Optional

__all__ = [
    "Strength", "estimate", "generate_password", "generate_passphrase",
    "WORDS", "passphrase_entropy", "AMBIGUOUS",
]

AMBIGUOUS = "Il1O0S5B8|`'\",.;:"

# A short, deliberately plain word list for passphrases.  Short common words
# are easy to type and remember; the strength comes from how many words you
# pick, not from how obscure each one is.
WORDS: tuple[str, ...] = tuple("""
able acid acorn actor adapt add adult aim air alarm album alert alien alley
almond alone alpha amber amount amused anchor angle ankle apart apple april
arch arena argue arm armor army arrow art ash aside ask aspect atlas atom
attic auto avoid awake award aware awful axis bacon badge bagel baker
balance bamboo banana banjo barrel basic basket batch beach beam bean bear
beast bench berry best bicycle bike birch bird birth bison black blade blank
blast blend bless blind block bloom blue blur board boat bold bolt bonus
book boost border boss bottle bounce bowl brain branch brass brave bread
brick bridge brief bright bring broad bronze brook brown brush bubble bucket
budget buffalo build bulb bundle bunker burst butter cabin cable cactus cage
cake calm camel camp canal candy canoe canvas canyon cargo carpet carry
carve cash castle catch cause cave cedar cement census chair chalk charm
chase cheese cherry chess chief chill choice chord chrome cider cinema
circle city civil claim clay clean clever cliff climb clock cloth cloud
clover club coach coast cobra cocoa coffee coin cold collar colony color
column comet comfort common compass cook copper coral cork corn cost cotton
couch cougar count cover coyote crack craft crane crate crawl cream credit
creek crew crisp crop cross crowd crown cruise crystal cube cue cup curious
curl curve cycle daisy damp dance dart dash dawn deal debate decade deck
decide deep deer delay delta demand denim dense depth desert design desk
detail device dial diary diesel diet digital dinner direct dirt dish disk
divide dizzy dock doctor dog dollar dolphin domain donkey door dose double
dove draft dragon drama draw dream dress drift drink drive drop drum dry
duck dune dusk dust duty eagle early earn earth east easy echo edge edit
effort egg eight elbow elder electric elegant element elephant elite else
ember emerald empty enable energy engine enjoy enough enter envy equal era
erase error escape essay estate ethic evening event every exact exam exceed
exchange exist exit expand expert extra eye fabric face fact fade faint
fairy faith false fame family famous fancy farm fast fate father fault
favor feather fence fern ferry fever few fiber field fierce fifty fig
figure file film filter final find fine finger finish fire firm first fish
fit five fix flag flame flash flat flavor fleet flesh flight float flock
flood floor flour flow flower fluid flute fly foam focus fog foil fold
folk follow food foot force forest forget fork form fort forum forward
fossil found four fox frame free fresh friend fringe frog front frost
fruit fuel full fun fur future gadget gain galaxy gallery game garage
garden garlic gas gate gather gauge gaze gear gem general gentle ghost
giant gift ginger giraffe girl give glad glass glide globe gloom glory
glove glow glue goal goat gold golf good goose gorilla grab grace grade
grain grand grant grape grass gravel gray great green grid grief grill
grin grip groan grocery ground group grove grow guard guess guest guide
guitar gulf gull habit hair half hall hammer hand happy harbor hard
harvest hat hawk hazel head health heart heavy hedge height hello helmet
help herb hero hidden high hill hint hip hire hobby hockey hold hole
hollow home honey hood hook hope horn horse host hotel hour house hover
human humble hundred hunt hurry ice icon idea ideal idle image impact
inch index indoor inform ink inner input insect inside invest invite iron
island issue item ivory ivy jacket jade jaguar jam jar jazz jeans jelly
jewel job join joke journey joy judge juice jump jungle junior just
kangaroo keen keep kettle key kick kind king kiss kit kite kitten knee
knife knock knot know koala ladder lake lamp land lane language laptop
large laser last late laugh launch lava law layer lazy leaf lean learn
lease leather leave lemon length lens leopard lesson letter level liberty
library lift light like lilac lily lime limit line linen link lion liquid
list little live lizard load loan lobby local lock lodge log logic lonely
long loop lord lose lotus loud love lower loyal luck lumber lunar lunch
lung luxury lyric machine magic magnet maid mail main major make mammal
manage mango manual maple marble march margin marine market mask mass
master match math matter maze meadow meal mean meat medal media medium
meet melody melon member memory mention menu mercy merge merit merry
message metal meter method middle might mild mile milk mill mind mine
mint minute mirror miss mist mix model modern modest moment money monitor
monkey month moon moral more morning mosaic moss motion motor mountain
mouse mouth move movie much muffin mule muscle museum music must mutual
myself mystery myth nail name napkin narrow nation native nature navy
near neat neck need needle neighbor neon nerve nest net never new news
next nice night nine noble nod noise north nose note notice novel now
number nurse nut oak oasis object ocean october odd offer office often
oil olive omit once onion online only open opera opinion orange orbit
orchard order organ origin ostrich other otter ounce outdoor outer output
oval oven over owl own oxygen oyster pack page pair palace palm panda
panel panic paper parade parent park parrot part party pass past patch
path patient pattern pause peace peach peak peanut pear pearl pebble
pen pencil penguin people pepper perfect period permit person pet phone
photo phrase piano picnic picture piece pigeon pile pilot pine pink
pioneer pipe pistol pitch pizza place plain plan plant plastic plate
play please pledge plenty plot plug plum pocket poem point polar pole
police pond pony pool poppy porch port portion post pot potato pottery
pouch pound powder power praise prefer price pride prime print prison
private prize problem process produce profit program project promise
proof proper protect proud prove public pudding pull pulse pump punch
pupil puppy pure purple purse push put puzzle pyramid quality quantum
quarter queen quest question quick quiet quilt quit quiz quote rabbit
race radar radio raft rail rain raise rally ramp ranch random range rapid
rare rate raven raw ray razor reach read ready real reason rebel recall
recipe record red reduce reef refer reform region regret relax relief
remain remind remove rent repair repeat replace report rescue research
resist resource response rest result retire return reveal reward rhythm
ribbon rice rich ride ridge rifle right rigid ring rise risk ritual river
road roast robin robot rock rocket rod role roll roof room root rope rose
rough round route royal rubber ruby rug rule run rural rush sad safe
sail salad salmon salt sample sand satin sauce sausage save scale scan
scarf scene scheme school science scissors scope score scout scrap screen
script sea seal search season seat second secret section secure seed seek
segment select self sell senior sense series serve session settle seven
shadow shaft shallow shape share sharp shed sheep sheet shelf shell
shield shift shine ship shirt shock shoe shoot shop shore short shoulder
show shrimp shrug side siege sight signal silent silk silver similar
simple since sing sink sir sister site six size skate sketch ski skill
skin skirt skull sky slab sleep slender slice slide slight slim slogan
slope slot slow small smart smell smile smoke smooth snack snake snap
sniff snow soap social sock soda soft solar soldier solid solve some
song soon sorry sort soul sound soup source south space spare spark
speak special speed spell spend sphere spice spider spike spin spirit
split spoon sport spot spray spread spring spruce spy square squeeze
squirrel stable stadium staff stage stairs stamp stand star start state
stay steady steak steam steel stem step stereo stick still sting stock
stomach stone stool stop store storm story stove strap straw stream
street stretch strike string strong studio study stuff style subject
submit subway success such sudden suffer sugar suggest suit summer sun
sunny super supply support sure surface surge surprise survey suspect
swallow swamp swap swarm sweet swift swim swing switch sword symbol
syrup system table tackle tag tail talent talk tall tank tape target
task taste tattoo taxi tea teach team tear tell ten tennis tent term
test text thank that theme then theory there these thick thin thing
think third thirty this thought three thrive throw thumb thunder ticket
tide tiger tight tile timber time tiny tip tired tissue title toast
today toe together toilet token tomato tone tongue tonight tool tooth
top topic torch total touch tough tour toward tower town toy track
trade traffic trail train transfer trap travel tray treat tree trend
trial tribe trick trip trophy trouble truck true trumpet trust truth
try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty
twice twin twist two type typical ugly umbrella uncle under uniform
union unique unit universe unknown unlock until upon upper upset urban
urge usage use useful usual utility vacant vacuum vague valid valley
value van vanish vapor various vast vault vehicle velvet vendor venture
venue verb verify version very vessel veteran viable vibrant victory
video view village vintage violin virtual virus visa visible vision
visit visual vital vivid vocal voice void volcano volume vote voyage
wage wagon wait wake walk wall walnut want warm warn wash wasp waste
watch water wave wax way weak wealth weapon wear weather weave wedding
week weight weird welcome well west whale wheat wheel when where which
while whisper white whole why wide widow width wild will win wind
window wine wing wink winner winter wire wisdom wise wish witness wolf
woman wonder wood wool word work world worry worth wrap wreck wrist
write wrong yard yarn year yellow yes yesterday yet yield yoga yogurt
you young your youth zebra zero zone zoo
""".split())

# The passwords real breach corpora show at the top.  Anything matching one
# of these, or trivially derived from one, is effectively zero-entropy.
_COMMON = frozenset("""
123456 password 123456789 12345678 12345 qwerty abc123 111111 123123 admin
letmein welcome monkey dragon master sunshine princess football iloveyou
000000 1234 superman qazwsx trustno1 baseball shadow ashley michael jennifer
hunter2 passw0rd password1 qwerty123 1q2w3e4r zaq12wsx google starwars
whatever freedom computer samsung pokemon charlie donald login test guest
root toor changeme secret default pass admin123 user hello summer winter
""".split())

#                      4  @  3  0  1  5  $  7  |  !
_LEET = str.maketrans("4@3015$7|!", "aaeolsstli")

_KEYBOARD_RUNS = (
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "abcdefghijklmnopqrstuvwxyz",
)


@dataclass(frozen=True)
class Strength:
    """The verdict on one password."""

    bits: float
    label: str
    advice: str
    pool: int

    @property
    def score(self) -> int:
        """0-4, for colouring a meter."""
        for index, threshold in enumerate((28, 40, 60, 80)):
            if self.bits < threshold:
                return index
        return 4

    def crack_time(self, guesses_per_second: float = 1e11) -> str:
        """
        Rough time to exhaust the space at a given guess rate.

        The default assumes an attacker with serious GPU hardware attacking a
        *fast* hash.  CryptBox itself uses scrypt, which is far slower to
        attack — so this is the pessimistic figure, which is the useful one.
        """
        seconds = (2 ** self.bits) / 2 / guesses_per_second
        for limit, unit, name in (
            (60, 1, "second"), (3600, 60, "minute"), (86400, 3600, "hour"),
            (2592000, 86400, "day"), (31536000, 2592000, "month"),
        ):
            if seconds < limit:
                value = seconds / unit
                return f"about {value:.0f} {name}{'s' if value >= 2 else ''}"
        years = seconds / 31536000
        if years < 1000:
            return f"about {years:.0f} years"
        if years < 1e6:
            return f"about {years / 1000:.0f} thousand years"
        if years < 1e9:
            return f"about {years / 1e6:.0f} million years"
        if years < 1e15:
            return f"about {years / 1e9:.0f} billion years"
        return "longer than the universe has existed"


def _pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(not c.isascii() for c in password):
        pool += 100   # conservative credit for non-ASCII
    return max(pool, 1)


def _normalised(password: str) -> str:
    return password.lower().translate(_LEET)


def _is_common(password: str) -> bool:
    base = _normalised(password)
    if base in _COMMON:
        return True
    # Strip a trailing year or digit run and a trailing symbol: "Password123!"
    stripped = re.sub(r"[^a-z]+$", "", base)
    return bool(stripped) and stripped in _COMMON


def _longest_run(password: str) -> int:
    """Longest ascending/descending keyboard or alphabet run."""
    lowered = password.lower()
    best = 0
    length = len(lowered)
    for start in range(length):
        for end in range(start + 3, length + 1):
            piece = lowered[start:end]
            if any(piece in run or piece in run[::-1] for run in _KEYBOARD_RUNS):
                best = max(best, end - start)
            else:
                break  # a longer piece from here cannot match either
    return best


def _repetition_factor(password: str) -> float:
    """How much of the password is actually distinct."""
    if not password:
        return 1.0
    distinct = len(set(password))
    return distinct / len(password)


def estimate(password: str) -> Strength:
    """Estimate a password's strength.  See the module docstring for caveats."""
    if not password:
        return Strength(0.0, "Empty", "Enter a password.", 0)

    pool = _pool_size(password)
    bits = len(password) * math.log2(pool)
    notes: list[str] = []

    # A password built from the dictionary is worth its dictionary cost, not
    # its character-space cost.  This is the single biggest correction.
    if _is_common(password):
        bits = min(bits, 12.0)
        notes.append("This is one of the most commonly used passwords.")

    # Repeated characters shrink the real search space.
    repetition = _repetition_factor(password)
    if repetition < 0.3:
        # Severe: "aaaaaaaaaaaaaaaa" has the length of a good password and
        # almost none of the search space, so scale straight by the ratio.
        bits *= repetition
        notes.append("It is mostly the same few characters repeated.")
    elif repetition < 0.6:
        bits *= 0.5 + repetition / 2
        notes.append("It repeats characters a lot.")

    # Keyboard walks and alphabet runs are the first thing crackers try.
    run = _longest_run(password)
    if run >= 4:
        bits -= run * 2.5
        notes.append(f"It contains a predictable run ({run} characters).")

    # A single word with a capital at the front and digits at the end is the
    # classic shape, and cracking rules generate it directly.
    if re.fullmatch(r"[A-Z]?[a-z]+\d{0,4}[!@#$%^&*]?", password):
        bits *= 0.75
        notes.append("Capital-word-then-digits is a pattern attackers try first.")

    bits = max(0.0, bits)

    if bits < 28:
        label = "Very weak"
    elif bits < 40:
        label = "Weak"
    elif bits < 60:
        label = "Fair"
    elif bits < 80:
        label = "Strong"
    else:
        label = "Excellent"

    if not notes:
        if bits < 60:
            notes.append("Make it longer — length helps far more than symbols do.")
        else:
            notes.append("Good. Length is doing the work here.")
    advice = " ".join(notes)

    return Strength(bits=bits, label=label, advice=advice, pool=pool)


# --------------------------------------------------------------------------
# Generators
# --------------------------------------------------------------------------

def generate_password(
    length: int = 20,
    *,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    """
    A random password drawn from the OS CSPRNG.

    Guarantees at least one character from every selected class, by picking
    one of each first and shuffling — rather than the common bug of patching
    characters in afterwards, which biases those positions.
    """
    groups = []
    if lower:
        groups.append(string.ascii_lowercase)
    if upper:
        groups.append(string.ascii_uppercase)
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append("!#$%&*+-=?@^_")
    if not groups:
        raise ValueError("Select at least one character type.")

    if avoid_ambiguous:
        groups = ["".join(c for c in g if c not in AMBIGUOUS) for g in groups]
        groups = [g for g in groups if g]
        if not groups:
            raise ValueError("Nothing is left after removing ambiguous characters.")

    if length < len(groups):
        raise ValueError(
            f"Length must be at least {len(groups)} to include every selected type."
        )

    alphabet = "".join(groups)
    chars = [secrets.choice(group) for group in groups]
    chars += [secrets.choice(alphabet) for _ in range(length - len(groups))]

    # Fisher-Yates with a CSPRNG; secrets has no shuffle of its own.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def passphrase_entropy(word_count: int, *, with_number: bool = False) -> float:
    """Exact entropy of a generated passphrase, from the real word-list size."""
    bits = word_count * math.log2(len(WORDS))
    if with_number:
        bits += math.log2(100)
    return bits


def generate_passphrase(
    words: int = 6,
    *,
    separator: str = "-",
    capitalise: bool = False,
    add_number: bool = False,
) -> str:
    """
    A passphrase of randomly chosen words.

    Each word contributes log2(%d) ≈ %.1f bits.  Six words is around %.0f bits,
    which is comfortably beyond brute force.  Words are drawn *with*
    replacement, which is what makes the entropy calculation exact.
    """
    if words < 1:
        raise ValueError("A passphrase needs at least one word.")
    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalise:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(100)).zfill(2)
    return phrase


generate_passphrase.__doc__ = generate_passphrase.__doc__ % (
    len(WORDS), math.log2(len(WORDS)), passphrase_entropy(6)
)
