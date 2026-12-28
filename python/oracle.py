"""The ESP replay window game: ten packets arrive, and the receiver accepts or rejects each one.

Your job is to predict the decision for every packet.

This file is a separate Python version of the game on the page. The page protects packets with
AES-128-GCM, which Python's standard library does not have. This kit uses a stand-in made from
HMAC-SHA-256. A packet still opens only with the right key, and only when no bit of it was changed.
"""

import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, yes_or_no

EXERCISES = ("replay-window",)
PACKETS = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"]
LEAST = 3  # at least this many packets are accepted, and at least this many are rejected
SIZES = (32, 64, 128)

RULES = yes_or_no("packet", "True if the receiver accepts the packet, False if not.",
                  "that the receiver accepts it", "that the receiver rejects it")


# ---------- A protected packet ----------

def _stream(key, header, length):
    blocks = (hmac.digest(key, b"stream" + header + bytes([n]), "sha256") for n in range(length // 32 + 1))
    return b"".join(blocks)[:length]


def seal(key, spi, sequence, payload):
    """Security parameters index, sequence number, encrypted payload, 16-byte tag."""
    header = spi.to_bytes(4, "big") + sequence.to_bytes(4, "big")
    body = bytes(a ^ b for a, b in zip(payload, _stream(key, header, len(payload))))
    return header + body + hmac.digest(key, b"tag" + header + body, "sha256")[:16]


def unseal(key, packet):
    """Return the payload, or None when the tag is not valid."""
    header, body, tag = packet[:8], packet[8:-16], packet[-16:]
    if not hmac.compare_digest(tag, hmac.digest(key, b"tag" + header + body, "sha256")[:16]):
        return None
    return bytes(a ^ b for a, b in zip(body, _stream(key, header, len(body))))


class Receiver:
    """One inbound security association. The window is one number whose bits say what was accepted."""

    def __init__(self, key, size):
        self.key, self.size, self.highest, self.bits = key, size, 0, 0

    def receive(self, packet):
        """Return (accepted, reason). The replay check comes first, then the tag, and only then the window moves."""
        sequence = int.from_bytes(packet[4:8], "big")
        age = self.highest - sequence
        if age >= self.size:
            return False, (f"was rejected at the replay check. The number {sequence} is too old, because the window "
                           f"reaches from {self.highest - self.size + 1} to {self.highest}.")
        if age >= 0 and self.bits >> age & 1:
            return False, f"was rejected at the replay check, because the number {sequence} was accepted before."
        if unseal(self.key, packet) is None:
            return False, f"passed the replay check for the number {sequence}, but its tag was not valid. The window did not change."
        if age < 0:
            self.highest, self.bits = sequence, (self.bits << -age | 1) & (1 << self.size) - 1
        else:
            self.bits |= 1 << age
        return True, f"was accepted. The number {sequence} was not too old and not used before, and the tag was valid."


# ---------- Drawing a scenario ----------

def follow(size, packets, bad_tag_moves_window=False, only_newer=False, no_lower_end=False, edge_too_far=False):
    """Follow the packets on paper and return the answers. The arguments make the careless versions."""
    highest, used, answers = 0, set(), []
    for one in packets:
        number, age = one["sequence"], highest - one["sequence"]
        too_old = not no_lower_end and age >= size + edge_too_far or only_newer and age >= 0
        passes = not too_old and number not in used
        if passes and (one["valid_tag"] or bad_tag_moves_window):
            used.add(number)
            highest = max(highest, number)
        answers.append(passes and one["valid_tag"])
    return answers


def careless(size, packets):
    return [follow(size, packets, **{name: True}) for name in ("bad_tag_moves_window", "only_newer", "no_lower_end", "edge_too_far")]


def _one_of(*ranges):
    """A random number from one of the ranges that are not empty."""
    return secrets.choice(secrets.choice([numbers for numbers in map(list, ranges) if numbers]))


def _next_packet(size, highest, used, answer):
    """One packet that the receiver accepts or rejects as wanted, after what it accepted so far."""
    lowest = max(1, highest - size + 1)
    free = [number for number in range(lowest, highest) if number not in used]
    ahead = range(highest + 1, highest + 7), range(highest + size // 2, highest + 3 * size // 2)
    if not highest:
        number, valid = 2 * size + secrets.randbelow(200), answer
    elif answer:
        number, valid = _one_of(*ahead, free, free[:2]), True
    elif secrets.randbelow(3):
        old = range(max(1, lowest - 12), lowest)
        number, valid = _one_of(old, range(max(1, lowest - 1), lowest), sorted(n for n in used if n >= lowest)), True
    else:
        number, valid = _one_of(*ahead, free), False
    return {"sequence": number, "valid_tag": valid}


def draw_scenario():
    """Draw the answers first, then a sequence of packets that has them and catches every careless answer."""
    while True:
        answers = draw_answers(len(PACKETS), LEAST)
        # Only a rejected packet between two accepted ones can show whether the window moved too early.
        if False in answers[answers.index(True):len(answers) - answers[::-1].index(True)]:
            break
    while True:
        size, packets, highest, used = secrets.choice(SIZES), [], 0, set()
        for name, answer in zip(PACKETS, answers):
            packets.append({"packet": name, **_next_packet(size, highest, used, answer)})
            if answer:
                used.add(packets[-1]["sequence"])
                highest = max(used)
        if answers not in careless(size, packets):
            return {"window_size": size, "packets": packets}


# ---------- Running it ----------

def run_receiver(scenario):
    """Protect the packets, change the ones without a valid tag, and give all of them to one receiver."""
    key, spi, sent = secrets.token_bytes(32), 256 + secrets.randbelow(2**32 - 256), {}
    receiver, outcomes = Receiver(key, scenario["window_size"]), []
    for one in scenario["packets"]:
        number = one["sequence"]
        # The same number a second time is a copy of the same bytes.
        packet = sent.setdefault(number, seal(key, spi, number, b"library catalogue record %d" % number))
        if not one["valid_tag"]:
            packet = packet[:-1] + bytes([packet[-1] ^ 1])
        accepted, reason = receiver.receive(packet)
        outcomes.append(Outcome(accepted, f"Packet {one['packet']} {reason}"))
    return outcomes


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    scenario = scenario or draw_scenario()
    names = [f"packet {one['packet']}" for one in scenario["packets"]]
    return Game(RULES, Round(scenario, names, lambda: run_receiver(scenario)))
