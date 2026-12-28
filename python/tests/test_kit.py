"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "packets.json").read_text(encoding="utf-8"))["cases"]


class ReplayWindowTests(FrameChecks, unittest.TestCase):
    EXERCISE = "replay-window"
    SOLUTION = STARTER = "replay_window.py"
    # This program lets a packet with a bad tag move the window.
    CONTROL = ("if ok:", "if not too_old and not replay:")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_sequences_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                scenario = {"window_size": one["window_size"], "packets": one["packets"]}
                self.assertEqual([outcome.answer for outcome in oracle.run_receiver(scenario)], one["accepted"])
                self.assertEqual(oracle.follow(one["window_size"], one["packets"]), one["accepted"])
                game = oracle.create_game(self.EXERCISE, scenario)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["accepted"])

    def test_three_more_careless_programs_never_win(self):
        for change in (("too_old = number <= highest - size", "too_old = number <= highest"),
                       ("too_old = number <= highest - size", "too_old = False"),
                       ("too_old = number <= highest - size", "too_old = number < highest - size")):
            careless = self.program(*change)
            self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(20)))

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        lists, sizes = Counter(), Counter()
        for _ in range(9000):
            scenario = oracle.draw_scenario()
            size, packets = scenario["window_size"], scenario["packets"]
            self.assertEqual([one["packet"] for one in packets], oracle.PACKETS)
            self.assertTrue(all(1 <= one["sequence"] < 2**32 for one in packets))
            answers = oracle.follow(size, packets)
            self.assertNotIn(answers, oracle.careless(size, packets))
            self.assertTrue(all(one["valid_tag"] for one, answer in zip(packets, answers) if answer))
            lists[tuple(answers)] += 1
            sizes[size] += 1
        self.assertEqual(set(sizes), set(oracle.SIZES))
        # 912 lists have at least three of each, and 30 of them have no rejected packet between two
        # accepted ones. That leaves 882, with 10 games each on average.
        self.assertGreater(len(lists), 880)
        self.assertLessEqual(len(lists), 882)
        self.assertLess(max(lists.values()), 35)

    def test_a_packet_opens_only_with_its_key_and_only_unchanged(self):
        key, other = bytes(32), bytes([1]) + bytes(31)
        packet = oracle.seal(key, 4096, 7, b"payload")
        self.assertEqual(oracle.unseal(key, packet), b"payload")
        self.assertIsNone(oracle.unseal(other, packet))
        for place in range(len(packet)):
            self.assertIsNone(oracle.unseal(key, packet[:place] + bytes([packet[place] ^ 1]) + packet[place + 1:]))


if __name__ == "__main__":
    unittest.main()
