import starter from "../python/starters/replay_window.py?raw";
import solution from "../python/solutions/replay_window.py?raw";
import { mountScenarioPanel } from "./challenge/panel";
import { createReplayWindowGame } from "./challenge/replay-window";

export function mountIpsecIkeChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: "ipsec-ike",
    level: "Advanced",
    goal: "Predict which ESP packets a receiver accepts when packets arrive late, are sent again, or were changed on the way.",
    intro:
      "Exhibit 06 shows single decisions of the receiver. Now ten packets arrive one after another, and every accepted packet changes what the receiver does next. You write the rule that names the accepted packets. Then the lab protects all ten packets with real encryption and gives them to its receiver in the same order.",
    rules:
      "Every game has 10 new packets. At least 3 are accepted and at least 3 are not. There are 882 possible lists of answers and all are equally likely, so guessing wins about 1 game in 882. You win a game when all 10 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.",
    exercise: {
      id: "replay-window",
      label: "Follow the replay window",
      description:
        "Ten ESP packets arrive at one receiver. Some arrive late, some are copies that an attacker sent again, and some were changed, so that their tag is not valid. The receiver keeps a replay window over the sequence numbers. Your program must say for each packet whether the receiver accepts it.",
      inputHint:
        "Return a list of 10 answers, in the order in which the packets arrive: True if the receiver accepts the packet, False if not.",
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "window_size", the number of sequence numbers that the window holds, and with "packets", a list of ten packets in the order of arrival. Each packet is a dictionary with "packet", its name, "sequence", its sequence number, and "valid_tag", which is False when the packet was changed on the way.',
      explanation:
        "The success rate is the percentage of fresh packet sequences for which all ten predictions were right. It is a result about the replay check of this lab, with 32-bit sequence numbers and one receiver. It does not test AES-GCM, and it does not say what happens to real traffic that arrives too late.",
      card: {
        construction:
          'All packets belong to one security association, so there is one key and one window. The window ends at the highest sequence number that the receiver has accepted, and it holds "window_size" numbers. The receiver works in the order of exhibit 06: lookup, replay check, authentication, and only then it writes down the number.',
        game: "The receiver has accepted no packet before P1. The first number can be large, because earlier packets were lost. When the same number arrives twice with a valid tag, the second packet is a copy that an attacker sent again.",
        budget:
          "Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.",
        predict:
          "Suppose that an attacker sends a packet with a very high sequence number and a tag that is not valid. Before you run anything, decide what this does to the real packets that arrive after it.",
        notes: [
          "A late packet is not an attack. Networks change the order of packets all the time.",
          "The window size can be different in every game.",
        ],
        links: [
          {
            href: "https://doi.org/10.17487/RFC4301",
            label: "RFC 4301: the security architecture of IPsec",
          },
          {
            href: "https://doi.org/10.17487/RFC4106",
            label: "RFC 4106: AES-GCM in ESP",
          },
        ],
      },
      starter,
      solution,
      solutionTitle: "Remember the highest number and the used ones.",
      prediction: "Every fresh game is won: 100% success.",
      solutionExplanation:
        "The program keeps two things: the highest accepted number and the set of accepted numbers. A packet is too old when its number is at or below the highest number minus the window size. It is a replay when its number was accepted before. If it is neither, the tag decides. Only an accepted packet changes what the program remembers. This order protects the receiver. If a bad packet could move the window, an attacker without any key could send one packet with a huge number, and the receiver would then reject all the real packets as too old.",
      createGame: () => createReplayWindowGame(),
    },
    returnShape:
      "In this lab, <code>predict(scenario)</code> returns a list of 10 answers, for example <code>return [True, True, False, True, False, True, False, False, True, True]</code>.",
    classroom: {
      steps: [
        "Run the starter without changing it. Take one game and write down after every packet where the window begins and ends.",
        "Write down your ten answers before you change the program.",
        "Finish the program and compare your measured success with your prediction.",
        "Change the solution so that a packet with a bad tag also moves the window. Find a real packet that is now rejected, and say what an attacker could do with this mistake.",
        "A receiver uses a window of 32, and its packets often arrive 40 places late. Say what happens and what the operator can change.",
      ],
      handIn:
        "Hand in your program, the exported results and your answers to the last two steps.",
    },
  });
}
