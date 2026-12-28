# IPsec / IKE Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ipsec-ike/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/replay_window.py` and read it. It prints the packets in the order in which they arrive.
2. Run it. It says that every packet is rejected, so it wins no games yet.

   ```sh
   python3 run_game.py starters/replay_window.py
   ```

3. Finish the program, so that it names exactly the packets that the receiver accepts.

On Windows, type `py` instead of `python3`.

## The exercise

Ten ESP packets arrive at one receiver, one after another. Some arrive late, some are copies that an
attacker sent again, and some have a tag that is not valid. The receiver keeps a replay window. Which
packets does it accept?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `window_size` | how many sequence numbers the replay window holds: 32, 64 or 128 |
| `packets` | a list of ten packets in the order in which they arrive, each a dictionary with `packet`, `sequence` and `valid_tag` |

`packet` is the name, `P1` to `P10`. `sequence` is the sequence number that the receiver reads in the
packet. `valid_tag` is `False` when an attacker changed the packet, so that its tag does not fit any more.

The receiver has accepted no packet before `P1`. The numbers do not have to start at 1, because earlier
packets can be lost. All packets belong to one security association, so there is one window.

`predict(scenario)` must return a list of ten answers, in the same order: `True` if the receiver
accepts the packet, `False` if not.

You win a game when all ten answers are right. At least three packets are accepted and at least three
are rejected. Guessing wins about 1 game in 900. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The key stays in the other process, and the receiver runs only after your answer is in. Your program
may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and
the stopped game is not a win and not a loss.

## One difference from the page

The page protects packets with AES-128-GCM. Python has no AES of its own, so this kit uses a stand-in
made from HMAC-SHA-256. A packet still opens only with the right key, and only when no bit of it was
changed, so the right answers are the same. The packets here have no padding and no trailer.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the packets, the receiver and its window.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real traffic. Real
systems should use a maintained and reviewed IPsec implementation.
