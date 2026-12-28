import { describe, expect, it } from "vitest";

import fixture from "../../python/fixtures/packets.json";
import {
  createReplayWindowGame,
  drawScene,
  readScene,
  runScene,
  type Scene,
} from "./replay-window";

/** Lists of packets with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as (Scene & {
  why: string;
  accepted: boolean[];
})[];
const sceneOf = ({ window_size, packets }: Scene): Scene => ({
  window_size,
  packets,
});

/** A student's program, written again here from the rules of the game: a list of all accepted numbers. */
const judge = (
  { window_size, packets }: Scene,
  onlyGoodTagsCount = true,
): boolean[] => {
  const taken: number[] = [];
  return packets.map(({ sequence, valid_tag }) => {
    const top = Math.max(0, ...taken);
    const fresh = sequence > top - window_size && !taken.includes(sequence);
    if (fresh && (valid_tag || !onlyGoodTagsCount)) taken.push(sequence);
    return fresh && valid_tag;
  });
};

describe("Replay window Challenge", () => {
  it("reproduces every list that was worked out by hand, with real ESP packets", async () => {
    expect(byHand).toHaveLength(5);
    for (const { why, accepted, ...scene } of byHand) {
      expect(
        (await runScene(scene)).map((one) => one.answer),
        why,
      ).toEqual(accepted);
      expect(readScene(scene).right, why).toEqual(accepted);
    }
  });

  it("gives the program the packets and nothing about the outcome", async () => {
    const scene = sceneOf(byHand[0]!);
    expect(await createReplayWindowGame(scene).oracles.info!(null)).toEqual(
      scene,
    );
  });

  it("is won in fresh games by moving the window after the tag, and never before it", async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const scene = drawScene();
      const game = createReplayWindowGame(scene);
      const info = (await game.oracles.info!(null)) as unknown as Scene;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({
        won: true,
        title: "All 10 predictions are right",
      });
      const careless = createReplayWindowGame(scene);
      const lost = await careless.finish(
        careless.parseResult(judge(info, false)),
      );
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(
        /^Your program predicted that the receiver rejects the packet\. Packet P\d+ was accepted\. The number \d+ was not too old and not used before, and the tag was valid\./,
      );
    }
  });

  it("draws the 882 lists of answers, and all four careless rules fail every time", () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 6000; draw += 1) {
      const scene = drawScene();
      const { right, careless } = readScene(scene);
      const accepted = right.filter(Boolean).length;
      expect(accepted >= 3 && accepted <= 7).toBe(true);
      for (const [reader, answers] of Object.entries(careless))
        expect(answers, reader).not.toEqual(right);
      lists.add(right.join());
    }
    // 912 lists have at least three of each. In 30 of them no rejected packet stands between two
    // accepted ones. That leaves 882, and 6,000 draws miss about one of them.
    const possible = Array.from({ length: 1024 }, (_, bits) =>
      Array.from({ length: 10 }, (_, place) => ((bits >> place) & 1) === 1),
    ).filter((list) => {
      const accepted = list.filter(Boolean).length;
      const between = list.slice(list.indexOf(true), list.lastIndexOf(true));
      return accepted >= 3 && accepted <= 7 && between.includes(false);
    });
    expect(possible).toHaveLength(882);
    const names = new Set(possible.map((list) => list.join()));
    for (const list of lists) expect(names.has(list), list).toBe(true);
    expect(lists.size).toBeGreaterThan(870);
  }, 30_000);

  it("says at which step each packet stopped, and how far the window reached", async () => {
    const whys: string[] = [];
    for (const one of byHand)
      whys.push(
        ...(await runScene(sceneOf(one))).map((outcome) => outcome.why),
      );
    const all = whys.join("\n");
    expect(all).toMatch(
      /Packet P\d+ was accepted\. The number \d+ was not too old and not used before, and the tag was valid\./,
    );
    expect(all).toMatch(
      /Packet P\d+ was rejected at the replay check, because the number \d+ was accepted before\./,
    );
    expect(all).toMatch(
      /Packet P\d+ passed the replay check for the number \d+, but its tag was not valid\. The window did not change\./,
    );
    for (const [, number, from, to] of all.matchAll(
      /The number (\d+) is too old, because the window reaches from (\d+) to (\d+)\./g,
    )) {
      expect(Number(number)).toBeLessThan(Number(from));
      expect([32, 64, 128]).toContain(Number(to) - Number(from) + 1);
    }
    expect(all).toContain("is too old");
  });
});
