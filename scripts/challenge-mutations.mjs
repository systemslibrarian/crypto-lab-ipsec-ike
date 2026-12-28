/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = "src/challenge/replay-window.ts";
export const testFile = "src/challenge";

const frame = "src/challenge/scenario-game.ts";
const byHand =
  "reproduces every list that was worked out by hand, with real ESP packets";

export const mutations = [
  // The win and lose check.
  {
    name: "a game with a wrong prediction is won",
    owner: "is won only when every prediction is right",
    file: frame,
    before: "won: right === cases.length",
    after: "won: right >= cases.length - 1",
  },
  {
    name: "a wrong prediction counts as right",
    owner: "is won only when every prediction is right",
    file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer,",
  },
  // The lab's own outcome.
  {
    name: "a changed packet arrives with a good tag",
    owner: byHand,
    before: "arrived[arrived.length - 1]! ^= 1;",
    after: "arrived[arrived.length - 1]! ^= 0;",
  },
  {
    name: "the receiver forgets what it accepted",
    owner: byHand,
    before: "sad = result.sad;",
    after: "sad = installSa(new Map(), sa);",
  },
  {
    name: "the receiver always has a window of 64",
    owner: byHand,
    before: "replayWindowSize: window_size",
    after: "replayWindowSize: 64 + 0 * window_size",
  },
];
