/**
 * Challenge game: which ESP packets does the receiver accept?
 *
 * Ten packets reach one inbound security association. Some arrive late, some a second time, and
 * some were changed on the way. The student predicts each verdict. Then the lab's own sender seals
 * real packets, and the lab's own receiver looks them up, checks the window and checks the tag.
 */
import type { StudentGame } from "crypto-lab-hidden-bit/experiments";

import { randomBytes, utf8 } from "../protocol/bytes";
import {
  createEspSa,
  EspSender,
  installSa,
  receiveEspPacket,
  replayPrecheck,
} from "../protocol/esp";
import {
  createScenarioGame,
  drawAnswers,
  pick,
  randomBelow,
  yesOrNo,
  type Outcome,
} from "./scenario-game";

const NAMES = [
  "P1",
  "P2",
  "P3",
  "P4",
  "P5",
  "P6",
  "P7",
  "P8",
  "P9",
  "P10",
] as const;
/** At least this many packets are accepted, and at least this many are not. */
const LEAST = 3;
const SIZES = [32, 64, 128] as const;

export type Packet = { packet: string; sequence: number; valid_tag: boolean };
export type Scene = { window_size: number; packets: Packet[] };

export const rules = yesOrNo({
  exercise: "replay-window",
  noun: "packet",
  shape: "True if the receiver accepts the packet, False if not.",
  yes: "that the receiver accepts the packet",
  no: "that the receiver rejects the packet",
});

/* ---------- The answers on paper ---------- */

/** What a careless reader believes. The right reader believes none of it. */
interface Slips {
  readonly badTagMovesTheWindow?: boolean;
  readonly onlyNewerIsGood?: boolean;
  readonly nothingIsTooOld?: boolean;
  readonly windowIsOneTooLong?: boolean;
}

function follow({ window_size, packets }: Scene, slips: Slips = {}): boolean[] {
  const used = new Set<number>();
  let highest = 0;
  return packets.map(({ sequence, valid_tag }) => {
    const age = highest - sequence;
    if (
      !slips.nothingIsTooOld &&
      age >= window_size + (slips.windowIsOneTooLong ? 1 : 0)
    )
      return false;
    if (slips.onlyNewerIsGood && age >= 0) return false;
    if (used.has(sequence)) return false;
    if (valid_tag || slips.badTagMovesTheWindow) {
      used.add(sequence);
      highest = Math.max(highest, sequence);
    }
    return valid_tag;
  });
}

export interface Reading {
  readonly right: boolean[];
  readonly careless: Readonly<Record<string, boolean[]>>;
}
export function readScene(scene: Scene): Reading {
  return {
    right: follow(scene),
    careless: {
      badTagMovesTheWindow: follow(scene, { badTagMovesTheWindow: true }),
      onlyNewerIsGood: follow(scene, { onlyNewerIsGood: true }),
      nothingIsTooOld: follow(scene, { nothingIsTooOld: true }),
      windowIsOneTooLong: follow(scene, { windowIsOneTooLong: true }),
    },
  };
}

/* ---------- Drawing a scenario ---------- */

const range = (from: number, end: number) =>
  Array.from({ length: Math.max(0, end - from) }, (_, place) => from + place);
/** A random number from one of the ranges that are not empty. */
const oneOf = (...ranges: number[][]) =>
  pick(pick(ranges.filter((numbers) => numbers.length > 0)));

/** One packet that the receiver accepts or rejects as wanted, after what it accepted so far. */
function drawPacket(
  size: number,
  accepted: ReadonlySet<number>,
  answer: boolean,
): Omit<Packet, "packet"> {
  // Earlier packets were lost, so the first number is not 1.
  if (accepted.size === 0)
    return { sequence: 2 * size + randomBelow(200), valid_tag: answer };
  const highest = Math.max(...accepted);
  const lowest = Math.max(1, highest - size + 1);
  const free = range(lowest, highest).filter((number) => !accepted.has(number));
  const ahead = [
    range(highest + 1, highest + 7),
    range(highest + size / 2, highest + (3 * size) / 2),
  ];
  if (answer)
    return {
      sequence: oneOf(...ahead, free, free.slice(0, 2)),
      valid_tag: true,
    };
  if (randomBelow(3) === 0)
    return { sequence: oneOf(...ahead, free), valid_tag: false };
  const old = range(Math.max(1, lowest - 12), lowest);
  return {
    sequence: oneOf(
      old,
      old.slice(-1),
      [...accepted].filter((number) => number >= lowest),
    ),
    valid_tag: true,
  };
}

/** Draw the answers first, then packets that have them and that catch the four careless readers. */
export function drawScene(): Scene {
  let answers: boolean[];
  // Only a rejected packet between two accepted ones can show whether the window moved too early.
  do answers = drawAnswers(NAMES.length, LEAST);
  while (
    answers
      .slice(answers.indexOf(true), answers.lastIndexOf(true))
      .every(Boolean)
  );
  for (;;) {
    const window_size = pick(SIZES);
    const accepted = new Set<number>();
    const packets = NAMES.map((packet, place): Packet => {
      const one = drawPacket(window_size, accepted, answers[place]!);
      if (answers[place]) accepted.add(one.sequence);
      return { packet, ...one };
    });
    const scene = { window_size, packets };
    if (
      Object.values(readScene(scene).careless).every(
        (list) => list.join() !== answers.join(),
      )
    )
      return scene;
  }
}

/* ---------- Running it ---------- */

/** One security association with a fresh key. The same number is always the same sealed packet. */
export async function runScene({
  window_size,
  packets,
}: Scene): Promise<Outcome<boolean>[]> {
  const sa = createEspSa({
    spi: 4096 + randomBelow(1_000_000),
    keyWithSalt: randomBytes(20),
    direction: "initiator-to-responder",
    replayWindowSize: window_size,
  });
  let sad = installSa(new Map(), sa);
  const sealed = new Map<number, Uint8Array>();
  // The sender uses each number once, in rising order, as a real sender does.
  for (const sequence of [...new Set(packets.map((one) => one.sequence))].sort(
    (a, b) => a - b,
  )) {
    const sender = new EspSender({ ...sa, sequenceCounter: sequence - 1 });
    sealed.set(
      sequence,
      (await sender.send(utf8(`catalogue record ${sequence}`), 59)).packet,
    );
  }
  const outcomes: Outcome<boolean>[] = [];
  for (const { packet, sequence, valid_tag } of packets) {
    const arrived = sealed.get(sequence)!.slice();
    // An attacker on the way changes the last byte of the tag.
    if (!valid_tag) arrived[arrived.length - 1]! ^= 1;
    const result = await receiveEspPacket(sad, arrived);
    sad = result.sad;
    const { highest } = result.windowBefore!;
    let why: string;
    if (result.accepted)
      why = `Packet ${packet} was accepted. The number ${sequence} was not too old and not used before, and the tag was valid.`;
    else if (result.stage === "authentication")
      why = `Packet ${packet} passed the replay check for the number ${sequence}, but its tag was not valid. The window did not change.`;
    else if (result.stage !== "replay-precheck")
      throw new Error(
        `The receiver stopped at a step that is not part of this game: ${result.stage}.`,
      );
    else if (replayPrecheck(result.windowBefore!, sequence) === "replay")
      why = `Packet ${packet} was rejected at the replay check, because the number ${sequence} was accepted before.`;
    else
      why = `Packet ${packet} was rejected at the replay check. The number ${sequence} is too old, because the window reaches from ${Math.max(1, highest - window_size + 1)} to ${highest}.`;
    const stage = result.accepted ? "accepted" : result.stage;
    outcomes.push({
      answer: result.accepted,
      why,
      evidence: {
        stage,
        highest_before: highest,
        highest_after: result.windowAfter?.highest ?? highest,
      },
    });
  }
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createReplayWindowGame(
  scene: Scene = drawScene(),
): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: structuredClone(scene),
    names: scene.packets.map((one) => `packet ${one.packet}`),
    run: () => runScene(scene),
  });
}
