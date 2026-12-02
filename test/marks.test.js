import { expect, test } from "vitest";
import cMark from "@oneloneraven/core-suite-ui/marks/c.svg?raw";
import eMark from "@oneloneraven/core-suite-ui/marks/e.svg?raw";
import gMark from "@oneloneraven/core-suite-ui/marks/g.svg?raw";
import { MARKS } from "../src/approve/marks.js";

const pathOf = svg => svg.match(/<path[^>]* d="([^"]+)"/)[1];
const stops = svg => [...svg.matchAll(/<stop offset="([^"]+)" stop-color="([^"]+)"/g)].map(match => match.slice(1));

test("each inline mark draws what the package ships", () => {
  for (const [letter, packaged] of [
    ["c", cMark],
    ["e", eMark],
    ["g", gMark],
  ]) {
    expect(pathOf(MARKS[letter])).toBe(pathOf(packaged));
    expect(stops(MARKS[letter])).toEqual(stops(packaged));
    expect(MARKS[letter]).toContain(`id="fire-${letter}"`);
    expect(MARKS[letter]).toContain('viewBox="0 0 64 64"');
  }
});
