import { expect, test } from "vitest";
import cMark from "@oneloneraven/core-suite-ui/marks/c.svg?raw";
import { MARK } from "../src/approve/marks.js";

const pathOf = svg => svg.match(/<path[^>]* d="([^"]+)"/)[1];
const stops = svg => [...svg.matchAll(/<stop offset="([^"]+)" stop-color="([^"]+)"/g)].map(match => match.slice(1));

test("the inline mark draws what the package ships", () => {
  expect(pathOf(MARK)).toBe(pathOf(cMark));
  expect(stops(MARK)).toEqual(stops(cMark));
  expect(MARK).toContain('id="fire-c"');
  expect(MARK).toContain('viewBox="0 0 64 64"');
});
