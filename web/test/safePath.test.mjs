// Tests of web/src/safePath.ts, run by `npm test` (tsc builds it into
// test-build/ first; node:test, no test framework).
import assert from "node:assert/strict";
import test from "node:test";
import { safePath } from "../test-build/safePath.js";

test("paths on this site are kept", () => {
  for (const p of ["/", "/where?q=openssl", "/where?q=CVE-2023-44487", "/actions/a65d2f998b36", "/assets/hosts/web-01#packages"]) {
    assert.equal(safePath(p), p);
  }
});

test("anything else falls back to the overview", () => {
  for (const p of [
    undefined,
    null,
    42,
    {},
    "",
    "where",
    "./where",
    // Each names a path, so a fallback cannot pass by chance ("/").
    "//evil.example/where",
    "///evil.example/where",
    "/\\evil.example/where",
    "\\\\evil.example\\where",
    "https://evil.example/where",
    "http:/evil.example/where",
    "javascript:alert(1)",
    " /where",
    "/where\n//evil.example",
    "/\t/evil.example/where",
    "/" + "a".repeat(3000),
  ]) {
    assert.equal(safePath(p), "/", JSON.stringify(p));
  }
});
