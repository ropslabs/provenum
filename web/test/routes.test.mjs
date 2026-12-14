// Tests of web/src/routes.ts, run by `npm test`.
import assert from "node:assert/strict";
import test from "node:test";
import { parse, path } from "../test-build/routes.js";

const at = (address) => {
  const u = new URL(address, "https://provenum.invalid");
  return parse(u.pathname, u.search);
};

test("each page's address parses back to the page", () => {
  for (const r of [
    { page: "overview" },
    { page: "where", q: "openssl 3.0.15" },
    { page: "where", q: "nginx:1.27*" },
    { page: "action", id: "a65d2f998b36" },
    { page: "assets" },
    { page: "host", name: "web-01" },
    { page: "host", name: "odd name/with?chars#" },
  ]) {
    assert.deepEqual(at(path(r)), r, path(r));
  }
});

test("addresses", () => {
  assert.equal(path({ page: "where", q: "  " }), "/");
  assert.equal(path({ page: "host", name: "a/b" }), "/assets/hosts/a%2Fb");
  assert.deepEqual(at("/where"), { page: "where", q: "" });
  assert.deepEqual(at("/assets/"), { page: "assets" });
});

test("anything else is not a page", () => {
  for (const a of ["/nowhere", "/actions", "/actions/a/b", "/assets/hosts", "/assets/hosts/a/b", "/assets/hosts/%E0%A4%A", "/static/x.js"]) {
    assert.equal(at(a).page, "not-found", a);
  }
});
