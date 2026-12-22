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
    { page: "host", name: "web-01", show: "alerts" },
    { page: "host", name: "web-01", show: "planned" },
    { page: "add-host" },
    { page: "add-host", host: "web-01" },
    { page: "add-host", host: "odd name/with?chars#" },
    { page: "containers" },
    { page: "container", host: "web-01", name: "app" },
    { page: "container", host: "odd/host", name: "odd name?" },
  ]) {
    assert.deepEqual(at(path(r)), r, path(r));
  }
});

test("addresses", () => {
  assert.equal(path({ page: "where", q: "  " }), "/");
  assert.equal(path({ page: "host", name: "a/b" }), "/assets/hosts/a%2Fb");
  assert.deepEqual(at("/where"), { page: "where", q: "" });
  assert.deepEqual(at("/assets/"), { page: "assets" });
  assert.equal(path({ page: "host", name: "web-01", show: "alerts" }), "/assets/hosts/web-01?show=alerts");
  assert.equal(path({ page: "container", host: "web-01", name: "app" }), "/assets/hosts/web-01/containers/app");
  assert.equal(path({ page: "add-host" }), "/hosts/new");
  assert.equal(path({ page: "add-host", host: "web-01" }), "/hosts/new?host=web-01");
  assert.deepEqual(at("/hosts/new?host=%20"), { page: "add-host" });
  // An unknown filter shows all.
  assert.deepEqual(at("/assets/hosts/web-01?show=everything"), { page: "host", name: "web-01" });
});

test("anything else is not a page", () => {
  for (const a of ["/nowhere", "/actions", "/actions/a/b", "/assets/hosts", "/assets/hosts/a/b", "/assets/hosts/%E0%A4%A", "/assets/hosts/a/containers",
    "/assets/hosts/a/containers/b/c", "/assets/containers/x", "/static/x.js", "/hosts", "/hosts/new/x", "/hosts/web-01"]) {
    assert.equal(at(a).page, "not-found", a);
  }
});
