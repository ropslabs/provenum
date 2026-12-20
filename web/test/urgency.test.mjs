// Tests of web/src/urgency.ts, run by `npm test`.
import assert from "node:assert/strict";
import test from "node:test";
import { actionNeeded, running, urgency } from "../test-build/urgency.js";

const m = (state, in_use, extra = {}) => ({ host: "web-01", what: "package", name: "openssl", state, in_use, ...extra });

test("affected and running is on top, affected and not running below", () => {
  assert.equal(urgency(m("affected, fix installable", "yes")), "running");
  assert.equal(urgency(m("affected, fix not installable", "yes")), "running");
  assert.equal(urgency(m("affected, fix installable", "no")), "idle");
  assert.equal(urgency(m("affected, fixed in Debian: pull or rebuild the image", "no")), "idle");
});

test("use unknown counts as running: unknown is not absent", () => {
  assert.equal(urgency(m("affected, fixed in Debian: pull or rebuild the image", "unknown", { container: "web" })), "running");
  assert.equal(urgency(m("affected, fixed in Ubuntu: pull or rebuild the image", "unknown", { container: "web" })), "running");
  assert.equal(urgency(m("affected, fix installable", "unknown")), "running");
});

test("a missing restart or reboot runs the old code", () => {
  for (const state of ["fixed, restart needed", "fixed, reboot needed"]) {
    assert.ok(running(m(state, "no")));
    assert.equal(urgency(m(state, "no")), "running");
  }
});

test("no fix yet needs action only when it is to be mitigated", () => {
  assert.equal(urgency(m("affected, no fix yet", "yes")), null);
  assert.equal(urgency(m("affected, no fix yet", "yes", { mitigate: true })), "running");
  assert.equal(urgency(m("affected, no fix yet", "no", { mitigate: true })), "idle");
});

test("nothing else is red or orange", () => {
  for (const state of ["fixed", "not affected per Debian", "unconfirmed", "unknown", "not from Debian", "Debian backports", undefined]) {
    assert.equal(actionNeeded(m(state, "yes")), false, String(state));
    assert.equal(urgency(m(state, "yes")), null, String(state));
  }
});
