import test from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { Host, run, verdict } from "../dist/index.js";

test("containersAct sends the do field the engine reads", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks = [];
  output.on("data", (c) => chunks.push(c.toString("utf8")));

  const host = new Host(input, output);
  input.write(JSON.stringify({ call: "c1", result: {} }) + "\n");
  await host.containersAct("c1", "restart");

  const frame = JSON.parse(chunks.join("").trim());
  assert.equal(frame.op, "containers.act");
  assert.deepEqual(frame.args, { id: "c1", do: "restart" });
});

test("run dispatches check job and host call", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks = [];
  output.on("data", (c) => chunks.push(c.toString("utf8")));

  input.write(JSON.stringify({ job: "j1", kind: "hello" }) + "\n");
  input.write(JSON.stringify({ job: "j2", kind: "check", ref: "nginx:latest" }) + "\n");
  input.write(JSON.stringify({ call: "c1", result: 4 }) + "\n");
  input.end();

  await run(async (job, host) => {
    if (job.kind === "check" && job.ref?.endsWith(":latest")) {
      const prev = await host.storeGet("blocked");
      assert.equal(prev, 4);
      return verdict.block("pin a tag");
    }
    return verdict.allow();
  }, { input, output });

  const lines = chunks.join("").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines[2].result.answer, "block");
});
