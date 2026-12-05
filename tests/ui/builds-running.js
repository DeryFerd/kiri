// A running build's steps are asked again on each 2 s tick, but one ask at a
// time: each reads the build's log for a moment, and asking every tick left a
// log reader running per ask (#923).
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const at = new Date(Date.now() - 60e3).toISOString();
const running = { builder: "kiri", id: "b1", name: "api", status: "Running", started: at, completed: null, steps: 9, done: 3, cached: 1 };
const asks = () => sent.filter((s) => s.type === "build" && s.id === "b1").length;
show("builds");
kiri.on({ type: "builds", builds: [running] });
t("picking the running build asks for its steps", () => eq(asks(), 1, "asks"));
t("ticks while that ask is out ask nothing more", () => {
  kiri.on({ type: "builds", builds: [running] });
  kiri.on({ type: "builds", builds: [running] });
  eq(asks(), 1, "asks");
});
t("once the steps come, the next tick asks again", () => {
  kiri.on({ type: "build", builder: "kiri", id: "b1", name: "api", status: "Running", started: at, steps: [], warnings: [] });
  kiri.on({ type: "builds", builds: [running] });
  eq(asks(), 2, "asks");
});
t("an error answer counts as the answer", () => {
  kiri.on({ type: "build", builder: "kiri", id: "b1", error: { message: "boom" }, steps: [], failed: true });
  kiri.on({ type: "builds", builds: [running] });
  eq(asks(), 3, "asks");
});
t("the build finishing is asked about at once, ask or no ask", () => {
  kiri.on({ type: "builds", builds: [{ ...running, status: "Completed", completed: new Date().toISOString() }] });
  eq(asks(), 4, "asks");
});
t("lowercase running status also polls one ask at a time", () => {
  const lower = { builder: "kiri", id: "b2", name: "worker", status: "running", started: at, completed: null, steps: 4, done: 1, cached: 0 };
  const asksB2 = () => sent.filter((s) => s.type === "build" && s.id === "b2").length;
  kiri.on({ type: "builds", builds: [lower] });
  eq(asksB2(), 1, "initial ask");
  kiri.on({ type: "builds", builds: [lower] });
  eq(asksB2(), 1, "coalesced while in flight");
  kiri.on({ type: "build", builder: "kiri", id: "b2", name: "worker", status: "running", started: at, steps: [], warnings: [] });
  kiri.on({ type: "builds", builds: [lower] });
  eq(asksB2(), 2, "next tick asks again");
});
t("finishing a running build invalidates cached empty layers and re-fetches Layers and Security", () => {
  const forgeRun = { builder: "forge", source: "forge", id: "f1", name: "app:dev", status: "Running", started: at, completed: null, steps: 2, done: 1, cached: 0 };
  const layerAsks = () => sent.filter((s) => s.type === "buildlayers" && s.id === "f1").length;
  kiri.on({ type: "builds", builds: [forgeRun] });
  document.querySelector('[data-bl="f1"]').click();
  kiri.on({ type: "build", builder: "forge", source: "forge", id: "f1", name: "app:dev", status: "Running", started: at, waiting: "waiting for a build slot: 4 builds running", steps: [], warnings: [] });
  if (!document.body.textContent.includes("waiting for a build slot")) throw new Error("waiting line not rendered");
  document.querySelector('[data-bltab="layers"]').click();
  eq(layerAsks(), 1, "initial layers ask while running");
  kiri.on({ type: "buildlayers", builder: "forge", source: "forge", id: "f1", status: "Running", images: [], materials: [] });
  if (!document.body.textContent.includes("This build made no image")) throw new Error("missing running empty-layers note");
  kiri.on({ type: "builds", builds: [{ ...forgeRun, status: "Completed", completed: new Date().toISOString() }] });
  eq(layerAsks(), 2, "re-asked layers on terminal transition");
  // A stale pre-completion empty reply is ignored once the build is Completed.
  kiri.on({ type: "buildlayers", builder: "forge", source: "forge", id: "f1", status: "Running", images: [], materials: [] });
  if (ui.bl.layers !== null) throw new Error("stale Running layers reply overwrote invalidated cache");
  kiri.on({ type: "buildlayers", builder: "forge", source: "forge", id: "f1", status: "Completed", images: [], unavailable: "Image sha256:abc is no longer in Kiri's local store." });
  if (!document.body.textContent.includes("no longer in Kiri's local store")) throw new Error("unavailable note not rendered: " + document.body.textContent);
  // Selecting another build while still on Layers immediately asks for its layers and ignores stale details from other sources.
  const forgeSecond = { builder: "forge", source: "forge", id: "f2", name: "web:1", status: "Completed", started: at, completed: new Date().toISOString(), steps: 1, done: 1, cached: 0 };
  kiri.on({ type: "builds", builds: [forgeRun, forgeSecond] });
  document.querySelector('[data-bl="f2"]').click();
  eq(sent.filter((s) => s.type === "buildlayers" && s.id === "f2").length, 1, "switching builds on Layers asks buildlayers");
  kiri.on({ type: "build", builder: "kiri-build", source: "buildx", id: "f2", name: "wrong", status: "Failed", started: at, steps: [], warnings: [] });
  if (ui.bl.d?.id === "f2" && ui.bl.d?.name === "wrong") throw new Error("wrong-source build reply overwrote detail");
});
report(R);
