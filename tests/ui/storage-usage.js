// Settings → Storage: the bar of what uses Kiri's space. It asks the engine
// for its disk usage, splits it into images, running containers, volumes,
// unused data (what Clean up removes) and the rest of the VM disk, and each
// list part opens its view.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const last = (cmd) => sent.filter((m) => m.type === cmd).at(-1);
const MB = 1_000_000;
const pane = () => document.querySelector(".settings .pane");
const part = (k) => pane().querySelector(`.st-use-bar .st-k-${k}`);
const width = (k) => parseFloat(part(k)?.style.width || "0");

t("opening Storage asks for the disk usage", () => {
  show("settings");
  document.querySelector('[data-stab="storage"]').click();
  if (!last("diskusage")) throw new Error("didn't send diskusage");
  kiri.on({ type: "storage", path: "/Users/me/Kiri", default: "/Users/me/Kiri", custom: false, env: false, state: "ok", used: 98 * MB, free: 495_000_000_000, fs: "apfs", disk_host: 98 * MB, disk_in_use: 1100 * MB, reclaimable: 0, moving: null, error: null, old: null });
  if (pane().querySelector(".st-use")) throw new Error("bar shown before the usage arrived");
});

t("the bar splits the space into its parts", () => {
  kiri.on({
    type: "diskusage",
    LayersSize: 610 * MB,
    Images: [{ RepoTags: ["web:1"], Size: 600 * MB, SharedSize: 0 }, { RepoTags: ["<none>:<none>"], Size: 10 * MB, SharedSize: 0 }],
    Containers: [{ State: "running", SizeRw: 48 * MB }, { State: "exited", SizeRw: 2 * MB }],
    Volumes: [{ UsageData: { Size: 30 * MB } }, { UsageData: { Size: -1 } }],
    BuildCache: [{ Size: 22 * MB }],
  });
  const use = pane().querySelector(".st-use");
  if (!use) throw new Error("no usage bar");
  if (!use.querySelector(".st-use-n").textContent.trim()) throw new Error("no total");
  for (const k of ["img", "ctr", "vol", "unused", "other"]) if (!part(k)) throw new Error("missing part " + k);
  // 1100 MB in the VM: images 600, containers 48, volumes 30, unused 10 + 2 + 22, other the rest.
  const near = (a, b) => Math.abs(a - b) < 0.05;
  if (!near(width("img"), (600 / 1100) * 100)) throw new Error("images width " + width("img"));
  if (!near(width("unused"), (34 / 1100) * 100)) throw new Error("unused width " + width("unused"));
  const sum = ["img", "ctr", "vol", "unused", "other"].reduce((a, k) => a + width(k), 0);
  if (!near(sum, 100)) throw new Error("parts add up to " + sum);
  if (!use.querySelector(".st-mac")) throw new Error("missing the line on what Kiri takes on the host");
  const marks = [...use.querySelectorAll(".st-scale span")].map((x) => x.textContent);
  if (marks.length !== 5 || marks[0] !== "0" || marks[4] !== use.querySelector(".st-use-n").textContent.trim()) throw new Error("scale under the bar: " + marks.join(" | "));
});

t("a list part opens its view", () => {
  const chip = pane().querySelector('.st-chip[data-stview="images"]');
  if (!chip) throw new Error("no Images part to open");
  if (pane().querySelector('span.st-chip[data-stview]')) throw new Error("Unused or Other shouldn't open a view");
  chip.click();
  if (ui.view !== "images") throw new Error("went to " + ui.view);
});

t("Clean up asks for the usage again when it's done", () => {
  show("settings");
  const before = sent.filter((m) => m.type === "diskusage").length;
  kiri.on({ type: "storagepruned", freed: 34 * MB });
  if (sent.filter((m) => m.type === "diskusage").length !== before + 1) throw new Error("didn't refresh the usage");
});

t("no usage from the engine: no bar, the rest of the pane still shows", () => {
  kiri.on({ type: "diskusage" });
  if (pane().querySelector(".st-use")) throw new Error("bar shown without data");
  if (!pane().querySelector("[data-stpick]")) throw new Error("Change… went missing");
});

report(R);
