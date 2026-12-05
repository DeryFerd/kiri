// parity: macos windows linux
// Each container's Terminal keeps its command history for ArrowUp and ArrowDown
// after leaving its page and opening it again (#1175), for both standalone
// Containers and Compose services, while capping per-container history and
// pruning removed containers when lists refresh.
const results = [];
const test = (name, fn) => {
  try { fn(); results.push("PASS " + name); }
  catch (e) { results.push("FAIL " + name + ": " + e.message); }
};
const eq = (a, b, m) => {
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b));
  }
};
const ok = (cond, m) => { if (!cond) throw new Error(m); };
const click = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));

const C = (id, name = id, project = "", service = "") => ({
  Id: id,
  Names: ["/" + name],
  Image: "redis:alpine",
  State: "running",
  Status: "Up 1 hour",
  Created: 1,
  Ports: [],
  Labels: project ? { "com.docker.compose.project": project, "com.docker.compose.service": service } : {},
});
const svc = (name) => ({ name, image: "redis:alpine", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] });

const ctrs = [
  C("redis"),
  C("web"),
  C("cmp-api", "shop-api-1", "shop", "api"),
  C("cmp-db", "shop-db-1", "shop", "db"),
];
ui.vm = "running";
kiri.on({ type: "lists", containers: ctrs, images: [], volumes: [], networks: [] });
kiri.on({
  type: "composeprojects",
  logos: {},
  projects: [{
    name: "shop",
    dir: "/w/shop",
    files: ["/w/shop/compose.yaml"],
    readable: true,
    services: [svc("api"), svc("db")],
    containers: [
      { service: "api", id: "cmp-api", name: "shop-api-1", image: "redis:alpine", state: "running", status: "Up 1 hour" },
      { service: "db", id: "cmp-db", name: "shop-db-1", image: "redis:alpine", state: "running", status: "Up 1 hour" },
    ],
  }],
});

const input = () => document.getElementById("term-in");
const terminal = (id) => { openDetail(id); setTab("terminal"); };
const run = (cmd) => { input().value = cmd; document.getElementById("term-form").requestSubmit(); };
const key = (k) => input().dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true }));
const up = () => { key("ArrowUp"); return input().value; };
const down = () => { key("ArrowDown"); return input().value; };

show("containers");
terminal("redis");
["ls", "pwd", "whoami"].forEach(run);

test("ArrowUp and ArrowDown recall commands within one visit and clear resets the cursor", () => {
  eq([up(), up(), up(), up(), down(), down(), down()], ["whoami", "pwd", "ls", "ls", "pwd", "whoami", ""], "recall within visit");
  eq([up(), up()], ["whoami", "pwd"], "step back to pwd");
  run("clear");
  eq(up(), "whoami", "clear keeps history and resets cursor to newest");
});

test("leaving a standalone container page and reopening across views preserves its history", () => {
  closeDetail();
  show("images");
  show("containers");
  terminal("redis");
  eq(input().value, "", "reopened prompt starts empty");
  eq([up(), up(), up(), down(), down()], ["whoami", "pwd", "ls", "pwd", "whoami"], "standalone history after closeDetail and view switch");
  click(document.querySelector("#title [data-back]"));
  eq(ui.detail, null, "Containers breadcrumb closed detail");
  terminal("redis");
  eq([up(), up()], ["whoami", "pwd"], "standalone history after Containers breadcrumb");
});

test("Compose service Terminal keeps history after Compose and project breadcrumb navigation (#1175)", () => {
  show("compose");
  cmpOpen("shop");
  click(document.querySelector('#content [data-cmptab="services"]'));
  click(document.querySelector('#content table[data-view=cmpsvcs] tr[data-key="cmp-api"] [data-detail]'));
  setTab("terminal");
  eq(input().value, "", "Compose service prompt starts empty without leaking previous container input");
  eq(up(), "", "Compose service starts with empty history");
  ["ls", "pwd", "whoami"].forEach(run);

  // Leave via Compose breadcrumb, reopen from Compose list, and return to Terminal.
  click(document.querySelector("#title [data-cmpback]"));
  eq([ui.view, ui.detail, cmp.open], ["compose", null, null], "back on Compose list");
  click(document.querySelector('#content tr[data-key="cmp-api"] [data-detail]'));
  setTab("terminal");
  eq(input().value, "", "reopened Compose prompt starts empty");
  eq([up(), up(), up(), down()], ["whoami", "pwd", "ls", "pwd"], "Compose history survives Compose breadcrumb");

  // Leave via project breadcrumb, switch to Containers and back, then reopen.
  click(document.querySelector('#title [data-cdproj="shop"]'));
  eq([ui.view, ui.detail, cmp.open], ["compose", null, "shop"], "on project page");
  show("containers");
  terminal("cmp-api");
  eq([ui.view, up(), up()], ["compose", "whoami", "pwd"], "Compose history survives project breadcrumb and section switch");
});

test("each standalone and Compose container keeps its own isolated history", () => {
  terminal("web");
  eq([input().value, up()], ["", ""], "web has no commands yet");
  run("env");

  terminal("cmp-db");
  eq([input().value, up()], ["", ""], "cmp-db has no commands yet");
  run("psql -l");

  terminal("redis");
  eq([up(), up(), up()], ["whoami", "pwd", "ls"], "redis kept only its own commands");

  terminal("cmp-api");
  eq([up(), up(), up()], ["whoami", "pwd", "ls"], "cmp-api kept only its own commands");

  terminal("web");
  eq([up(), up()], ["env", "env"], "web kept only env");

  terminal("cmp-db");
  eq([up(), up()], ["psql -l", "psql -l"], "cmp-db kept only psql -l");
});

test("per-container history is capped at TERM_HISTORY_MAX and drops oldest entries", () => {
  ok(typeof TERM_HISTORY_MAX === "number" && TERM_HISTORY_MAX === 200, "expected TERM_HISTORY_MAX === 200");
  terminal("web");
  for (let i = 1; i <= TERM_HISTORY_MAX + 5; i++) run("cmd-" + i);
  eq(termHistories.get("web").length, TERM_HISTORY_MAX, "capped at TERM_HISTORY_MAX");
  eq(termHistories.get("web")[0], "cmd-6", "oldest 5 commands shifted off");
  eq(termHistories.get("web")[TERM_HISTORY_MAX - 1], "cmd-" + (TERM_HISTORY_MAX + 5), "newest command kept at tail");

  closeDetail();
  terminal("web");
  eq([up(), up()], ["cmd-" + (TERM_HISTORY_MAX + 5), "cmd-" + (TERM_HISTORY_MAX + 4)], "reopened capped history recalls newest commands");
});

test("lists updates prune removed containers while keeping remaining and open detail histories", () => {
  ok(termHistories.has("redis") && termHistories.has("web") && termHistories.has("cmp-api") && termHistories.has("cmp-db"), "all four histories tracked");

  // Partial lists payload without containers array must not wipe histories.
  kiri.on({ type: "lists", images: [], volumes: [], networks: [] });
  eq([termHistories.has("redis"), termHistories.has("web"), termHistories.has("cmp-api"), termHistories.has("cmp-db")],
    [true, true, true, true], "partial lists without containers array keeps histories");

  // Empty lists during booting/stopped state must not wipe histories prematurely.
  closeDetail();
  ui.vm = "booting";
  kiri.on({ type: "lists", containers: [], images: [], volumes: [], networks: [] });
  eq([termHistories.has("redis"), termHistories.has("cmp-api")], [true, true], "booting empty lists keeps histories");

  // Authoritative lists while running prunes removed containers ("web", "cmp-db") and keeps remaining ones.
  ui.vm = "running";
  kiri.on({ type: "lists", containers: [C("redis"), C("cmp-api", "shop-api-1", "shop", "api")], images: [], volumes: [], networks: [] });
  eq([termHistories.has("redis"), termHistories.has("cmp-api"), termHistories.has("web"), termHistories.has("cmp-db")],
    [true, true, false, false], "deleted containers pruned from termHistories");

  // If a new container later reuses a pruned ID in tests, it starts clean.
  kiri.on({ type: "lists", containers: [C("redis"), C("web"), C("cmp-api", "shop-api-1", "shop", "api")], images: [], volumes: [], networks: [] });
  terminal("web");
  eq(up(), "", "re-added container after prune starts with fresh history");

  // While a container detail stays open (e.g. render held during pointerdown), its history is kept even if omitted from lists,
  // and once closed and removed while running (including down to zero containers), all deleted entries are pruned.
  terminal("redis");
  document.dispatchEvent(new PointerEvent("pointerdown", { button: 0, bubbles: true }));
  try {
    kiri.on({ type: "lists", containers: [C("cmp-api", "shop-api-1", "shop", "api")], images: [], volumes: [], networks: [] });
    eq([ui.detail?.id, termHistories.has("redis"), termHistories.has("cmp-api"), termHistories.has("web")],
      [ "redis", true, true, false ], "open detail history preserved while detail stays open");
  } finally {
    document.dispatchEvent(new PointerEvent("pointerup", { button: 0, bubbles: true }));
  }
  kiri.on({ type: "lists", containers: [C("redis")], images: [], volumes: [], networks: [] });
  terminal("redis");
  eq([up(), up()], ["whoami", "pwd"], "redis history intact after list settles");

  closeDetail();
  kiri.on({ type: "lists", containers: [], images: [], volumes: [], networks: [] });
  eq(termHistories.size, 0, "all histories pruned once all containers are removed");
});

report(results);
