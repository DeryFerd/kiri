// parity: macos windows linux
// window: 760x480
// At Kiri's minimum window width (760px), the drawer's Expand and Close buttons
// stay fully inside the viewport in both Table+Drawer and Split modes.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const ok = (cond, msg) => { if (!cond) throw new Error(msg); };

const now = Math.floor(Date.now() / 1000);
kiri.on({
  type: "lists",
  containers: [
    { Id: "c1", Names: ["/web"], Image: "nginx:alpine", State: "running", Status: "Up 2 hours", Created: now - 7200, Ports: [{ PublicPort: 8080, PrivatePort: 80, Type: "tcp" }], Labels: {} },
  ],
  images: [], volumes: [], networks: [],
});

show("containers");

t("Table drawer Expand and Close buttons fit inside a 760px window", () => {
  document.querySelector('#content tbody tr.row[data-key="c1"]').click();
  const exp = $("dr-pane").querySelector("[data-drexpand]").getBoundingClientRect();
  const cls = $("dr-pane").querySelector("[data-drclose]").getBoundingClientRect();
  ok(exp.width > 0 && exp.right <= innerWidth, `Expand clipped: right=${exp.right}, innerWidth=${innerWidth}`);
  ok(cls.width > 0 && cls.right <= innerWidth, `Close clipped: right=${cls.right}, innerWidth=${innerWidth}`);
});

t("Split mode Expand and Close buttons fit inside a 760px window", () => {
  setPref("listLayout", "split");
  $("content").querySelector('.sp-item[data-spkey="c1"]').click();
  const exp = $("dr-pane").querySelector("[data-drexpand]").getBoundingClientRect();
  const cls = $("dr-pane").querySelector("[data-drclose]").getBoundingClientRect();
  ok(exp.width > 0 && exp.right <= innerWidth, `Split Expand clipped: right=${exp.right}, innerWidth=${innerWidth}`);
  ok(cls.width > 0 && cls.right <= innerWidth, `Split Close clipped: right=${cls.right}, innerWidth=${innerWidth}`);
});

report(R);
