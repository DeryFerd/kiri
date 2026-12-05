// parity: macos windows linux
// window: 760x480
// A container's Logs tab holds up to 5,000 lines while new ones stream in.
// A new line must not make the browser restyle every line in the log (#1211:
// with 5,000 lines each batch froze the window ~250 ms in style work on
// WebView2 158). A rule whose :has() sits on an ancestor of the log and
// then reaches further down (`#content:has(…) > :not(#dbody)`) does that,
// because the browser has to re-check the subtree on every change below it.
// The page above the log still keeps its height when the log fills the window.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

/* `sel` cut at the characters `at` matches outside brackets; with keep, the combinators stay as their own parts. */
function cut(sel, at, keep) {
  const out = []; let depth = 0, cur = "";
  for (const ch of sel) {
    if ("([".includes(ch)) depth++;
    if (")]".includes(ch)) depth--;
    if (!depth && at.test(ch)) { if (cur.trim()) out.push(cur.trim()); cur = ""; if (keep && ch.trim()) out.push(ch); continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}
const compounds = (sel) => cut(sel, /[\s>+~]/, true);
/* Every complex selector in the page's style rules, @media included. (A style rule has cssRules too, for nesting.) */
const selectors = (rules = [...document.styleSheets].flatMap((s) => [...s.cssRules])) =>
  rules.flatMap((r) => [...(r.selectorText ? cut(r.selectorText, /,/) : []), ...(r.cssRules ? selectors([...r.cssRules]) : [])]);

ui.vm = "running";
show("containers");
openDetail("a1");
setTab("logs");
const lines = Array.from({ length: 5000 }, (_, i) => `2026-12-05T10:00:00Z INFO request ${i} path=/api/items/${i} status=200`).join("\n") + "\n";
kiri.on({ type: "logs", id: "a1", parts: [{ e: false, t: lines }] });

t("the Logs tab holds 5,000 lines", () => eq(logEl.childElementCount, 5000, "lines"));

t("no :has() on an ancestor of the log reaches past it, so a new line restyles only itself", () => {
  const ancestors = [];
  for (let el = logEl.parentElement; el; el = el.parentElement) ancestors.push(el);
  const bad = [];
  for (const sel of new Set(selectors())) {
    const parts = compounds(sel);
    parts.forEach((p, i) => {
      if (!p.includes(":has(") || i === parts.length - 1) return;
      const head = parts.slice(0, i + 1).join(" ");
      let hit = false;
      try { hit = ancestors.some((a) => a.matches(head)); } catch {}
      if (hit) bad.push(sel);
    });
  }
  eq(bad, [], "rules");
});

t("the heading keeps its height while the log fills the rest of the window", () => {
  const content = $("content"), body = $("dbody");
  const squeezed = [...content.children].filter((c) => c !== body && c.getBoundingClientRect().height + 1 < c.scrollHeight).map((c) => c.className || c.tagName);
  eq(squeezed, [], "squeezed");
  eq(logEl.scrollHeight > logEl.clientHeight, true, "the log scrolls inside itself");
});

report(R);
