const R = [];
const t = (name, fn) => {
  try { fn(); R.push("PASS " + name); }
  catch (e) { R.push("FAIL " + name + ": " + e.message); }
};
kiri.on({ type: "lists", containers: [], images: [], volumes: [], networks: [
  { Id: "n1", Name: "work", Driver: "bridge" },
  { Id: "n2", Name: "keep", Driver: "bridge" },
  { Id: "n3", Name: "bulk", Driver: "bridge" },
] });
show("networks");
const row = (id) => document.querySelector(`#content tr[data-key="${id}"]`);
const notices = () => [...document.querySelectorAll("#toasts .toast.ok .txt")].map((el) => el.textContent);

t("confirming a network removal sends its id and name without hiding it", () => {
  row("n1").querySelector("[data-rmnet]").click();
  document.querySelector(".scrim [data-go]").click();
  const request = sent.filter((msg) => msg.cmd === "rmnet").at(-1);
  if (request?.id !== "n1" || request?.name !== "work") throw new Error("wrong removal request");
  if (!row("n1")) throw new Error("row disappeared before the engine replied");
});
t("failed network removal leaves its row and shows an error", () => {
  kiri.on({ type: "notice", kind: "error", text: "Network is in use" });
  if (!row("n1") || !document.querySelector("#toasts .toast.error")?.textContent.includes("Network is in use")) {
    throw new Error("missing row or error");
  }
  if (notices().length) throw new Error("unexpected success notice");
});
t("network removal clears only the confirmed row and names it in the toast", () => {
  kiri.on({ type: "networkremoved", id: "n1", name: "work" });
  if (row("n1") || !row("n2")) throw new Error("wrong rows after removal");
  if (!notices().includes("Removed work")) throw new Error("missing removal notice");
});
t("bulk removal acknowledgement does not show a separate toast", () => {
  const before = notices().length;
  kiri.on({ type: "networkremoved", id: "n3", name: "" });
  if (row("n3") || notices().length !== before) throw new Error("bulk acknowledgement has the wrong effect");
});
report(R);
