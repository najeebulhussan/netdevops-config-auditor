"use strict";
const find = (selector) => document.querySelector(selector);
const rows = [...document.querySelectorAll("tbody")];
const tabs = [...document.querySelectorAll("nav button")];
const input = find("input"), platform = find("select");
let view = "all";

function filter() {
  const query = input.value.trim().toLowerCase();
  let count = 0;
  for (const row of rows) {
    const d = row.dataset;
    const matches = view === "all" ||
      (view === "policy" && Number(d.policy) > 0) ||
      (view === "issue" && ["error", "drift", "violation"].includes(d.status)) ||
      (view === "resolved" && d.state === "resolved");
    row.hidden = !matches || !d.name.toLowerCase().includes(query) ||
      !!(platform.value && d.os !== platform.value);
    if (!row.hidden) count++;
  }
  for (const tab of tabs) tab.setAttribute("aria-pressed", String(view === tab.dataset.view));
  find("#shown").textContent = count + " of " + rows.length + " devices";
  find("#empty").hidden = count > 0;
  find("#csv").disabled = count === 0;
}
for (const tab of tabs) tab.onclick = () => { view = tab.dataset.view; filter(); };
input.oninput = platform.onchange = filter;
find("#reset").onclick = () => { view = "all"; input.value = platform.value = ""; filter(); input.focus(); };
for (const row of rows) {
  const button = row.querySelector("button");
  const details = row.querySelector(".detail");
  row.querySelector(".device").onclick = () => {
    details.hidden = !details.hidden;
    button.setAttribute("aria-expanded", String(!details.hidden));
  };
}
find("#csv").onclick = () => {
  const fields = ["name", "os", "status", "severity", "policy", "added", "removed", "state"];
  // Each cell is a validated alias, a fixed vocabulary item or an integer.
  const data = rows.filter(r => !r.hidden).map(r => fields.map(k => r.dataset[k]).join(","));
  const csv = [fields.join(","), ...data].join("\r\n") + "\r\n";
  const a = document.createElement("a");
  a.download = "net-audit-" + find("footer code").textContent + ".csv";
  a.href = URL.createObjectURL(new Blob([csv], {type: "text/csv;charset=utf-8"}));
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
filter();
