// Text from an email is always added with textContent, never innerHTML,
// so anything nasty in it is shown as plain text and cannot run.
const $ = (id) => document.getElementById(id);

function add(parent, tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  parent.append(element);
  return element;
}

function show(r) {
  $("banner").className = "banner " + { "High risk": "high", "Suspicious": "mid", "Low risk": "low" }[r.verdict];
  $("verdict").textContent = r.verdict;
  $("subject").textContent = r.subject;
  $("score").textContent = r.score;

  $("facts").replaceChildren();
  const facts = [
    ["From", r.from_name ? `${r.from_name} <${r.from_address}>` : r.from_address],
    ["Reply-To", r.reply_to || "Same as sender"],
    ["Date", r.date],
    ["Sender checks", Object.entries(r.auth).map(([k, v]) => `${k.toUpperCase()}: ${v}`).join(", ")],
  ];
  if (r.techniques.length) facts.push(["MITRE ATT&CK", r.techniques.join(", ")]);
  for (const [name, value] of facts) {
    add($("facts"), "dt", name);
    add($("facts"), "dd", value);
  }

  $("findings").replaceChildren();
  for (const f of r.findings) {
    const item = add($("findings"), "li");
    add(item, "b", "+" + f.points);
    const text = add(item, "div");
    add(text, "p", f.title);
    add(text, "p", f.detail, "detail");
  }
  if (!r.findings.length) add($("findings"), "li").append(add($("findings"), "b", "0"), "No warning signs found.");

  $("qr-help").hidden = !r.pictures_not_checked;

  $("steps").replaceChildren();
  r.next_steps.forEach((step) => add($("steps"), "li", step));

  $("links").replaceChildren();
  for (const link of r.links) {
    const row = add($("links"), "tr");
    add(row, "td", link.text || "(plain link)");
    add(row, "td", link.url);
    add(row, "td", link.where || "Email");
  }
  $("links-box").hidden = !r.links.length;

  $("files").replaceChildren();
  for (const file of r.attachments) {
    const row = add($("files"), "tr");
    add(row, "td", file.name);
    add(row, "td", file.size < 1024 ? `${file.size} bytes` : `${(file.size / 1024).toFixed(1)} KB`);
    add(row, "td", file.inside.join(", ") || "-");
    add(row, "td", file.sha256);
  }
  $("files-box").hidden = !r.attachments.length;

  wanted = r.lookup;
  $("lookup-box").hidden = !wanted.domains.length && !wanted.hashes.length;
  $("lookup").hidden = false;
  $("lookup").textContent = "Look up";
  $("lookups").hidden = $("key-help").hidden = true;

  $("report").textContent = r.report;
  $("copy").textContent = "Copy report";
  $("result").hidden = false;
  $("message").textContent = "";
  $("banner").scrollIntoView({ block: "nearest" });
}

let wanted;
$("lookup").addEventListener("click", async () => {
  const asked = wanted;
  $("lookup").textContent = "Looking up...";
  let data;
  try {
    const response = await fetch("/api/lookup", {
      method: "POST", headers: { "X-Phish-Triage": "1" }, body: JSON.stringify(asked) });
    data = await response.json();
  } catch {
    $("lookup").textContent = "That did not work. Try again";
    return;
  }
  if (asked !== wanted) return; // another email was opened meanwhile
  $("lookup").hidden = true;
  $("lookups").replaceChildren();
  for (const result of data.results) {
    const item = add($("lookups"), "li");
    add(item, "b", { bad: "Bad", ok: "OK", unknown: "?" }[result.verdict], result.verdict);
    const text = add(item, "div");
    add(text, "p", result.value);
    add(text, "p", `${result.source}: ${result.detail}`, "detail");
  }
  $("lookups").hidden = !data.results.length;
  $("key-help").textContent = "To check VirusTotal too, save your free key in a file called virustotal-key.txt next to app.py.";
  $("key-help").hidden = data.has_key;
});

let latest = 0;
async function check(url, options) {
  const request = ++latest;
  $("message").textContent = "Checking...";
  $("result").hidden = true;
  try {
    const response = await fetch(url, options);
    const data = await response.json();
    if (request !== latest) return; // a newer email was chosen meanwhile
    if (response.ok) show(data);
    else $("message").textContent = data.error;
  } catch {
    if (request === latest) $("message").textContent = "phish-triage is not running. Start app.py again.";
  }
}

function checkFile(file) {
  if (!file) return;
  if (file.size > 15 * 1024 * 1024 || file.size === 0) {
    $("result").hidden = true;
    $("message").textContent = "Choose an email file up to 15 MB.";
    return;
  }
  check("/api/analyse", { method: "POST", headers: { "X-Phish-Triage": "1" }, body: file });
}

$("file").addEventListener("change", (event) => {
  checkFile(event.target.files[0]);
  event.target.value = "";
});
addEventListener("dragover", (event) => { event.preventDefault(); $("drop").classList.add("over"); });
addEventListener("dragleave", () => $("drop").classList.remove("over"));
addEventListener("drop", (event) => {
  event.preventDefault();
  $("drop").classList.remove("over");
  checkFile(event.dataTransfer.files[0]);
});
$("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("report").textContent);
    $("copy").textContent = "Copied";
  } catch {
    $("copy").textContent = "Select the text below to copy it";
  }
});

fetch("/api/samples").then((r) => r.json()).then((names) => {
  for (const name of names) {
    add($("samples"), "button", name.replaceAll("-", " ")).addEventListener("click", () => check("/api/samples/" + name));
  }
});
