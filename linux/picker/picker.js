"use strict";
(async () => {
  const list = document.getElementById("list");
  for (const s of await window.picker.list()) {
    const li = document.createElement("li");
    const b = document.createElement("button");
    const img = document.createElement("img");
    const name = document.createElement("span");
    img.src = s.thumbnail; // data: URL made by the main process
    img.alt = "";
    name.textContent = s.name;
    b.append(img, name);
    b.addEventListener("click", () => window.picker.choose(s.id));
    li.append(b);
    list.append(li);
  }
  document.getElementById("cancel").addEventListener("click", () => window.picker.choose(null));
  document.addEventListener("keydown", (e) => e.key === "Escape" && window.picker.choose(null));
})();
