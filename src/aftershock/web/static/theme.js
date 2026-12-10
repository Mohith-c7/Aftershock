// Applied before first paint so a saved light/dark choice never flashes the other theme.
(function () {
  document.documentElement.classList.add("js");
  try {
    var t = localStorage.getItem("aftershock-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* storage blocked: follow the system */ }
})();
