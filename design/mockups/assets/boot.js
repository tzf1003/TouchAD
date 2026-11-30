/*
 * Runs in <head> before first paint: resolves theme / platform / mode from the
 * URL (?theme=dark&platform=win&mode=ro) or the last choice, so pages never
 * flash the wrong theme. Mockup plumbing only — not product code.
 */
(function () {
  var params = new URLSearchParams(location.search);
  function stored(key) {
    try {
      return localStorage.getItem("touchad.mock." + key);
    } catch (e) {
      return null;
    }
  }
  function pick(key, fallback, allowed) {
    var v = params.get(key) || stored(key) || fallback;
    return allowed.indexOf(v) >= 0 ? v : fallback;
  }
  var prefersLight = window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches;
  var isWindows = /Win/i.test(navigator.platform || "");

  var state = {
    theme: pick("theme", prefersLight ? "light" : "dark", ["light", "dark"]),
    platform: pick("platform", isWindows ? "win" : "mac", ["mac", "win"]),
    mode: pick("mode", "rw", ["ro", "rw"]),
    view: params.get("view"),
    dialog: params.get("dialog"),
    shot: params.has("shot"),
  };

  var root = document.documentElement;
  root.classList.toggle("dark", state.theme === "dark");
  root.dataset.platform = state.platform;
  root.dataset.mode = state.mode;
  if (state.shot) root.dataset.shot = "1";

  window.TouchAD = {
    state: state,
    set: function (key, value) {
      state[key] = value;
      try {
        localStorage.setItem("touchad.mock." + key, value);
      } catch (e) {}
      root.classList.toggle("dark", state.theme === "dark");
      root.dataset.platform = state.platform;
      root.dataset.mode = state.mode;
      document.dispatchEvent(new CustomEvent("touchad:state", { detail: state }));
    },
  };
})();
