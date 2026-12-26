// Cooked Raccoon: progress polling, autosave for the accounts tracker.
(function () {
  "use strict";

  // progress bars (inline styles are blocked by the CSP, so set them here)
  document.querySelectorAll(".bar-fill[data-pct]").forEach(function (el) {
    el.style.width = Math.max(0, Math.min(100, Number(el.dataset.pct) || 0)) + "%";
  });

  // poll running checks; reload the page when they finish
  var body = document.body;
  var bar = document.getElementById("jobbar");
  var names = document.getElementById("jobnames");
  var lastFinished = Number(body.dataset.finished || 0);
  var polling = false;

  function poll() {
    fetch("/api/jobs", { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (st) {
        if (st.running.length) {
          bar.classList.remove("hidden");
          names.textContent = st.running.map(function (j) {
            var h = Math.floor(j.seconds / 3600), m = Math.floor(j.seconds % 3600 / 60), s = j.seconds % 60;
            return j.name + " (" + (h ? h + "h " + m + "m" : (m ? m + "m " : "") + s + "s") + ")";
          }).join(", ");
        }
        if (st.finished !== lastFinished) {
          lastFinished = st.finished;
          if (!document.querySelector("form.autosave.dirty")) {
            window.location.reload();
            return;
          }
        }
        if (st.running.length) {
          setTimeout(poll, 2000);
        } else {
          bar.classList.add("hidden");
          polling = false;
        }
      })
      .catch(function () { setTimeout(poll, 5000); });
  }

  if (Number(body.dataset.running) > 0) {
    polling = true;
    setTimeout(poll, 1500);
  }

  // accounts tracker: save on change, never a full page reload
  document.querySelectorAll("form.autosave").forEach(function (form) {
    var status = form.querySelector(".saved");
    var timer = null;
    function save() {
      form.classList.add("dirty");
      fetch(form.action, {
        method: "POST",
        body: new FormData(form),
        credentials: "same-origin",
        headers: { "X-Requested-With": "fetch" }
      }).then(function (r) {
        form.classList.remove("dirty");
        if (status) {
          status.textContent = r.ok ? "saved ✓" : "not saved";
          setTimeout(function () { status.textContent = ""; }, 1500);
        }
      });
    }
    form.addEventListener("change", save);
    form.addEventListener("input", function (e) {
      if (e.target.name === "notes") {
        clearTimeout(timer);
        timer = setTimeout(save, 700);
      }
    });
    form.addEventListener("submit", function (e) { e.preventDefault(); save(); });
  });

  // scan buttons: show feedback immediately
  document.querySelectorAll('form[action="/scan"]').forEach(function (f) {
    f.addEventListener("submit", function () {
      var b = f.querySelector("button");
      if (b) { b.disabled = true; b.textContent = "Waking the raccoon…"; }
    });
  });
})();
