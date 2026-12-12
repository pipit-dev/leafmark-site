/* leafmark.io — tiny progressive-enhancement script */
(function () {
  "use strict";

  document.documentElement.classList.add("js");

  var header = document.querySelector(".site-header");
  var toggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("nav");

  function onScroll() {
    if (!header) return;
    header.classList.toggle("scrolled", window.scrollY > 8);
  }
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });

  function setNav(open) {
    if (!toggle || !nav) return;
    nav.classList.toggle("open", open);
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
    toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  }

  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      setNav(toggle.getAttribute("aria-expanded") !== "true");
    });
    nav.addEventListener("click", function (event) {
      if (event.target.closest("a")) setNav(false);
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") setNav(false);
    });
    document.addEventListener("click", function (event) {
      if (!nav.classList.contains("open")) return;
      if (nav.contains(event.target) || toggle.contains(event.target)) return;
      setNav(false);
    });
  }

  var reveal = document.querySelectorAll(".reveal");
  if (!reveal.length) return;

  if (!("IntersectionObserver" in window)) {
    reveal.forEach(function (el) { el.classList.add("in"); });
    return;
  }

  var observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      observer.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });

  reveal.forEach(function (el) { observer.observe(el); });
})();

/* hero card steps, comparison tabs, pilot form */
(function () {
  "use strict";

  var card = document.getElementById("why-card");
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (card && !still && "IntersectionObserver" in window) {
    var waits = [0, 1100, 2300, 2600, 3400];
    var step = 1;
    var timer = null;
    var visible = false;
    var show = function () {
      card.setAttribute("data-step", String(step));
      timer = window.setTimeout(function () {
        step = step === 4 ? 1 : step + 1;
        show();
      }, waits[step]);
    };
    var run = function (on) {
      window.clearTimeout(timer);
      timer = null;
      if (on) show();
    };
    card.classList.add("anim");
    card.setAttribute("data-step", "1");
    new IntersectionObserver(function (entries) {
      visible = entries[0].isIntersecting;
      run(visible && !document.hidden);
    }, { threshold: 0.3 }).observe(card);
    document.addEventListener("visibilitychange", function () {
      run(visible && !document.hidden);
    });
  }

  var tabs = document.querySelector(".cmp-tabs");
  var table = document.querySelector("table.cmp");
  if (tabs && table) {
    tabs.addEventListener("click", function (event) {
      var button = event.target.closest("button[data-vs]");
      if (!button) return;
      table.setAttribute("data-vs", button.getAttribute("data-vs"));
      tabs.querySelectorAll("button").forEach(function (b) {
        b.setAttribute("aria-pressed", b === button ? "true" : "false");
      });
    });
  }

  var form = document.getElementById("pilot-form");
  if (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var d = form.dataset;
      var company = form.elements.company.value.trim();
      var lines = [
        d.lCompany + ": " + company,
        d.lStack + ": " + form.elements.stack.value.trim(),
        d.lWaf + ": " + form.elements.waf.value,
        "",
        ""
      ];
      window.location.href = "mailto:hello@leafmark.io?subject=" +
        encodeURIComponent(d.subject + (company ? ": " + company : "")) +
        "&body=" + encodeURIComponent(lines.join("\n"));
    });
  }
})();
