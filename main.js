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
    var waits = [0, 1100, 2300, 3200, 3400];
    var step = 3;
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
    card.setAttribute("data-step", "3");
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

  /* live inline route-map: Block / Observe toggle + synced request ticker */
  var routeMap = document.getElementById("route-map");
  var routeTicker = document.getElementById("route-ticker");
  if (routeMap && routeTicker) {
    var phase = 0; // 0 = allowed request, 1 = flagged/blocked request
    var tickerTimer = null;
    var routeVisible = false;

    var renderTicker = function () {
      var mode = routeMap.getAttribute("data-mode") || "block";
      var badge, path, meta;
      if (phase === 0) {
        badge = '<span class="rt-badge rt-ok">200 OK</span>';
        path = "<code>GET /api/orders</code>";
        meta = '<span class="rt-meta">CRS pass · 2.1 ms</span>';
      } else if (mode === "observe") {
        badge = '<span class="rt-badge rt-obs">Would block</span>';
        path = "<code>POST /admin/posts</code>";
        meta = '<span class="rt-meta">CRS 941160 · logged, forwarded</span>';
      } else {
        badge = '<span class="rt-badge rt-block">403 Blocked</span>';
        path = "<code>POST /search?q=&#39; OR 1=1</code>";
        meta = '<span class="rt-meta">CRS 942100 · stopped at WAF</span>';
      }
      routeTicker.innerHTML = badge + path + meta;
    };

    var scheduleTicker = function (on) {
      window.clearInterval(tickerTimer);
      tickerTimer = null;
      if (!on || still) return;
      tickerTimer = window.setInterval(function () {
        phase = phase === 0 ? 1 : 0;
        renderTicker();
      }, 3600);
    };

    routeMap.querySelectorAll("button[data-route-mode]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var mode = btn.getAttribute("data-route-mode");
        routeMap.setAttribute("data-mode", mode);
        routeMap.querySelectorAll("button[data-route-mode]").forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        phase = 1;
        renderTicker();
        if (!still) {
          routeMap.classList.remove("in");
          void routeMap.offsetWidth;
          routeMap.classList.add("in");
          if (routeMap.getAnimations) {
            routeMap.getAnimations({ subtree: true }).forEach(function (anim) {
              if (anim.animationName && anim.animationName.indexOf("rm-stream") === -1 && anim.animationName !== "route-live-pulse") {
                try { anim.currentTime = 3600; } catch (e) {}
              }
            });
          }
          scheduleTicker(routeVisible && !document.hidden);
        }
      });
    });

    renderTicker();
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        routeVisible = entries[0].isIntersecting;
        if (routeVisible) {
          phase = 0;
          renderTicker();
        }
        scheduleTicker(routeVisible && !document.hidden);
      }, { threshold: 0.2 }).observe(routeMap);
      document.addEventListener("visibilitychange", function () {
        scheduleTicker(routeVisible && !document.hidden);
      });
    }
  }

})();
