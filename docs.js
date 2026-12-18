(function () {
  "use strict";

  var indexPromise = null;
  function loadIndex() {
    if (!indexPromise) {
      indexPromise = fetch("/docs/search-index.json", { cache: "no-cache" })
        .then(function (r) { if (!r.ok) throw new Error("search index " + r.status); return r.json(); })
        .catch(function () { return []; });
    }
    return indexPromise;
  }

  function esc(v) {
    return String(v == null ? "" : v)
      .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
  }

  function menuFor(input) {
    var wrap = input.closest(".docs-search-wrap");
    if (!wrap) return null;
    var menu = wrap.querySelector(".docs-search-menu");
    if (!menu) {
      menu = document.createElement("div");
      menu.className = "docs-search-menu";
      menu.hidden = true;
      wrap.appendChild(menu);
    }
    return menu;
  }

  function bestAnchor(page, q) {
    var best = "";
    (page.headings || []).forEach(function (h) {
      if (!best && h.text.toLowerCase().indexOf(q) >= 0) best = h.id;
    });
    return best;
  }

  function render(input, pages) {
    var menu = menuFor(input);
    if (!menu) return;
    var q = input.value.trim().toLowerCase();
    if (!q) { menu.hidden = true; menu.innerHTML = ""; return; }
    var hits = pages.filter(function (p) {
      var hay = [p.title, p.section, p.description, p.text]
        .concat((p.headings || []).map(function (h) { return h.text; }))
        .join(" ").toLowerCase();
      return hay.indexOf(q) >= 0;
    }).slice(0, 8);
    if (!hits.length) {
      menu.hidden = false;
      menu.innerHTML = '<div class="docs-search-empty">No results for “' + esc(input.value) + '”.</div>';
      return;
    }
    menu.hidden = false;
    menu.innerHTML = hits.map(function (p) {
      var anchor = bestAnchor(p, q);
      var href = "/docs/" + p.slug + "/" + (anchor ? "#" + anchor : "");
      var sub = p.section + (anchor ? " · " + anchor.replaceAll("-", " ") : "");
      return '<a href="' + esc(href) + '"><b>' + esc(p.title) + '</b><span>' + esc(sub) + '</span></a>';
    }).join("");
  }

  function attachSearch(input) {
    var timer = null;
    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        loadIndex().then(function (pages) { render(input, pages); });
      }, 90);
    });
    input.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        var menu = menuFor(input);
        if (menu) menu.hidden = true;
        input.blur();
      }
    });
  }

  document.querySelectorAll("[data-docs-search]").forEach(attachSearch);

  // Copy buttons for fenced code blocks.
  document.querySelectorAll(".docs-content pre").forEach(function (pre) {
    if (pre.querySelector(".docs-copy")) return;
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "docs-copy";
    btn.textContent = "Copy";
    btn.addEventListener("click", function () {
      var code = pre.querySelector("code");
      var text = code ? code.innerText : pre.innerText;
      function done() {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = "Copy"; }, 1400);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(function () {});
      } else {
        var area = document.createElement("textarea");
        area.value = text;
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (e) {}
        area.remove();
      }
    });
    pre.appendChild(btn);
  });

  // Mobile docs menu.
  var menuBtn = document.querySelector(".docs-menu-toggle");
  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      var open = document.body.classList.toggle("docs-menu-open");
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("docs-menu-open")) {
        document.body.classList.remove("docs-menu-open");
        menuBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Highlight the current table-of-contents item while scrolling.
  var tocLinks = [].slice.call(document.querySelectorAll(".docs-toc a"));
  if (tocLinks.length && "IntersectionObserver" in window) {
    var byId = {};
    tocLinks.forEach(function (a) { byId[a.getAttribute("href").slice(1)] = a; });
    var seen = {};
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) seen[entry.target.id] = true;
      });
      var active = null;
      document.querySelectorAll(".docs-content h2[id], .docs-content h3[id]").forEach(function (h) {
        if (active) return;
        var rect = h.getBoundingClientRect();
        if (rect.top >= 80 && rect.top <= 220) active = h.id;
      });
      if (!active) {
        for (var id in byId) { if (seen[id]) active = id; }
      }
      tocLinks.forEach(function (a) {
        a.classList.toggle("active", a.getAttribute("href") === "#" + active);
      });
    }, { rootMargin: "-80px 0px -70% 0px", threshold: [0, 1] });
    document.querySelectorAll(".docs-content h2[id], .docs-content h3[id]").forEach(function (h) {
      obs.observe(h);
    });
  }
})();
