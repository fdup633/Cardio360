(() => {
  "use strict";

  const BUILD_HASH = "079ec68fec-69fd51f2";
  const DATA_URL = `./data.enc?v=${BUILD_HASH}`;
  const STORAGE_KEY_PWD = "cardio_kb_passphrase_v1";
  const STORAGE_KEY_THEME = "cardio_kb_theme_v1";

  let KB = null;          // Decrypted knowledge base JSON
  let PAGE_MAP = {};      // slug -> page object
  let DOMAIN_MAP = {};    // id -> domain object
  let encryptedBuffer = null;
  let searchSelectedIdx = 0;
  let currentSearchHits = [];
  let pendingSW = null;
  let tocObserver = null;

  // ---------- DOM refs ----------
  const $ = (id) => document.getElementById(id);
  const lockScreen = $("lock-screen");
  const appShell = $("app-shell");
  const unlockForm = $("unlock-form");
  const pwdInput = $("passphrase-input");
  const togglePwdBtn = $("toggle-pwd-btn");
  const rememberBox = $("remember-checkbox");
  const unlockBtn = $("unlock-btn");
  const unlockStatus = $("unlock-status");
  const domainNav = $("domain-nav");
  const mainContent = $("main-content");
  const tocAside = $("toc-aside");
  const tocNav = $("toc-nav");
  const sidebar = $("sidebar");
  const sidebarBackdrop = $("sidebar-backdrop");
  const menuBtn = $("menu-btn");
  const searchDialog = $("search-dialog");
  const searchTrigger = $("search-trigger");
  const searchInput = $("search-input");
  const searchClose = $("search-close");
  const searchConceptCount = $("search-concept-count");
  const searchResults = $("search-results");
  const backToTopBtn = $("back-to-top");
  const themeBtn = $("theme-btn");
  const lockBtn = $("lock-btn");
  const offlinePill = $("offline-pill");
  const buildMeta = $("build-meta");
  const updateToast = $("update-toast");
  const reloadUpdateBtn = $("reload-update-btn");

  // ---------- Theme ----------
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(STORAGE_KEY_THEME, theme);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.content = theme === "dark" ? "#0f172a" : "#ffffff";
    }
  }

  function initTheme() {
    const saved = localStorage.getItem(STORAGE_KEY_THEME);
    if (saved === "dark" || saved === "light") {
      applyTheme(saved);
    } else {
      const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      applyTheme(prefersDark ? "dark" : "light");
    }
  }

  themeBtn.addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme;
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  // ---------- Offline status ----------
  function syncOnlineState() {
    offlinePill.classList.toggle("hidden", navigator.onLine);
  }
  window.addEventListener("online", syncOnlineState);
  window.addEventListener("offline", syncOnlineState);

  // ---------- Service Worker Registration & Update Flow ----------
  function initServiceWorker() {
    if (!("serviceWorker" in navigator)) return;
    navigator.serviceWorker.register("./sw.js").then((reg) => {
      if (reg.waiting) {
        pendingSW = reg.waiting;
        updateToast.classList.remove("hidden");
      }
      reg.addEventListener("updatefound", () => {
        const nw = reg.installing;
        if (!nw) return;
        nw.addEventListener("statechange", () => {
          if (nw.state === "installed" && navigator.serviceWorker.controller) {
            pendingSW = nw;
            updateToast.classList.remove("hidden");
          }
        });
      });
      // Periodically check for updates when foregrounded
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && navigator.onLine) {
          reg.update().catch(() => {});
        }
      });
    }).catch(() => {});

    let refreshing = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (!refreshing) {
        refreshing = true;
        window.location.reload();
      }
    });
  }

  reloadUpdateBtn.addEventListener("click", () => {
    if (pendingSW) {
      pendingSW.postMessage({ type: "SKIP_WAITING" });
    } else {
      window.location.reload();
    }
  });

  // ---------- Crypto: PBKDF2-SHA256 + HMAC-SHA256 + AES-256-CBC + Gzip ----------
  async function fetchEncryptedBundle() {
    if (encryptedBuffer) return encryptedBuffer;
    const res = await fetch(DATA_URL, { cache: "default" });
    if (!res.ok) throw new Error(`Failed to load encrypted bundle (HTTP ${res.status})`);
    encryptedBuffer = await res.arrayBuffer();
    return encryptedBuffer;
  }

  async function gunzipBytes(bytes) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Your browser is too old (missing DecompressionStream). Please update Safari/Chrome.");
    }
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Response(stream).text();
  }

  async function decryptBundle(buffer, passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("Web Crypto requires HTTPS or localhost.");
    }
    const view = new Uint8Array(buffer);
    if (view.length < 74) throw new Error("Invalid bundle format.");
    const magic = String.fromCharCode(view[0], view[1], view[2], view[3]);
    if (magic !== "CPWA") throw new Error("Unrecognized bundle header.");
    const version = view[4];
    if (version !== 1) throw new Error(`Unsupported encryption version ${version}.`);

    const dv = new DataView(buffer);
    const iterations = dv.getUint32(5, false);
    const salt = view.slice(9, 25);
    const iv = view.slice(25, 41);
    const mac = view.slice(41, 73);
    const ciphertext = view.slice(73);

    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const derived = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        baseKey,
        512
      )
    );

    const encKeyBytes = derived.slice(0, 32);
    const macKeyBytes = derived.slice(32, 64);

    // Verify HMAC over (header[0..41] + ciphertext)
    const macInput = new Uint8Array(41 + ciphertext.length);
    macInput.set(view.slice(0, 41), 0);
    macInput.set(ciphertext, 41);

    const hmacKey = await crypto.subtle.importKey(
      "raw",
      macKeyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const valid = await crypto.subtle.verify("HMAC", hmacKey, mac, macInput);
    if (!valid) {
      throw new Error("WRONG_PASSWORD");
    }

    const aesKey = await crypto.subtle.importKey(
      "raw",
      encKeyBytes,
      { name: "AES-CBC" },
      false,
      ["decrypt"]
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-CBC", iv },
      aesKey,
      ciphertext
    );

    const jsonText = await gunzipBytes(new Uint8Array(plainBuf));
    return JSON.parse(jsonText);
  }

  // ---------- Unlock / Lock ----------
  function setStatus(msg, isInfo = false) {
    unlockStatus.textContent = msg;
    unlockStatus.classList.toggle("info", isInfo);
  }

  async function tryUnlock(passphrase, persist) {
    unlockBtn.disabled = true;
    setStatus("Decrypting knowledge base…", true);
    try {
      const buf = await fetchEncryptedBundle();
      const data = await decryptBundle(buf, passphrase);
      if (persist) {
        localStorage.setItem(STORAGE_KEY_PWD, passphrase);
      } else {
        localStorage.removeItem(STORAGE_KEY_PWD);
      }
      bootApp(data);
    } catch (err) {
      if (err && err.message === "WRONG_PASSWORD") {
        setStatus("Incorrect passphrase. Please try again.");
        localStorage.removeItem(STORAGE_KEY_PWD);
      } else {
        setStatus(err && err.message ? err.message : "Failed to unlock.");
      }
      lockScreen.classList.remove("hidden");
      appShell.classList.add("hidden");
      pwdInput.focus();
      pwdInput.select();
    } finally {
      unlockBtn.disabled = false;
    }
  }

  unlockForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const pwd = pwdInput.value;
    if (!pwd) return;
    tryUnlock(pwd, rememberBox.checked);
  });

  togglePwdBtn.addEventListener("click", () => {
    const isPwd = pwdInput.type === "password";
    pwdInput.type = isPwd ? "text" : "password";
    togglePwdBtn.setAttribute("aria-label", isPwd ? "Hide passphrase" : "Show passphrase");
  });

    lockBtn.addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY_PWD);
    KB = null;
    PAGE_MAP = {};
    DOMAIN_MAP = {};
    pwdInput.value = "";
    setStatus("");
    if (backToTopBtn) backToTopBtn.classList.add("hidden");
    appShell.classList.add("hidden");
    lockScreen.classList.remove("hidden");
    pwdInput.focus();
  });

  // ---------- Boot App ----------
  function bootApp(data) {
    KB = data;
    PAGE_MAP = {};
    DOMAIN_MAP = {};
    for (const p of KB.pages) PAGE_MAP[p.slug] = p;
    for (const d of KB.domains) DOMAIN_MAP[d.id] = d;

    // Populate sidebar domains (exact 1..8 Royal College order)
    domainNav.innerHTML = KB.domains.map((d) => `
      <a href="#/domain/${d.id}" class="nav-item" data-route="domain/${d.id}">
        <span class="nav-num">${d.number}</span>
        <span>${escapeHtml(d.shortTitle || d.title)}</span>
      </a>
    `).join("");

    // Database counts
    const conceptsCount = KB.pages.filter((p) => p.type === "concept").length;
    const guidelinesCount = KB.pages.filter((p) => p.type === "guideline").length;
    const litCount = KB.pages.filter((p) => p.type !== "concept" && p.type !== "guideline").length;
    $("count-concepts").textContent = conceptsCount;
    $("count-guidelines").textContent = guidelinesCount;
    $("count-literature").textContent = litCount;
    if (searchConceptCount) searchConceptCount.textContent = conceptsCount;

    const updatedDate = KB.meta && KB.meta.builtAt ? KB.meta.builtAt.slice(0, 10) : "";
    buildMeta.textContent = `${KB.pages.length} pages · Updated ${updatedDate}`;

    lockScreen.classList.add("hidden");
    appShell.classList.remove("hidden");
    renderRoute();
  }

  // ---------- Mobile Sidebar ----------
  function closeSidebar() {
    sidebar.classList.remove("open");
    sidebarBackdrop.classList.add("hidden");
  }
  function openSidebar() {
    sidebar.classList.add("open");
    sidebarBackdrop.classList.remove("hidden");
  }
  menuBtn.addEventListener("click", () => {
    sidebar.classList.contains("open") ? closeSidebar() : openSidebar();
  });
  sidebarBackdrop.addEventListener("click", closeSidebar);

  // ---------- Router ----------
  function parseHash() {
    const raw = (window.location.hash || "#/home").replace(/^#\/?/, "");
    const [pathPart, queryPart] = raw.split("?");
    const params = new URLSearchParams(queryPart || "");
    const segments = pathPart.split("/").filter(Boolean);
    return { segments, params };
  }

  function setActiveNav(routeKey) {
    document.querySelectorAll(".sidebar .nav-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.route === routeKey);
    });
  }

  function renderRoute() {
    if (!KB) return;
    closeSidebar();
    const { segments, params } = parseHash();
    const head = segments[0] || "home";

    if (head === "domain" && segments[1] && DOMAIN_MAP[segments[1]]) {
      setActiveNav(`domain/${segments[1]}`);
      renderDomain(DOMAIN_MAP[segments[1]]);
    } else if (head === "page" && segments[1] && PAGE_MAP[segments[1]]) {
      const page = PAGE_MAP[segments[1]];
      setActiveNav(page.primaryDomain ? `domain/${page.primaryDomain}` : "");
      renderPage(page, params.get("h"));
    } else if (head === "db" && segments[1]) {
      setActiveNav(`db/${segments[1]}`);
      renderDatabaseView(segments[1]);
    } else {
      setActiveNav("home");
      renderHome();
    }
  }

  window.addEventListener("hashchange", renderRoute);

  // ---------- Views ----------
  function renderHome() {
    tocAside.classList.add("hidden");
    document.title = "Cardio360 — Cardiology Knowledge Base";

    const conceptsCount = KB.pages.filter((p) => p.type === "concept").length;
    const guidelinesCount = KB.pages.filter((p) => p.type === "guideline").length;
    const litCount = KB.pages.filter((p) => p.type !== "concept" && p.type !== "guideline").length;

    mainContent.innerHTML = `
      <div class="article-container">
        <section class="hero">
          <h1>Cardiology Knowledge Base</h1>
          <p>Clinical synthesis and guideline reference organized across 8 core cardiology domains. Works offline once installed.</p>
          <div class="quick-stats">
            <a class="stat-pill" href="#/db/concepts"><span class="nav-dot dot-concept" style="margin:0"></span>${conceptsCount} Clinical Concepts</a>
            <a class="stat-pill" href="#/db/guidelines"><span class="nav-dot dot-guideline" style="margin:0"></span>${guidelinesCount} Guidelines</a>
            <a class="stat-pill" href="#/db/literature"><span class="nav-dot dot-literature" style="margin:0"></span>${litCount} Trials &amp; Reviews</a>
          </div>
        </section>

        <section class="domain-grid">
          ${KB.domains.map((d) => `
            <a class="domain-card" href="#/domain/${d.id}">
              <div class="domain-card-head">
                <span class="domain-num">${d.number}</span>
                <span class="domain-counts">${d.conceptCount} concepts · ${d.guidelineCount} guidelines</span>
              </div>
              <h2>${escapeHtml(d.title)}</h2>
              <p class="domain-card-desc">${escapeHtml(d.summary)}</p>
            </a>
          `).join("")}
        </section>
      </div>
    `;
    window.scrollTo({ top: 0 });
  }

  function renderDomain(domain) {
    document.title = `${domain.title} — Cardio360`;

    const sectionsHtml = domain.sections.map((sec) => {
      const itemsHtml = sec.items.map((item) => {
        if (item.slug && PAGE_MAP[item.slug]) {
          return `
            <a class="topic-card" href="#/page/${item.slug}">
              <div class="topic-card-title">${escapeHtml(item.label)}</div>
              ${item.desc ? `<div class="topic-card-desc">${item.descHtml || escapeHtml(item.desc)}</div>` : ""}
            </a>
          `;
        }
        return `<div class="cross-note">${item.html || escapeHtml(item.label)}</div>`;
      }).join("");

      return `
        <section class="hub-section" id="${sec.id}">
          <h2>${escapeHtml(sec.title)}</h2>
          <div class="topic-list">${itemsHtml}</div>
        </section>
      `;
    }).join("");

    const guidelinesHtml = domain.guidelinesHtml
      ? `<details class="callout callout-abstract">
           <summary class="callout-title">Guidelines (${domain.guidelineCount})</summary>
           <div class="callout-body prose">${domain.guidelinesHtml}</div>
         </details>`
      : "";

    const literatureHtml = domain.literatureHtml
      ? `<details class="callout callout-example">
           <summary class="callout-title">Literature — RCTs &amp; Reviews (${domain.literatureCount})</summary>
           <div class="callout-body prose">${domain.literatureHtml}</div>
         </details>`
      : "";

    mainContent.innerHTML = `
      <div class="article-container">
        <div class="breadcrumbs">
          <a href="#/home">Home</a> <span>/</span> <span>${domain.number}. ${escapeHtml(domain.shortTitle || domain.title)}</span>
        </div>
        <header class="page-header">
          <div class="page-badges">
            <span class="badge badge-theme">Domain ${domain.number} of 8</span>
            <span class="badge badge-concept">${domain.conceptCount} concepts</span>
            ${domain.guidelineCount ? `<span class="badge badge-guideline">${domain.guidelineCount} guidelines</span>` : ""}
          </div>
          <h1 class="page-title">${escapeHtml(domain.title)}</h1>
        </header>
        ${sectionsHtml}
        ${guidelinesHtml}
        ${literatureHtml}
      </div>
    `;

    // Right TOC for domain sections
    const tocItems = domain.sections.map((s) => ({ id: s.id, text: s.title, level: 2 }));
    renderToc(tocItems);
    window.scrollTo({ top: 0 });
  }

  function renderPage(page, targetAnchor) {
    document.title = `${page.title} — Cardio360`;
    const domain = page.primaryDomain ? DOMAIN_MAP[page.primaryDomain] : null;
    const typeLabel = page.type === "concept" ? "Concept"
      : page.type === "guideline" ? "Guideline"
      : page.type === "rct" ? "RCT"
      : page.type === "meta-analysis" ? "Meta-Analysis"
      : page.type === "observational" ? "Observational"
      : page.type === "research" ? "Research" : "Review";
    const typeCls = page.type === "concept" ? "badge-concept"
      : page.type === "guideline" ? "badge-guideline" : "badge-literature";

    const themes = (page.themes || []).map((t) => `<span class="badge badge-theme">${escapeHtml(t)}</span>`).join("");
    const superseded = page.supersededBy
      ? `<span class="badge badge-superseded">Superseded by ${escapeHtml(page.supersededBy)}</span>` : "";

    const backlinks = (page.backlinks || []).filter((s) => PAGE_MAP[s]);
    const backlinksHtml = backlinks.length ? `
      <details class="backlinks">
        <summary>Referenced by (${backlinks.length})</summary>
        <div class="backlink-grid">
          ${backlinks.map((s) => `<a class="backlink-chip" href="#/page/${s}">${escapeHtml(PAGE_MAP[s].title)}</a>`).join("")}
        </div>
      </details>
    ` : "";

    mainContent.innerHTML = `
      <article class="article-container">
        <div class="breadcrumbs">
          <a href="#/home">Home</a>
          ${domain ? `<span>/</span> <a href="#/domain/${domain.id}">${domain.number}. ${escapeHtml(domain.shortTitle || domain.title)}</a>` : ""}
        </div>

        <header class="page-header">
          <div class="page-badges">
            <span class="badge ${typeCls}">${typeLabel}</span>
            ${page.year ? `<span class="badge badge-theme">${escapeHtml(String(page.year))}</span>` : ""}
            ${themes}
            ${superseded}
          </div>
          <h1 class="page-title">${escapeHtml(page.title)}</h1>
          <div class="page-meta-row">
            ${page.updated ? `<span>Updated ${escapeHtml(page.updated)}</span>` : ""}
          </div>
        </header>

        <div class="prose">${page.html}</div>
        ${backlinksHtml}
      </article>
    `;

    renderToc(page.toc || []);

    if (targetAnchor) {
      requestAnimationFrame(() => {
        const el = document.getElementById(targetAnchor);
        if (el) {
          // If inside a closed <details>, open parent details
          let cur = el.parentElement;
          while (cur) {
            if (cur.tagName === "DETAILS") cur.open = true;
            cur = cur.parentElement;
          }
          el.scrollIntoView({ behavior: "smooth", block: "start" });
          el.classList.add("target-flash");
        }
      });
    } else {
      window.scrollTo({ top: 0 });
    }
  }

  function renderToc(items) {
    if (!items || items.length < 2) {
      tocAside.classList.add("hidden");
      tocNav.innerHTML = "";
      return;
    }
    tocAside.classList.remove("hidden");
    tocNav.innerHTML = items.map((it) => `
      <a class="toc-link lvl-${it.level}" href="javascript:void(0)" data-toc-id="${escapeHtml(it.id)}">${escapeHtml(it.text)}</a>
    `).join("");

    tocNav.querySelectorAll(".toc-link").forEach((a) => {
      a.addEventListener("click", () => {
        const target = document.getElementById(a.dataset.tocId);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });
  }

  // ---------- Database Views (Concepts / Guidelines / Literature) ----------
  function renderDatabaseView(kind) {
    tocAside.classList.add("hidden");
    const titles = {
      concepts: "All Clinical Concepts",
      guidelines: "Clinical Practice Guidelines",
      literature: "Literature — RCTs & State-of-the-Art Reviews"
    };
    const title = titles[kind] || "Database";
    document.title = `${title} — Cardio360`;

    const allRows = KB.pages.filter((p) => {
      if (kind === "concepts") return p.type === "concept";
      if (kind === "guidelines") return p.type === "guideline";
      return p.type !== "concept" && p.type !== "guideline";
    });

    const domainsInSet = KB.domains.map((d) => ({ id: d.id, label: `${d.number}. ${d.shortTitle || d.title}` }));

    mainContent.innerHTML = `
      <div class="article-container">
        <div class="breadcrumbs"><a href="#/home">Home</a> <span>/</span> <span>${escapeHtml(title)}</span></div>
        <header class="page-header">
          <h1 class="page-title">${escapeHtml(title)}</h1>
          <div class="page-meta-row"><span id="db-count-label">${allRows.length} entries</span></div>
        </header>
        <div class="db-controls">
          <input id="db-filter-input" class="db-input" type="search" placeholder="Filter by title, theme, or summary…">
          <select id="db-domain-select" class="db-select">
            <option value="">All 8 domains</option>
            ${domainsInSet.map((d) => `<option value="${d.id}">${escapeHtml(d.label)}</option>`).join("")}
          </select>
          ${kind === "guidelines" ? `
            <label class="db-toggle">
              <input type="checkbox" id="db-active-only" checked>
              <span>Active only</span>
            </label>
          ` : ""}
        </div>
        <div id="db-table-mount"></div>
      </div>
    `;

    const filterInput = $("db-filter-input");
    const domainSelect = $("db-domain-select");
    const activeOnly = $("db-active-only");
    const mount = $("db-table-mount");
    const countLabel = $("db-count-label");

    function updateTable() {
      const q = filterInput.value.trim().toLowerCase();
      const domId = domainSelect.value;
      const onlyActive = activeOnly ? activeOnly.checked : false;

      let rows = allRows.filter((p) => {
        if (onlyActive && p.supersededBy) return false;
        if (domId && p.primaryDomain !== domId) return false;
        if (!q) return true;
        const hay = `${p.title} ${(p.themes || []).join(" ")} ${p.description || ""} ${p.year || ""}`.toLowerCase();
        return hay.includes(q);
      });

      if (kind === "guidelines" || kind === "literature") {
        rows.sort((a, b) => (Number(b.year) || 0) - (Number(a.year) || 0) || a.title.localeCompare(b.title));
      } else {
        rows.sort((a, b) => a.title.localeCompare(b.title));
      }

      countLabel.textContent = `${rows.length} of ${allRows.length} entries`;

      if (!rows.length) {
        mount.innerHTML = `<div class="search-empty">No matching entries.</div>`;
        return;
      }

      mount.innerHTML = `
        <div class="table-wrap">
          <table class="db-table">
            <thead>
              <tr>
                ${kind !== "concepts" ? "<th>Year</th>" : ""}
                <th>Title</th>
                <th>Domain / Theme</th>
                <th>Summary</th>
                ${kind === "concepts" ? "<th>Updated</th>" : ""}
              </tr>
            </thead>
            <tbody>
              ${rows.map((p) => {
                const d = p.primaryDomain ? DOMAIN_MAP[p.primaryDomain] : null;
                return `
                  <tr>
                    ${kind !== "concepts" ? `<td>${escapeHtml(String(p.year || "—"))}</td>` : ""}
                    <td>
                      <a class="wikilink" href="#/page/${p.slug}">${escapeHtml(p.title)}</a>
                      ${p.supersededBy ? `<div><span class="badge badge-superseded">Superseded</span></div>` : ""}
                    </td>
                    <td>${d ? `${d.number}. ${escapeHtml(d.shortTitle || d.title)}` : escapeHtml((p.themes || []).join(", "))}</td>
                    <td>${escapeHtml(p.description || "")}</td>
                    ${kind === "concepts" ? `<td style="white-space:nowrap">${escapeHtml(p.updated || "")}</td>` : ""}
                  </tr>
                `;
              }).join("")}
            </tbody>
          </table>
        </div>
      `;
    }

    filterInput.addEventListener("input", updateTable);
    domainSelect.addEventListener("change", updateTable);
    if (activeOnly) activeOnly.addEventListener("change", updateTable);
    updateTable();
    window.scrollTo({ top: 0 });
  }

  // ---------- Instant Search (<dialog>) ----------
  function openSearch() {
    if (!KB) return;
    if (!searchDialog.open) searchDialog.showModal();
    searchInput.focus();
    searchInput.select();
    runSearch();
  }

  function closeSearch() {
    if (searchDialog.open) searchDialog.close();
  }

  searchTrigger.addEventListener("click", openSearch);
  searchClose.addEventListener("click", closeSearch);
  searchDialog.addEventListener("click", (e) => {
    if (e.target === searchDialog) closeSearch();
  });

  document.addEventListener("keydown", (e) => {
    if (!KB) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchDialog.open ? closeSearch() : openSearch();
    } else if (e.key === "/" && !searchDialog.open && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
      e.preventDefault();
      openSearch();
    }
  });

  searchFilters.addEventListener("click", (e) => {
    const btn = e.target.closest(".filter-chip");
    if (!btn) return;
    searchFilterType = btn.dataset.type;
    searchFilters.querySelectorAll(".filter-chip").forEach((c) => c.classList.toggle("active", c === btn));
    runSearch();
  });

  searchInput.addEventListener("input", runSearch);
  searchInput.addEventListener("keydown", (e) => {
    if (!currentSearchHits.length) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      searchSelectedIdx = Math.min(currentSearchHits.length - 1, searchSelectedIdx + 1);
      highlightSearchSelection();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      searchSelectedIdx = Math.max(0, searchSelectedIdx - 1);
      highlightSearchSelection();
    } else if (e.key === "Enter") {
      e.preventDefault();
      const chosen = currentSearchHits[searchSelectedIdx];
      if (chosen) {
        closeSearch();
        window.location.hash = `#/page/${chosen.page.slug}`;
      }
    }
  });

  function highlightSearchSelection() {
    searchResults.querySelectorAll(".search-hit").forEach((el, idx) => {
      const sel = idx === searchSelectedIdx;
      el.classList.toggle("selected", sel);
      if (sel) el.scrollIntoView({ block: "nearest" });
    });
  }

  function runSearch() {
    const q = searchInput.value.trim().toLowerCase();
    const terms = q.split(/\s+/).filter(Boolean);

    let candidates = KB.pages.filter((p) => {
      if (searchFilterType === "all") return true;
      if (searchFilterType === "literature") return p.type !== "concept" && p.type !== "guideline";
      return p.type === searchFilterType;
    });

    if (!terms.length) {
      // Show top concepts as quick jump
      currentSearchHits = candidates.slice(0, 15).map((p) => ({
        page: p,
        score: 1,
        snippet: p.description || ""
      }));
    } else {
      const scored = [];
      for (const p of candidates) {
        const titleL = p.title.toLowerCase();
        const aliasL = (p.aliases || []).join(" ").toLowerCase();
        const descL = (p.description || "").toLowerCase();
        const textL = (p.plainText || "").toLowerCase();

        let score = 0;
        let allMatched = true;
        for (const t of terms) {
          let termHit = false;
          if (titleL.includes(t)) { score += titleL.startsWith(t) ? 25 : 16; termHit = true; }
          if (aliasL.includes(t)) { score += 14; termHit = true; }
          if (descL.includes(t)) { score += 7; termHit = true; }
          if (textL.includes(t)) { score += 2; termHit = true; }
          if (!termHit) { allMatched = false; break; }
        }
        if (allMatched && score > 0) {
          if (p.type === "concept") score += 4;
          scored.push({ page: p, score, snippet: buildSnippet(p, terms) });
        }
      }
      scored.sort((a, b) => b.score - a.score || a.page.title.localeCompare(b.page.title));
      currentSearchHits = scored.slice(0, 30);
    }

    searchSelectedIdx = 0;
    if (!currentSearchHits.length) {
      searchResults.innerHTML = `<div class="search-empty">No matches for "${escapeHtml(searchInput.value)}".</div>`;
      return;
    }

    searchResults.innerHTML = currentSearchHits.map((hit, i) => {
      const p = hit.page;
      const badgeCls = p.type === "concept" ? "badge-concept"
        : p.type === "guideline" ? "badge-guideline" : "badge-literature";
      const badgeLbl = p.type === "concept" ? "Concept"
        : p.type === "guideline" ? "Guideline" : p.type.toUpperCase();
      return `
        <a class="search-hit ${i === 0 ? "selected" : ""}" href="#/page/${p.slug}">
          <div class="search-hit-top">
            <span class="badge ${badgeCls}">${badgeLbl}</span>
            <span class="search-hit-title">${highlightTerms(p.title, terms)}</span>
          </div>
          <div class="search-hit-snippet">${highlightTerms(hit.snippet, terms)}</div>
        </a>
      `;
    }).join("");

    searchResults.querySelectorAll(".search-hit").forEach((a) => {
      a.addEventListener("click", () => closeSearch());
    });
  }

  function buildSnippet(page, terms) {
    const desc = page.description || "";
    const text = page.plainText || "";
    const descL = desc.toLowerCase();
    if (terms.some((t) => descL.includes(t)) || !text) {
      return desc.slice(0, 170);
    }
    const textL = text.toLowerCase();
    let bestIdx = -1;
    for (const t of terms) {
      const idx = textL.indexOf(t);
      if (idx !== -1 && (bestIdx === -1 || idx < bestIdx)) bestIdx = idx;
    }
    if (bestIdx === -1) return desc.slice(0, 170);
    const start = Math.max(0, bestIdx - 55);
    const end = Math.min(text.length, bestIdx + 125);
    return (start > 0 ? "…" : "") + text.slice(start, end).trim() + (end < text.length ? "…" : "");
  }

  function highlightTerms(str, terms) {
    let safe = escapeHtml(str || "");
    if (!terms || !terms.length) return safe;
    const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).filter(Boolean);
    if (!escaped.length) return safe;
    const re = new RegExp(`(${escaped.join("|")})`, "gi");
    return safe.replace(re, "<mark>$1</mark>");
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ---------- Init ----------
  initTheme();
  syncOnlineState();
  initServiceWorker();

  const savedPwd = localStorage.getItem(STORAGE_KEY_PWD);
  if (savedPwd) {
    pwdInput.value = savedPwd;
    tryUnlock(savedPwd, true);
  }
})();
