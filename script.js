/* ============================================================
   ЛОГИКА САЙТА
   Контакты, цены и список работ берутся из config.js
   ============================================================ */

(function () {
  "use strict";

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  const ARROW_SVG =
    '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>';

  const CATEGORY_LABELS = {
    web: "Сайты",
    code: "Программирование",
    bot: "Telegram-боты",
  };

  /* ---------- Вспомогательные функции ---------- */
  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isExternal(url) {
    return /^https?:\/\//i.test(url);
  }

  function resolveLink(link) {
    if (!link) return "#";
    if (link === "telegram") return (typeof SITE !== "undefined" && SITE.telegramUrl) || "#";
    if (link === "email") return "mailto:" + ((typeof SITE !== "undefined" && SITE.email) || "");
    return link;
  }

  /* ---------- Подстановка контактов из config.js ---------- */
  function applySiteData() {
    if (typeof SITE === "undefined") return;

    $$("[data-text]").forEach((el) => {
      const key = el.dataset.text;
      if (SITE[key] != null) el.textContent = SITE[key];
    });

    $$("[data-link]").forEach((el) => {
      const key = el.dataset.link;
      let url = SITE[key];
      if (!url) return;
      if (key === "email" && !/^mailto:/i.test(url)) url = "mailto:" + url;
      el.setAttribute("href", url);
      if (isExternal(url)) {
        el.setAttribute("target", "_blank");
        el.setAttribute("rel", "noopener noreferrer");
      }
    });
  }

  /* ---------- Мокапы для обложек работ ---------- */
  function mockMarkup(category) {
    const bar = '<div class="mock-bar"><i></i><i></i><i></i></div>';

    if (category === "code") {
      return (
        '<div class="mock-window">' +
        bar +
        '<div class="mock-body mock-code">' +
        '<div class="m-code-line"><i class="c1"></i><i class="c2"></i><i class="c3"></i></div>' +
        '<div class="m-code-line indent"><i class="c4"></i><i class="c1"></i><i class="c5"></i></div>' +
        '<div class="m-code-line indent-2"><i class="c2"></i><i class="c3"></i></div>' +
        '<div class="m-code-line indent-2"><i class="c4"></i><i class="c3"></i></div>' +
        '<div class="m-code-line"><i class="c1"></i><i class="c5"></i></div>' +
        "</div></div>"
      );
    }

    if (category === "bot") {
      return (
        '<div class="mock-window">' +
        bar +
        '<div class="mock-body mock-chat">' +
        '<div class="bubble"><i class="w80"></i><i class="w55"></i></div>' +
        '<div class="bubble right"><i class="w80"></i><i class="w55"></i></div>' +
        '<div class="bubble"><i class="w80"></i><i class="w55"></i></div>' +
        "</div></div>"
      );
    }

    return (
      '<div class="mock-window">' +
      bar +
      '<div class="mock-body mock-web">' +
      '<div class="mock-top"><span class="m-logo"></span><span class="m-pill"></span></div>' +
      '<div class="m-line h12 w70"></div>' +
      '<div class="m-line w50"></div>' +
      '<div class="m-line w60"></div>' +
      '<div class="m-btn"></div>' +
      "</div></div>"
    );
  }

  /* ---------- Портфолио ---------- */
  function cardHTML(project, index) {
    const p = project || {};
    const category = ["web", "code", "bot"].includes(p.category) ? p.category : "web";

    const cover = p.image
      ? '<img class="work-image" src="' +
        esc(p.image) +
        '" alt="Обложка проекта «' +
        esc(p.title || "") +
        '»" loading="lazy">'
      : mockMarkup(category);

    const badge = p.status === "open" ? "Ваш проект" : CATEGORY_LABELS[p.category] || "Работа";
    const tags = (p.tags || []).map((t) => "<span>" + esc(t) + "</span>").join("");
    const url = resolveLink(p.link);
    const external = isExternal(url);
    const linkHtml = p.link
      ? '<a class="work-link" href="' +
        esc(url) +
        '"' +
        (external ? ' target="_blank" rel="noopener noreferrer"' : "") +
        ">" +
        esc(p.linkText || "Открыть") +
        " " +
        ARROW_SVG +
        "</a>"
      : "";

    return (
      '<article class="work-card" style="--delay:' +
      (index * 0.07).toFixed(2) +
      's" data-category="' +
      esc(p.category || "") +
      '">' +
      '<div class="work-cover work-cover--' +
      category +
      '">' +
      '<span class="work-badge">' +
      esc(badge) +
      "</span>" +
      cover +
      "</div>" +
      '<div class="work-body">' +
      "<h3>" +
      esc(p.title || "") +
      "</h3>" +
      "<p>" +
      esc(p.description || "") +
      "</p>" +
      '<div class="work-tags">' +
      tags +
      "</div>" +
      linkHtml +
      "</div>" +
      "</article>"
    );
  }

  function paintWorks(grid, items) {
    if (!grid) return;
    if (!items.length) {
      grid.innerHTML =
        '<p class="works-empty">В этой категории пока нет работ — но она может стать первой. Напишите мне, и ваш проект появится здесь.</p>';
      return;
    }
    grid.innerHTML = items.map(cardHTML).join("");
  }

  function initWorks() {
    const fullGrid = $("#worksGrid");
    const previewGrid = $("#worksPreview");
    const filters = $("#worksFilters");
    if (!fullGrid && !previewGrid) return;

    const projects = typeof PROJECTS !== "undefined" && Array.isArray(PROJECTS) ? PROJECTS : [];

    // Короткая подборка на главной: только готовые работы, без слота-приглашения
    if (previewGrid) {
      const readyProjects = projects.filter((p) => p.status !== "open");
      paintWorks(previewGrid, readyProjects.slice(0, 3));
    }

    // Полный список с фильтром на странице «Работы»
    if (fullGrid) {
      const render = (filter) => {
        const items = projects.filter((p) => filter === "all" || p.category === filter);
        paintWorks(fullGrid, items);
      };

      if (filters) {
        filters.addEventListener("click", (event) => {
          const btn = event.target.closest(".filter-btn");
          if (!btn) return;
          $$(".filter-btn", filters).forEach((b) => {
            const active = b === btn;
            b.classList.toggle("is-active", active);
            b.setAttribute("aria-pressed", String(active));
          });
          render(btn.dataset.filter || "all");
        });
      }

      render("all");
    }
  }

  /* ---------- Калькулятор ---------- */
  function initCalculator() {
    const form = $("#calcForm");
    const priceEl = $("#calcPrice");
    const daysEl = $("#calcDays");
    const urgentEl = $("#urgent");
    const copyBtn = $("#calcCopy");
    if (!form || typeof PRICING === "undefined") return;

    let currentQuote = null;

    function plural(n, one, few, many) {
      const n10 = n % 10;
      const n100 = n % 100;
      if (n10 === 1 && n100 !== 11) return one;
      if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return few;
      return many;
    }

    function daysLabel(min, max) {
      const word = plural(max, "день", "дня", "дней");
      return min === max ? min + " " + word : min + "–" + max + " " + word;
    }

    function formatRub(n) {
      return Math.round(n).toLocaleString("ru-RU").replace(/\s/g, " ") + " ₽";
    }

    function round100(n) {
      return Math.round(n / 100) * 100;
    }

    function calculate() {
      const typeInput = form.querySelector('input[name="type"]:checked');
      const levelInput = form.querySelector('input[name="level"]:checked');
      if (!typeInput || !levelInput) return null;

      const type = PRICING.types[typeInput.value];
      if (!type) return null;
      const level = type.levels[levelInput.value] || type.levels.basic;
      const urgent = urgentEl ? urgentEl.checked : false;

      let low = type.base * level.mult;
      let high = low * 1.5;
      let dMin = type.days + level.extraDays;
      let dMax = dMin + Math.max(1, Math.ceil(dMin / 2));

      if (urgent) {
        low *= PRICING.urgentMult;
        high *= PRICING.urgentMult;
        dMin = Math.max(1, Math.round(dMin * PRICING.urgentDayFactor));
        dMax = Math.max(dMin, Math.round(dMax * PRICING.urgentDayFactor));
      }

      return {
        typeLabel: type.label,
        levelLabel: level.label,
        urgent: urgent,
        low: round100(low),
        high: round100(high),
        dMin: dMin,
        dMax: dMax,
      };
    }

    function update() {
      const q = calculate();
      if (!q) return;
      currentQuote = q;
      if (priceEl) priceEl.textContent = formatRub(q.low) + " – " + formatRub(q.high);
      if (daysEl) daysEl.textContent = "Срок: " + daysLabel(q.dMin, q.dMax);
    }

    function quoteText(q) {
      return [
        "Здравствуйте! Хочу обсудить задачу.",
        "Тип: " + q.typeLabel + ".",
        "Сложность: " + q.levelLabel + ".",
        q.urgent ? "Нужно срочно." : "Срочность: обычная.",
        "Ориентир по калькулятору: " + formatRub(q.low) + " – " + formatRub(q.high) + ", срок " + daysLabel(q.dMin, q.dMax) + ".",
        "Могу рассказать подробнее, что нужно сделать?",
      ].join("\n");
    }

    form.addEventListener("change", update);
    update();

    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const q = currentQuote || calculate();
        if (!q) return;
        const ok = await copyText(quoteText(q));
        showToast(
          ok
            ? "Заявка скопирована — вставьте её в чат в Telegram"
            : "Не удалось скопировать. Просто напишите мне в Telegram"
        );
      });
    }
  }

  /* ---------- Буфер обмена и уведомление ---------- */
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (err) {
      /* переходим к запасному способу */
    }

    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-1000px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch (err) {
      return false;
    }
  }

  let toastTimer = null;
  function showToast(message) {
    const toast = $("#toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("is-visible"), 3000);
  }

  /* ---------- Шапка и мобильное меню ---------- */
  function initHeader() {
    const header = $("#header");
    const toggle = $("#navToggle");
    const nav = $("#nav");
    if (!header || !toggle || !nav) return;

    const onScroll = () => header.classList.toggle("is-scrolled", window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });

    function closeNav() {
      header.classList.remove("nav-open");
      toggle.setAttribute("aria-expanded", "false");
      toggle.setAttribute("aria-label", "Открыть меню");
    }

    toggle.addEventListener("click", () => {
      const open = header.classList.toggle("nav-open");
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute("aria-label", open ? "Закрыть меню" : "Открыть меню");
    });

    nav.addEventListener("click", (event) => {
      if (event.target.closest("a")) closeNav();
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && header.classList.contains("nav-open")) closeNav();
    });

    document.addEventListener("click", (event) => {
      if (header.classList.contains("nav-open") && !header.contains(event.target)) closeNav();
    });

    window.addEventListener("resize", () => {
      if (window.innerWidth > 940) closeNav();
    });
  }

  /* ---------- Появление блоков при прокрутке ---------- */
  function initReveal() {
    const elements = $$(".reveal");
    const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (!("IntersectionObserver" in window) || reduceMotion) {
      elements.forEach((el) => el.classList.add("is-visible"));
      return;
    }

    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -36px 0px" }
    );

    elements.forEach((el) => observer.observe(el));
  }

  /* ---------- Запуск ---------- */
  function init() {
    applySiteData();
    initWorks();
    initCalculator();
    initHeader();
    initReveal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
