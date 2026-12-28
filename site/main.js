// nobetci site: reveal on scroll, glass highlights and tilt, the Telegram demo, small animations.
(() => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const finePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // Reveal sections as they scroll into view.
  const reveals = $$(".head > *, .steps > *, .terminal, .rules, .note, .mask, .phone-wrap, .audit, .grid > *, .band, .install > *, .fine");
  if (!reduce) {
    reveals.forEach((el) => el.classList.add("reveal"));
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
    }, { rootMargin: "0px 0px -8% 0px" });
    reveals.forEach((el, i) => { el.style.transitionDelay = `${(i % 3) * 80}ms`; io.observe(el); });
  }

  // Glass: the highlight follows the pointer; cards tilt slightly towards it.
  if (finePointer && !reduce) {
    for (const el of $$(".glass")) {
      el.addEventListener("pointermove", (e) => {
        const r = el.getBoundingClientRect();
        const x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
        el.style.setProperty("--mx", `${x * 100}%`);
        el.style.setProperty("--my", `${y * 100}%`);
        if (el.classList.contains("tilt")) {
          el.style.setProperty("--rx", `${(0.5 - y) * 6}deg`);
          el.style.setProperty("--ry", `${(x - 0.5) * 8}deg`);
        }
      });
      el.addEventListener("pointerleave", () => {
        el.style.setProperty("--rx", "0deg");
        el.style.setProperty("--ry", "0deg");
      });
    }
  }

  // The hero logo leans towards the pointer.
  const mark = $(".mark");
  if (mark && finePointer && !reduce) {
    addEventListener("pointermove", (e) => {
      const x = e.clientX / innerWidth - 0.5, y = e.clientY / innerHeight - 0.5;
      mark.style.setProperty("--ry", `${x * 22}deg`);
      mark.style.setProperty("--rx", `${-y * 16}deg`);
    }, { passive: true });
  }

  // Telegram demo: messages arrive one by one and "Approve" gets pressed.
  const tg = $("#tg");
  if (tg && !reduce) {
    tg.classList.add("play");
    const items = $$(".tg-body > *", tg);
    const pressed = $(".key.is-pressed", tg);
    const gaps = [300, 700, 900, 600, 1300, 900, 500];
    const play = async () => {
      for (let i = 0; i < items.length; i++) {
        await sleep(gaps[i] ?? 600);
        if (items[i].classList.contains("sys") && pressed) { pressed.classList.add("lit"); await sleep(500); }
        items[i].classList.add("on");
      }
    };
    const tgIO = new IntersectionObserver(([e]) => {
      if (e.isIntersecting) { tgIO.disconnect(); play(); }
    }, { threshold: 0.35 });
    tgIO.observe(tg);
  }

  // The audit score counts up when it comes into view.
  const countIO = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      countIO.unobserve(e.target);
      const to = +e.target.dataset.to;
      if (reduce || !to) continue;
      const start = performance.now(), dur = 1400;
      const tick = (t) => {
        const k = Math.min((t - start) / dur, 1), ease = 1 - Math.pow(1 - k, 4);
        e.target.textContent = Math.round(to * ease);
        if (k < 1) requestAnimationFrame(tick);
      };
      e.target.textContent = "0";
      requestAnimationFrame(tick);
    }
  }, { threshold: 0.6 });
  $$(".count").forEach((c) => countIO.observe(c));

  // Log line typed out, then the rule engine's verdict.
  const llReq = $("#llReq"), llOut = $("#llOut");
  const lines = [
    ["203.0.113.9 GET /wp-admin/ · sqlmap/1.8", "attack tool · banned 1 day"],
    ["198.51.100.40 GET /product?id=1+UNION+SELECT+1", "SQL injection · banned 7 days"],
    ["203.0.113.61 GET /../../etc/passwd", "path traversal · banned 7 days"],
    ["198.51.100.73 sshd Failed password ×5", "SSH brute force · banned 7 days"],
    ["203.0.113.18 POST /uploads/shell.php", "webshell · banned 90 days"],
    ["198.51.100.12 GET //.env", "trap URL · banned 30 days"],
    ["203.0.113.77 GET /?q=<script>", "XSS · asked you first"],
  ];
  if (llReq && !reduce) {
    let running = false;
    const lineIO = new IntersectionObserver(async ([e]) => {
      if (!e.isIntersecting || running) return;
      running = true;
      for (let i = 0; ; i++) {
        const [req, out] = lines[i % lines.length];
        llOut.style.opacity = "0";
        llReq.textContent = "";
        for (let c = 1; c <= req.length; c += 2) { llReq.textContent = req.slice(0, c); await sleep(18); }
        llReq.textContent = req;
        await sleep(350);
        llOut.textContent = out;
        llOut.style.opacity = "1";
        await sleep(2400);
      }
    }, { threshold: 0.5 });
    lineIO.observe(llReq.parentElement);
  }

  // Copy buttons.
  $$(".copy").forEach((b) => b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(b.dataset.copy);
      b.textContent = "Copied"; b.classList.add("ok");
      setTimeout(() => { b.textContent = "Copy"; b.classList.remove("ok"); }, 1600);
    } catch { /* no clipboard permission: stay quiet */ }
  }));
})();
