// nobetci site background: liquid glass drops that drift, merge and split around the logo.
// One raymarching fragment shader, no libraries.
(() => {
  const canvas = document.getElementById("scene");
  const gl = canvas && canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "high-performance" });
  if (!gl) { document.documentElement.classList.add("no-gl"); return; }

  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const vert = `#version 300 es
  in vec2 p; void main() { gl_Position = vec4(p, 0.0, 1.0); }`;

  const frag = `#version 300 es
  precision highp float;
  out vec4 outColor;
  uniform vec2 uRes;
  uniform float uTime;
  uniform vec2 uMouse;
  uniform float uScroll;
  uniform vec2 uPlace;
  uniform float uSize;

  const vec3 GREEN = vec3(0.24, 0.86, 0.52);
  const vec3 BG = vec3(0.010, 0.022, 0.018);

  float smin(float a, float b, float k) {
    float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
    return mix(b, a, h) - k * h * (1.0 - h);
  }

  mat3 rotY(float a) { float c = cos(a), s = sin(a); return mat3(c, 0, -s, 0, 1, 0, s, 0, c); }
  mat3 rotX(float a) { float c = cos(a), s = sin(a); return mat3(1, 0, 0, 0, c, s, 0, -s, c); }

  mat3 R;

  // x: distance, y: material
  vec2 map(vec3 p) {
    vec3 q = R * p;
    float t = uTime * 0.4;
    float d = 1e3;
    for (int i = 0; i < 6; i++) {
      float fi = float(i);
      float a = t * (0.35 + 0.09 * fi) + fi * 1.05;
      float r = 1.15 + 0.22 * sin(t * 0.7 + fi * 2.3);
      vec3 c = vec3(cos(a) * r, sin(a * 1.2 + fi) * 0.85, sin(a) * r * 0.5);
      d = smin(d, length(q - c) - (0.16 + 0.05 * sin(fi * 1.7 + t)), 0.42);
    }
    return vec2(d, 1.0);
  }

  vec3 normal(vec3 p) {
    vec2 e = vec2(0.002, 0.0);
    return normalize(vec3(map(p + e.xyy).x - map(p - e.xyy).x, map(p + e.yxy).x - map(p - e.yxy).x,
                          map(p + e.yyx).x - map(p - e.yyx).x));
  }

  // Studio light: a softbox above, a green key light, green bounce from below
  vec3 env(vec3 d) {
    vec3 c = mix(vec3(0.02, 0.05, 0.04), vec3(0.06, 0.11, 0.09), smoothstep(-0.6, 0.8, d.y));
    c += GREEN * pow(max(dot(d, normalize(vec3(-0.6, 0.35, 0.7))), 0.0), 4.0) * 1.6;
    c += vec3(0.6, 1.0, 0.8) * pow(max(dot(d, normalize(vec3(0.75, -0.15, 0.6))), 0.0), 10.0) * 1.0;
    float box = smoothstep(0.5, 0.58, d.y) * smoothstep(0.8, 0.6, abs(d.x)) * smoothstep(-0.3, 0.2, d.z);
    c += vec3(1.0, 1.0, 0.97) * box * 2.4;
    float strip = smoothstep(0.06, 0.0, abs(d.x + 0.85)) * smoothstep(-0.4, 0.3, d.y);
    c += vec3(0.85, 1.0, 0.92) * strip * 1.4;
    c += GREEN * 0.25 * smoothstep(0.0, -0.7, d.y);
    return c;
  }

  void main() {
    vec2 uv = (gl_FragCoord.xy * 2.0 - uRes) / uRes.y;
    vec2 m = uMouse * 0.35;
    float t = uTime;
    R = rotX(0.2 * sin(t * 0.21) + m.y * 0.4 - uScroll * 0.8) * rotY(t * 0.12 + m.x * 0.6 + uScroll * 1.6);

    vec3 ro = vec3(0.0, 0.0, 4.4);
    vec2 sp = (uv - uPlace) / uSize;
    vec3 rd = normalize(vec3(sp, -2.4));

    vec3 bg = BG;
    float vign = smoothstep(2.4, 0.2, length(uv - uPlace * 0.6));
    bg += GREEN * 0.07 * vign;
    bg += GREEN * 0.18 * exp(-length(uv - uPlace) * 1.8 / uSize) * (1.0 - uScroll * 0.6);

    float tt = 0.0;
    vec2 h = vec2(0.0);
    bool hit = false;
    for (int i = 0; i < 90; i++) {
      h = map(ro + rd * tt);
      if (h.x < 0.0012) { hit = true; break; }
      tt += h.x * 0.9;
      if (tt > 9.0) break;
    }

    vec3 col = bg;
    if (hit) {
      vec3 p = ro + rd * tt;
      vec3 n = normal(p);
      float fres = 0.04 + 0.96 * pow(1.0 - max(dot(n, -rd), 0.0), 4.0);
      {
        vec3 refl = env(reflect(rd, n));
        // Dispersion: each channel bends a little differently
        vec3 rr = refract(rd, n, 1.0 / 1.42), rg = refract(rd, n, 1.0 / 1.45), rb = refract(rd, n, 1.0 / 1.49);
        vec3 through = vec3(env(rr).r, env(rg).g, env(rb).b);
        through += GREEN * 0.18;
        through *= vec3(0.55, 1.0, 0.75);  // green glass, like the logo
        col = mix(through, refl, fres);
        // Thin rim light
        col += vec3(0.85, 1.0, 0.92) * pow(1.0 - abs(dot(n, -rd)), 6.0) * 0.9;
      }
    }

    // Past the hero the drops fade into the background, so text over them stays readable
    col = mix(col, bg, uScroll * 0.7);
    col *= 1.0 - uScroll * 0.3;
    col = col / (1.0 + col * 0.55);
    col = pow(col, vec3(0.9));
    // Dither against banding
    col += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - 0.5) / 255.0;
    outColor = vec4(col, 1.0);
  }`;

  function shader(type, src) {
    const s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
    return s;
  }

  let prog;
  try {
    prog = gl.createProgram();
    gl.attachShader(prog, shader(gl.VERTEX_SHADER, vert));
    gl.attachShader(prog, shader(gl.FRAGMENT_SHADER, frag));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog));
  } catch (err) {
    console.warn("3D scene off:", err);
    document.documentElement.classList.add("no-gl");
    return;
  }
  gl.useProgram(prog);

  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, "p");
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

  const u = {};
  for (const name of ["uRes", "uTime", "uMouse", "uScroll", "uPlace", "uSize"]) u[name] = gl.getUniformLocation(prog, name);

  // Resolution drops while frames are slow, so the motion stays smooth
  let quality = Math.min(window.devicePixelRatio || 1, 1.5) * (innerWidth < 700 ? 0.7 : 0.85);
  let width = 0, height = 0;
  function resize() {
    const w = Math.max(1, Math.round(innerWidth * quality));
    const h = Math.max(1, Math.round(innerHeight * quality));
    if (w === width && h === height) return;
    width = w; height = h;
    canvas.width = w; canvas.height = h;
    gl.viewport(0, 0, w, h);
  }

  const mouse = { x: 0, y: 0, tx: 0, ty: 0 };
  addEventListener("pointermove", (e) => {
    mouse.tx = (e.clientX / innerWidth) * 2 - 1;
    mouse.ty = -((e.clientY / innerHeight) * 2 - 1);
  }, { passive: true });

  let scroll = 0;
  const readScroll = () => { scroll = Math.min(window.scrollY / (innerHeight * 1.1), 1); };
  addEventListener("scroll", readScroll, { passive: true });
  readScroll();

  // The drops circle the logo in the hero (its spot at the top of the page), then drift
  // to the right and back as the page scrolls
  const art = document.getElementById("heroArt");
  let home = null;
  const measure = () => {
    if (!art) return;
    const r = art.getBoundingClientRect();
    home = { x: r.left + r.width / 2, y: r.top + window.scrollY + r.height / 2, w: r.width };
  };
  addEventListener("resize", measure);
  addEventListener("load", measure);
  measure();

  function placement() {
    const aspect = innerWidth / innerHeight;
    const k = scroll * scroll * (3 - 2 * scroll);
    let start = [aspect * 0.5, 0], size0 = 0.9;
    if (home && home.w) {
      start = [(2 * home.x - innerWidth) / innerHeight, -(2 * home.y - innerHeight) / innerHeight];
      size0 = (home.w / innerHeight) * 1.25 / 0.71;
    }
    const end = aspect > 1.05 ? [aspect * 0.95, -0.15] : [0.55, -0.6];
    const size = size0 + (0.9 - size0) * k;
    return [start[0] + (end[0] - start[0]) * k, start[1] + (end[1] - start[1]) * k, size];
  }

  let running = true, last = performance.now(), slow = 0, time = 7.0;
  function frame(now) {
    if (!running) return;
    const dt = Math.min((now - last) / 1000, 0.1);
    last = now;
    if (!reduce) time += dt;
    mouse.x += (mouse.tx - mouse.x) * Math.min(dt * 3, 1);
    mouse.y += (mouse.ty - mouse.y) * Math.min(dt * 3, 1);

    if (dt > 0.034 && quality > 0.45) {
      if (++slow > 20) { quality *= 0.85; slow = 0; width = 0; }
    } else slow = Math.max(0, slow - 1);
    resize();

    const [px, py, size] = placement();
    gl.uniform2f(u.uRes, width, height);
    gl.uniform1f(u.uTime, time);
    gl.uniform2f(u.uMouse, mouse.x, mouse.y);
    gl.uniform1f(u.uScroll, scroll);
    gl.uniform2f(u.uPlace, px, py);
    gl.uniform1f(u.uSize, size);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    document.documentElement.classList.add("gl-on");
    if (!reduce) requestAnimationFrame(frame);
  }

  function start() { running = true; last = performance.now(); requestAnimationFrame(frame); }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) running = false; else if (!reduce) start();
  });
  if (reduce) {
    // Reduced motion: a still frame, redrawn on resize and scroll
    const redraw = () => { width = 0; requestAnimationFrame(frame); };
    addEventListener("resize", redraw);
    addEventListener("scroll", () => requestAnimationFrame(frame), { passive: true });
  } else {
    addEventListener("resize", () => { width = 0; });
  }
  start();
})();
