// The lab's hero in ASCII mode (mounted by lab-page.ts as the mode's extras): the page's question as
// a scene of characters on the page's own cell grid, the landing page's way (its src/terminal/orb.ts:
// a small grid rebuilt from maths 30 times a second, text in a <pre> a colour). An isolated VM, its
// edge a dotted line; four copies of one program drift in through it from its four sides, each a
// small lit sphere of characters whose surface pattern is its hash (one shape, a new pattern each),
// its name and hash beside it. The light follows the pointer, as the landing page's shell does.
//
// Then the page's story, in four phases, the caption's words lit in turn. Run: the copies come in.
// Detect: a ring closes on each copy as the rules look at it, and the table under the scene marks
// what each rule made of it (the known hash catches the first copy only; the unit written from /tmp
// catches all four), the copy turning from green to amber. Correlate: each copy beacons to one
// address, and at the second new hash the monitor opens an incident there, the copies tied to it
// turning red. One incident: the four copies run into it. A click plays the round again; after a
// round the caption's first word says where the run itself is, further down the page.
//
// Cost: ~1300 cells at most, a frame well under 2 ms of maths and the text of a dozen nodes
// rewritten (one per colour, and only those that changed). Nothing while off screen, hidden (on a
// phone, where under the words it would take the eye from the page), in a hidden tab, paused by the
// visitor, or under reduced motion (one still frame then: the four copies tied to the one incident).
// No canvas, no WebGL, no HTML strings, no inline styles but the sizes set through CSSOM.

import { gridWidth } from "../ascii/tui";

const FPS = 30;
const CELL_W = 8;

/** The four copies: the bundled VM sample's (src/lib/lab-replay-vm.json), one program rebuilt and
 * renamed; only the first is on the known-hash list. */
const COPIES = [
  { name: "update-helper", sha: "4850c01e9e5c", byHash: true },
  { name: "svc-d72cfbd3", sha: "29314f56e452", byHash: false },
  { name: "svc-59974da9", sha: "2f88e99b6e0b", byHash: false },
  { name: "svc-f44260be", sha: "a695e187c412", byHash: false },
];
/** Each copy's place, by quarter (left or right, top or bottom), and the side of the VM it comes in through. */
const QUARTER: [number, number][] = [[-1, -1], [1, -1], [-1, 1], [1, 1]];
const FROM: ("left" | "top" | "bottom" | "right")[] = ["left", "top", "bottom", "right"];
/** A copy's surface: a wave over the sphere whose direction and phase are its hash's first bytes. */
const SEEDS = COPIES.map(({ sha }) => [0, 2, 4, 6].map((k, j) => { const b = parseInt(sha.slice(k, k + 2), 16) / 255; return j < 3 ? (b * 2 - 1) * 7 : b * Math.PI * 2; }));
const NODE_SEED = [4.2, -3.1, 5.6, 0.7];

// ---------- the look ----------
/** The layers, each a <pre> of its own colour (lab.css): the VM's edge and the trails, the idle
 * address and the hashes, the names, five steps of green by brightness, the detection's amber and
 * its dim, the incident's red and its dim, and the beacons. */
const LAYERS = ["far", "wire", "name", "g0", "g1", "g2", "g3", "g4", "detect", "detectDim", "attack", "threat", "beacon"] as const;
type Layer = (typeof LAYERS)[number];
const LI = Object.fromEntries(LAYERS.map((l, i) => [l, i])) as Record<Layer, number>;
const GREENS = [LI.g0, LI.g1, LI.g2, LI.g3, LI.g4];
/** Brightness at which each green step begins. */
const STEPS = [0, 0.2, 0.45, 0.75, 0.9];
/** The density ramp, a space to @; a lit body stops at the 7th. */
const RAMP = " ·:=+*#%@";
const LINES = "─│╲╱";
/** The light: Lambert raised a little, a narrow specular, a floor so nothing lit is black; how much
 * of a cell's light its hash's pattern takes. */
const AMBIENT = 0.06, DIFFUSE = 0.8, GAMMA = 1.4, SHINE = 32, SPECULAR = 0.3, PATTERN = 0.3;
const EASE = 0.08;

/** The caption's words (the first a link to the run on the page), what it says after a round, and the rules' table. */
const CAPTION = ["run", "detect", "correlate", "one incident"];
const REAL = "open the run →";
const RULES = ["known hash", "unit from /tmp", "beacon monitor"];
const TALLY = { wide: ["1 of 4 copies", "4 of 4 copies", "1 incident"], narrow: ["1 of 4", "4 of 4", "1 incident"] };
const TYPE_CPS = 40;

/** The round, in seconds from its start. Run: the copies come in, SPAWN apart, each DRIFT long. */
const SPAWN = 0.45, DRIFT = 1.3;
/** Detect: a copy every DETECT_STEP, its ring RING long; the hash rule as the ring starts, the behaviour rule BEHAVIOUR later. */
const T_DETECT = 3.0, DETECT_STEP = 0.7, RING = 0.5, BEHAVIOUR = 0.35;
/** Correlate: each copy's beacon line drawn LINK_DRAW long, LINK_STEP apart; the incident opens
 * with the second copy's (the monitor's threshold is two new hashes), the others join it. */
const T_CORR = T_DETECT + 4 * DETECT_STEP + 0.3, LINK_STEP = 0.6, LINK_DRAW = 0.45;
const OPENS = 1;
const T_OPEN = T_CORR + OPENS * LINK_STEP + LINK_DRAW;
/** One incident: the copies run into it, MERGE_STEP apart, each MERGE long. */
const T_ONE = T_CORR + 4 * LINK_STEP + 0.5, MERGE = 1.0, MERGE_STEP = 0.2;
const T_END = T_ONE + 3 * MERGE_STEP + MERGE + 0.4;
/** After a round: the link says where the run is for REST; the next round of its own a while later.
 * The first, FIRST after the scene is first drawn; a new round shrinks the last one's incident for FADE. */
const REST = 8, FIRST = 1.2, FADE = 0.5;

const clamp01 = (x: number): number => Math.max(0, Math.min(1, x));
const easeOut = (x: number): number => 1 - (1 - x) ** 3;
const easeIn = (x: number): number => x * x;
type V3 = [number, number, number];
const norm = ([x, y, z]: V3): V3 => { const l = Math.hypot(x, y, z) || 1; return [x / l, y / l, z / l]; };

export function mountScene(host: HTMLElement, still: boolean): () => void {
  const el = document.createElement("div");
  el.className = "lab-scene";
  const scene = document.createElement("div");
  scene.className = "lab-scene__scene";
  scene.setAttribute("aria-hidden", "true");
  const pres = LAYERS.map((l) => {
    const p = document.createElement("pre");
    p.className = `lab-scene__l lab-scene__${l}`;
    p.append(document.createTextNode(""));
    scene.append(p);
    return p;
  });
  const shownText = LAYERS.map(() => "");
  // The caption, its first word the link to the run on the page, the pause control at its end.
  const cap = document.createElement("p");
  cap.className = "lab-scene__cap";
  const link = document.createElement("a");
  link.className = "lab-scene__cap-0";
  link.href = "#replay";
  const capSpans: HTMLElement[] = [link, ...[1, 2, 3].map((i) => { const s = document.createElement("span"); s.className = `lab-scene__cap-${i}`; return s; })];
  CAPTION.forEach((w, i) => {
    capSpans[i].textContent = w;
    if (i) { const g = document.createElement("span"); g.className = "lab-scene__gap"; g.textContent = " ▸ "; cap.append(g); }
    cap.append(capSpans[i]);
  });
  const pause = document.createElement("button");
  pause.type = "button";
  pause.className = "lab-scene__pause";
  cap.append(pause);
  // The rules' table: a row a rule, a mark a copy, what it came to at the row's end.
  const table = document.createElement("pre");
  table.className = "lab-scene__rules";
  table.setAttribute("aria-hidden", "true");
  const marks: HTMLSpanElement[][] = [], tallies: HTMLSpanElement[] = [];
  RULES.forEach((name, r) => {
    const label = document.createElement("span");
    label.className = "lab-scene__rule";
    label.textContent = name.padEnd(16);
    table.append(label);
    marks.push(COPIES.map((_, c) => { const m = document.createElement("span"); m.className = "lab-scene__mark"; m.textContent = "·"; table.append(c ? " " : "", m); return m; }));
    const t = document.createElement("span");
    t.className = "lab-scene__tally";
    tallies.push(t);
    table.append("  ", t, r < RULES.length - 1 ? "\n" : "");
  });
  const markShown = marks.map((row) => row.map(() => ""));
  el.append(scene, cap, table);
  host.append(el);

  // ---------- size: beside the words where the screen is wide, under them where it is not ----------
  let W = 0, H = 0, form: "wide" | "narrow" = "wide";
  const buf: Uint16Array[] = []; // per layer, a character code per cell, 0 for none
  let rect = { left: 0, top: 0, width: 1, height: 1 }; // the scene on screen, kept from a scroll or a resize
  const place = (): void => { const b = scene.getBoundingClientRect(); rect = { left: b.left, top: b.top, width: b.width || 1, height: b.height || 1 }; };
  function size(): void {
    const cs = getComputedStyle(document.documentElement);
    const total = Math.floor(gridWidth() / CELL_W);
    const left = parseInt(cs.getPropertyValue("--left")) || 0, cols = parseInt(cs.getPropertyValue("--cols")) || 40;
    // Beside the words (74 columns with their gap) when at least 48 columns are left to the
    // viewport's edge, eight of them kept clear; the scene takes up to 64. Under the words otherwise,
    // 48 columns; not on a phone's measure, where it would take the eye from what the page is about
    // (the observer below then finds it off screen and draws nothing).
    const room = total - left - 74 - 8;
    const side = room >= 48;
    W = side ? Math.min(64, room) : 48;
    W -= W % 2;
    H = Math.round(W * 0.3125);
    form = W >= 56 ? "wide" : "narrow";
    el.classList.toggle("lab-scene--side", side);
    el.hidden = !side && cols < 60;
    el.style.setProperty("--scene-w", `${W * CELL_W}px`);
    el.style.setProperty("--scene-h", `${H}`);
    host.style.setProperty("--scene-rows", side ? String(H + 4) : "0");
    buf.length = 0;
    for (let i = 0; i < LAYERS.length; i++) buf.push(new Uint16Array(W * H));
    shownText.fill("\u0000");
    tallyShown.fill("\u0000");
    place();
  }

  // ---------- the state ----------
  let t0 = performance.now(), last = -1, raf = 0, on = !still, seen = false, held = false, heldAt = 0;
  const light: V3 = [-0.5, 0.5, 0.7];
  const want: V3 = [...light] as V3;
  let pointer: [number, number] | null = null; // the pointer's last place, client px
  /** The round under way (its start, in scene seconds) and whether the one before it ended with an incident. */
  let round: number | null = null, prevDone = false, nextRound = FIRST, real = 0, shown = -2;
  const tallyShown = ["", "", ""];
  size();

  const clear = (i: number): void => { for (const b of buf) b[i] = 0; };
  const layerOf = (i: number): number => { for (let l = 0; l < buf.length; l++) if (buf[l][i]) return l; return -1; };
  /** A cell inside the VM's edge. */
  const inside = (r: number, c: number): boolean => r >= 1 && r < H - 1 && c >= 1 && c < W - 1;
  const put = (layer: number, r: number, c: number, ch: string): void => { if (r < 0 || r >= H || c < 0 || c >= W) return; const i = r * W + c; clear(i); buf[layer][i] = ch.charCodeAt(0); };
  const text = (layer: number, r: number, c: number, s: string): void => { for (let k = 0; k < s.length; k++) put(layer, r, c + k, s[k]); };

  /** Where things are: the address (the incident to be) at the middle, the copies round it. */
  const nodeAt = (): [number, number] => [W / 2, H / 2];
  const station = (i: number): [number, number] => [W / 2 + QUARTER[i][0] * W * 0.3, H / 2 + QUARTER[i][1] * H * 0.25];
  const entry = (i: number, ry: number): [number, number] => {
    const [x, y] = station(i);
    return FROM[i] === "left" ? [-2 * ry, y] : FROM[i] === "right" ? [W + 2 * ry, y] : FROM[i] === "top" ? [x, -ry] : [x, H + ry];
  };

  // ---------- one frame ----------
  function draw(t: number): void {
    const sec = (t - t0) / 1000;
    if (round === null && !still && sec >= nextRound) begin(sec);
    const p = round === null ? Infinity : sec - round;
    // The light: where the pointer is, or circling slowly on its own.
    if (pointer) aim(pointer[0], pointer[1]);
    else { want[0] = Math.cos(sec * 0.3) * 0.7 - 0.1; want[1] = 0.45 + Math.sin(sec * 0.3) * 0.3; want[2] = 0.7; }
    for (let i = 0; i < 3; i++) light[i] += (want[i] - light[i]) * EASE;
    const L = norm(light), half = norm([L[0], L[1], L[2] + 1]);
    for (const b of buf) b.fill(0);

    const ry = Math.max(1.6, H * 0.13), nr = Math.max(2, H * 0.16);
    const [nx, ny] = nodeAt();
    // Each copy this frame: where it is, how big, its tone (0 green, 1 caught, 2 tied to the incident), or gone.
    const copies = COPIES.map((_, i) => {
      const arrive = (p - i * SPAWN) / DRIFT;
      if (!(arrive >= 0) || round === null) return null;
      const merge = clamp01((p - T_ONE - i * MERGE_STEP) / MERGE);
      if (merge >= 1) return null;
      const [ex, ey] = entry(i, ry), [sx, sy] = station(i);
      const a = easeOut(clamp01(arrive)), m = easeIn(merge);
      let x = ex + (sx - ex) * a, y = ey + (sy - ey) * a;
      x += (nx - x) * m; y += (ny - y) * m;
      const tone = p >= tieAt(i) ? 2 : p >= T_DETECT + i * DETECT_STEP + RING ? 1 : 0;
      return { x, y, r: ry * (1 - 0.5 * m), tone, merge, arrive };
    });
    const merged = round === null ? (prevDone ? 4 : 0) : COPIES.filter((_, i) => p >= T_ONE + i * MERGE_STEP + MERGE).length;

    // The VM's edge, its name on it.
    for (let c = 0; c < W; c += 2) { put(LI.far, 0, c, "·"); put(LI.far, H - 1, c, "·"); }
    for (let r = 1; r < H - 1; r++) { put(LI.far, r, 0, "·"); put(LI.far, r, W - 1, "·"); }
    text(LI.wire, 0, 2, form === "wide" ? " lab-vm · isolated " : " lab-vm ");
    // The trails the copies leave coming in, gone a moment after they arrive.
    copies.forEach((cp, i) => {
      if (!cp || p > i * SPAWN + DRIFT + 0.8) return;
      const [ex, ey] = entry(i, ry);
      line(Math.max(0, Math.min(W - 1, ex)), Math.max(0, Math.min(H - 1, ey)), cp.x, cp.y, (r, c, _g, _s, k) => { if (inside(r, c) && (k & 1) === 0) put(LI.far, r, c, "·"); });
    });
    // The beacon lines, drawn from each copy to the address; red once the copy is in the incident.
    copies.forEach((cp, i) => {
      if (!cp) return;
      const k = clamp01((p - T_CORR - i * LINK_STEP) / LINK_DRAW);
      if (k <= 0) return;
      const layer = p >= tieAt(i) ? LI.threat : LI.detectDim;
      line(cp.x, cp.y, nx, ny, (r, c, g, s) => { if (s <= k && inside(r, c)) put(layer, r, c, LINES[g]); });
    });

    // The address, and the incident it becomes.
    const open = round !== null && p >= T_OPEN;
    const fading = round !== null && prevDone && p < FADE;
    if (open || fading || (round === null && prevDone)) {
      const grow = fading ? 1 - p / FADE : round === null ? 1 : easeOut(clamp01((p - T_OPEN) / 0.4));
      sphere(nx, ny, nr * (0.4 + 0.6 * grow) * (1 + 0.06 * merged) * (fading ? grow : 1), NODE_SEED, sec, 2, L, half);
    } else {
      // An address nothing has opened yet: a small dotted ring round a hollow dot.
      ring(nx, ny, nr * 0.6, 0.4, (r, c, k) => { if ((k & 1) === 0) put(LI.wire, r, c, "·"); }, true);
      put(LI.wire, Math.floor(ny), Math.floor(nx), "○");
    }
    // The copies over their lines.
    copies.forEach((cp, i) => { if (cp) sphere(cp.x, cp.y, cp.r, SEEDS[i], sec * 0.9 + i, cp.tone, L, half); });
    // A ring closing on each copy as the rules look at it.
    copies.forEach((cp, i) => {
      const k = (p - T_DETECT - i * DETECT_STEP) / RING;
      if (!cp || k < 0 || k > 1) return;
      ring(cp.x, cp.y, cp.r * (2.4 - 1.3 * easeOut(k)), 0.45, (r, c) => put(LI.detect, r, c, ":"), false);
    });
    // The incident opening: a ring out from it, amber; then a slow pulse, dim red, while it stands.
    if (open && p < T_OPEN + 0.7) ring(nx, ny, nr * (1.1 + 1.4 * easeOut((p - T_OPEN) / 0.7)), 0.45, (r, c) => put(LI.detect, r, c, ":"), false);
    const since = still ? -1 : open ? p - T_OPEN - 0.7 : round === null && prevDone ? sec : -1;
    if (since >= 0) {
      const k = (since % 1.8) / 1.4;
      if (k <= 1) ring(nx, ny, nr * (1.15 + 1.1 * k), 0.4, (r, c) => put(LI.threat, r, c, "·"), false);
    }
    // The beacons: a dot along each line, copy to address, while the copy is there to send it.
    copies.forEach((cp, i) => {
      if (!cp || still || cp.merge > 0 || p < T_CORR + i * LINK_STEP + LINK_DRAW) return;
      const s = (sec * 0.8 + i * 0.27) % 1;
      const r = Math.floor(cp.y + (ny - cp.y) * s), c = Math.floor(cp.x + (nx - cp.x) * s);
      if (!inside(r, c)) return;
      const l = layerOf(r * W + c);
      if (l === LI.threat || l === LI.detectDim || l < 0) put(LI.beacon, r, c, "∙");
    });

    // The labels: each copy's name and hash, typed in once it is in; the address's, under it.
    copies.forEach((cp, i) => {
      if (!cp || cp.merge > 0 || cp.arrive < 1) return;
      const { name, sha } = COPIES[i];
      const full = form === "wide" ? `${name} ${sha.slice(0, 4)}` : name;
      const n = Math.min(full.length, Math.floor((p - i * SPAWN - DRIFT) * TYPE_CPS));
      const [sx, sy] = station(i);
      const r = QUARTER[i][1] < 0 ? Math.floor(sy - ry) - 1 : Math.floor(sy + ry) + 1;
      const c = Math.max(2, Math.min(W - 2 - full.length, Math.round(sx - full.length / 2)));
      text(LI.name, r, c, full.slice(0, Math.min(n, name.length)));
      if (n > name.length + 1) text(LI.wire, r, c + name.length + 1, full.slice(name.length + 1, n));
    });
    const tied = round === null ? (prevDone ? 4 : 0) : COPIES.filter((_, i) => p >= tieAt(i)).length;
    const nodeLabel = tied ? (W >= 64 ? `one incident · ${tied} hashes` : "one incident") : fading ? "" : form === "wide" ? "lab beacon :8080" : ":8080";
    if (nodeLabel) text(tied ? LI.attack : LI.wire, Math.floor(ny + nr) + 1, Math.round(nx - nodeLabel.length / 2), nodeLabel);

    // The caption: the phase's word lit; after a round the link says where the run is, for a while.
    const ph = round === null ? -1 : p < T_DETECT ? 0 : p < T_CORR ? 1 : p < T_ONE ? 2 : p < T_END ? 3 : -1;
    if (round !== null && p >= T_END) { round = null; prevDone = true; real = sec + REST; nextRound = sec + REST + 4 + Math.random() * 4; }
    if (ph !== shown) { shown = ph; capSpans.forEach((s, i) => s.classList.toggle("on", i === ph)); }
    if (real && sec >= real) real = 0;
    const say = round === null && real ? REAL : CAPTION[0];
    if (link.textContent !== say) { link.textContent = say; cap.classList.toggle("lab-scene__cap--real", say === REAL); }
    // The rules' table, as the round has it.
    const pr = round === null ? (prevDone ? Infinity : -1) : p;
    COPIES.forEach((cp, i) => {
      const d = T_DETECT + i * DETECT_STEP;
      setMark(0, i, pr >= d ? (cp.byHash ? "hit" : "miss") : "");
      setMark(1, i, pr >= d + BEHAVIOUR ? "hit" : "");
      setMark(2, i, pr >= tieAt(i) ? "tie" : "");
    });
    const tallyAt = [T_DETECT + 3 * DETECT_STEP, T_DETECT + 3 * DETECT_STEP + BEHAVIOUR, tieAt(3)];
    tallyAt.forEach((at, r) => { const s = pr >= at ? TALLY[form][r] : ""; if (tallyShown[r] !== s) { tallyShown[r] = s; tallies[r].textContent = s; } });

    // Text out, one node a layer, only where it changed.
    for (let l = 0; l < LAYERS.length; l++) {
      const b = buf[l];
      let out = "";
      for (let r = 0; r < H; r++) {
        let end = 0;
        for (let c = W - 1; c >= 0; c--) if (b[r * W + c]) { end = c + 1; break; }
        for (let c = 0; c < end; c++) { const g = b[r * W + c]; out += g ? String.fromCharCode(g) : " "; }
        out += "\n";
      }
      if (out !== shownText[l]) { shownText[l] = out; (pres[l].firstChild as Text).data = out; }
    }
  }

  /** When copy i is tied to the incident: the monitor opens it at the second new hash, and the ones before are in it from then. */
  function tieAt(i: number): number { return i <= OPENS ? T_OPEN : T_CORR + i * LINK_STEP + LINK_DRAW; }
  function setMark(r: number, c: number, kind: "" | "hit" | "miss" | "tie"): void {
    if (markShown[r][c] === kind) return;
    markShown[r][c] = kind;
    const m = marks[r][c];
    m.textContent = kind === "hit" ? "✓" : kind === "miss" ? "✗" : kind === "tie" ? "●" : "·";
    m.className = kind ? `lab-scene__mark lab-scene__mark--${kind}` : "lab-scene__mark";
  }
  function begin(sec: number): void { round = sec; real = 0; nextRound = Infinity; }

  /** Where the light is wanted for a pointer at client (x, y): never from straight ahead, so the spheres keep their depth. */
  function aim(x: number, y: number): void {
    want[0] = Math.tanh(((x - (rect.left + rect.width / 2)) / rect.width) * 1.6) * 0.8;
    want[1] = Math.tanh(((rect.top + rect.height / 2 - y) / rect.height) * 1.6) * 0.6 + 0.2;
    want[2] = 0.7;
  }

  // ---------- rasterizing ----------
  /** A lit sphere of characters at (cx, cy), ry rows tall (twice that across, the cell being half as
   * wide as tall), its surface turned by `spin` and patterned by `seed`; green (0), caught (1) or the
   * incident's (2). Inside the VM's edge only. */
  function sphere(cx: number, cy: number, ry: number, seed: number[], spin: number, tone: number, L: V3, half: V3): void {
    if (ry < 0.4) return;
    const cs = Math.cos(spin * 0.5), sn = Math.sin(spin * 0.5);
    for (let r = Math.max(1, Math.floor(cy - ry)); r <= Math.min(H - 2, Math.ceil(cy + ry)); r++) {
      const v = (r + 0.5 - cy) / ry;
      for (let c = Math.max(1, Math.floor(cx - 2 * ry)); c <= Math.min(W - 2, Math.ceil(cx + 2 * ry)); c++) {
        const u = (c + 0.5 - cx) / (2 * ry);
        const d2 = u * u + v * v;
        if (d2 > 1) continue;
        const z = Math.sqrt(1 - d2), y = -v;
        const diff = Math.max(0, u * L[0] + y * L[1] + z * L[2]);
        const spec = Math.pow(Math.max(0, u * half[0] + y * half[1] + z * half[2]), SHINE);
        const tx = u * cs + z * sn, tz = -u * sn + z * cs;
        const tex = 1 - PATTERN + PATTERN * (0.5 + 0.5 * Math.sin(seed[0] * tx + seed[1] * y + seed[2] * tz + seed[3]));
        const val = Math.min(1, AMBIENT + Math.pow(diff, GAMMA) * DIFFUSE * tex + spec * SPECULAR);
        const g = Math.max(1, Math.min(7, Math.floor(val * 7.999)));
        let layer: number;
        if (tone === 0) { let s = 0; while (s < STEPS.length - 1 && val >= STEPS[s + 1]) s++; layer = GREENS[s]; }
        else if (tone === 1) layer = val >= STEPS[2] ? LI.detect : LI.detectDim;
        else layer = val >= STEPS[2] ? LI.attack : LI.threat;
        const i = r * W + c;
        clear(i);
        buf[layer][i] = RAMP.charCodeAt(g);
      }
    }
  }
  /** The cells of a ring rho rows out from (cx, cy) (twice that across), `width` rows thick, inside
   * the VM's edge; `any` puts it over whatever is there, otherwise only on empty cells and lines. */
  function ring(cx: number, cy: number, rho: number, width: number, set: (r: number, c: number, k: number) => void, any: boolean): void {
    let k = 0;
    for (let r = Math.max(1, Math.floor(cy - rho - 1)); r <= Math.min(H - 2, Math.ceil(cy + rho + 1)); r++) {
      for (let c = Math.max(1, Math.floor(cx - 2 * rho - 2)); c <= Math.min(W - 2, Math.ceil(cx + 2 * rho + 2)); c++) {
        const e = Math.hypot((c + 0.5 - cx) / 2, r + 0.5 - cy);
        if (Math.abs(e - rho) > width) continue;
        const l = layerOf(r * W + c);
        if (!any && l >= 0 && l !== LI.far && l !== LI.detectDim && l !== LI.threat) continue;
        set(r, c, k++);
      }
    }
  }
  /** A line between two points, a cell at a time along its longer axis, with the glyph of its run
   * through that cell (an index into LINES: ─ along a row, │ down a column, ╲ or ╱ where it changes
   * both); `s` is how far along the line the cell is (0 to 1), `k` which step. Neither end is drawn. */
  function line(x0: number, y0: number, x1: number, y1: number, set: (r: number, c: number, g: number, s: number, k: number) => void): void {
    const dx = x1 - x0, dy = y1 - y0;
    const steps = Math.max(1, Math.ceil(Math.max(Math.abs(dx), Math.abs(dy))));
    const down = (dx > 0) === (dy > 0);
    let pr = Math.floor(y0), pc = Math.floor(x0);
    for (let s = 1; s < steps; s++) {
      const r = Math.floor(y0 + (dy * s) / steps), c = Math.floor(x0 + (dx * s) / steps);
      const nr = Math.floor(y0 + (dy * (s + 1)) / steps), nc = Math.floor(x0 + (dx * (s + 1)) / steps);
      const g = r === pr && r === nr ? 0 : c === pc && c === nc ? 1 : down ? 2 : 3;
      if (r >= 0 && r < H && c >= 0 && c < W) set(r, c, g, s / steps, s);
      pr = r; pc = c;
    }
  }

  // ---------- the loop: 30 frames a second while on screen and in view; one frame when still ----------
  function tick(t: number): void {
    raf = 0;
    if (!on || !seen || held || document.hidden) return;
    if (t - last >= 1000 / FPS - 1) {
      last = t;
      performance.mark("lab-scene:start");
      draw(t);
      performance.measure("lab-scene", "lab-scene:start");
    }
    raf = requestAnimationFrame(tick);
  }
  const start = (): void => { if (!raf && on && seen && !held && !document.hidden) raf = requestAnimationFrame(tick); };
  const io = new IntersectionObserver((es) => { seen = es.some((e) => e.isIntersecting); if (seen) start(); });
  io.observe(el);
  const onVisible = (): void => { if (!document.hidden) start(); };
  document.addEventListener("visibilitychange", onVisible);
  // The pause control: the visitor's own, over and above reduced motion. Time stands still with it,
  // and so does the field behind the page (tui.css, html.ascii-held).
  const setHeld = (h: boolean): void => {
    if (h === held) return;
    held = h;
    pause.textContent = h ? "▶" : "‖";
    pause.setAttribute("aria-label", h ? "Play the animation" : "Pause the animation");
    pause.setAttribute("aria-pressed", h ? "true" : "false");
    document.documentElement.classList.toggle("ascii-held", h);
    if (h) heldAt = performance.now();
    else { t0 += performance.now() - heldAt; start(); }
  };
  pause.setAttribute("aria-label", "Pause the animation");
  pause.setAttribute("aria-pressed", "false");
  pause.textContent = "‖";
  pause.addEventListener("click", () => setHeld(!held));
  if (still) pause.hidden = true;
  // The light follows the pointer across the page; a click on the scene plays the round again, now.
  const onMove = (e: PointerEvent): void => { if (e.pointerType === "mouse") pointer = [e.clientX, e.clientY]; };
  const onClick = (): void => {
    if (still) return;
    setHeld(false);
    const now = (performance.now() - t0) / 1000;
    // An incident on screen (this round's opened, or the last one's) shrinks away as the new round begins.
    if (round !== null) prevDone = now - round >= T_OPEN;
    begin(now);
  };
  addEventListener("pointermove", onMove, { passive: true });
  scene.addEventListener("click", onClick);
  addEventListener("scroll", place, { passive: true });
  /** The one still frame: the four copies caught and tied to the one incident, the table filled in, the words that say so. */
  const stillFrame = (): void => {
    el.classList.add("lab-scene--still");
    round = (performance.now() - t0) / 1000 - (T_ONE - 0.05);
    draw(performance.now());
    capSpans.forEach((s, i) => s.classList.toggle("on", i === 3));
  };
  let width = innerWidth;
  const onResize = (): void => { if (innerWidth === width) return; width = innerWidth; size(); if (still) stillFrame(); };
  addEventListener("resize", onResize);
  if (still) stillFrame(); else start();

  return () => {
    on = false;
    if (raf) cancelAnimationFrame(raf);
    io.disconnect();
    document.removeEventListener("visibilitychange", onVisible);
    removeEventListener("pointermove", onMove);
    removeEventListener("scroll", place);
    removeEventListener("resize", onResize);
    document.documentElement.classList.remove("ascii-held");
    el.remove();
    host.style.removeProperty("--scene-rows");
  };
}
