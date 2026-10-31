// The lab's hero in ASCII mode (mounted by lab-page.ts as the mode's extras): the page's question as
// a scene of characters on the page's own cell grid, the landing page's way (its src/terminal/orb.ts:
// a small grid rebuilt from maths 30 times a second, text in a <pre> a colour), every part a plain
// frame on whole cells as the page's own are. An isolated VM, its frame titled; four copies of one
// program drift in through it from its four sides, each a small box with its name in it and its
// hash on its bottom edge; the address they will beacon to in a box at the middle.
//
// Then the page's story, in four phases, the caption's words lit in turn. Run: the copies come in.
// Detect: each copy's frame doubles (╔═╗) as the rules look at it, and the table under the scene
// marks what each rule made of it (the known hash catches the first copy only; the unit written from
// /tmp catches all four), the copy turning from green to amber. Correlate: each copy's beacon line
// runs to the address, and at the second new hash the monitor opens an incident there, the copies
// tied to it turning red. One incident: the four copies run into it. A click plays the round again; after a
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

// ---------- the look ----------
/** The layers, each a <pre> of its own colour (lab.css): the VM's edge and the trails, the idle
 * address and the hashes, the names, five steps of green by brightness, the detection's amber and
 * its dim, the incident's red and its dim, and the beacons. */
const LAYERS = ["far", "wire", "name", "g0", "g1", "g2", "g3", "g4", "detect", "detectDim", "attack", "threat", "beacon"] as const;
type Layer = (typeof LAYERS)[number];
const LI = Object.fromEntries(LAYERS.map((l, i) => [l, i])) as Record<Layer, number>;
/** A frame's glyphs: plain, and doubled while the rules look at a copy or the incident opens. */
const PLAIN = "─│┌┐└┘", DOUBLE = "═║╔╗╚╝";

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

/** `normal`: in the normal look (the mode off), in the hero's card (lab.css), not on the grid. */
export function mountScene(host: HTMLElement, still: boolean, normal = false): () => void {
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
  function size(): void {
    const cs = getComputedStyle(document.documentElement);
    const total = Math.floor(gridWidth() / CELL_W);
    const cols = parseInt(cs.getPropertyValue("--cols")) || 40;
    // Beside the words from 1440 px (180 cells: the column's 120 and room either side of it), 64
    // columns flush with the column's right edge, the words keeping to the rest less two of gap
    // (lab.css). Under the words otherwise,
    // 48 columns; not on a phone's measure, where it would take the eye from what the page is about
    // (the observer below then finds it off screen and draws nothing).
    // In the normal look the stylesheet places the card, beside the words on a desktop and under them
    // on a tablet, the scene 48 columns in both; not on a phone.
    const side = !normal && total >= 180;
    W = side ? 64 : 48;
    W -= W % 2;
    H = Math.round(W * 0.3125);
    form = W >= 56 ? "wide" : "narrow";
    el.classList.toggle("lab-scene--side", side);
    host.classList.toggle("lab-scene-side", side);
    el.hidden = normal ? !matchMedia("(min-width: 760px)").matches : !side && cols < 60;
    el.style.setProperty("--scene-w", `${W * CELL_W}px`);
    el.style.setProperty("--scene-h", `${H}`);
    host.style.setProperty("--scene-rows", side ? String(H + 4) : "0");
    host.style.setProperty("--scene-cols", side ? String(W) : "0");
    buf.length = 0;
    for (let i = 0; i < LAYERS.length; i++) buf.push(new Uint16Array(W * H));
    shownText.fill("\u0000");
    tallyShown.fill("\u0000");
  }

  // ---------- the state ----------
  let t0 = performance.now(), last = -1, raf = 0, on = !still, seen = false, held = false, heldAt = 0;
  /** The round under way (its start, in scene seconds) and whether the one before it ended with an incident. */
  let round: number | null = null, prevDone = false, nextRound = FIRST, real = 0, shown = -2;
  const tallyShown = ["", "", ""];
  size();

  const clear = (i: number): void => { for (const b of buf) b[i] = 0; };
  /** A cell inside the VM's edge. */
  const inside = (r: number, c: number): boolean => r >= 1 && r < H - 1 && c >= 1 && c < W - 1;
  const put = (layer: number, r: number, c: number, ch: string): void => { if (r < 0 || r >= H || c < 0 || c >= W) return; const i = r * W + c; clear(i); buf[layer][i] = ch.charCodeAt(0); };
  const text = (layer: number, r: number, c: number, s: string): void => { for (let k = 0; k < s.length; k++) put(layer, r, c + k, s[k]); };



  /** A frame `h` rows by `w` columns from (r0, c0) in `layer`, doubled when `dbl`; inside the VM's
   * edge only, so a copy coming in passes through it. */
  const frame = (layer: number, r0: number, c0: number, h: number, w: number, dbl = false): void => {
    const g = dbl ? DOUBLE : PLAIN, r1 = r0 + h - 1, c1 = c0 + w - 1;
    const at = (r: number, c: number, ch: string): void => { if (inside(r, c)) put(layer, r, c, ch); };
    for (let c = c0 + 1; c < c1; c++) { at(r0, c, g[0]); at(r1, c, g[0]); }
    for (let r = r0 + 1; r < r1; r++) { at(r, c0, g[1]); at(r, c1, g[1]); }
    at(r0, c0, g[2]); at(r0, c1, g[3]); at(r1, c0, g[4]); at(r1, c1, g[5]);
  };
  /** Words from (r, c) in `layer`, inside the VM's edge only. */
  const words = (layer: number, r: number, c: number, s: string): void => { for (let k = 0; k < s.length; k++) if (inside(r, c + k)) put(layer, r, c + k, s[k]); };
  /** The address's box: as wide as its longest words, at the middle. */
  const addr = (): { r: number; c: number; w: number } => { const w = (W >= 64 ? 23 : 12) + 4; return { r: Math.round(H / 2) - 1, c: Math.round(W / 2 - w / 2), w }; };
  /** Where things are: the address (the incident to be) at the middle, the copies round it. */
  const station = (i: number): [number, number] => [W / 2 + QUARTER[i][0] * W * 0.3, H / 2 + QUARTER[i][1] * H * 0.25];
  const entry = (i: number, w: number): [number, number] => {
    const [x, y] = station(i);
    return FROM[i] === "left" ? [-w / 2, y] : FROM[i] === "right" ? [W + w / 2, y] : FROM[i] === "top" ? [x, -2] : [x, H + 1];
  };

  // ---------- one frame ----------
  function draw(t: number): void {
    const sec = (t - t0) / 1000;
    if (round === null && !still && sec >= nextRound) begin(sec);
    const p = round === null ? Infinity : sec - round;
    for (const b of buf) b.fill(0);

    const a = addr(), ac = Math.round(W / 2);
    // Each copy this frame: its box's top left and width, its tone (0 green, 1 caught, 2 tied to the
    // incident), or gone.
    const copies = COPIES.map(({ name }, i) => {
      const arrive = (p - i * SPAWN) / DRIFT;
      if (!(arrive >= 0) || round === null) return null;
      const merge = clamp01((p - T_ONE - i * MERGE_STEP) / MERGE);
      if (merge >= 1) return null;
      const w = name.length + 4;
      const [ex, ey] = entry(i, w), [sx, sy] = station(i);
      const k = easeOut(clamp01(arrive)), m = easeIn(merge);
      let x = ex + (sx - ex) * k, y = ey + (sy - ey) * k;
      x += (W / 2 - x) * m; y += (H / 2 - y) * m;
      const tone = p >= tieAt(i) ? 2 : p >= T_DETECT + i * DETECT_STEP + RING ? 1 : 0;
      return { r: Math.round(y) - 1, c: Math.round(x - w / 2), w, tone, merge, arrive };
    });

    // The VM's frame, its name on it.
    for (let c = 0; c < W; c++) { put(LI.far, 0, c, c === 0 ? "┌" : c === W - 1 ? "┐" : "─"); put(LI.far, H - 1, c, c === 0 ? "└" : c === W - 1 ? "┘" : "─"); }
    for (let r = 1; r < H - 1; r++) { put(LI.far, r, 0, "│"); put(LI.far, r, W - 1, "│"); }
    text(LI.wire, 0, 2, form === "wide" ? " lab-vm · isolated " : " lab-vm ");
    // The beacon lines: from each copy's side across to the address's column, then down (or up) to
    // its frame, an arrowhead there; red once the copy is in the incident.
    const ways = copies.map((cp, i) => {
      if (!cp || cp.merge > 0) return null;
      const up = QUARTER[i][1] > 0, left = QUARTER[i][0] < 0;
      const row = cp.r + 1, col = ac + (left ? -2 : 2), to = up ? a.r + 3 : a.r - 1;
      const cells: [number, number][] = [];
      for (let c = left ? cp.c + cp.w : cp.c - 1; left ? c < col : c > col; c += left ? 1 : -1) cells.push([row, c]);
      const turn = cells.length;
      for (let r = row; up ? r >= to : r <= to; r += up ? -1 : 1) cells.push([r, col]);
      // Along the row, the turn, down (or up) the column, the head.
      const glyphs = cells.map((_, j) => (j === cells.length - 1 ? (up ? "▲" : "▼") : j < turn ? "─" : j > turn ? "│" : up ? (left ? "┘" : "└") : left ? "┐" : "┌"));
      return { cells, glyphs };
    });
    ways.forEach((way, i) => {
      if (!way) return;
      const k = clamp01((p - T_CORR - i * LINK_STEP) / LINK_DRAW);
      if (k <= 0) return;
      const layer = p >= tieAt(i) ? LI.threat : LI.detectDim, n = Math.ceil(k * way.cells.length);
      way.cells.slice(0, n).forEach(([r, c], j) => put(layer, r, c, way.glyphs[j]));
    });

    // The copies, a box each: green, amber once caught, red once tied; doubled while the rules look.
    copies.forEach((cp, i) => {
      if (!cp) return;
      const look = (p - T_DETECT - i * DETECT_STEP) / RING;
      const layer = cp.tone === 2 ? LI.attack : cp.tone === 1 ? LI.detect : LI.g1;
      frame(look >= 0 && look <= 1 ? LI.detect : layer, cp.r, cp.c, 3, cp.w, look >= 0 && look <= 1);
      // The name typed in once it is in, the hash on the bottom edge after it.
      if (cp.merge > 0 || cp.arrive < 1) return;
      const { name, sha } = COPIES[i];
      const n = Math.floor((p - i * SPAWN - DRIFT) * TYPE_CPS);
      words(LI.name, cp.r + 1, cp.c + 2, name.slice(0, n));
      if (form === "wide" && n > name.length) words(LI.wire, cp.r + 2, cp.c + 2, ` ${sha.slice(0, Math.min(4, n - name.length))} `);
    });

    // The address, and the incident it becomes: its frame red, doubled as it opens, pulsing while it
    // stands; drawn over the copies running into it.
    const open = round !== null && p >= T_OPEN;
    const fading = round !== null && prevDone && p < FADE;
    const incident = open || (round === null && prevDone);
    for (let r = a.r + 1; r < a.r + 2; r++) for (let c = a.c + 1; c < a.c + a.w - 1; c++) put(LI.far, r, c, " ");
    const since = still ? -1 : open ? p - T_OPEN - 0.7 : round === null && prevDone ? sec : -1;
    const pulse = since >= 0 && since % 1.8 < 0.9;
    frame(incident ? (open && p < T_OPEN + 0.7 ? LI.detect : pulse ? LI.threat : LI.attack) : fading ? LI.threat : LI.wire, a.r, a.c, 3, a.w, open && p < T_OPEN + 0.7);
    const tied = round === null ? (prevDone ? 4 : 0) : COPIES.filter((_, i) => p >= tieAt(i)).length;
    const nodeLabel = tied ? (W >= 64 ? `one incident · ${tied} hashes` : "one incident") : fading ? "" : form === "wide" ? "lab beacon :8080" : ":8080";
    if (nodeLabel) text(tied ? LI.attack : LI.wire, a.r + 1, Math.round(W / 2 - nodeLabel.length / 2), nodeLabel);

    // The beacons: a dot along each line, copy to address, while the copy is there to send it.
    ways.forEach((way, i) => {
      if (!way || still || p < T_CORR + i * LINK_STEP + LINK_DRAW) return;
      const [r, c] = way.cells[Math.floor(((sec * 0.8 + i * 0.27) % 1) * (way.cells.length - 1))];
      put(LI.beacon, r, c, "●");
    });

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
  // A click on the scene plays the round again, now.
  const onClick = (): void => {
    if (still) return;
    setHeld(false);
    const now = (performance.now() - t0) / 1000;
    // An incident on screen (this round's opened, or the last one's) shrinks away as the new round begins.
    if (round !== null) prevDone = now - round >= T_OPEN;
    begin(now);
  };
  scene.addEventListener("click", onClick);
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
    removeEventListener("resize", onResize);
    document.documentElement.classList.remove("ascii-held");
    el.remove();
    host.style.removeProperty("--scene-rows");
    host.style.removeProperty("--scene-cols");
    host.classList.remove("lab-scene-side");
  };
}
