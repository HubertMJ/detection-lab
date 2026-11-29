import { expect, test, type Page } from "@playwright/test";
import { watch } from "./ascii-audit";

// The hero's scene in ASCII mode (src/tui/hero.ts): four copies of one program on an isolated VM,
// caught by the rules and tied into one incident, in characters. Layout: beside the title where the
// screen is wide, under the words on a laptop, not shown on a phone; on the cell grid, never past the
// viewport's edge, never over the figure under it. Motion: 30 frames a second while on screen, none
// off screen, in a hidden tab or paused, one still frame under reduced motion. Cost: a frame's maths
// well under the budget and no long task, on a desktop scrolling, and none of it on a slow phone.
// Story: a click plays the round through its phases, the rules' table fills in as the page says it
// should (the hash rule catches one copy, the behaviour all four, the monitor ties them into one
// incident), and the link then leads to the run on the page.

const LAPTOPS: [number, number][] = [[1280, 800], [1440, 900], [1920, 1080], [2560, 1440]];
const PHONES: [number, number][] = [[360, 780], [390, 844]];

const frames = (page: Page) => page.evaluate(() => performance.getEntriesByName("lab-scene").length);
const phase = (page: Page) => page.evaluate(() => document.querySelector(".lab-scene__cap .on")?.className.match(/cap-(\d)/)?.[1] ?? "");
const marks = (page: Page) => page.locator(".lab-scene__mark").evaluateAll((ms) => ms.map((m) => `${m.textContent}${m.className.match(/--(\w+)/)?.[1] ?? ""}`));
/** The table complete: the hash rule catches copy 1 and misses the rest; the unit from /tmp catches all four; the monitor ties all four. */
const TABLE = ["✓hit", "✗miss", "✗miss", "✗miss", "✓hit", "✓hit", "✓hit", "✓hit", "●tie", "●tie", "●tie", "●tie"];

async function openScene(page: Page): Promise<void> {
  await page.goto("/lab/?ascii=1");
  await expect(page.locator(".lab-scene__scene")).toBeVisible();
  await expect(page.locator(".lab-scene__far")).not.toHaveText("");
}

test.describe("the hero's scene in ASCII mode", () => {
  test("beside the title on a wide screen, under the words on a laptop, on the grid, clear of the figure, at 1280, 1440, 1920 and 2560", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "the desktop profile");
    for (const [w, h] of LAPTOPS) {
      await page.setViewportSize({ width: w, height: h });
      await openScene(page);
      const l = await page.evaluate(() => {
        const r = (s: string) => document.querySelector(s)!.getBoundingClientRect();
        const el = r(".lab-scene"), scene = r(".lab-scene__scene"), wrap = r(".lab-hero .wrap"), head = r(".lab-hero__head");
        const cols = Math.max(...[...document.querySelectorAll(".lab-scene__l")].flatMap((p) => (p.textContent ?? "").split("\n").map((row) => [...row].length)));
        const rows = Math.max(...[...document.querySelectorAll(".lab-scene__l")].map((p) => (p.textContent ?? "").split("\n").length - 1));
        const cap = document.querySelector<HTMLElement>(".lab-scene__cap")!, table = document.querySelector<HTMLElement>(".lab-scene__rules")!;
        return { col: Number(getComputedStyle(document.documentElement).getPropertyValue("--col")),
          scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth, side: document.querySelector(".lab-scene")!.classList.contains("lab-scene--side"),
          left: el.left, right: el.right, top: el.top, bottom: el.bottom, width: scene.width, height: scene.height, wrapLeft: wrap.left, headTop: head.top,
          leadBottom: r("#lab-lead").bottom, leadRight: r("#lab-lead").right, titleRight: Math.max(...[...document.querySelector("#lab-title")!.getClientRects()].map((x) => x.right)),
          figureTop: r("#lab-diagram").top, cols, rows,
          capFits: cap.scrollWidth <= cap.clientWidth + 1, tableFits: table.scrollWidth <= table.clientWidth + 1 && table.scrollHeight <= table.clientHeight + 1,
        };
      });
      expect(l.scrollW, `${w}: no horizontal overflow`).toBeLessThanOrEqual(l.clientW);
      expect(l.right, `${w}: the scene keeps clear of the edge`).toBeLessThanOrEqual(w - (l.side ? 64 : 0));
      expect(l.left % 8, `${w}: on a column`).toBe(0);
      expect((l.top - l.headTop) % 16, `${w}: on a row`).toBe(0);
      expect(l.width % 8, `${w}: whole cells across`).toBe(0);
      expect(l.height % 16, `${w}: whole rows down`).toBe(0);
      expect(l.cols * 8, `${w}: no row of the drawing wider than the scene`).toBeLessThanOrEqual(l.width);
      expect(l.rows * 16, `${w}: no more rows than the scene`).toBeLessThanOrEqual(l.height);
      expect(l.capFits, `${w}: the caption fits its row`).toBe(true);
      expect(l.tableFits, `${w}: the table fits its rows`).toBe(true);
      expect(l.figureTop, `${w}: the figure under the scene, not under it in z`).toBeGreaterThanOrEqual(l.bottom);
      if (w >= 1440) {
        expect(l.side, `${w}: beside the title`).toBe(true);
        expect(Math.round(l.right), `${w}: flush with the column's right edge`).toBe(l.wrapLeft + l.col * 8);
        expect(l.top, `${w}: its top on the eyebrow's row`).toBe(l.headTop);
        expect(l.left, `${w}: clear of the lead`).toBeGreaterThanOrEqual(l.leadRight);
        expect(l.left, `${w}: clear of the title`).toBeGreaterThanOrEqual(l.titleRight);
      } else {
        expect(l.side, `${w}: under the words`).toBe(false);
        expect(l.top, `${w}: below the lead`).toBeGreaterThanOrEqual(l.leadBottom);
      }
    }
  });

  test("not shown on a phone, nothing drawn for it, and nothing wider than the screen, at 360, 390 and the Pixel 7's 412", async ({ page }) => {
    test.skip(test.info().project.name !== "phone", "the phone profile");
    for (const size of [...PHONES, null]) {
      if (size) await page.setViewportSize({ width: size[0], height: size[1] });
      await page.goto("/lab/?ascii=1");
      await page.waitForFunction(() => document.documentElement.classList.contains("ascii"));
      await page.waitForTimeout(600);
      const s = await page.evaluate(() => { const o = document.querySelector<HTMLElement>(".lab-scene"); return { mounted: !!o, shown: !!o && !o.hidden && o.getBoundingClientRect().height > 0, rows: getComputedStyle(document.querySelector(".lab-hero__head")!).minHeight }; });
      const at = size ? size[0] : "pixel 7";
      expect(s.mounted, `${at}: mounted with the mode`).toBe(true);
      expect(s.shown, `${at}: no scene on a phone`).toBe(false);
      expect(s.rows, `${at}: no room kept for it`).toBe("0px");
      expect(await frames(page), `${at}: no frame drawn`).toBe(0);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), `${at}: no horizontal overflow`).toBe(true);
    }
  });

  test("it draws thirty frames a second on screen, none off screen, in a hidden tab, or paused", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "no scene on a phone");
    await openScene(page);
    await page.waitForTimeout(500);
    const a = await frames(page);
    await page.waitForTimeout(1000);
    const b = await frames(page);
    expect(b - a, "frames in a second on screen").toBeGreaterThanOrEqual(24);
    expect(b - a).toBeLessThanOrEqual(32);
    // Paused by the visitor: nothing drawn, the field behind the page still too.
    await page.locator(".lab-scene__pause").click();
    await expect(page.locator(".lab-scene__pause")).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator("html")).toHaveClass(/ascii-held/);
    await page.waitForTimeout(300);
    const c = await frames(page);
    await page.waitForTimeout(800);
    expect(await frames(page), "frames while paused").toBe(c);
    expect(await page.evaluate(() => document.getAnimations().filter((x) => (x.effect as KeyframeEffect).target === document.body).every((x) => x.playState === "paused")), "the field paused").toBe(true);
    await page.locator(".lab-scene__pause").click();
    await page.waitForTimeout(500);
    expect(await frames(page), "frames once played again").toBeGreaterThan(c + 5);
    // Off screen: nothing drawn.
    await page.locator("#generator").evaluate((el) => el.scrollIntoView({ block: "start", behavior: "instant" }));
    await page.waitForTimeout(400);
    const d = await frames(page);
    await page.waitForTimeout(800);
    expect(await frames(page), "frames off screen").toBe(d);
    // Back on screen, then a hidden tab: nothing drawn.
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(400);
    expect(await frames(page), "frames back on screen").toBeGreaterThan(d);
    await page.evaluate(() => { Object.defineProperty(document, "hidden", { value: true, configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
    await page.waitForTimeout(200);
    const e = await frames(page);
    await page.waitForTimeout(800);
    expect(await frames(page), "frames in a hidden tab").toBeLessThanOrEqual(e + 1);
  });

  /** Frame times, the scene's own cost and long tasks over a stretch at rest and a scroll. */
  async function cost(page: Page, touch: boolean) {
    await page.evaluate(() => {
      const w = window as unknown as { __perf: { long: number[]; frames: number[] } };
      w.__perf = { long: [], frames: [] };
      new PerformanceObserver((l) => { for (const e of l.getEntries()) w.__perf.long.push(Math.round(e.duration)); }).observe({ type: "longtask" });
      let last = performance.now();
      const tick = (t: number): void => { w.__perf.frames.push(t - last); last = t; requestAnimationFrame(tick); };
      requestAnimationFrame(tick);
      performance.clearMeasures("lab-scene");
    });
    await page.waitForTimeout(2000);
    if (touch) {
      const cdp = await page.context().newCDPSession(page);
      for (let k = 0; k < 4; k++) {
        await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: 200, y: 600 }] });
        for (let i = 1; i <= 16; i++) { await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: 200, y: 600 - i * 24 }] }); await page.waitForTimeout(8); }
        await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        await page.waitForTimeout(200);
      }
    } else for (let i = 0; i < 12; i++) { await page.mouse.wheel(0, 120); await page.waitForTimeout(16); }
    return page.evaluate(() => {
      const w = window as unknown as { __perf: { long: number[]; frames: number[] } };
      const f = w.__perf.frames.slice(3);
      const own = performance.getEntriesByName("lab-scene").map((e) => e.duration);
      return { frames: f.length, avg: f.reduce((a, b) => a + b, 0) / f.length, own: own.length, ownAvg: own.length ? own.reduce((a, b) => a + b, 0) / own.length : 0, ownMax: own.length ? Math.max(...own) : 0, long: w.__perf.long.filter((d) => d > 50) };
    });
  }

  test("a frame costs little on a desktop at 1920x1080, at rest and scrolling, with no long task", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "the desktop profile");
    await page.setViewportSize({ width: 1920, height: 1080 });
    await openScene(page);
    await page.waitForTimeout(800);
    const p = await cost(page, false);
    console.log(`scene at 1920: ${p.own} frames drawn, maths ${p.ownAvg.toFixed(2)} ms (max ${p.ownMax.toFixed(2)}), page frame ${p.avg.toFixed(1)} ms, long tasks ${JSON.stringify(p.long)}`);
    expect(p.own, "frames drawn").toBeGreaterThan(40);
    expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(20);
    expect(p.ownAvg, `the scene's maths ${p.ownAvg.toFixed(2)} ms a frame`).toBeLessThan(8);
    expect(p.long, "long tasks").toEqual([]);
  });

  test("on a slow phone (a Pixel 7 at 4x) scrolling by touch, the scene costs nothing and there is no long task", async ({ page, browserName }) => {
    test.skip(test.info().project.name !== "phone" || browserName !== "chromium", "CPU throttling and touch input are CDP, on the phone profile");
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
    await page.goto("/lab/?ascii=1");
    await expect(page.locator(".lab-scene")).toBeAttached();
    await page.waitForTimeout(1200);
    const p = await cost(page, true);
    console.log(`scene on a phone x4: ${p.own} frames drawn, page frame ${p.avg.toFixed(1)} ms, long tasks ${JSON.stringify(p.long)}`);
    expect(p.own, "frames drawn for a scene not shown").toBe(0);
    expect(p.frames).toBeGreaterThan(30);
    expect(p.avg, `average frame ${p.avg.toFixed(1)} ms`).toBeLessThan(33);
    expect(p.long, "long tasks").toEqual([]);
  });

  test("under reduced motion it is one still frame: the copies caught and tied to the one incident, the table filled in", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "no scene on a phone");
    await page.emulateMedia({ reducedMotion: "reduce" });
    await openScene(page);
    await page.waitForTimeout(600);
    const scene = page.locator(".lab-scene__scene");
    const a = (await scene.screenshot()).toString("base64");
    const n = await frames(page);
    await page.waitForTimeout(2200);
    expect((await scene.screenshot()).toString("base64"), "the same frame two seconds later").toBe(a);
    expect(await frames(page), "no frame drawn since").toBe(n);
    expect(n).toBeLessThanOrEqual(2);
    await expect(page.locator(".lab-scene__attack")).toContainText("one incident");
    await expect(page.locator(".lab-scene__name")).toContainText("update-helper");
    await expect(page.locator(".lab-scene__cap .on")).toHaveText("one incident");
    expect(await marks(page)).toEqual(TABLE);
    await expect(page.locator(".lab-scene__tally")).toHaveText([/1 of 4/, /4 of 4/, "1 incident"]);
    await expect(page.locator(".lab-scene__pause")).toBeHidden();
    expect(await page.evaluate(() => [...document.querySelectorAll(".lab-scene *")].flatMap((e) => e.getAnimations()).length)).toBe(0);
  });

  test("a click plays the round: the words light in order, the table fills in, the copies become one incident, and the link leads to the run", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "no scene on a phone");
    const errors = watch(page, (text, url) => url.includes("/cluster/api/lab/") && text.includes("404"));
    await page.setViewportSize({ width: 1920, height: 1080 });
    await openScene(page);
    // The round of its own is under way; a click, once it has reached the rules, plays it again from the start.
    await expect.poll(() => phase(page), { timeout: 8000 }).toBe("1");
    const box = (await page.locator(".lab-scene__scene").boundingBox())!;
    await page.mouse.click(box.x + box.width * 0.5, box.y + box.height * 0.5);
    await expect.poll(() => phase(page), { message: "back to the start" }).toBe("0");
    expect(await marks(page), "the table cleared").toEqual(Array(12).fill("·"));
    const seen: string[] = [];
    let table: string[] = [];
    const until = Date.now() + 15000;
    while (Date.now() < until) {
      const on = await phase(page);
      if (on && seen[seen.length - 1] !== on) seen.push(on);
      if (on === "3") table = await marks(page);
      if (!on && seen.length === 4) break;
      await page.waitForTimeout(80);
    }
    expect(seen, "the phases in order").toEqual(["0", "1", "2", "3"]);
    expect(table, "the table as the round leaves it").toEqual(TABLE);
    await expect(page.locator(".lab-scene__tally")).toHaveText(["1 of 4 copies", "4 of 4 copies", "1 incident"]);
    // The four copies are in the incident: no name left by a sphere, the incident's words under it.
    await expect(page.locator(".lab-scene__name")).toHaveText(/^\s*$/);
    await expect(page.locator(".lab-scene__attack")).toContainText("one incident · 4 hashes");
    // The link says where the run is, and the pause control stays at the row's end.
    const link = page.locator(".lab-scene__cap a");
    await expect(link).toHaveText("open the run →");
    await expect(link).toHaveAttribute("href", "#replay");
    const row = (await page.locator(".lab-scene__cap").boundingBox())!, btn = (await page.locator(".lab-scene__pause").boundingBox())!;
    expect(Math.round(btn.x + btn.width), "the pause at the row's end").toBe(Math.round(row.x + row.width));
    await link.click();
    await expect.poll(() => page.evaluate(() => Math.round(document.getElementById("replay")!.getBoundingClientRect().top))).toBeLessThan(200);
    expect(errors, "no error, no CSP or Trusted Types violation").toEqual([]);
  });

  test("no canvas and no WebGL while it plays", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "no scene on a phone");
    await page.addInitScript(() => {
      const w = window as unknown as { __gl: number };
      w.__gl = 0;
      const get = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, kind: string, ...rest: unknown[]) {
        if (/webgl/i.test(kind)) w.__gl++;
        return (get as (...a: unknown[]) => unknown).call(this, kind, ...rest);
      } as typeof get;
    });
    await openScene(page);
    await expect.poll(() => phase(page), { timeout: 12000 }).toBe("3");
    expect(await page.evaluate(() => ({ gl: (window as unknown as { __gl: number }).__gl, canvases: document.querySelectorAll("canvas").length }))).toEqual({ gl: 0, canvases: 0 });
  });

  test("it comes and goes with the mode, and leaves the normal hero as it was", async ({ page }) => {
    test.skip(test.info().project.name !== "desktop", "no scene on a phone");
    await page.goto("/lab/");
    // The normal look's own scene is in the hero's card (normal-scene.spec.ts); the mode's is the head's.
    await expect(page.locator(".lab-hero__head > .lab-scene")).toHaveCount(0);
    const before = await page.locator(".lab-hero").boundingBox();
    await page.keyboard.type("ascii");
    await expect(page.locator(".lab-scene__scene")).toBeVisible();
    await page.keyboard.type("ascii");
    await expect(page.locator(".lab-hero__head > .lab-scene")).toHaveCount(0);
    expect(await page.evaluate(() => ({ held: document.documentElement.classList.contains("ascii-held"), rows: document.querySelector<HTMLElement>(".lab-hero__head")!.style.getPropertyValue("--scene-rows") }))).toEqual({ held: false, rows: "" });
    expect(await page.locator(".lab-hero").boundingBox()).toEqual(before);
  });
});
