// visual-qa-check.mjs — QA visual real (A84/A94/A95/A96, auditoria
// quintupla 17/12/2026) sobre as paginas renderizadas dos templates
// de producao (scripts/render_qa_pages.py -> qa-dist/, dados
// ficticios, nenhum dado biometrico real).
//
// Em desktop 1440, tablet 768 e mobile 390, para acesso, cadastro,
// admin-login e dashboard:
//   - axe-core WCAG 2.1 AA: reprova violacao serious/critical
//   - console + pageerror + requestfailed: zero mensagens
//   - zero overflow horizontal (elementos fora da viewport nomeados)
//   - screenshot gravado em --out (regressao visual compara depois
//     contra tests/visual-baselines/ via scripts/visual_diff.py)
// Estados da UI exercitados de verdade:
//   carregando (loading): submit valido -> aria-busy + role=status
//   vazio (empty): logs/usuarios sem registros mostram o vazio
//   erro (error): flash de erro com role=alert e recuperacao
// Falha exit 1; sem navegador exit 2.
import { execSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFile, readdirSync, renameSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name, fallback) =>
  process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : fallback;
const outArg = arg("--out", null);
const outDir = outArg ?? mkdtempSync(join(tmpdir(), "srf-visual-qa-"));
mkdirSync(outDir, { recursive: true, mode: 0o700 });
// Diretorio de saida conferido (CodeQL js/insecure-temporary-file,
// 19/12/2026): sem symlink, dono e o processo atual e sem acesso de
// grupo/outros. Diretorio plantado por terceiro reprova fechado.
{
  const info = lstatSync(outDir);
  const donoOk = typeof process.getuid !== "function" || info.uid === process.getuid();
  if (!info.isDirectory() || info.isSymbolicLink() || !donoOk || (info.mode & 0o077) !== 0) {
    console.error(`ERRO: diretorio de saida inseguro: ${outDir}`);
    process.exit(2);
  }
}

const MIME = { ".html": "text/html; charset=utf-8", ".css": "text/css",
  ".js": "text/javascript", ".png": "image/png", ".svg": "image/svg+xml" };
const server = createServer((req, res) => {
  const path = decodeURIComponent(new URL(req.url, "http://127.0.0.1").pathname);
  const file = join(ROOT, "qa-dist", path === "/" ? "acesso.html" : path);
  if (!file.startsWith(join(ROOT, "qa-dist"))) { res.writeHead(403); res.end(); return; }
  readFile(file, (err, data) => {
    if (err) { res.writeHead(404); res.end("nao encontrado"); return; }
    res.writeHead(200, { "Content-Type": MIME[extname(file)] ?? "application/octet-stream" });
    res.end(data);
  });
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;

function findChrome() {
  if (process.env.CHROME_PATH && existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  const cache = join(homedir(), ".cache", "ms-playwright");
  try {
    for (const entry of readdirSync(cache)) {
      if (entry.startsWith("chromium_headless_shell-")) {
        const p = join(cache, entry, "chrome-headless-shell-linux64", "chrome-headless-shell");
        if (existsSync(p)) return p;
      }
      if (entry.startsWith("chromium-")) {
        const p = join(cache, entry, "chrome-linux", "chrome");
        if (existsSync(p)) return p;
      }
    }
  } catch { /* cache ausente */ }
  for (const name of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
    try {
      const found = execSync(`command -v ${name}`, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
      if (found) return found;
    } catch { /* proximo */ }
  }
  return null;
}

const executablePath = findChrome();
if (!executablePath) {
  console.error("ERRO: nenhum Chrome/Chromium encontrado (CHROME_PATH, cache Playwright ou PATH).");
  server.close();
  process.exit(2);
}
const axeSource = await import("node:fs").then((fs) =>
  fs.readFileSync(join(ROOT, "node_modules", "axe-core", "axe.min.js"), "utf8"));

let falhas = 0;
const checa = (nome, ok, detalhe = "") => {
  console.log(`${ok ? "OK  " : "FALHA"} ${nome}${detalhe ? ` — ${detalhe}` : ""}`);
  if (!ok) falhas += 1;
};

const VIEWPORTS = [
  { rotulo: "desktop", width: 1440, height: 900 },
  { rotulo: "tablet", width: 768, height: 1024 },
  { rotulo: "mobile", width: 390, height: 844 },
];
const PAGINAS = ["acesso", "cadastro", "admin-login", "dashboard"];

const browser = await chromium.launch({
  executablePath,
  args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run"],
});
try {
  for (const vp of VIEWPORTS) {
    for (const pagina of PAGINAS) {
      const page = await browser.newPage({ viewport: { width: vp.width, height: vp.height } });
      const mensagens = [];
      page.on("console", (msg) => mensagens.push(`console ${msg.type()}: ${msg.text()}`));
      page.on("pageerror", (err) => mensagens.push(`pageerror: ${err.message}`));
      page.on("requestfailed", (req) => mensagens.push(`requestfailed: ${req.url()}`));
      page.on("response", (res) => {
        if (res.status() >= 400) mensagens.push(`response ${res.status()}: ${res.url()}`);
      });
      await page.goto(`${base}/${pagina}.html`, { waitUntil: "load", timeout: 30000 });
      await page.evaluate(axeSource);
      const violacoes = await page.evaluate(async () => {
        const r = await window.axe.run(document, {
          runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
        });
        return r.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length }));
      });
      const graves = violacoes.filter((v) => v.impact === "serious" || v.impact === "critical");
      checa(`${vp.rotulo}/${pagina}: axe sem violacao grave`, graves.length === 0,
        violacoes.map((v) => `[${v.impact}] ${v.id} (${v.nodes})`).join(" "));
      const overflow = await page.evaluate(() => {
        const largura = document.documentElement.clientWidth;
        const fora = [...document.querySelectorAll("*")]
          .map((e) => ({ tag: e.tagName, cls: String(e.className).slice(0, 40),
            right: Math.round(e.getBoundingClientRect().right) }))
          .filter((e) => e.right > largura + 1)
          .slice(0, 5);
        return { px: document.documentElement.scrollWidth - largura, fora };
      });
      checa(`${vp.rotulo}/${pagina}: zero overflow horizontal`, overflow.px <= 1,
        `overflow=${overflow.px}px fora=${JSON.stringify(overflow.fora)}`);
      const shot = await page.screenshot({ type: "png", fullPage: false });
      const arquivo = join(outDir, `${pagina}-${vp.rotulo}-${vp.width}.png`);
      // Criacao exclusiva com nome imprevisivel e renomeacao atomica:
      // symlink plantado no destino nunca e seguido.
      const temporario = join(outDir, `.tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.png`);
      writeFileSync(temporario, shot, { mode: 0o600, flag: "wx" });
      renameSync(temporario, arquivo);
      checa(`${vp.rotulo}/${pagina}: screenshot nao-branco`, shot.length > 5000,
        `${arquivo} (${shot.length} bytes)`);
      checa(`${vp.rotulo}/${pagina}: console/pageerror silenciosos`,
        mensagens.length === 0, mensagens.join(" | "));
      await page.close();
    }
  }

  // --- Estados carregando / vazio / erro (desktop) ---
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const mensagens = [];
  page.on("console", (msg) => mensagens.push(`console ${msg.type()}: ${msg.text()}`));
  page.on("pageerror", (err) => mensagens.push(`pageerror: ${err.message}`));
  // erro: flash com role=alert
  await page.goto(`${base}/acesso-erro.html`, { waitUntil: "load" });
  const erro = await page.evaluate(() => {
    const alerta = document.querySelector('[role="alert"]');
    return Boolean(alerta && alerta.textContent.includes("nao reconhecido"));
  });
  checa("estado erro (error): flash role=alert visivel", erro);
  // vazio: logs e usuarios sem registros
  await page.goto(`${base}/logs-vazio.html`, { waitUntil: "load" });
  checa("estado vazio (empty): logs sem registros",
    await page.evaluate(() => document.body.textContent.includes("Nenhum registro encontrado")));
  await page.goto(`${base}/usuarios-vazio.html`, { waitUntil: "load" });
  checa("estado vazio (empty): usuarios sem cadastro",
    await page.evaluate(() => document.body.textContent.includes("Nenhum usuário cadastrado ainda")));
  // carregando: submit valido do admin-login anuncia e trava
  await page.goto(`${base}/admin-login.html`, { waitUntil: "load" });
  const carregando = await page.evaluate(() => {
    document.getElementById("username").value = "qa-ficticio";
    document.getElementById("password").value = "qa-ficticio";
    const form = document.querySelector("form");
    form.addEventListener("submit", (e) => e.preventDefault(), { once: true });
    form.requestSubmit();
    const status = form.querySelector('[role="status"]');
    const btn = form.querySelector('button[type="submit"]');
    return form.getAttribute("aria-busy") === "true" &&
      Boolean(status && status.textContent.includes("Carregando")) &&
      btn.disabled && btn.textContent.includes("Carregando");
  });
  checa("estado carregando (loading): aria-busy + role=status + botao travado", carregando);
  checa("estados: console/pageerror silenciosos", mensagens.length === 0, mensagens.join(" | "));
  await page.close();
} finally {
  await browser.close();
  server.close();
}
if (falhas > 0) {
  console.error(`VISUAL-QA NAO PASSA: ${falhas} falha(s).`);
  process.exit(1);
}
console.log("OK: axe, console zero, 3 viewports e estados carregando/vazio/erro.");
