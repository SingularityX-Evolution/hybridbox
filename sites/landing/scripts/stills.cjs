'use strict';

// Remake the still-*.webp pictures: one for each state of each scene, drawn by the
// page's own code. Machines that cannot draw the scenes fast enough show these.
//
//   node sites/landing/scripts/stills.cjs                     all 28
//   node sites/landing/scripts/stills.cjs pool-waiting        only some
//   node sites/landing/scripts/stills.cjs --output /tmp/new   leave dist as it is
//
// Needs Playwright with Chromium. Without a graphics card one picture can take a minute or more.
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const landing = path.resolve(__dirname, '..');
const dist = path.join(landing, 'dist');

// Module, frame, width, height, pixels per CSS pixel, class, state.
const SCENES = {};
const sandbox = (name, state) => {
  for (const mac of [false, true]) {
    SCENES['sandbox-' + (mac ? 'mac-' : 'linux-') + name] = ['sandbox', '#use-picture', 760, 720, 2, 'SandboxPicture',
      {open: 0.5, exists: true, running: true, files: 1, changes: 0, ...(mac && {mac}), ...state}];
  }
};
sandbox('none', {exists: false, running: false, files: 0});
sandbox('created', {files: 0});
sandbox('project', {changes: 1});
sandbox('copied', {parcel: true});
sandbox('stopped', {running: false});
sandbox('deleted', {exists: false, running: false, kept: true});
for (const [name, open] of [['open', 1], ['closed', 0]]) {
  SCENES['architecture-' + name] = ['architecture', '#arch-picture .scene', 820, 800, 2, 'ArchitecturePicture', {open}];
}
for (const [name, on] of [['on', true], ['off', false]]) {
  SCENES['network-' + name] = ['network', '#network-picture', 1900, 560, 1.6, 'NetworkPicture', {on, running: on}];
}
for (let phase = 0; phase < 5; phase++) {
  SCENES['snapshots-wide-' + phase] = ['snapshots', '#snapshots-picture', 1300, 560, 1.7, 'SnapshotsPicture', {phase}];
  SCENES['snapshots-tall-' + phase] = ['snapshots', '#snapshots-picture', 390, 480, 3, 'SnapshotsPicture', {phase}];
}
SCENES['pool-waiting'] = ['pool', '#pool-picture', 700, 700, 2, 'PoolPicture', null];
SCENES['pool-taken'] = ['pool', '#pool-picture', 700, 700, 2, 'PoolPicture', 'claim'];

// In the page: set up one scene alone, in a frame of the given size.
async function stage([module, selector, width, height, , kind, state]) {
  const studio = await import('/scene.js');
  const scene = await import('/' + module + '.js');
  document.documentElement.classList.add('live');
  const frame = document.querySelector(selector);
  const root = frame.closest('figure');
  frame.style.cssText = 'position:fixed;left:0;top:0;margin:0;z-index:99;width:' + width + 'px;height:' + height + 'px';
  frame.querySelector('canvas').style.cssText = 'flex:none;width:' + width + 'px;height:' + height + 'px';
  await studio.openStudio();
  const picture = module === 'sandbox' ? new scene[kind](root, state) : new scene[kind](root);
  studio.addStage(picture.stage);
  if (state === 'claim') picture.claim();
  else if (module !== 'sandbox' && state) picture.set(state);
  window.picture = picture;
  await studio.startStudio();
}

// In the page: cut out the drawn part, fade the light on the floor towards the
// edges, and note where the cut lies as seen from the point the camera looks at.
function cut() {
  const {canvas, w, h, view, options} = window.picture.stage;
  const scale = canvas.width / w;
  const copy = (width, height) => Object.assign(document.createElement('canvas'), {width, height}).getContext('2d', {willReadFrequently: true});
  const whole = copy(canvas.width, canvas.height);
  whole.drawImage(canvas, 0, 0);
  const pixels = whole.getImageData(0, 0, canvas.width, canvas.height).data;
  let left = Infinity, top = Infinity, right = 0, bottom = 0;
  for (let y = 0; y < canvas.height; y += 2) for (let x = 0; x < canvas.width; x += 2) {
    if (pixels[(y * canvas.width + x) * 4 + 3] <= 20) continue;
    left = Math.min(left, x); right = Math.max(right, x);
    top = Math.min(top, y); bottom = Math.max(bottom, y);
  }
  const margin = Math.round(6 * scale);
  left = Math.max(0, left - margin); right = Math.min(canvas.width, right + margin);
  top = Math.max(0, top - margin); bottom = Math.min(canvas.height, bottom + margin);
  const width = right - left, height = bottom - top;
  const part = copy(width, height);
  part.drawImage(whole.canvas, -left, -top);
  const image = part.getImageData(0, 0, width, height);
  const reach = Math.max(1, Math.floor(width * 0.06));
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    const alpha = (y * width + x) * 4 + 3;
    if (image.data[alpha] >= 250) continue;
    const faded = image.data[alpha] * Math.min(1, Math.min(x, width - 1 - x, y, height - 1 - y) / reach);
    image.data[alpha] = Math.round(faded / 4) * 4; // fewer steps, much smaller files
  }
  part.putImageData(image, 0, 0);
  const css = value => Number((value / scale).toFixed(1));
  const distance = h / 2 / Math.tan((options.fov || 20) * Math.PI / 360) / view.px;
  return {
    data: part.canvas.toDataURL('image/webp', 0.75).split(',')[1],
    at: [Number(distance.toFixed(3)), Number(view.px.toFixed(2)), css(left - (w / 2 + view.ox) * scale),
      css(top - (h / 2 + view.oy) * scale), css(width), css(height)].join(' '),
  };
}

async function main() {
  const wanted = process.argv.slice(2);
  const option = wanted.indexOf('--output');
  const output = option < 0 ? dist : path.resolve(wanted.splice(option, 2)[1]);
  const unknown = wanted.filter(name => !SCENES[name]);
  if (unknown.length) throw new Error('Unknown: ' + unknown.join(', ') + '. Known: ' + Object.keys(SCENES).join(', '));
  fs.mkdirSync(output, {recursive: true});
  const server = spawn(process.env.PYTHON || 'python3', [path.join(landing, 'tests/serve.py')], {stdio: ['pipe', 'pipe', 'inherit']});
  let browser;
  try {
    const origin = await new Promise((resolve, reject) => {
      server.stdout.once('data', data => resolve(String(data).trim()));
      server.once('exit', code => reject(new Error('serve.py ended with ' + code)));
    });
    browser = await chromium.launch({executablePath: process.env.CHROME_PATH, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist']});
    for (const name of wanted.length ? wanted : Object.keys(SCENES)) {
      const page = await browser.newPage({viewport: {width: 1920, height: 900}});
      page.on('pageerror', error => console.error(name + ': ' + error.message));
      // The page's own start is not wanted here, only its modules.
      await page.route('**/app.js', route => route.fulfill({contentType: 'text/javascript', body: ''}));
      await page.goto(origin + '/?still&aa=4&dpr=' + SCENES[name][4]);
      await page.evaluate(stage, SCENES[name]);
      await page.waitForFunction(() => window.picture.stage.fine, null, {timeout: 15 * 60000, polling: 400});
      const {data, at} = await page.evaluate(cut);
      const file = 'still-' + name + '.webp';
      fs.writeFileSync(path.join(output, file), Buffer.from(data, 'base64'));
      console.log(file + '  data-at="' + at + '"');
      if (output === dist) {
        const index = path.join(dist, 'index.html');
        const html = fs.readFileSync(index, 'utf8');
        fs.writeFileSync(index, html.replace(new RegExp('(data-src="' + file + '" data-at=")[^"]*', 'g'), (_, before) => before + at));
      }
      await page.close();
    }
  } finally {
    await browser?.close();
    server.stdin.end();
  }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
