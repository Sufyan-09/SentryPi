/* The appliance, built in code: a graphite case with a brass dial, in four layers.
 *
 *   base    the board that traffic crosses, with its two network ports
 *   learn   a field of pins, one per reading; the odd one out stands up
 *   explain a plate with the sentence the owner gets
 *   lid     the 24-hour ring and the brass dial the owner turns
 *
 * The scene is a pure function of scroll progress (setProgress) plus a small clock for the
 * traffic. It owns no scroll listener and no loop; landing.mjs calls render().
 * The case is an illustration of what the software does, not a photo of a product.
 */
import * as THREE from '/vendor/three.module.min.mjs';

const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const range = (v, a, b) => clamp((v - a) / (b - a));
const smooth = (t) => t * t * t * (t * (t * 6 - 15) + 10); // zero speed and acceleration at both ends
const mix = (a, b, t) => a + (b - a) * t;

/* Where each beat holds. Between holds the camera travels. */
export const HOLDS = [[0, 0.05], [0.2, 0.31], [0.4, 0.51], [0.6, 0.71], [0.81, 0.93]];

const W = 4.2;
const D = 2.9;
const GAP = 3.3; // distance between layers when apart
const LEVEL = { base: 0, learn: 1, explain: 2, lid: 3.5 }; // the lid clears the frame while the plate is read
const REST = { base: 0, learn: 0.34, explain: 0.5, lid: 0.66 }; // heights when closed

/* Camera per beat: where it looks (layer height is added) and from which offset. */
const SHOTS = [
  { layer: 'base', at: [0, 0.35, 0], from: [-3.9, 4.6, 7.4] },
  { layer: 'base', at: [0, 0.1, 0], from: [3.4, 3.2, 6.4] },
  { layer: 'learn', at: [0, 0.1, 0], from: [-3.3, 3.0, 6.2] },
  { layer: 'explain', at: [0, 0, 0], from: [0.5, 5.6, 5.2] },
  { layer: 'lid', at: [0, 0, 0], from: [0, 8.2, 3.1] },
];

function css(name) {
  return new THREE.Color(getComputedStyle(document.documentElement).getPropertyValue(name).trim());
}

function plateShape(w, d, r) {
  const s = new THREE.Shape();
  const x = w / 2;
  const y = d / 2;
  s.moveTo(-x + r, -y);
  s.lineTo(x - r, -y); s.absarc(x - r, -y + r, r, -Math.PI / 2, 0, false);
  s.lineTo(x, y - r); s.absarc(x - r, y - r, r, 0, Math.PI / 2, false);
  s.lineTo(-x + r, y); s.absarc(-x + r, y - r, r, Math.PI / 2, Math.PI, false);
  s.lineTo(-x, -y + r); s.absarc(-x + r, -y + r, r, Math.PI, Math.PI * 1.5, false);
  return s;
}

/** A slab lying flat, its top face at y = 0. */
function slab(shape, height, bevel = 0.025) {
  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: height - bevel * 2, bevelEnabled: true, bevelSize: bevel, bevelThickness: bevel, bevelSegments: 4, curveSegments: 20,
  });
  geo.rotateX(-Math.PI / 2);
  geo.translate(0, -height + bevel, 0);
  return geo;
}

/** Softboxes in a dark room: what the brass and graphite reflect. */
function studio(renderer) {
  const room = new THREE.Scene();
  room.background = new THREE.Color(0x07080a);
  const box = (x, y, z, w, h, power, tint = 0xffffff) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: new THREE.Color(tint).multiplyScalar(power), side: THREE.DoubleSide }));
    m.position.set(x, y, z);
    m.lookAt(0, 0, 0);
    room.add(m);
  };
  box(0, 9, 1, 9, 3.2, 7);
  box(-8, 4, 4, 2.2, 8, 5, 0xfff1dc);
  box(8, 3, -3, 1.6, 9, 6, 0xdfe8ff);
  box(0, 1.2, 10, 16, 2.6, 0.9);
  // The wide one behind: from the front, flat faces reflect it, so inlays stay legible.
  box(0, 6.5, -9, 20, 5.5, 1.55, 0xfff6e8);
  box(0, -8, 0, 12, 12, 0.12);
  const pmrem = new THREE.PMREMGenerator(renderer);
  const map = pmrem.fromScene(room, 0.03).texture;
  pmrem.dispose();
  return map;
}

/** Lettering as an inlay: the canvas is only an alpha mask, the metal shows through it. */
function inlay(draw, w, d, material) {
  const canvas = document.createElement('canvas');
  canvas.width = 2048;
  canvas.height = Math.round((2048 * d) / w);
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#000';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#fff';
  draw(ctx, canvas.width, canvas.height);
  const alpha = new THREE.CanvasTexture(canvas);
  alpha.anisotropy = 8;
  const m = material.clone();
  m.alphaMap = alpha;
  m.transparent = true;
  m.depthWrite = false;
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(w, d), m);
  mesh.rotation.x = -Math.PI / 2;
  mesh.position.y = 0.004;
  return mesh;
}

export async function createScene(canvas) {
  await Promise.all([
    document.fonts.load('560 100px Archivo'), document.fonts.load('500 40px "IBM Plex Mono"'),
  ]).catch(() => {});

  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  const brassColor = css('--accent-brass');
  const alarmColor = css('--status-crit');
  const paleColor = css('--text-primary');

  const scene = new THREE.Scene();
  scene.environment = studio(renderer);
  const graphite = new THREE.MeshStandardMaterial({ color: 0x31353c, metalness: 0.75, roughness: 0.42 });
  const graphiteDark = new THREE.MeshStandardMaterial({ color: 0x1b1e23, metalness: 0.6, roughness: 0.55 });
  const brass = new THREE.MeshStandardMaterial({ color: brassColor, metalness: 1, roughness: 0.26 });
  const hollow = new THREE.MeshStandardMaterial({ color: 0x060708, metalness: 0, roughness: 1 });

  const key = new THREE.DirectionalLight(0xfff4e4, 1.9);
  key.castShadow = true;
  key.shadow.mapSize.set(1024, 1024);
  Object.assign(key.shadow.camera, { left: -4, right: 4, top: 4, bottom: -4, near: 5.4, far: 12 });
  // `near` starts just above the layer in focus, so the layers lifted away cast nothing on it.
  key.shadow.radius = 6;
  key.shadow.bias = -0.0006;
  scene.add(key, key.target);

  const solid = (geo, mat, parent, cast = true) => {
    const mesh = new THREE.Mesh(geo, mat);
    mesh.castShadow = cast;
    mesh.receiveShadow = true;
    parent.add(mesh);
    return mesh;
  };
  const layers = {};
  for (const name of ['base', 'learn', 'explain', 'lid']) {
    layers[name] = new THREE.Group();
    scene.add(layers[name]);
  }

  /* ── base: ports, tracks, traffic ─────────────────────────────── */
  solid(slab(plateShape(W, D, 0.42), 0.5, 0.04), graphite, layers.base);
  const well = solid(slab(plateShape(W - 0.36, D - 0.36, 0.28), 0.04, 0.008), graphiteDark, layers.base, false);
  well.position.y = 0.012;
  for (const side of [-1, 1]) {
    const port = solid(new THREE.BoxGeometry(0.62, 0.3, 0.6), graphite, layers.base);
    port.position.set(side * (W / 2 - 0.52), 0.16, 0);
    const mouth = solid(new THREE.BoxGeometry(0.02, 0.19, 0.42), hollow, layers.base, false);
    mouth.position.set(side * (W / 2 - 0.2), 0.16, 0);
    const rim = solid(new THREE.BoxGeometry(0.03, 0.02, 0.6), brass, layers.base, false);
    rim.position.set(side * (W / 2 - 0.22), 0.315, 0);
  }
  const chip = solid(slab(plateShape(0.86, 0.86, 0.06), 0.12, 0.015), graphite, layers.base);
  chip.position.y = 0.13;
  const chipRing = solid(slab(plateShape(0.62, 0.62, 0.04), 0.02, 0.004), brass, layers.base, false);
  chipRing.position.y = 0.142;
  const chipFace = solid(slab(plateShape(0.57, 0.57, 0.035), 0.02, 0.004), graphiteDark, layers.base, false);
  chipFace.position.y = 0.147;

  // Eleven tracks fan out from each port and meet at the chip.
  const tracks = [];
  const X0 = W / 2 - 0.84;
  for (let i = -5; i <= 5; i += 1) {
    const zPort = i * 0.045;
    const zWide = i * 0.215;
    const zChip = i * 0.07;
    const half = [[X0, zPort], [X0 - 0.2 - Math.abs(i) * 0.035, zWide], [0.72 + Math.abs(i) * 0.03, zWide], [0.43, zChip]];
    const points = [...half.map(([x, z]) => new THREE.Vector3(-x, 0.03, z)), ...half.slice().reverse().map(([x, z]) => new THREE.Vector3(x, 0.03, z))];
    const path = new THREE.CurvePath();
    for (let j = 0; j < points.length - 1; j += 1) {
      if (j === 3) { path.add(new THREE.LineCurve3(points[j], points[j + 1])); continue; }
      const a = points[j];
      const b = points[j + 1];
      const track = solid(new THREE.BoxGeometry(a.distanceTo(b) + 0.018, 0.012, 0.018), brass, layers.base, false);
      track.position.copy(a).add(b).multiplyScalar(0.5);
      track.position.y = 0.02;
      track.rotation.y = -Math.atan2(b.z - a.z, b.x - a.x);
      path.add(new THREE.LineCurve3(a, b));
    }
    tracks.push(path);
  }
  const packetCount = 34;
  const packets = new THREE.InstancedMesh(new THREE.SphereGeometry(0.024, 12, 8), new THREE.MeshBasicMaterial({ toneMapped: false }), packetCount);
  const packetInfo = Array.from({ length: packetCount }, (_, i) => ({
    track: tracks[(i * 7) % tracks.length], start: (i * 0.618) % 1, speed: 0.055 + ((i * 37) % 10) * 0.006, odd: i === 5 || i === 21,
  }));
  packetInfo.forEach((info, i) => packets.setColorAt(i, info.odd ? alarmColor : paleColor));
  packets.frustumCulled = false;
  layers.base.add(packets);

  /* ── learn: the pin field ─────────────────────────────────────── */
  solid(slab(plateShape(W, D, 0.42), 0.14), graphite, layers.learn);
  const cols = 34;
  const rows = 22;
  const pins = new THREE.InstancedMesh(new THREE.CylinderGeometry(0.034, 0.034, 1, 12), new THREE.MeshStandardMaterial({ color: 0xffffff, metalness: 0.7, roughness: 0.35 }), cols * rows);
  pins.castShadow = true;
  pins.receiveShadow = true;
  pins.frustumCulled = false;
  const oddPin = { c: 22, r: 13 };
  const pinColor = new THREE.Color(0x6a6f79);
  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) pins.setColorAt(r * cols + c, c === oddPin.c && r === oddPin.r ? alarmColor : pinColor);
  }
  layers.learn.add(pins);

  /* ── explain: the sentence ────────────────────────────────────── */
  solid(slab(plateShape(W, D, 0.42), 0.14), graphite, layers.explain);
  const satin = brass.clone();
  satin.roughness = 0.42;
  satin.emissive = brassColor;
  satin.emissiveIntensity = 0.18;
  layers.explain.add(inlay((ctx, w) => {
    ctx.font = '560 172px Archivo';
    ctx.letterSpacing = '-5px';
    ['The hallway bulb', 'sent 520 MB out', 'in one hour.'].forEach((line, i) => ctx.fillText(line, w * 0.1, 420 + i * 196));
    ctx.letterSpacing = '0px';
    ctx.globalAlpha = 0.75;
    ctx.font = '500 54px "IBM Plex Mono"';
    ctx.fillText('Block it, slow it down, or leave it.', w * 0.1, 1050);
  }, W, D, satin));

  /* ── lid: ring and dial ───────────────────────────────────────── */
  solid(slab(plateShape(W, D, 0.42), 0.24, 0.045), graphite, layers.lid);
  const tickGeo = new THREE.BoxGeometry(1, 0.012, 1);
  const ticks = new THREE.InstancedMesh(tickGeo, brass, 96);
  const helper = new THREE.Object3D();
  for (let i = 0; i < 96; i += 1) {
    const hour = i % 4 === 0;
    const angle = (i / 96) * Math.PI * 2;
    const length = hour ? 0.16 : 0.07;
    const radius = 1.27 - length / 2;
    helper.position.set(Math.sin(angle) * radius, 0.004, -Math.cos(angle) * radius);
    helper.rotation.set(0, -angle, 0);
    helper.scale.set(hour ? 0.016 : 0.009, 1, length);
    helper.updateMatrix();
    ticks.setMatrixAt(i, helper.matrix);
  }
  ticks.receiveShadow = true;
  layers.lid.add(ticks);
  // The alert, at the hour it happened: 03:00.
  const markAngle = (3 / 24) * Math.PI * 2;
  const mark = solid(new THREE.BoxGeometry(0.05, 0.016, 0.2), new THREE.MeshStandardMaterial({ color: alarmColor, emissive: alarmColor, emissiveIntensity: 0.12, metalness: 0.2, roughness: 0.5 }), layers.lid, false);
  mark.position.set(Math.sin(markAngle) * 1.17, 0.008, -Math.cos(markAngle) * 1.17);
  mark.rotation.y = -markAngle;

  const dial = new THREE.Group();
  const knurl = new THREE.Shape();
  const teeth = 120;
  for (let i = 0; i <= teeth * 2; i += 1) {
    const a = (i / (teeth * 2)) * Math.PI * 2;
    const r = i % 2 ? 0.905 : 0.93;
    if (i) knurl.lineTo(Math.cos(a) * r, Math.sin(a) * r); else knurl.moveTo(r, 0);
  }
  const skirt = solid(slab(knurl, 0.24, 0.02), brass, dial);
  skirt.position.y = 0.24;
  const cap = solid(new THREE.CylinderGeometry(0.82, 0.84, 0.05, 96), graphiteDark, dial);
  cap.position.y = 0.25;
  const lip = solid(new THREE.TorusGeometry(0.83, 0.014, 12, 128), brass, dial, false);
  lip.rotation.x = Math.PI / 2;
  lip.position.y = 0.274;
  const pointer = solid(new THREE.BoxGeometry(0.03, 0.016, 0.42), brass, dial, false);
  pointer.position.set(0, 0.28, -0.56);
  layers.lid.add(dial);

  /* ── camera ───────────────────────────────────────────────────── */
  const camera = new THREE.PerspectiveCamera(30, 1, 0.1, 60);
  const pos = new THREE.Vector3();
  const look = new THREE.Vector3();
  let size = { w: 0, h: 0 };
  let portrait = false;
  let ratioCap = 2;

  function resize() {
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (!w || !h) return;
    size = { w, h };
    portrait = w <= 860;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, ratioCap));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // The subject sits beside the copy on wide screens and above it on phones.
    if (portrait) camera.setViewOffset(w, h, 0, h * 0.2, w, h);
    else camera.setViewOffset(w, h, -w * 0.215, 0, w, h);
    camera.updateProjectionMatrix();
  }

  /** The beat position as a float: 0 at the hero, 4 at the dial, whole numbers on holds. */
  function beatAt(p) {
    for (let i = 1; i < HOLDS.length; i += 1) {
      if (p < HOLDS[i][0]) return i - 1 + smooth(range(p, HOLDS[i - 1][1], HOLDS[i][0]));
      if (p <= HOLDS[i][1]) return i;
    }
    return HOLDS.length - 1;
  }

  let progress = 0;
  const heights = {};

  function pose(time) {
    const beat = beatAt(progress);
    const apart = smooth(range(beat, 0, 0.85)) * (1 - smooth(range(beat, 3.05, 4)));
    const top = LEVEL.lid * GAP;
    // Apart, layers stand at even heights. Closing again, everything rises to meet the lid.
    const lift = beat > 3 ? top * (1 - apart) : 0;
    Object.keys(REST).forEach((name, i) => {
      // On phones the copy is below the subject, so a layer sinks and recedes once it has been read.
      const gone = portrait ? smooth(range(beat, i + 1.05, i + 1.6)) * apart : 0;
      heights[name] = REST[name] * (1 - apart) + LEVEL[name] * GAP * apart + lift - 5 * gone;
      layers[name].scale.setScalar(Math.max(0.001, 1 - gone));
      layers[name].visible = gone < 0.98;
      layers[name].position.y = heights[name];
    });

    const i = Math.min(Math.floor(beat), SHOTS.length - 2);
    const t = beat - i;
    const a = SHOTS[i];
    const b = SHOTS[i + 1];
    const distance = portrait ? Math.max(1.15, 1.2 / camera.aspect) : Math.max(1.2, 1.92 / camera.aspect);
    for (let k = 0; k < 3; k += 1) {
      const target = mix(a.at[k], b.at[k], t) + (k === 1 ? mix(heights[a.layer], heights[b.layer], t) : 0);
      const reach = mix(a.from[k], b.from[k], t);
      look.setComponent(k, target);
      pos.setComponent(k, target + reach * distance);
    }
    // Within a hold the camera keeps drifting, so the page never feels stuck.
    const drift = (progress - 0.5) * 0.6;
    pos.x += drift * (beat < 3.6 ? 1 : 1 - range(beat, 3.6, 4));
    const leave = smooth(range(progress, 0.94, 1));
    pos.y += leave * 2.4;
    camera.position.copy(pos);
    camera.up.set(0, 1, 0);
    camera.lookAt(look);
    key.position.set(look.x - 3.2, look.y + 7, look.z + 3.4);
    key.target.position.copy(look);

    // The dial turns only in the last beat: that is the owner confirming.
    dial.rotation.y = -markAngle - smooth(range(progress, 0.83, 0.92)) * Math.PI * 1.25;

    if (beat < 1.9) {
      packetInfo.forEach((info, n) => {
        const at = (info.start + time * info.speed) % 1;
        info.track.getPointAt(at, helper.position);
        helper.rotation.set(0, 0, 0);
        // Hidden while passing under the chip; they shrink at the ends instead of popping.
        const s = Math.abs(helper.position.x) < 0.44 ? 0 : Math.min(1, at * 14, (1 - at) * 14) * (info.odd ? 1.55 : 1);
        helper.scale.setScalar(Math.max(0.0001, s));
        helper.updateMatrix();
        packets.setMatrixAt(n, helper.matrix);
      });
      packets.instanceMatrix.needsUpdate = true;
    }
    packets.visible = beat < 1.9;

    if (beat > 0.4 && beat < 3.98) {
      const grow = smooth(range(beat, 0.9, 1.9));
      const alarm = smooth(range(progress, 0.4, 0.47));
      for (let r = 0; r < rows; r += 1) {
        for (let c = 0; c < cols; c += 1) {
          const x = (c / (cols - 1) - 0.5) * (W - 0.7);
          const z = (r / (rows - 1) - 0.5) * (D - 0.62);
          const wave = Math.sin(x * 1.7 + time * 0.5) * 0.5 + Math.sin(z * 2.4 - time * 0.35 + x * 0.6) * 0.5;
          let h = 0.05 + grow * (0.13 + wave * 0.07);
          if (c === oddPin.c && r === oddPin.r) h += alarm * 0.62;
          helper.position.set(x, h / 2, z);
          helper.rotation.set(0, 0, 0);
          helper.scale.set(1, h, 1);
          helper.updateMatrix();
          pins.setMatrixAt(r * cols + c, helper.matrix);
        }
      }
      pins.instanceMatrix.needsUpdate = true;
    }
    pins.visible = beat > 0.4 && beat < 3.98;
  }

  // If frames are slow, trade detail for smoothness: sharpness first, then shadows. Very long
  // gaps (a machine drawing in software) count for more; past a second the tab was just hidden.
  let slow = 0;
  let previous = 0;
  function watchSpeed(now) {
    const gap = now - previous;
    previous = now;
    if (gap > 1000) return;
    slow = gap > 26 ? slow + Math.min(6, gap / 26) : Math.max(0, slow - 0.5);
    if (slow < 24) return;
    slow = 0;
    const ratio = Math.min(window.devicePixelRatio || 1, ratioCap);
    if (ratio > 0.5) { ratioCap = Math.max(0.5, ratio - 0.5); resize(); }
    else key.castShadow = false;
  }

  resize();
  return {
    resize,
    setProgress(p) { progress = p; },
    render(now, still = false) {
      if (!size.w) return;
      watchSpeed(now);
      pose(still ? 6 : now / 1000);
      renderer.render(scene, camera);
    },
  };
}
