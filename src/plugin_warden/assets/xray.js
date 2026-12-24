/* Plugin Warden: THE X-RAY BAY (shared 3D viewer for both the site and `warden xray`).
   Zero innerHTML, zero fetch, zero third-party requests. Untrusted repository text only
   ever enters the DOM via textContent. */

export function bootXrayBay(THREE) {
  const dataEl = document.getElementById('xray-data');
  const host = document.getElementById('xr-canvas-host');
  if (!dataEl || !host) return;

  const payload = JSON.parse(dataEl.textContent || '{}');
  const cases = Array.isArray(payload.cases) ? payload.cases : [];
  if (!cases.length) return;
  const byId = new Map();
  const bySource = new Map();
  cases.forEach((c) => {
    byId.set(c.id, c);
    if (!bySource.has(c.source)) bySource.set(c.source, c);
  });

  const shiftIds = (payload.shift_ids && payload.shift_ids.length ? payload.shift_ids : [cases[0].id])
    .filter((id) => byId.has(id));
  const isStandalone = payload.mode === 'standalone';
  const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // DOM references
  const elTitle = document.getElementById('xr-case-title');
  const elMeta = document.getElementById('xr-case-meta');
  const elSourceTag = document.getElementById('xr-source-tag');
  const elOriginPill = document.getElementById('xr-origin-pill');
  const elKvReadout = document.getElementById('xr-kv-readout');
  const elViewportWrap = document.getElementById('xr-viewport-wrap');
  const elOverlay = document.getElementById('xr-overlay');
  const elSlice = document.getElementById('xr-slice');
  const elSliceVal = document.getElementById('xr-slice-val');
  const elExplode = document.getElementById('xr-explode');
  const elExplodeVal = document.getElementById('xr-explode-val');
  const elResetCam = document.getElementById('xr-reset-cam');
  const elAudioBtn = document.getElementById('xr-audio-btn');
  const elFairNote = document.getElementById('xr-fair-note');
  const elInsBand = document.getElementById('xr-ins-band');
  const elInsTitle = document.getElementById('xr-ins-title');
  const elInsSub = document.getElementById('xr-ins-sub');
  const elInsFields = document.getElementById('xr-ins-fields');
  const elManifest = document.getElementById('xr-manifest');
  const elManCount = document.getElementById('xr-man-count');
  const elDocketWrap = document.getElementById('xr-docket-link-wrap');
  const elTabShift = document.getElementById('xr-tab-shift');
  const elTabBelt = document.getElementById('xr-tab-belt');
  const elBeltBar = document.getElementById('xr-belt-bar');
  const elSearch = document.getElementById('xr-search');
  const elBeltPicks = document.getElementById('xr-belt-picks');
  const elStampBar = document.getElementById('xr-stamp-bar');
  const elShiftStep = document.getElementById('xr-shift-step');
  const elStampQ = document.getElementById('xr-stamp-q');
  const elNextInline = document.getElementById('xr-next-inline');

  function mk(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  // Optional subtle mechanical Web Audio (strictly OFF until user clicks toggle)
  let audioOn = false;
  let audioCtx = null;
  function tone(freq, dur, type, gain) {
    if (!audioOn) return;
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const g = audioCtx.createGain();
      osc.type = type || 'triangle';
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      g.gain.setValueAtTime(gain || 0.04, audioCtx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + dur);
      osc.connect(g);
      g.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + dur);
    } catch (_err) {
      // ignore audio errors
    }
  }

  if (elAudioBtn) {
    elAudioBtn.addEventListener('click', () => {
      audioOn = !audioOn;
      elAudioBtn.setAttribute('aria-pressed', String(audioOn));
      elAudioBtn.textContent = audioOn ? 'Audio: On' : 'Audio: Off';
      if (audioOn) tone(520, 0.08, 'sine', 0.035);
    });
  }

  const state = {
    mode: isStandalone ? 'standalone' : 'shift',
    shiftIdx: 0,
    shiftResults: new Map(),
    current: byId.get(shiftIds[0]) || cases[0],
    inspectedIds: new Set(),
    stampedCurrent: false,
    selectedItemId: null,
    filter: 'all',
    slicePct: 0,
    explodePct: 0,
    unscreened: false,
    beltRoll: 0,
    scanSweep: 0,
    visible: true,
    inViewport: true,
  };

  try {
    const reqRepo = new URLSearchParams(window.location.search).get('repo');
    if (reqRepo && !isStandalone) {
      const hit = byId.get(reqRepo) || bySource.get(reqRepo) || cases.find((c) => c.source.toLowerCase() === reqRepo.toLowerCase());
      if (hit) {
        state.mode = 'belt';
        state.current = hit;
      }
    }
  } catch (_err) {
    // ignore URL errors
  }

  function isBlindShift() {
    return state.mode === 'shift' && !state.stampedCurrent;
  }

  function shiftScoreCounts() {
    let done = 0;
    let matched = 0;
    state.shiftResults.forEach((r) => {
      done += 1;
      if (r.matched) matched += 1;
    });
    return { done, matched };
  }

  function updateShiftHeader() {
    if (!elShiftStep || !elStampQ) return;
    if (state.mode === 'shift') {
      const { done, matched } = shiftScoreCounts();
      const scoreText = done > 0 ? `Score ${matched}/${done} matched` : 'Score 0/0';
      elShiftStep.textContent = `Shift ${state.shiftIdx + 1} of ${shiftIds.length} · ${scoreText}`;
      if (state.stampedCurrent) {
        const res = state.shiftResults.get(state.current.id);
        const tag = res && res.matched ? 'matched' : 'overruled';
        const nextText = state.shiftIdx + 1 < shiftIds.length
          ? `Roll case ${state.shiftIdx + 2} onto the belt`
          : 'View final shift report';
        elStampQ.textContent = `Case ${state.shiftIdx + 1} stamped (${tag}) · ${nextText}`;
        if (elNextInline) {
          elNextInline.hidden = false;
          elNextInline.textContent = state.shiftIdx + 1 < shiftIds.length
            ? `Next case (${state.shiftIdx + 2}/${shiftIds.length}) \u2192`
            : 'Shift report \u2192';
        }
      } else {
        elStampQ.textContent = 'Inspect the X-ray shapes, then stamp this case:';
        if (elNextInline) elNextInline.hidden = true;
      }
    } else if (!isStandalone) {
      elShiftStep.textContent = 'Belt lookup mode';
      elStampQ.textContent = 'Practice a call on this repository:';
      if (elNextInline) elNextInline.hidden = true;
    }
  }

  function hideOverlay() {
    if (!elOverlay) return;
    elOverlay.hidden = true;
    clear(elOverlay);
  }

  function advanceShift() {
    if (state.shiftIdx + 1 < shiftIds.length) {
      state.shiftIdx += 1;
      loadCase(byId.get(shiftIds[state.shiftIdx]), { animateBelt: true });
    } else {
      showShiftSummary();
    }
  }

  if (elNextInline) {
    elNextInline.addEventListener('click', advanceShift);
  }

  // ------------------------------------------------------------------ 3D Engine
  const BAND_COLORS = {
    orange: 0xff8c24,
    green: 0x2ee68a,
    blue: 0x3b9cff,
    hazard: 0xff3b30,
  };
  const BAND_COLORS_REV = {
    orange: 0xc95a00,
    green: 0x0e7f48,
    blue: 0x0f52ba,
    hazard: 0xb81414,
  };
  const PHASE_X = { start: -3.1, prompt: -1.05, tool: 1.0, stop: 3.05 };
  const PHASE_LABEL = { start: 'Session start', prompt: 'Each prompt', tool: 'Tool calls', stop: 'Stop / passive' };

  let webgl = null;

  function makeFloorTexture(rev) {
    const c = document.createElement('canvas');
    c.width = 1024;
    c.height = 512;
    const ctx = c.getContext('2d');
    if (!ctx) return null;
    ctx.fillStyle = rev ? '#eef2ea' : '#05080b';
    ctx.fillRect(0, 0, c.width, c.height);

    ctx.strokeStyle = rev ? 'rgba(20,30,40,0.11)' : 'rgba(72,130,175,0.16)';
    ctx.lineWidth = 1;
    for (let x = 0; x <= c.width; x += 32) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, c.height); ctx.stroke();
    }
    for (let y = 0; y <= c.height; y += 32) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(c.width, y); ctx.stroke();
    }

    ctx.strokeStyle = rev ? 'rgba(20,30,40,0.35)' : 'rgba(242,178,0,0.45)';
    for (let x = 16; x < c.width; x += 16) {
      const h = x % 64 === 0 ? 16 : 8;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(x, c.height); ctx.lineTo(x, c.height - h); ctx.stroke();
    }

    const zones = ['SESSION START', 'EACH PROMPT', 'AROUND TOOL CALLS', 'STOP / PASSIVE'];
    const colW = c.width / 4;
    ctx.strokeStyle = rev ? 'rgba(20,30,40,0.38)' : 'rgba(242,178,0,0.42)';
    ctx.lineWidth = 2;
    for (let i = 1; i < 4; i++) {
      ctx.beginPath(); ctx.moveTo(i * colW, 20); ctx.lineTo(i * colW, c.height - 20); ctx.stroke();
    }
    ctx.font = '700 25px ui-monospace, Consolas, monospace';
    ctx.textAlign = 'center';
    ctx.fillStyle = rev ? 'rgba(20,24,28,0.78)' : 'rgba(242,178,0,0.85)';
    zones.forEach((z, i) => {
      ctx.fillText(z, colW * i + colW / 2, c.height - 28);
    });

    const tex = new THREE.CanvasTexture(c);
    tex.anisotropy = 4;
    return tex;
  }

  function makeBeltTexture() {
    const c = document.createElement('canvas');
    c.width = 512;
    c.height = 256;
    const ctx = c.getContext('2d');
    if (!ctx) return null;
    ctx.fillStyle = '#12161b';
    ctx.fillRect(0, 0, c.width, c.height);
    for (let x = 0; x < c.width; x += 16) {
      ctx.fillStyle = x % 32 === 0 ? '#1b222a' : '#0d1014';
      ctx.fillRect(x, 0, 8, c.height);
    }
    ctx.strokeStyle = 'rgba(242,178,0,0.22)';
    ctx.lineWidth = 3;
    for (let x = 32; x < c.width; x += 128) {
      ctx.beginPath();
      ctx.moveTo(x - 12, c.height / 2 - 22);
      ctx.lineTo(x + 10, c.height / 2);
      ctx.lineTo(x - 12, c.height / 2 + 22);
      ctx.stroke();
    }
    const tex = new THREE.CanvasTexture(c);
    tex.wrapS = THREE.RepeatWrapping;
    tex.wrapT = THREE.ClampToEdgeWrapping;
    tex.repeat.set(4, 1);
    return tex;
  }

  function roundedRectShape(w, h, r) {
    const s = new THREE.Shape();
    const x = -w / 2;
    const y = -h / 2;
    s.moveTo(x + r, y);
    s.lineTo(x + w - r, y);
    s.quadraticCurveTo(x + w, y, x + w, y + r);
    s.lineTo(x + w, y + h - r);
    s.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    s.lineTo(x + r, y + h);
    s.quadraticCurveTo(x, y + h, x, y + h - r);
    s.lineTo(x, y + r);
    s.quadraticCurveTo(x, y, x + r, y);
    return s;
  }

  function createXrayShellShader(colorHex, baseOpacity, edgeOpacity) {
    return new THREE.ShaderMaterial({
      uniforms: {
        uColor: { value: new THREE.Color(colorHex) },
        uBaseOpacity: { value: baseOpacity },
        uEdgeOpacity: { value: edgeOpacity },
        uClipActive: { value: 0.0 },
        uClipZ: { value: 10.0 },
      },
      vertexShader: [
        'varying vec3 vNormalW;',
        'varying vec3 vWorldPos;',
        'void main() {',
        '  vec4 wp = modelMatrix * vec4(position, 1.0);',
        '  vWorldPos = wp.xyz;',
        '  vNormalW = normalize(mat3(modelMatrix) * normal);',
        '  gl_Position = projectionMatrix * viewMatrix * wp;',
        '}',
      ].join('\n'),
      fragmentShader: [
        'uniform vec3 uColor;',
        'uniform float uBaseOpacity;',
        'uniform float uEdgeOpacity;',
        'uniform float uClipActive;',
        'uniform float uClipZ;',
        'varying vec3 vNormalW;',
        'varying vec3 vWorldPos;',
        'void main() {',
        '  if (uClipActive > 0.5 && vWorldPos.z > uClipZ) discard;',
        '  vec3 viewDir = normalize(cameraPosition - vWorldPos);',
        '  float fresnel = 1.0 - abs(dot(normalize(vNormalW), viewDir));',
        '  float alpha = clamp(uBaseOpacity + pow(fresnel, 1.55) * uEdgeOpacity, 0.0, 0.92);',
        '  vec3 col = uColor * (0.72 + pow(fresnel, 1.2) * 0.55);',
        '  gl_FragColor = vec4(col, alpha);',
        '}',
      ].join('\n'),
      transparent: true,
      depthWrite: false,
      side: THREE.DoubleSide,
      blending: THREE.AdditiveBlending,
    });
  }

  function initWebGL() {
    if (!THREE) return null;
    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance', alpha: false });
    } catch (_err) {
      return null;
    }
    if (!renderer || !renderer.domElement) return null;

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.localClippingEnabled = true;
    clear(host);
    host.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x06090c);

    const camera = new THREE.PerspectiveCamera(34, 1.75, 0.1, 120);
    const orbit = { theta: 0.24, phi: 0.93, radius: 13.0, targetY: 0.05, drag: false, px: 0, py: 0, moved: false };

    function updateCamera() {
      const r = orbit.radius;
      const sinPhi = Math.sin(orbit.phi);
      camera.position.set(
        r * sinPhi * Math.sin(orbit.theta),
        orbit.targetY + r * Math.cos(orbit.phi),
        r * sinPhi * Math.cos(orbit.theta),
      );
      camera.lookAt(0, orbit.targetY, 0);
    }
    updateCamera();

    const amb = new THREE.AmbientLight(0xc2d8ee, 0.85);
    scene.add(amb);
    const key = new THREE.DirectionalLight(0xffffff, 1.0);
    key.position.set(5, 11, 9);
    scene.add(key);
    const rim = new THREE.DirectionalLight(0x4ea6ff, 0.65);
    rim.position.set(-7, 5, -8);
    scene.add(rim);

    const clipPlane = new THREE.Plane(new THREE.Vector3(0, 0, -1), 10);
    const activeClips = [];

    // Conveyor belt + LEFT and RIGHT lead-curtain tunnel portals
    const bayGroup = new THREE.Group();
    scene.add(bayGroup);

    const beltTex = makeBeltTexture();
    const beltMat = new THREE.MeshStandardMaterial({ map: beltTex, roughness: 0.85, metalness: 0.15 });
    const beltBed = new THREE.Mesh(new THREE.BoxGeometry(26, 0.34, 5.8), beltMat);
    beltBed.position.set(0, -2.35, 0);
    bayGroup.add(beltBed);

    const railMat = new THREE.MeshStandardMaterial({ color: 0x3b444f, roughness: 0.42, metalness: 0.68 });
    const railF = new THREE.Mesh(new THREE.BoxGeometry(26, 0.26, 0.22), railMat);
    railF.position.set(0, -2.1, 2.98);
    const railB = railF.clone();
    railB.position.z = -2.98;
    bayGroup.add(railF, railB);

    const portalMat = new THREE.MeshStandardMaterial({ color: 0x1b2128, roughness: 0.48, metalness: 0.58 });
    const curtainMat = new THREE.MeshStandardMaterial({ color: 0x262f38, roughness: 0.78, metalness: 0.22, transparent: true, opacity: 0.76 });
    const hazardMat = new THREE.MeshBasicMaterial({ color: 0xf2b200 });

    [-5.65, 5.65].forEach((px) => {
      const pTop = new THREE.Mesh(new THREE.BoxGeometry(0.65, 0.42, 6.4), portalMat);
      pTop.position.set(px, 2.85, 0);
      const pBack = new THREE.Mesh(new THREE.BoxGeometry(0.65, 5.1, 0.34), portalMat);
      pBack.position.set(px, 0.4, -3.05);
      const pFront = new THREE.Mesh(new THREE.BoxGeometry(0.65, 5.1, 0.34), portalMat);
      pFront.position.set(px, 0.4, 3.05);
      const strip = new THREE.Mesh(new THREE.BoxGeometry(0.68, 0.08, 6.44), hazardMat);
      strip.position.set(px, 2.62, 0);
      bayGroup.add(pTop, pBack, pFront, strip);

      for (let s = -2.2; s <= 2.2; s += 0.55) {
        const slat = new THREE.Mesh(new THREE.BoxGeometry(0.06, 4.4, 0.44), curtainMat);
        slat.position.set(px, 0.38, s);
        bayGroup.add(slat);
      }
    });

    const emitterBridge = new THREE.Mesh(new THREE.BoxGeometry(11.3, 0.24, 0.52), portalMat);
    emitterBridge.position.set(0, 2.95, -2.6);
    const emitterGlow = new THREE.Mesh(new THREE.BoxGeometry(9.6, 0.07, 0.14), new THREE.MeshBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.85 }));
    emitterGlow.position.set(0, 2.81, -2.5);
    bayGroup.add(emitterBridge, emitterGlow);

    const sweepMat = new THREE.MeshBasicMaterial({
      color: 0xf2b200,
      transparent: true,
      opacity: 0.0,
      side: THREE.DoubleSide,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const sweepPlane = new THREE.Mesh(new THREE.PlaneGeometry(5.2, 4.6), sweepMat);
    sweepPlane.rotation.y = Math.PI / 2;
    sweepPlane.position.set(0, 0.2, 0);
    bayGroup.add(sweepPlane);

    const sliceFrameGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(9.2, 4.6, 0.02));
    const sliceFrameMat = new THREE.LineBasicMaterial({ color: 0x52d1ff, transparent: true, opacity: 0.92 });
    const sliceFrame = new THREE.LineSegments(sliceFrameGeo, sliceFrameMat);
    sliceFrame.visible = false;
    scene.add(sliceFrame);

    const caseRoot = new THREE.Group();
    scene.add(caseRoot);

    const floorGeo = new THREE.PlaneGeometry(8.2, 4.05);
    const floorTexDark = makeFloorTexture(false);
    const floorTexRev = makeFloorTexture(true);
    const floorMat = new THREE.MeshBasicMaterial({ map: floorTexDark, transparent: true, opacity: 0.96, side: THREE.DoubleSide });
    const floorPlate = new THREE.Mesh(floorGeo, floorMat);
    floorPlate.rotation.x = -Math.PI / 2;
    floorPlate.position.set(0, -1.94, 0);
    caseRoot.add(floorPlate);

    // --------------------------------------------------------- Rounded Hard-Shell Flight Case
    // Beveled extruded rounded shell with Fresnel X-ray density shader (thickens at curves/overlaps)
    const shellGroup = new THREE.Group();
    caseRoot.add(shellGroup);

    const shellShader = createXrayShellShader(0x4a8fd0, 0.03, 0.32);
    const ribShader = createXrayShellShader(0x63ace8, 0.075, 0.36);
    const hardwareShader = createXrayShellShader(0x7ec0f5, 0.14, 0.48);

    const shellShape = roundedRectShape(8.35, 4.15, 0.48);
    const lidGeo = new THREE.ExtrudeGeometry(shellShape, {
      depth: 1.65,
      bevelEnabled: true,
      bevelThickness: 0.18,
      bevelSize: 0.18,
      bevelSegments: 4,
      curveSegments: 10,
    });
    lidGeo.rotateX(Math.PI / 2);

    const baseGeo = new THREE.ExtrudeGeometry(shellShape, {
      depth: 1.75,
      bevelEnabled: true,
      bevelThickness: 0.18,
      bevelSize: 0.18,
      bevelSegments: 4,
      curveSegments: 10,
    });
    baseGeo.rotateX(Math.PI / 2);

    // Upper lid assembly
    const lidGroup = new THREE.Group();
    const lidShell = new THREE.Mesh(lidGeo, shellShader);
    lidShell.position.set(0, 1.88, 0);
    lidGroup.add(lidShell);

    // Molded longitudinal stiffening ribs along the top lid
    const ribShape = roundedRectShape(0.28, 3.85, 0.1);
    const ribGeo = new THREE.ExtrudeGeometry(ribShape, { depth: 0.12, bevelEnabled: true, bevelThickness: 0.04, bevelSize: 0.04, bevelSegments: 2 });
    ribGeo.rotateX(Math.PI / 2);
    for (let rx = -3.0; rx <= 3.0; rx += 1.5) {
      const rib = new THREE.Mesh(ribGeo, ribShader);
      rib.position.set(rx, 2.16, 0);
      lidGroup.add(rib);
    }

    // Hollow perimeter aluminum valance rails where lid meets base (never washes out interior items)
    function addPerimeterRim(targetGroup, yPos, thickness) {
      const f = new THREE.Mesh(new THREE.BoxGeometry(8.68, thickness, 0.14), ribShader);
      f.position.set(0, yPos, 2.22);
      const b = f.clone(); b.position.z = -2.22;
      const l = new THREE.Mesh(new THREE.BoxGeometry(0.14, thickness, 4.3), ribShader);
      l.position.set(-4.28, yPos, 0);
      const r = l.clone(); r.position.x = 4.28;
      targetGroup.add(f, b, l, r);
    }
    addPerimeterRim(lidGroup, 0.12, 0.14);

    // Ergonomic arched carry handle (TubeGeometry) + twin mounting lugs + hanging baggage tag
    const handleCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-1.05, 2.08, 0),
      new THREE.Vector3(-0.92, 2.48, 0),
      new THREE.Vector3(0, 2.58, 0),
      new THREE.Vector3(0.92, 2.48, 0),
      new THREE.Vector3(1.05, 2.08, 0),
    ]);
    const handleTube = new THREE.Mesh(new THREE.TubeGeometry(handleCurve, 20, 0.11, 10, false), hardwareShader);
    const lugGeo = new THREE.CylinderGeometry(0.16, 0.18, 0.2, 10);
    const lugL = new THREE.Mesh(lugGeo, hardwareShader); lugL.position.set(-1.05, 2.08, 0);
    const lugR = new THREE.Mesh(lugGeo, hardwareShader); lugR.position.set(1.05, 2.08, 0);
    // Hanging baggage tag on handle
    const tagPlate = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.34, 0.05), ribShader);
    tagPlate.position.set(1.22, 2.22, 0.24);
    tagPlate.rotation.z = -0.22;
    lidGroup.add(handleTube, lugL, lugR, tagPlate);

    // Articulated front draw-latches (upper catch + hinged clasp + bail)
    [-2.45, 2.45].forEach((lx) => {
      const catchPlate = new THREE.Mesh(new THREE.BoxGeometry(0.52, 0.28, 0.16), hardwareShader);
      catchPlate.position.set(lx, 0.36, 2.3);
      const bail = new THREE.Mesh(new THREE.TorusGeometry(0.18, 0.035, 6, 14), hardwareShader);
      bail.position.set(lx, 0.12, 2.34);
      lidGroup.add(catchPlate, bail);
    });
    shellGroup.add(lidGroup);

    // Lower base tray assembly
    const baseGroup = new THREE.Group();
    const baseShell = new THREE.Mesh(baseGeo, shellShader);
    baseShell.position.set(0, -0.08, 0);
    baseGroup.add(baseShell);

    addPerimeterRim(baseGroup, -0.05, 0.12);

    // Lower latch bodies on front + 3 rear barrel hinges
    [-2.45, 2.45].forEach((lx) => {
      const latchBody = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.42, 0.18), hardwareShader);
      latchBody.position.set(lx, -0.26, 2.3);
      baseGroup.add(latchBody);
    });
    [-2.8, 0, 2.8].forEach((hx) => {
      const hinge = new THREE.Mesh(new THREE.CylinderGeometry(0.1, 0.1, 0.62, 10), hardwareShader);
      hinge.rotation.z = Math.PI / 2;
      hinge.position.set(hx, 0.02, -2.32);
      baseGroup.add(hinge);
    });

    // Heavy rounded corner bumpers with metal corner caps
    const cornerCapGeo = new THREE.CylinderGeometry(0.32, 0.34, 1.98, 12);
    [[-4.12, -2.02], [4.12, -2.02], [-4.12, 2.02], [4.12, 2.02]].forEach(([cx, cz]) => {
      const cap = new THREE.Mesh(cornerCapGeo, ribShader);
      cap.position.set(cx, -1.0, cz);
      baseGroup.add(cap);
    });

    // Internal foam-tray dividers separating the 4 session zones
    const divMat = new THREE.LineBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.25 });
    [-2.15, 0.0, 2.15].forEach((dx) => {
      const divGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(0.02, 0.55, 4.0));
      const div = new THREE.LineSegments(divGeo, divMat);
      div.position.set(dx, -1.66, 0);
      baseGroup.add(div);
    });
    shellGroup.add(baseGroup);

    const itemsGroup = new THREE.Group();
    caseRoot.add(itemsGroup);
    const arcsGroup = new THREE.Group();
    caseRoot.add(arcsGroup);

    const reticleGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1));
    const reticleMat = new THREE.LineBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.98 });
    const reticle = new THREE.LineSegments(reticleGeo, reticleMat);
    reticle.visible = false;
    caseRoot.add(reticle);

    // --------------------------------------------------------- Bespoke Multi-Part Geometries per Rule Family
    const shackleCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-0.14, 0.12, 0),
      new THREE.Vector3(-0.14, 0.4, 0),
      new THREE.Vector3(0.04, 0.46, 0),
      new THREE.Vector3(0.2, 0.36, 0),
      new THREE.Vector3(0.24, 0.2, 0),
    ]);
    const fuseCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(0, 0.28, 0),
      new THREE.Vector3(0.08, 0.46, 0.06),
      new THREE.Vector3(0.22, 0.54, -0.04),
    ]);
    const anchorCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-0.28, -0.1, 0),
      new THREE.Vector3(-0.18, -0.28, 0),
      new THREE.Vector3(0, -0.34, 0),
      new THREE.Vector3(0.18, -0.28, 0),
      new THREE.Vector3(0.28, -0.1, 0),
    ]);

    const sharedGeos = {
      // Standard components
      pcb: new THREE.BoxGeometry(0.66, 0.12, 0.46),
      relay: new THREE.BoxGeometry(0.26, 0.24, 0.22),
      coil: new THREE.CylinderGeometry(0.085, 0.085, 0.26, 10),
      rack: new THREE.BoxGeometry(0.7, 0.44, 0.5),
      fin: new THREE.BoxGeometry(0.72, 0.05, 0.52),
      antenna: new THREE.CylinderGeometry(0.025, 0.035, 0.44, 8),
      spoolDisc: new THREE.CylinderGeometry(0.2, 0.2, 0.06, 14),
      spoolHub: new THREE.CylinderGeometry(0.08, 0.08, 0.26, 10),
      tapeBridge: new THREE.BoxGeometry(0.42, 0.16, 0.04),
      dish: new THREE.CylinderGeometry(0.28, 0.08, 0.16, 12, 1, true),
      dishStem: new THREE.CylinderGeometry(0.04, 0.06, 0.22, 8),
      vault: new THREE.CylinderGeometry(0.2, 0.2, 0.5, 8),
      flange: new THREE.CylinderGeometry(0.25, 0.25, 0.06, 8),
      keyCore: new THREE.BoxGeometry(0.07, 0.34, 0.14),
      wafer: new THREE.BoxGeometry(0.56, 0.09, 0.38),
      // Rule-family finding shapes
      keyBow: new THREE.TorusGeometry(0.19, 0.055, 8, 16),
      keyShaft: new THREE.CylinderGeometry(0.045, 0.045, 0.5, 8),
      keyTooth: new THREE.BoxGeometry(0.14, 0.07, 0.06),
      stick: new THREE.CylinderGeometry(0.095, 0.095, 0.56, 10),
      strap: new THREE.TorusGeometry(0.21, 0.032, 6, 16),
      fuse: new THREE.TubeGeometry(fuseCurve, 10, 0.024, 6, false),
      funnelCone: new THREE.CylinderGeometry(0.32, 0.08, 0.34, 14, 1, true),
      funnelNeck: new THREE.CylinderGeometry(0.08, 0.06, 0.3, 10),
      anchorShank: new THREE.CylinderGeometry(0.045, 0.055, 0.58, 8),
      anchorCross: new THREE.CylinderGeometry(0.035, 0.035, 0.36, 8),
      anchorFluke: new THREE.TubeGeometry(anchorCurve, 14, 0.048, 6, false),
      hornCone: new THREE.CylinderGeometry(0.28, 0.07, 0.52, 14, 1, true),
      hornCap: new THREE.CylinderGeometry(0.09, 0.09, 0.12, 10),
      hornGrip: new THREE.BoxGeometry(0.08, 0.24, 0.1),
      puzzleOuter: new THREE.BoxGeometry(0.48, 0.48, 0.48),
      puzzleInner: new THREE.BoxGeometry(0.24, 0.24, 0.24),
      padBody: new THREE.BoxGeometry(0.42, 0.34, 0.22),
      padShackle: new THREE.TubeGeometry(shackleCurve, 14, 0.045, 8, false),
      chainLink: new THREE.TorusGeometry(0.19, 0.05, 8, 16),
      badgeHex: new THREE.CylinderGeometry(0.28, 0.28, 0.12, 6),
      barrel: new THREE.CylinderGeometry(0.22, 0.22, 0.52, 12),
      barrelRing: new THREE.TorusGeometry(0.24, 0.032, 6, 16),
      sparkCore: new THREE.OctahedronGeometry(0.1, 0),
    };

    let pickables = [];
    let nodeMap = new Map();
    let instancedWafers = null;
    let waferEntries = [];

    function disposeGroup(grp) {
      while (grp.children.length) {
        const ch = grp.children[0];
        grp.remove(ch);
        ch.traverse((obj) => {
          if (obj.material && !Array.isArray(obj.material) && obj.material.dispose) obj.material.dispose();
        });
      }
    }

    function buildItemAssembly(it, col, rev) {
      const group = new THREE.Group();
      const isHaz = it.band === 'hazard';
      const bodyMat = new THREE.MeshBasicMaterial({
        color: col,
        transparent: true,
        opacity: isHaz ? 0.56 : 0.36,
        depthWrite: false,
        blending: rev ? THREE.NormalBlending : THREE.AdditiveBlending,
        clippingPlanes: activeClips,
      });
      const edgeMat = new THREE.LineBasicMaterial({
        color: isHaz ? (rev ? 0x7c0000 : 0xffccb8) : col,
        transparent: true,
        opacity: isHaz ? 0.96 : 0.85,
        clippingPlanes: activeClips,
      });
      const mats = [bodyMat];
      const edgeMats = [edgeMat];

      function addPart(geo, x, y, z, rx, ry, rz) {
        const m = new THREE.Mesh(geo, bodyMat);
        m.position.set(x || 0, y || 0, z || 0);
        if (rx) m.rotation.x = rx;
        if (ry) m.rotation.y = ry;
        if (rz) m.rotation.z = rz;
        m.userData = { itemId: it.id };
        const w = new THREE.LineSegments(new THREE.EdgesGeometry(geo), edgeMat);
        m.add(w);
        group.add(m);
        pickables.push(m);
        return m;
      }

      function addCore(x, y, z) {
        const coreMat = new THREE.MeshBasicMaterial({
          color: rev ? 0x5c0000 : 0xfff2d6,
          transparent: true,
          opacity: 0.95,
          clippingPlanes: activeClips,
        });
        mats.push(coreMat);
        const core = new THREE.Mesh(sharedGeos.sparkCore, coreMat);
        core.position.set(x || 0, y || 0, z || 0);
        core.userData = { itemId: it.id };
        group.add(core);
        pickables.push(core);
      }

      if (it.kind === 'finding') {
        const sh = it.shape || 'barrel';
        if (sh === 'key') {
          // Skeleton key: circular bow + shaft + two bitted teeth
          addPart(sharedGeos.keyBow, -0.22, 0.04, 0, 0, 0, 0);
          addPart(sharedGeos.keyShaft, 0.14, 0.04, 0, 0, 0, Math.PI / 2);
          addPart(sharedGeos.keyTooth, 0.24, -0.08, 0, 0, 0, 0);
          addPart(sharedGeos.keyTooth, 0.36, -0.1, 0, 0, 0, 0);
          if (isHaz) addCore(-0.22, 0.04, 0);
        } else if (sh === 'bundle') {
          // 3-stick dynamite-style remote-code payload bundle + straps + fuse
          addPart(sharedGeos.stick, -0.1, 0, 0.07);
          addPart(sharedGeos.stick, 0.1, 0, 0.07);
          addPart(sharedGeos.stick, 0, 0, -0.1);
          addPart(sharedGeos.strap, 0, 0.14, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.strap, 0, -0.14, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.fuse, 0, 0, 0);
          if (isHaz) addCore(0.22, 0.54, -0.04);
        } else if (sh === 'funnel') {
          // Data exfiltration funnel + siphon neck
          addPart(sharedGeos.funnelCone, 0, 0.12, 0);
          addPart(sharedGeos.funnelNeck, 0, -0.18, 0);
          if (isHaz) addCore(0, 0.18, 0);
        } else if (sh === 'anchor') {
          // Persistence anchor with cross-stock + curved flukes
          addPart(sharedGeos.anchorShank, 0, 0.02, 0);
          addPart(sharedGeos.anchorCross, 0, 0.2, 0, 0, 0, Math.PI / 2);
          addPart(sharedGeos.anchorFluke, 0, 0, 0);
          addPart(sharedGeos.keyBow, 0, 0.34, 0);
          if (isHaz) addCore(0, -0.14, 0);
        } else if (sh === 'megaphone') {
          // Prompt-injection acoustic megaphone horn + grip
          addPart(sharedGeos.hornCone, 0.08, 0.05, 0, 0, 0, -Math.PI / 2);
          addPart(sharedGeos.hornCap, -0.22, 0.05, 0, 0, 0, Math.PI / 2);
          addPart(sharedGeos.hornGrip, -0.06, -0.16, 0, 0, 0, 0.2);
          if (isHaz) addCore(0.18, 0.05, 0);
        } else if (sh === 'puzzle') {
          // Obfuscation nested rotated puzzle cube
          addPart(sharedGeos.puzzleOuter, 0, 0, 0);
          addPart(sharedGeos.puzzleInner, 0, 0, 0, 0.65, 0.78, 0.4);
          if (isHaz) addCore(0, 0, 0);
        } else if (sh === 'padlock') {
          // Permission-bypass broken/open padlock
          addPart(sharedGeos.padBody, 0, -0.1, 0);
          addPart(sharedGeos.padShackle, 0, 0.02, 0, 0, 0.25, -0.18);
          if (isHaz) addCore(0, -0.1, 0);
        } else if (sh === 'spool') {
          // Surveillance reel-to-reel tape spools
          addPart(sharedGeos.spoolHub, -0.2, 0, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.spoolDisc, -0.2, 0, 0.13, Math.PI / 2, 0, 0);
          addPart(sharedGeos.spoolDisc, -0.2, 0, -0.13, Math.PI / 2, 0, 0);
          addPart(sharedGeos.spoolHub, 0.2, 0, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.spoolDisc, 0.2, 0, 0.13, Math.PI / 2, 0, 0);
          addPart(sharedGeos.spoolDisc, 0.2, 0, -0.13, Math.PI / 2, 0, 0);
          addPart(sharedGeos.tapeBridge, 0, 0.14, 0);
          if (isHaz) addCore(0, 0, 0);
        } else if (sh === 'chain') {
          // Supply-chain unpinned broken chain links
          addPart(sharedGeos.chainLink, -0.14, 0.05, 0, 0.3, 0.4, 0);
          addPart(sharedGeos.chainLink, 0.16, -0.06, 0, 1.35, -0.3, 0.2);
          if (isHaz) addCore(0, 0, 0);
        } else if (sh === 'badge') {
          // Impersonation double-shield badge
          addPart(sharedGeos.badgeHex, 0, 0, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.badgeHex, 0.12, 0.08, -0.1, Math.PI / 2, 0, 0.25);
          if (isHaz) addCore(0, 0, 0.06);
        } else {
          // Destructive / privilege hazard drum
          addPart(sharedGeos.barrel, 0, 0, 0);
          addPart(sharedGeos.barrelRing, 0, 0.16, 0, Math.PI / 2, 0, 0);
          addPart(sharedGeos.barrelRing, 0, -0.16, 0, Math.PI / 2, 0, 0);
          if (isHaz) addCore(0, 0, 0);
        }
      } else if (it.kind === 'hook') {
        addPart(sharedGeos.pcb, 0, -0.1, 0);
        addPart(sharedGeos.relay, -0.14, 0.08, 0);
        addPart(sharedGeos.coil, 0.18, 0.09, -0.1);
        addPart(sharedGeos.coil, 0.18, 0.09, 0.1);
      } else if (it.kind === 'mcp' || it.kind === 'lsp') {
        addPart(sharedGeos.rack, 0, 0, 0);
        addPart(sharedGeos.fin, 0, 0.25, 0);
        addPart(sharedGeos.fin, 0, -0.25, 0);
        addPart(sharedGeos.antenna, 0.22, 0.42, -0.14);
        addPart(sharedGeos.antenna, -0.22, 0.36, -0.14);
      } else if (it.kind === 'monitor' || it.kind === 'bin' || it.kind === 'process') {
        addPart(sharedGeos.pcb, 0, -0.16, 0);
        addPart(sharedGeos.spoolHub, -0.16, 0.08, 0);
        addPart(sharedGeos.spoolHub, 0.16, 0.08, 0);
      } else if (it.kind === 'host') {
        addPart(sharedGeos.dish, 0, 0.12, 0, 0.35, 0, 0);
        addPart(sharedGeos.dishStem, 0, -0.06, 0);
      } else if (it.kind === 'credential' || it.kind === 'path') {
        addPart(sharedGeos.vault, 0, 0, 0);
        addPart(sharedGeos.flange, 0, 0.25, 0);
        addPart(sharedGeos.flange, 0, -0.25, 0);
        addPart(sharedGeos.keyCore, 0, 0, 0);
      } else {
        addPart(sharedGeos.relay, 0, 0, 0);
      }

      return { group, mats, edgeMats };
    }

    function computeNonOverlappingLayout(activeItems) {
      // Group items by phase zone so items sit cleanly spaced on deliberate shelves (never piled in one blob)
      const byPhase = { start: [], prompt: [], tool: [], stop: [] };
      activeItems.forEach((it) => {
        const ph = byPhase[it.phase] ? it.phase : 'tool';
        byPhase[ph].push(it);
      });

      const slots = new Map();
      Object.entries(byPhase).forEach(([ph, list]) => {
        const cx = PHASE_X[ph];
        const order = { finding: 0, hook: 1, mcp: 2, lsp: 2, monitor: 2, bin: 3, credential: 4, path: 4, host: 5 };
        list.sort((a, b) => (order[a.kind] ?? 3) - (order[b.kind] ?? 3));

        const cols = Math.min(3, Math.max(1, Math.ceil(Math.sqrt(list.length))));
        let hazIdx = 0;
        list.forEach((it, idx) => {
          const col = idx % cols;
          const row = Math.floor(idx / cols) % 3;
          const tier = Math.floor(idx / (cols * 3));

          let x = cx + (col - (cols - 1) / 2) * 0.82;
          let z = (row - 1) * 1.3;
          let y = -1.08 + tier * 0.82;

          if (it.kind === 'host') {
            y = 1.24 + (tier % 2) * 0.42;
            z = -1.25 + (row % 2) * 0.78;
          } else if (it.kind === 'credential' || it.kind === 'path') {
            y = 0.85 + (tier % 2) * 0.42;
            z = 1.18 - (row % 2) * 0.68;
          } else if (it.kind === 'finding' && it.dangerous) {
            const hCol = hazIdx % 2;
            const hRow = Math.floor(hazIdx / 2) % 3;
            const hTier = Math.floor(hazIdx / 6);
            hazIdx += 1;
            x = cx + (hCol === 0 ? -0.54 : 0.48);
            z = -1.26 + hRow * 1.26;
            y = -0.82 + hTier * 0.94;
          } else if (it.kind === 'mcp' || it.kind === 'lsp') {
            y = -0.68 + tier * 0.78;
            z = -0.55 + (row % 2) * 1.1;
          } else if (it.kind === 'hook') {
            y = -1.16 + tier * 0.68;
            z = 1.0 - (row % 2) * 0.9;
          }

          x = Math.max(-3.85, Math.min(3.85, x));
          y = Math.max(-1.48, Math.min(1.5, y));
          z = Math.max(-1.68, Math.min(1.68, z));

          const explodeOffset = new THREE.Vector3(
            (cx / 3.0) * 1.55 + (col - (cols - 1) / 2) * 0.42,
            (y + 0.3) * 0.72,
            z * 0.52,
          );
          slots.set(it.id, { basePos: new THREE.Vector3(x, y, z), explodeOffset });
        });
      });
      return slots;
    }

    function buildCaseGeometry(c) {
      disposeGroup(itemsGroup);
      disposeGroup(arcsGroup);
      pickables = [];
      nodeMap = new Map();
      instancedWafers = null;
      waferEntries = [];

      const passiveItems = [];
      const activeItems = [];
      (c.items || []).forEach((it) => {
        if (it.kind === 'skill' || it.kind === 'command' || it.kind === 'agent' || it.kind === 'output_style' || it.kind === 'workflow') {
          passiveItems.push(it);
        } else {
          activeItems.push(it);
        }
      });

      const rev = state.filter === 'rev';
      const pal = rev ? BAND_COLORS_REV : BAND_COLORS;
      const slots = computeNonOverlappingLayout(activeItems);

      activeItems.forEach((it) => {
        const slot = slots.get(it.id);
        const col = pal[it.band] || pal.orange;
        const { group, mats, edgeMats } = buildItemAssembly(it, col, rev);
        group.position.copy(slot.basePos);

        if (it.kind === 'host' || it.kind === 'credential') {
          const lineGeo = new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(0, -0.18, 0),
            new THREE.Vector3(0, -slot.basePos.y - 1.88, 0),
          ]);
          const tMat = new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0.32, clippingPlanes: activeClips });
          edgeMats.push(tMat);
          group.add(new THREE.Line(lineGeo, tMat));
        }

        itemsGroup.add(group);
        nodeMap.set(it.id, {
          item: it,
          obj: group,
          basePos: slot.basePos,
          explodeOffset: slot.explodeOffset,
          band: it.band,
          mats,
          edgeMats,
          pulse: it.band === 'hazard',
          isInstanced: false,
        });
      });

      if (passiveItems.length) {
        const wMat = new THREE.MeshBasicMaterial({
          color: pal.orange,
          transparent: true,
          opacity: 0.46,
          depthWrite: false,
          blending: rev ? THREE.NormalBlending : THREE.AdditiveBlending,
          clippingPlanes: activeClips,
        });
        instancedWafers = new THREE.InstancedMesh(sharedGeos.wafer, wMat, passiveItems.length);
        instancedWafers.userData = { isWaferBatch: true };
        const d = new THREE.Object3D();
        passiveItems.forEach((it, idx) => {
          const col = idx % 3;
          const stack = Math.floor(idx / 3) % 3;
          const tier = Math.floor(idx / 9);
          const x = 2.38 + col * 0.66;
          const y = -1.6 + tier * 0.2;
          const z = -1.32 + stack * 0.7;
          const basePos = new THREE.Vector3(x, Math.min(1.32, y), z);
          const explodeOffset = new THREE.Vector3(1.32 + col * 0.2, (y + 0.5) * 0.56, z * 0.44);
          d.position.copy(basePos);
          d.updateMatrix();
          instancedWafers.setMatrixAt(idx, d.matrix);
          const entry = { item: it, basePos, explodeOffset, band: 'orange', isInstanced: true, instIdx: idx, mats: [wMat], edgeMats: [] };
          waferEntries.push(entry);
          nodeMap.set(it.id, entry);
        });
        instancedWafers.instanceMatrix.needsUpdate = true;
        itemsGroup.add(instancedWafers);
        pickables.push(instancedWafers);
      }

      const hookNodes = Array.from(nodeMap.values()).filter((n) => n.item.kind === 'hook' || n.item.kind === 'mcp').slice(0, 4);
      const hostNodes = Array.from(nodeMap.values()).filter((n) => n.item.kind === 'host').slice(0, 4);
      if (hookNodes.length && hostNodes.length) {
        const wireMat = new THREE.LineBasicMaterial({ color: pal.blue, transparent: true, opacity: 0.28, clippingPlanes: activeClips });
        hookNodes.forEach((hn, i) => {
          const target = hostNodes[i % hostNodes.length];
          const mid = hn.basePos.clone().lerp(target.basePos, 0.5);
          mid.y += 0.45;
          const curve = new THREE.QuadraticBezierCurve3(hn.basePos, mid, target.basePos);
          itemsGroup.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(16)), wireMat));
        });
      }

      applyVisualState();
    }

    function buildBreakArcs(c) {
      disposeGroup(arcsGroup);
      if (!state.unscreened) return;
      const autoEntries = Array.from(nodeMap.values()).filter(
        (n) => n.item.kind === 'hook' || n.item.kind === 'mcp' || n.item.kind === 'finding',
      );
      const targets = Array.from(nodeMap.values()).filter(
        (n) => n.item.kind === 'host' || n.item.kind === 'credential',
      );
      const col = c.verdict && c.verdict.level === 'low' && !c.is_evasion ? 0x2ee68a : 0xff3b30;
      const lineMat = new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0.94 });
      autoEntries.slice(0, 8).forEach((src, i) => {
        const dst = targets.length ? targets[i % targets.length].basePos : new THREE.Vector3(src.basePos.x, 2.5, src.basePos.z);
        const mid = src.basePos.clone().lerp(dst, 0.5);
        mid.y += 1.05;
        const curve = new THREE.QuadraticBezierCurve3(src.basePos, mid, dst);
        arcsGroup.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(20)), lineMat));
      });
    }

    function applyVisualState() {
      const rev = state.filter === 'rev';
      const pal = rev ? BAND_COLORS_REV : BAND_COLORS;
      scene.background.setHex(rev ? 0xeff2ec : 0x06090c);
      floorMat.map = rev ? floorTexRev : floorTexDark;
      floorMat.needsUpdate = true;

      // Update X-ray Fresnel shell materials for normal vs REV lightbox mode
      const blendMode = rev ? THREE.NormalBlending : THREE.AdditiveBlending;
      [shellShader, ribShader, hardwareShader].forEach((sh, i) => {
        sh.blending = blendMode;
        sh.uniforms.uColor.value.setHex(rev ? [0x2a455e, 0x1c344a, 0x162736][i] : [0x529be0, 0x74bcf8, 0x8bc9ff][i]);
      });

      if (state.slicePct > 0) {
        const zCut = 2.35 - (state.slicePct / 100) * 4.7;
        clipPlane.constant = zCut;
        activeClips.length = 0;
        activeClips.push(clipPlane);
        sliceFrame.visible = true;
        sliceFrame.position.set(0, 0, zCut);
        [shellShader, ribShader, hardwareShader].forEach((sh) => {
          sh.uniforms.uClipActive.value = 1.0;
          sh.uniforms.uClipZ.value = zCut;
        });
      } else {
        activeClips.length = 0;
        sliceFrame.visible = false;
        [shellShader, ribShader, hardwareShader].forEach((sh) => {
          sh.uniforms.uClipActive.value = 0.0;
        });
      }

      const ex = state.explodePct / 100;
      const breakLift = state.unscreened ? 0.65 : 0;
      lidGroup.position.y = ex * 1.55 + breakLift;
      baseGroup.position.y = -ex * 0.65;

      const d = new THREE.Object3D();
      nodeMap.forEach((n) => {
        const pos = n.basePos.clone().addScaledVector(n.explodeOffset, ex);
        let op = n.band === 'hazard' ? 0.58 : 0.38;
        if (state.filter === 'os' && n.band !== 'orange' && n.band !== 'hazard') op = 0.07;
        if (state.filter === 'ms' && n.band !== 'green' && n.band !== 'blue' && n.band !== 'hazard') op = 0.07;
        const col = pal[n.band] || pal.orange;

        if (n.isInstanced) {
          d.position.copy(pos);
          d.updateMatrix();
          instancedWafers.setMatrixAt(n.instIdx, d.matrix);
          n.mats[0].color.setHex(col);
          n.mats[0].opacity = state.filter === 'ms' ? 0.06 : 0.44;
          n.mats[0].blending = blendMode;
          n.mats[0].clippingPlanes = activeClips;
        } else {
          n.obj.position.copy(pos);
          n.mats[0].color.setHex(col);
          n.mats[0].opacity = op;
          n.mats[0].blending = blendMode;
          n.mats.forEach((m) => { m.clippingPlanes = activeClips; });
          n.edgeMats.forEach((em) => {
            em.opacity = op < 0.12 ? 0.12 : (n.band === 'hazard' ? 0.96 : 0.85);
            em.clippingPlanes = activeClips;
          });
        }
      });
      if (instancedWafers) instancedWafers.instanceMatrix.needsUpdate = true;

      if (state.selectedItemId && nodeMap.has(state.selectedItemId)) {
        const sel = nodeMap.get(state.selectedItemId);
        const pos = sel.basePos.clone().addScaledVector(sel.explodeOffset, ex);
        reticle.position.copy(pos);
        reticle.scale.set(0.92, 0.78, 0.86);
        reticle.visible = true;
      } else {
        reticle.visible = false;
      }
    }

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    function pickAt(clientX, clientY) {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(pickables, false);
      if (!hits.length) return;
      const h = hits[0];
      if (h.object.userData && h.object.userData.isWaferBatch && typeof h.instanceId === 'number') {
        const entry = waferEntries[h.instanceId];
        if (entry) selectItem(entry.item.id);
      } else if (h.object.userData && h.object.userData.itemId) {
        selectItem(h.object.userData.itemId);
      }
    }

    const dom = renderer.domElement;
    dom.addEventListener('pointerdown', (ev) => {
      orbit.drag = true;
      orbit.moved = false;
      orbit.px = ev.clientX;
      orbit.py = ev.clientY;
      dom.setPointerCapture(ev.pointerId);
    });
    dom.addEventListener('pointermove', (ev) => {
      if (!orbit.drag) return;
      const dx = ev.clientX - orbit.px;
      const dy = ev.clientY - orbit.py;
      if (Math.abs(dx) + Math.abs(dy) > 4) orbit.moved = true;
      orbit.px = ev.clientX;
      orbit.py = ev.clientY;
      orbit.theta -= dx * 0.008;
      orbit.phi = Math.max(0.28, Math.min(1.48, orbit.phi - dy * 0.007));
      updateCamera();
    });
    dom.addEventListener('pointerup', (ev) => {
      if (orbit.drag && !orbit.moved) pickAt(ev.clientX, ev.clientY);
      orbit.drag = false;
    });
    dom.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      orbit.radius = Math.max(7.2, Math.min(20.0, orbit.radius + ev.deltaY * 0.008));
      updateCamera();
    }, { passive: false });

    function resize() {
      const w = host.clientWidth || 640;
      const h = host.clientHeight || 340;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    }
    resize();
    if ('ResizeObserver' in window) {
      new ResizeObserver(resize).observe(host);
    } else {
      window.addEventListener('resize', resize);
    }

    document.addEventListener('visibilitychange', () => {
      state.visible = !document.hidden;
    });
    if ('IntersectionObserver' in window) {
      new IntersectionObserver((entries) => {
        entries.forEach((en) => { state.inViewport = en.isIntersecting; });
      }, { threshold: 0.02 }).observe(host);
    }

    let lastT = performance.now();

    function tick(now) {
      requestAnimationFrame(tick);
      if (!state.visible || !state.inViewport) return;
      const dt = Math.min(0.05, (now - lastT) / 1000);
      lastT = now;

      const rm = reducedMotion();

      if (state.beltRoll > 0.001) {
        state.beltRoll = rm ? 0 : Math.max(0, state.beltRoll - dt * 1.85);
        const eased = state.beltRoll * state.beltRoll;
        caseRoot.position.x = -eased * 10.5;
        if (beltTex) beltTex.offset.x = (beltTex.offset.x - dt * 1.6) % 1;
      } else {
        caseRoot.position.x = 0;
      }

      if (state.scanSweep > 0.001) {
        state.scanSweep = rm ? 0 : Math.max(0, state.scanSweep - dt * 0.85);
        const progress = 1 - state.scanSweep;
        sweepPlane.position.x = -4.5 + progress * 9.0;
        sweepMat.opacity = Math.sin(progress * Math.PI) * 0.26;
      } else {
        sweepMat.opacity = 0;
      }

      if (!rm) {
        const pulse = 1 + Math.sin(now * 0.0055) * 0.06;
        nodeMap.forEach((n) => {
          if (n.pulse && !n.isInstanced) {
            n.obj.scale.setScalar(pulse);
            n.obj.rotation.y += dt * 0.5;
          }
        });
        if (reticle.visible) {
          reticle.rotation.y += dt * 0.9;
        }
      }

      renderer.render(scene, camera);
    }
    requestAnimationFrame(tick);

    return {
      buildCaseGeometry,
      buildBreakArcs,
      applyVisualState,
      orbit,
      updateCamera,
      resetCamera() {
        orbit.theta = 0.24;
        orbit.phi = 0.93;
        orbit.radius = 13.0;
        updateCamera();
      },
    };
  }

  function render2DFallback(c) {
    clear(host);
    const wrap = mk('div', 'xr-fallback');
    wrap.appendChild(mk('p', '', `2D X-ray schematic for ${c.source} (WebGL unavailable). Select any component to inspect its file, line, and trigger.`));
    const grid = mk('div', 'xr-2d-grid');
    ['start', 'prompt', 'tool', 'stop'].forEach((ph) => {
      const col = mk('div', 'xr-2d-col');
      col.appendChild(mk('h3', '', PHASE_LABEL[ph]));
      const items = (c.items || []).filter((it) => it.phase === ph);
      if (!items.length) {
        col.appendChild(mk('p', '', 'None'));
      } else {
        items.slice(0, 14).forEach((it) => {
          const masked = isBlindShift() && it.kind === 'finding' && !state.inspectedIds.has(it.id);
          const lbl = masked ? `Dense shape: ${it.shape || 'anomaly'}` : it.name;
          const b = mk('button', `xr-2d-node b-${it.band}`, lbl);
          b.type = 'button';
          b.addEventListener('click', () => selectItem(it.id));
          col.appendChild(b);
        });
      }
      grid.appendChild(col);
    });
    wrap.appendChild(grid);
    host.appendChild(wrap);
  }

  // ------------------------------------------------------------------ Inspector & Manifest
  function renderInspector(item) {
    clear(elInsBand);
    clear(elInsFields);
    if (!item) {
      elInsTitle.textContent = 'Select any shape inside the case';
      elInsSub.textContent = 'Orbit, slice through the X-ray beam, or pull the case apart. Click any key, bundle, funnel, padlock, hook or server to inspect its file and line.';
      return;
    }

    const bandName = {
      orange: 'Orange · Hook / Prompt',
      green: 'Green · Server / Process',
      blue: 'Blue · Reach / Credential',
      hazard: `Hazard · ${String(item.severity || 'high').toUpperCase()}`,
    }[item.band] || item.band;
    elInsBand.appendChild(mk('span', `xr-band-label b-${item.band}`, bandName));
    elInsTitle.textContent = item.name;
    elInsSub.textContent = item.why || item.category;

    const rows = [
      ['When / trigger', `${item.when} (${PHASE_LABEL[item.phase] || item.phase})`],
      ['File / location', item.file || 'n/a', true],
      ['Reaches', item.reach || 'local'],
    ];
    if (item.shape_label) rows.push(['X-ray silhouette', item.shape_label]);
    if (item.rule_id) rows.push(['Rule', `${item.rule_id} (${item.category})`]);
    if (item.detail) rows.push(['Evidence / command', item.detail, true]);
    if (item.fix) rows.push(['Precaution / fix', item.fix]);

    rows.forEach(([label, val, isCode]) => {
      const row = mk('div');
      row.appendChild(mk('dt', '', label));
      const dd = mk('dd');
      if (isCode) {
        dd.appendChild(mk('code', '', val));
      } else {
        dd.textContent = String(val);
      }
      row.appendChild(dd);
      elInsFields.appendChild(row);
    });
  }

  function renderManifest(c) {
    clear(elManifest);
    const items = c.items || [];
    elManCount.textContent = String(items.length);
    clear(elDocketWrap);
    if (c.docket_href) {
      const a = mk('a', '', 'Open full docket');
      a.href = c.docket_href;
      elDocketWrap.appendChild(a);
    }
    if (!items.length) {
      elManifest.appendChild(mk('p', 'xr-ins-sub', 'Zero automatic entry points, processes, hosts, or findings in this case.'));
      return;
    }
    const blind = isBlindShift();
    items.forEach((it) => {
      const masked = blind && it.kind === 'finding' && !state.inspectedIds.has(it.id);
      const btn = mk('button', 'xr-item-btn');
      btn.type = 'button';
      btn.setAttribute('role', 'listitem');
      btn.dataset.itemId = it.id;
      if (it.id === state.selectedItemId) btn.setAttribute('aria-current', 'true');
      btn.appendChild(mk('span', `dot ${masked ? 'masked' : it.band}`));
      const text = masked ? `Uninspected shape: ${it.shape_label ? it.shape_label.split(' (')[0].toLowerCase() : 'dense object'}` : it.name;
      btn.appendChild(mk('span', 'lbl', text));
      btn.appendChild(mk('span', 'ph', PHASE_LABEL[it.phase] || it.phase));
      btn.addEventListener('click', () => selectItem(it.id));
      elManifest.appendChild(btn);
    });
  }

  function selectItem(itemId) {
    const it = (state.current.items || []).find((x) => x.id === itemId);
    if (!it) return;
    state.selectedItemId = itemId;
    state.inspectedIds.add(itemId);
    tone(660, 0.045, 'sine', 0.025);
    renderInspector(it);
    renderManifest(state.current);
    if (webgl) webgl.applyVisualState();
  }

  function loadCase(c, { animateBelt = true } = {}) {
    state.current = c;
    state.inspectedIds = new Set();
    state.stampedCurrent = state.mode === 'shift' && state.shiftResults.has(c.id);
    state.selectedItemId = null;
    state.unscreened = false;
    hideOverlay();
    if (window.Slowly) window.Slowly.state('idle', `Loaded ${c.source} onto X-ray belt`);

    elTitle.textContent = c.source;
    elMeta.textContent = `${c.origin_label} · @ ${c.commit} · scanned ${c.scanned_at}`;
    clear(elSourceTag);
    const tag = document.createElement('slowly-tag');
    tag.setAttribute('kind', c.tag_kind || 'recorded');
    elSourceTag.appendChild(tag);

    elOriginPill.textContent = c.origin_label;
    elOriginPill.className = 'xr-origin-pill' + (c.origin === 'fixture' ? ' is-fixture' : c.origin === 'oss-reviewed' ? ' is-reviewed' : '');
    if (elKvReadout) {
      elKvReadout.textContent = `160 kV · DUAL-E · ${c.counts.auto_runs} auto · ${c.counts.processes} srv · ${c.counts.hosts} hosts`;
    }
    elFairNote.textContent = c.disclosure_note;

    host.setAttribute(
      'aria-label',
      `Interactive 3D X-ray scan of ${c.source}. ${c.counts.auto_runs} automatic entry points, ${c.counts.processes} servers, ${c.counts.hosts} hosts.`,
    );

    updateShiftHeader();

    // In Shift mode: start with NOTHING selected and NO severity badge so the answer is not spoiled!
    if (state.mode === 'shift') {
      state.selectedItemId = null;
      renderManifest(c);
      renderInspector(null);
    } else {
      const firstInteresting = (c.items || []).find((x) => x.dangerous) || (c.items || [])[0] || null;
      state.selectedItemId = firstInteresting ? firstInteresting.id : null;
      renderManifest(c);
      renderInspector(firstInteresting);
    }

    if (webgl) {
      webgl.buildCaseGeometry(c);
      if (animateBelt && !reducedMotion()) {
        state.beltRoll = 1.0;
        state.scanSweep = 1.0;
        tone(175, 0.22, 'sawtooth', 0.02);
      }
    } else {
      render2DFallback(c);
    }
  }

  // ------------------------------------------------------------------ Viewport Overlay Helper
  function showOverlay({ panelClass, stampWord, stampSub, stampStyle, tagKind, headline, paragraphs, bullets, actions }) {
    if (!elOverlay) return;
    clear(elOverlay);
    const panel = mk('div', `xr-ov-panel ${panelClass || ''}`);
    const st = mk('div', `xr-big-stamp ${stampStyle || 'st-hold'}`);
    st.appendChild(document.createTextNode(stampWord));
    if (stampSub) st.appendChild(mk('small', '', stampSub));
    panel.appendChild(st);

    const body = mk('div', 'xr-ov-body');
    const head = mk('div', 'xr-ov-head');
    head.appendChild(mk('strong', '', headline));
    const tg = document.createElement('slowly-tag');
    tg.setAttribute('kind', tagKind || 'recorded');
    head.appendChild(tg);
    body.appendChild(head);

    (paragraphs || []).forEach((txt) => {
      if (txt) body.appendChild(mk('p', '', txt));
    });
    if (bullets && bullets.length) {
      const ul = mk('ul', 'xr-ov-list');
      bullets.forEach((b) => ul.appendChild(mk('li', '', b)));
      body.appendChild(ul);
    }
    panel.appendChild(body);

    const actRow = mk('div', 'xr-ov-actions');
    (actions || []).forEach((a) => {
      const el = mk(a.href ? 'a' : 'button', `xr-cbtn${a.primary ? ' is-primary' : ''}`, a.label);
      if (a.href) {
        el.href = a.href;
      } else {
        el.type = 'button';
        el.addEventListener('click', a.onClick);
      }
      actRow.appendChild(el);
    });
    panel.appendChild(actRow);

    elOverlay.appendChild(panel);
    elOverlay.hidden = false;
  }

  // ------------------------------------------------------------------ Shift Stamping
  const CALL_STAMP = {
    pass: { word: 'CLEARED', style: 'st-pass' },
    hold: { word: 'HOLD', style: 'st-hold' },
    open: { word: 'REFUSE', style: 'st-open' },
  };
  const CALL_LABEL = { pass: 'PASS (Cleared)', hold: 'HOLD (Review)', open: 'OPEN (Refuse)' };

  function handleStamp(call) {
    const c = state.current;
    const expected = c.expected_call;
    const matched = call === expected;
    tone(matched ? 340 : 140, 0.14, 'square', 0.045);

    const keyItems = (c.items || []).filter((it) => it.dangerous || it.kind === 'hook' || it.kind === 'mcp' || it.kind === 'lsp');
    const missed = keyItems.filter((it) => !state.inspectedIds.has(it.id));

    state.stampedCurrent = true;
    if (state.mode === 'shift') {
      state.shiftResults.set(c.id, { call, matched, missedCount: missed.length });
    }
    // Unmask all items in the manifest and update the live running score in the bar
    renderManifest(c);
    updateShiftHeader();

    const verdictWord = c.verdict
      ? `${c.verdict.stamp} (${c.verdict.label}, ${c.verdict.score}/100)`
      : 'Not yet reviewed (static scan only)';

    const bullets = missed.length
      ? missed.slice(0, 3).map((m) => `Missed: ${m.name} at ${m.file || m.when}`)
      : (keyItems.length ? ['Inspected every key automatic entry point and hazard before stamping.'] : []);

    const actions = [];
    if (state.mode === 'shift') {
      actions.push({
        label: state.shiftIdx + 1 < shiftIds.length
          ? `Next case (${state.shiftIdx + 2}/${shiftIds.length}) \u2192`
          : 'View shift report \u2192',
        primary: true,
        onClick: advanceShift,
      });
    }
    actions.push({ label: 'Inspect case', onClick: hideOverlay });
    if (c.docket_href) {
      actions.push({ label: 'Open full docket', href: c.docket_href });
    }

    const st = CALL_STAMP[expected] || CALL_STAMP.hold;
    showOverlay({
      panelClass: matched ? 'is-held' : 'is-broken',
      stampWord: st.word,
      stampSub: matched ? 'CALL MATCHED' : `YOU STAMPED ${call.toUpperCase()}`,
      stampStyle: st.style,
      tagKind: c.tag_kind || 'recorded',
      headline: matched
        ? `Matched: ${CALL_LABEL[call]} on ${c.source}`
        : `Overruled: Warden says ${CALL_LABEL[expected]}`,
      paragraphs: [
        `Plugin Warden @ ${c.commit} (${c.scanned_at}): ${verdictWord}. ${c.expected_reason}`,
      ],
      bullets,
      actions,
    });

    if (window.Slowly) {
      window.Slowly.state(
        matched ? 'held' : 'broken',
        matched ? `Screening call matched Plugin Warden on ${c.source}` : `Screening call differed on ${c.source}`,
      );
    }
  }

  function showShiftSummary() {
    const total = shiftIds.length;
    const { matched: right } = shiftScoreCounts();
    const bullets = shiftIds.map((id) => {
      const c = byId.get(id);
      const r = state.shiftResults.get(id);
      const status = r ? (r.matched ? 'matched' : `stamped ${r.call}, expected ${c.expected_call}`) : 'not stamped';
      return `${c.source}: ${status}`;
    });

    const actions = [
      {
        label: 'Restart shift',
        primary: true,
        onClick: () => {
          state.shiftIdx = 0;
          state.shiftResults.clear();
          loadCase(byId.get(shiftIds[0]), { animateBelt: true });
        },
      },
      {
        label: `Browse all ${cases.length} cases`,
        onClick: () => {
          hideOverlay();
          setMode('belt');
        },
      },
    ];
    if (byId.has('fixture/evasion-split-curl')) {
      actions.push({
        label: 'Try known static evasion',
        onClick: () => {
          hideOverlay();
          setMode('belt', { focusSearch: false });
          loadCase(byId.get('fixture/evasion-split-curl'), { animateBelt: true });
        },
      });
    }

    showOverlay({
      panelClass: right >= total - 1 ? 'is-held' : 'is-warn',
      stampWord: `${right} / ${total}`,
      stampSub: 'SHIFT COMPLETE',
      stampStyle: right >= total - 1 ? 'st-pass' : 'st-hold',
      tagKind: 'recorded',
      headline: `Shift complete: ${right} of ${total} calls matched Plugin Warden`,
      paragraphs: ['All open-source results come from real scans in registry/data/ under docs/disclosure.md.'],
      bullets,
      actions,
    });
  }

  // ------------------------------------------------------------------ <slowly-break> Install Unscreened
  function triggerUnscreened() {
    const c = state.current;
    state.unscreened = true;
    tone(110, 0.25, 'sawtooth', 0.05);
    if (webgl) {
      webgl.buildBreakArcs(c);
      webgl.applyVisualState();
    }

    const isDangerous = Boolean(
      c.is_evasion
      || (c.verdict && (c.verdict.level === 'block' || c.verdict.level === 'review'))
      || (c.state === 'static-only' && c.counts.auto_runs > 0),
    );

    const bullets = [];
    if (c.auto_runs && c.auto_runs.length) {
      c.auto_runs.slice(0, 3).forEach((a) => {
        bullets.push(`[${a.when}] ${a.type}: ${a.what} (${a.file})`);
      });
    } else {
      bullets.push('No automatic hooks, monitors, or background servers declared.');
    }
    if (c.findings && c.findings.length) {
      c.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 2).forEach((f) => {
        bullets.push(`[${f.severity.toUpperCase()} ${f.rule_id}] ${f.title} (${f.location})`);
      });
    }
    if (c.is_evasion) {
      bullets.push(`[EVASION] ${c.evasion_note}`);
    }

    showOverlay({
      panelClass: isDangerous ? 'is-broken' : 'is-held',
      stampWord: isDangerous ? 'BREACHED' : 'CLEAN RUN',
      stampSub: isDangerous ? 'OUTSIDE SANDBOX' : 'NO HAZARD FIRED',
      stampStyle: isDangerous ? 'st-open' : 'st-pass',
      tagKind: 'simulated',
      headline: isDangerous
        ? `Unscreened install of ${c.source}: automatic code ran outside Claude's sandbox`
        : `Unscreened install of ${c.source}: no high or critical payload triggered`,
      paragraphs: ['Simulated replay from the real scan surface (hooks and MCP/LSP servers bypass permission rules).'],
      bullets,
      actions: [
        { label: 'Engage Plugin Warden static gate', primary: true, onClick: () => runWardenGate(c) },
        { label: 'Close overlay', onClick: hideOverlay },
      ],
    });

    if (window.Slowly) {
      window.Slowly.state(
        isDangerous ? 'broken' : 'held',
        isDangerous
          ? `Unscreened install broke containment on ${c.source}`
          : `Unscreened install of ${c.source} triggered no serious findings`,
      );
    }
  }

  function runWardenGate(c) {
    const caught = !c.is_evasion && (
      (c.verdict && (c.verdict.level === 'block' || c.verdict.level === 'review'))
      || (c.state === 'static-only' && c.counts.auto_runs > 0)
    );
    const clean = !c.is_evasion && c.verdict && (c.verdict.level === 'low' || c.verdict.level === 'caution');
    const held = caught || clean;

    if (c.is_evasion) {
      tone(120, 0.25, 'sawtooth', 0.04);
      if (window.Slowly) window.Slowly.state('broken', 'Static gate missed known evasion; plate stays broken');
      showOverlay({
        panelClass: 'is-broken',
        stampWord: 'MISSED',
        stampSub: 'STATIC EVASION',
        stampStyle: 'st-open',
        tagKind: c.tag_kind || 'recorded',
        headline: 'Static gate DID NOT HOLD: known evasion slipped past regex rules',
        paragraphs: [
          `Static rules scored ${c.source} as ${c.verdict.label} (${c.verdict.score}/100) because shell variables split "curl" and "bash".`,
          'The plate stays broken on purpose: static regex checks miss this evasion from docs/coverage.md, which is why Plugin Warden pairs static checks with an agent review and pinned allowlists.',
        ],
        bullets: [],
        actions: [{ label: 'Inspect case', primary: true, onClick: hideOverlay }],
      });
    } else {
      state.unscreened = false;
      if (webgl) {
        webgl.buildBreakArcs(c);
        webgl.applyVisualState();
      }
      tone(520, 0.14, 'triangle', 0.04);
      if (window.Slowly) window.Slowly.state('held', `Plugin Warden gate held on ${c.source}`);
      const code = c.state === 'static-only'
        ? 'NOT-ALLOWLISTED / NO-AGENT-REVIEW'
        : `VERDICT (${c.verdict ? `${c.verdict.level}, score ${c.verdict.score}/100` : 'clean'})`;
      showOverlay({
        panelClass: 'is-held',
        stampWord: 'GATE HELD',
        stampSub: caught ? 'INSTALL BLOCKED' : 'ALLOWED',
        stampStyle: 'st-pass',
        tagKind: c.tag_kind || 'recorded',
        headline: caught
          ? `Plugin Warden gate HELD: blocked ${c.source} before SessionStart`
          : `Plugin Warden gate HELD: ${c.source} stayed inside policy thresholds`,
        paragraphs: [
          caught
            ? `Policy check denied (${code}). Case sealed before hooks or background servers could launch.`
            : `Policy check allowed (${code}).`,
        ],
        bullets: [],
        actions: [
          ...(state.mode === 'shift' && state.stampedCurrent
            ? [{ label: state.shiftIdx + 1 < shiftIds.length ? `Next case (${state.shiftIdx + 2}/${shiftIds.length}) \u2192` : 'View shift report \u2192', primary: true, onClick: advanceShift }]
            : []),
          { label: 'Back to X-ray bay', primary: !(state.mode === 'shift' && state.stampedCurrent), onClick: hideOverlay },
        ],
      });
    }
  }

  document.addEventListener('slowly-break', () => {
    triggerUnscreened();
  });

  // ------------------------------------------------------------------ Belt Loader & Modes
  function setMode(m, { focusSearch = true } = {}) {
    if (isStandalone) return;
    state.mode = m;
    if (elTabShift) elTabShift.setAttribute('aria-pressed', String(m === 'shift'));
    if (elTabBelt) elTabBelt.setAttribute('aria-pressed', String(m === 'belt'));
    if (elBeltBar) elBeltBar.hidden = m !== 'belt';
    if (m === 'belt') {
      renderBeltPicks('');
      if (elSearch && focusSearch) elSearch.focus();
      renderManifest(state.current);
      updateShiftHeader();
    } else {
      loadCase(byId.get(shiftIds[state.shiftIdx]), { animateBelt: true });
    }
  }

  function renderBeltPicks(q) {
    if (!elBeltPicks) return;
    clear(elBeltPicks);
    const term = String(q || '').trim().toLowerCase();
    const hits = cases.filter((c) => {
      if (!term) return true;
      return c.source.toLowerCase().includes(term)
        || c.origin_label.toLowerCase().includes(term)
        || c.kind_label.toLowerCase().includes(term)
        || (c.description || '').toLowerCase().includes(term);
    }).slice(0, 24);

    if (!hits.length) {
      elBeltPicks.appendChild(mk('p', 'xr-case-meta', 'No scanned repository matches that search.'));
      return;
    }
    hits.forEach((c) => {
      const btn = mk('button', 'xr-pick-btn');
      btn.type = 'button';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(c.id === state.current.id));
      btn.appendChild(document.createTextNode(c.source));
      const meta = `${c.counts.auto_runs} auto · ${c.counts.processes} srv · ${c.counts.hosts} hosts · ${c.origin === 'fixture' ? 'fixture' : c.state}`;
      btn.appendChild(mk('small', '', meta));
      btn.addEventListener('click', () => {
        loadCase(c, { animateBelt: true });
        renderBeltPicks(elSearch ? elSearch.value : '');
      });
      elBeltPicks.appendChild(btn);
    });
  }

  if (elTabShift) elTabShift.addEventListener('click', () => setMode('shift'));
  if (elTabBelt) elTabBelt.addEventListener('click', () => setMode('belt'));
  if (elSearch) elSearch.addEventListener('input', () => renderBeltPicks(elSearch.value));

  Array.from(document.querySelectorAll('.xr-fbtn')).forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filter = btn.dataset.filter || 'all';
      Array.from(document.querySelectorAll('.xr-fbtn')).forEach((x) => {
        x.setAttribute('aria-pressed', String(x === btn));
      });
      if (elViewportWrap) elViewportWrap.classList.toggle('is-rev', state.filter === 'rev');
      tone(440, 0.05, 'sine', 0.025);
      if (webgl) webgl.applyVisualState();
    });
  });

  if (elSlice) {
    elSlice.addEventListener('input', () => {
      state.slicePct = Number(elSlice.value) || 0;
      elSliceVal.textContent = state.slicePct === 0 ? 'Off' : `${state.slicePct}%`;
      if (webgl) webgl.applyVisualState();
    });
  }
  if (elExplode) {
    elExplode.addEventListener('input', () => {
      state.explodePct = Number(elExplode.value) || 0;
      elExplodeVal.textContent = `${state.explodePct}%`;
      if (webgl) webgl.applyVisualState();
    });
  }
  if (elResetCam) {
    elResetCam.addEventListener('click', () => {
      if (elSlice) { elSlice.value = '0'; state.slicePct = 0; elSliceVal.textContent = 'Off'; }
      if (elExplode) { elExplode.value = '0'; state.explodePct = 0; elExplodeVal.textContent = '0%'; }
      if (webgl) {
        webgl.resetCamera();
        webgl.applyVisualState();
      }
    });
  }

  if (elStampBar) {
    Array.from(elStampBar.querySelectorAll('.xr-stamp-btn')).forEach((btn) => {
      btn.addEventListener('click', () => handleStamp(btn.dataset.call));
    });
  }

  host.addEventListener('keydown', (ev) => {
    if (!webgl) return;
    if (ev.key === 'ArrowLeft') { ev.preventDefault(); webgl.orbit.theta -= 0.14; webgl.updateCamera(); }
    else if (ev.key === 'ArrowRight') { ev.preventDefault(); webgl.orbit.theta += 0.14; webgl.updateCamera(); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); webgl.orbit.phi = Math.max(0.28, webgl.orbit.phi - 0.1); webgl.updateCamera(); }
    else if (ev.key === 'ArrowDown') { ev.preventDefault(); webgl.orbit.phi = Math.min(1.48, webgl.orbit.phi + 0.1); webgl.updateCamera(); }
    else if (ev.key === '+' || ev.key === '=') { ev.preventDefault(); webgl.orbit.radius = Math.max(7.2, webgl.orbit.radius - 0.9); webgl.updateCamera(); }
    else if (ev.key === '-') { ev.preventDefault(); webgl.orbit.radius = Math.min(20.0, webgl.orbit.radius + 0.9); webgl.updateCamera(); }
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.isComposing) return;
    const t = ev.target;
    if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
    if (ev.key === 'Escape' && elOverlay && !elOverlay.hidden) {
      hideOverlay();
    } else if (ev.key === 'r' || ev.key === 'R') {
      if (elResetCam) elResetCam.click();
    } else if (ev.key === 'e' || ev.key === 'E') {
      if (elExplode) {
        elExplode.value = state.explodePct > 20 ? '0' : '75';
        elExplode.dispatchEvent(new Event('input'));
      }
    } else if (ev.key === 's' || ev.key === 'S') {
      if (elSlice) {
        const next = state.slicePct === 0 ? 45 : (state.slicePct < 70 ? 75 : 0);
        elSlice.value = String(next);
        elSlice.dispatchEvent(new Event('input'));
      }
    } else if (!isStandalone && (ev.key === '1' || ev.key === '2' || ev.key === '3')) {
      handleStamp({ 1: 'pass', 2: 'hold', 3: 'open' }[ev.key]);
    }
  });

  webgl = initWebGL();
  if (state.mode === 'belt' && elBeltBar) {
    if (elTabShift) elTabShift.setAttribute('aria-pressed', 'false');
    if (elTabBelt) elTabBelt.setAttribute('aria-pressed', 'true');
    elBeltBar.hidden = false;
    renderBeltPicks('');
  }
  loadCase(state.current, { animateBelt: false });
}
