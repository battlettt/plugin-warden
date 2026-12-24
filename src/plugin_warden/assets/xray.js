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
  const elSlice = document.getElementById('xr-slice');
  const elSliceVal = document.getElementById('xr-slice-val');
  const elExplode = document.getElementById('xr-explode');
  const elExplodeVal = document.getElementById('xr-explode-val');
  const elResetCam = document.getElementById('xr-reset-cam');
  const elAudioBtn = document.getElementById('xr-audio-btn');
  const elFeedback = document.getElementById('xr-feedback');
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

    // Fine X-ray calibration grid
    ctx.strokeStyle = rev ? 'rgba(20,30,40,0.11)' : 'rgba(72,130,175,0.16)';
    ctx.lineWidth = 1;
    for (let x = 0; x <= c.width; x += 32) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, c.height); ctx.stroke();
    }
    for (let y = 0; y <= c.height; y += 32) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(c.width, y); ctx.stroke();
    }

    // Dual-energy millimeter tick ruler along top & bottom edges
    ctx.strokeStyle = rev ? 'rgba(20,30,40,0.35)' : 'rgba(242,178,0,0.45)';
    for (let x = 16; x < c.width; x += 16) {
      const h = x % 64 === 0 ? 16 : 8;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(x, c.height); ctx.lineTo(x, c.height - h); ctx.stroke();
    }

    // 4 session phase dividers + crisp labels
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
    // Ribbed rubber treads + chevron direction arrows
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
    // Clean unobstructed three-quarter view directly into the X-ray chamber
    const orbit = { theta: 0.24, phi: 0.94, radius: 13.0, targetY: 0.05, drag: false, px: 0, py: 0, moved: false };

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

    const amb = new THREE.AmbientLight(0xc2d8ee, 0.8);
    scene.add(amb);
    const key = new THREE.DirectionalLight(0xffffff, 1.0);
    key.position.set(5, 11, 9);
    scene.add(key);
    const rim = new THREE.DirectionalLight(0x4ea6ff, 0.65);
    rim.position.set(-7, 5, -8);
    scene.add(rim);

    // Clipping plane (cuts front-to-back along Z when slicePct > 0)
    const clipPlane = new THREE.Plane(new THREE.Vector3(0, 0, -1), 10);
    const activeClips = [];

    // Conveyor belt + LEFT and RIGHT lead-curtain tunnel portals (never blocking the center view!)
    const bayGroup = new THREE.Group();
    scene.add(bayGroup);

    const beltTex = makeBeltTexture();
    const beltMat = new THREE.MeshStandardMaterial({ map: beltTex, roughness: 0.85, metalness: 0.15 });
    const beltBed = new THREE.Mesh(new THREE.BoxGeometry(26, 0.34, 5.8), beltMat);
    beltBed.position.set(0, -2.35, 0);
    bayGroup.add(beltBed);

    // Twin brushed-steel conveyor side rails with hazard trim
    const railMat = new THREE.MeshStandardMaterial({ color: 0x3b444f, roughness: 0.42, metalness: 0.68 });
    const railF = new THREE.Mesh(new THREE.BoxGeometry(26, 0.26, 0.22), railMat);
    railF.position.set(0, -2.1, 2.98);
    const railB = railF.clone();
    railB.position.z = -2.98;
    bayGroup.add(railF, railB);

    // Left & Right lead-curtain tunnel portals (framing the chamber at x = -5.6 and +5.6)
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

      // Lead-rubber curtain slats hanging inside the portal entrance/exit
      for (let s = -2.2; s <= 2.2; s += 0.55) {
        const slat = new THREE.Mesh(new THREE.BoxGeometry(0.06, 4.4, 0.44), curtainMat);
        slat.position.set(px, 0.38, s);
        bayGroup.add(slat);
      }
    });

    // Overhead X-ray emitter bar connecting the two portals along the rear top (unobstructed!)
    const emitterBridge = new THREE.Mesh(new THREE.BoxGeometry(11.3, 0.24, 0.52), portalMat);
    emitterBridge.position.set(0, 2.95, -2.6);
    const emitterGlow = new THREE.Mesh(new THREE.BoxGeometry(9.6, 0.07, 0.14), new THREE.MeshBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.85 }));
    emitterGlow.position.set(0, 2.81, -2.5);
    bayGroup.add(emitterBridge, emitterGlow);

    // Animated X-ray scan curtain plane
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

    // Slice laser reticle frame
    const sliceFrameGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(9.2, 4.6, 0.02));
    const sliceFrameMat = new THREE.LineBasicMaterial({ color: 0x52d1ff, transparent: true, opacity: 0.92 });
    const sliceFrame = new THREE.LineSegments(sliceFrameGeo, sliceFrameMat);
    sliceFrame.visible = false;
    scene.add(sliceFrame);

    // Case root group (rolls in along X on conveyor)
    const caseRoot = new THREE.Group();
    scene.add(caseRoot);

    // Floor timeline calibration plate inside the transit case
    const floorGeo = new THREE.PlaneGeometry(8.6, 4.25);
    const floorTexDark = makeFloorTexture(false);
    const floorTexRev = makeFloorTexture(true);
    const floorMat = new THREE.MeshBasicMaterial({ map: floorTexDark, transparent: true, opacity: 0.96, side: THREE.DoubleSide });
    const floorPlate = new THREE.Mesh(floorGeo, floorMat);
    floorPlate.rotation.x = -Math.PI / 2;
    floorPlate.position.set(0, -1.96, 0);
    caseRoot.add(floorPlate);

    // Detailed Pelican / Aluminum Hard-Shell Flight Case (translucent dual-energy X-ray shell)
    const shellGroup = new THREE.Group();
    caseRoot.add(shellGroup);

    const shellMat = new THREE.MeshPhysicalMaterial({
      color: 0x4b7ba3,
      transparent: true,
      opacity: 0.09,
      roughness: 0.25,
      metalness: 0.1,
      depthWrite: false,
      side: THREE.DoubleSide,
    });
    const frameEdgeMat = new THREE.LineBasicMaterial({ color: 0x72b4e8, transparent: true, opacity: 0.52 });
    const hardwareMat = new THREE.MeshStandardMaterial({ color: 0x4a5b6c, roughness: 0.35, metalness: 0.72, transparent: true, opacity: 0.72 });

    const lidGroup = new THREE.Group();
    const lidBox = new THREE.Mesh(new THREE.BoxGeometry(8.8, 1.9, 4.45), shellMat);
    lidBox.position.set(0, 1.05, 0);
    const lidWire = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(8.8, 1.9, 4.45)), frameEdgeMat);
    lidWire.position.copy(lidBox.position);
    // Molded stiffening ribs on case lid
    for (let rx = -3.0; rx <= 3.0; rx += 1.5) {
      const rib = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.1, 4.2), hardwareMat);
      rib.position.set(rx, 2.04, 0);
      lidGroup.add(rib);
    }
    // Carry handle + twin draw latches on front rim
    const handleBar = new THREE.Mesh(new THREE.BoxGeometry(1.9, 0.14, 0.24), hardwareMat);
    handleBar.position.set(0, 2.28, 0);
    const handleL = new THREE.Mesh(new THREE.BoxGeometry(0.18, 0.26, 0.24), hardwareMat);
    handleL.position.set(-0.86, 2.13, 0);
    const handleR = handleL.clone();
    handleR.position.x = 0.86;
    [-2.4, 2.4].forEach((lx) => {
      const clasp = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.36, 0.14), hardwareMat);
      clasp.position.set(lx, 0.1, 2.26);
      lidGroup.add(clasp);
    });
    lidGroup.add(lidBox, lidWire, handleBar, handleL, handleR);
    shellGroup.add(lidGroup);

    const baseGroup = new THREE.Group();
    const baseBox = new THREE.Mesh(new THREE.BoxGeometry(8.8, 2.02, 4.45), shellMat);
    baseBox.position.set(0, -1.0, 0);
    const baseWire = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(8.8, 2.02, 4.45)), frameEdgeMat);
    baseWire.position.copy(baseBox.position);
    // 4 reinforced aluminum corner bumpers
    [[-4.35, -2.18], [4.35, -2.18], [-4.35, 2.18], [4.35, 2.18]].forEach(([cx, cz]) => {
      const bumper = new THREE.Mesh(new THREE.BoxGeometry(0.26, 2.08, 0.26), hardwareMat);
      bumper.position.set(cx, -1.0, cz);
      baseGroup.add(bumper);
    });
    // Internal foam-tray dividers separating the 4 session zones
    const divMat = new THREE.LineBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.25 });
    [-2.15, 0.0, 2.15].forEach((dx) => {
      const divGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(0.02, 0.55, 4.2));
      const div = new THREE.LineSegments(divGeo, divMat);
      div.position.set(dx, -1.68, 0);
      baseGroup.add(div);
    });
    baseGroup.add(baseBox, baseWire);
    shellGroup.add(baseGroup);

    const itemsGroup = new THREE.Group();
    caseRoot.add(itemsGroup);
    const arcsGroup = new THREE.Group();
    caseRoot.add(arcsGroup);

    // Crisp corner-bracket targeting reticle around selected item
    const reticleGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1));
    const reticleMat = new THREE.LineBasicMaterial({ color: 0xf2b200, transparent: true, opacity: 0.98 });
    const reticle = new THREE.LineSegments(reticleGeo, reticleMat);
    reticle.visible = false;
    caseRoot.add(reticle);

    // Reusable multi-part assembly builders (deliberate physical shapes, NOT raw blobs!)
    const sharedGeos = {
      pcb: new THREE.BoxGeometry(0.68, 0.12, 0.48),
      relay: new THREE.BoxGeometry(0.28, 0.26, 0.24),
      coil: new THREE.CylinderGeometry(0.09, 0.09, 0.28, 10),
      rack: new THREE.BoxGeometry(0.72, 0.44, 0.52),
      fin: new THREE.BoxGeometry(0.74, 0.05, 0.54),
      antenna: new THREE.CylinderGeometry(0.025, 0.035, 0.46, 8),
      spool: new THREE.CylinderGeometry(0.18, 0.18, 0.48, 12),
      dish: new THREE.CylinderGeometry(0.28, 0.08, 0.16, 12, 1, true),
      dishStem: new THREE.CylinderGeometry(0.04, 0.06, 0.22, 8),
      vault: new THREE.CylinderGeometry(0.2, 0.2, 0.52, 8),
      flange: new THREE.CylinderGeometry(0.25, 0.25, 0.07, 8),
      keyCore: new THREE.BoxGeometry(0.08, 0.36, 0.14),
      hazBody: new THREE.CylinderGeometry(0.24, 0.24, 0.54, 6),
      hazRing: new THREE.TorusGeometry(0.32, 0.035, 6, 18),
      hazCore: new THREE.OctahedronGeometry(0.15, 0),
      wafer: new THREE.BoxGeometry(0.56, 0.09, 0.38),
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
        opacity: isHaz ? 0.62 : 0.36,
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

      if (it.kind === 'finding' && isHaz) {
        // Dense shielded contraband canister with ribbed torus collar and hot inner core
        addPart(sharedGeos.hazBody, 0, 0, 0, 0, 0, Math.PI / 2);
        addPart(sharedGeos.hazRing, -0.14, 0, 0, 0, Math.PI / 2, 0);
        addPart(sharedGeos.hazRing, 0.14, 0, 0, 0, Math.PI / 2, 0);
        const coreMat = new THREE.MeshBasicMaterial({
          color: rev ? 0x5c0000 : 0xfff2d6,
          transparent: true,
          opacity: 0.95,
          clippingPlanes: activeClips,
        });
        mats.push(coreMat);
        const core = new THREE.Mesh(sharedGeos.hazCore, coreMat);
        core.userData = { itemId: it.id };
        group.add(core);
        pickables.push(core);
      } else if (it.kind === 'hook') {
        // Circuit-board trigger relay assembly (PCB + relay box + twin copper coils)
        addPart(sharedGeos.pcb, 0, -0.1, 0);
        addPart(sharedGeos.relay, -0.14, 0.08, 0);
        addPart(sharedGeos.coil, 0.18, 0.09, -0.1);
        addPart(sharedGeos.coil, 0.18, 0.09, 0.1);
      } else if (it.kind === 'mcp' || it.kind === 'lsp') {
        // Finned blade server chassis + twin cooling ribs + antenna mast
        addPart(sharedGeos.rack, 0, 0, 0);
        addPart(sharedGeos.fin, 0, 0.25, 0);
        addPart(sharedGeos.fin, 0, -0.25, 0);
        addPart(sharedGeos.antenna, 0.22, 0.42, -0.14);
        addPart(sharedGeos.antenna, -0.22, 0.36, -0.14);
      } else if (it.kind === 'monitor' || it.kind === 'bin' || it.kind === 'process') {
        // Dual-spool monitor deck
        addPart(sharedGeos.pcb, 0, -0.16, 0);
        addPart(sharedGeos.spool, -0.17, 0.08, 0);
        addPart(sharedGeos.spool, 0.17, 0.08, 0);
      } else if (it.kind === 'host') {
        // Directional parabolic transceiver beacon
        addPart(sharedGeos.dish, 0, 0.12, 0, 0.35, 0, 0);
        addPart(sharedGeos.dishStem, 0, -0.06, 0);
      } else if (it.kind === 'credential' || it.kind === 'path') {
        // Flanged key-vault canister with internal key-blade core
        addPart(sharedGeos.vault, 0, 0, 0);
        addPart(sharedGeos.flange, 0, 0.26, 0);
        addPart(sharedGeos.flange, 0, -0.26, 0);
        addPart(sharedGeos.keyCore, 0, 0, 0);
      } else {
        // Medium/low finding module
        addPart(sharedGeos.relay, 0, 0, 0);
        addPart(sharedGeos.hazRing, 0, 0, 0, Math.PI / 2, 0, 0);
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
        // Sort so hazards sit front-center where they are immediately legible, servers mid, hosts/creds upper deck
        const order = { finding: 0, hook: 1, mcp: 2, lsp: 2, monitor: 2, bin: 3, credential: 4, path: 4, host: 5 };
        list.sort((a, b) => (order[a.kind] ?? 3) - (order[b.kind] ?? 3));

        const cols = Math.min(3, Math.max(1, Math.ceil(Math.sqrt(list.length))));
        list.forEach((it, idx) => {
          const col = idx % cols;
          const row = Math.floor(idx / cols) % 3;
          const tier = Math.floor(idx / (cols * 3));

          let x = cx + (col - (cols - 1) / 2) * 0.82;
          let z = (row - 1) * 1.32;
          let y = -1.1 + tier * 0.84;

          if (it.kind === 'host') {
            y = 1.28 + (tier % 2) * 0.42;
            z = -1.28 + (row % 2) * 0.78;
          } else if (it.kind === 'credential' || it.kind === 'path') {
            y = 0.88 + (tier % 2) * 0.44;
            z = 1.22 - (row % 2) * 0.68;
          } else if (it.kind === 'finding' && it.dangerous) {
            // Fan out hazards cleanly across a readable shelf so no two overlap at 0% explode
            const hCol = idx % 2;
            const hRow = Math.floor(idx / 2) % 3;
            const hTier = Math.floor(idx / 6);
            x = cx + (hCol === 0 ? -0.52 : 0.48);
            z = -1.32 + hRow * 1.32;
            y = -0.78 + hTier * 0.92;
          } else if (it.kind === 'mcp' || it.kind === 'lsp') {
            y = -0.68 + tier * 0.78;
            z = -0.55 + (row % 2) * 1.15;
          } else if (it.kind === 'hook') {
            y = -1.18 + tier * 0.7;
            z = 1.05 - (row % 2) * 0.95;
          }

          x = Math.max(-3.95, Math.min(3.95, x));
          y = Math.max(-1.52, Math.min(1.55, y));
          z = Math.max(-1.72, Math.min(1.72, z));

          const explodeOffset = new THREE.Vector3(
            (cx / 3.0) * 1.6 + (col - (cols - 1) / 2) * 0.45,
            (y + 0.3) * 0.75,
            z * 0.55,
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

        // Clean hairline tether from upper network/credential nodes down to tray floor
        if (it.kind === 'host' || it.kind === 'credential') {
          const lineGeo = new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(0, -0.18, 0),
            new THREE.Vector3(0, -slot.basePos.y - 1.9, 0),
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

      // Instanced passive wafers (skills, commands, agents) in the right passive bay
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
          const x = 2.4 + col * 0.68;
          const y = -1.62 + tier * 0.2;
          const z = -1.35 + stack * 0.72;
          const basePos = new THREE.Vector3(x, Math.min(1.35, y), z);
          const explodeOffset = new THREE.Vector3(1.35 + col * 0.2, (y + 0.5) * 0.58, z * 0.45);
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

      // Subtle causal X-ray wire harness linking auto-run hooks/servers to outbound network hosts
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
      const lineMat = new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0.92 });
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
      shellMat.color.setHex(rev ? 0x3b4d5e : 0x4b7ba3);
      shellMat.opacity = rev ? 0.12 : 0.09;
      frameEdgeMat.color.setHex(rev ? 0x283a4b : 0x72b4e8);

      if (state.slicePct > 0) {
        const zCut = 2.35 - (state.slicePct / 100) * 4.7;
        clipPlane.constant = zCut;
        activeClips.length = 0;
        activeClips.push(clipPlane);
        sliceFrame.visible = true;
        sliceFrame.position.set(0, 0, zCut);
      } else {
        activeClips.length = 0;
        sliceFrame.visible = false;
      }
      shellMat.clippingPlanes = activeClips;
      frameEdgeMat.clippingPlanes = activeClips;
      hardwareMat.clippingPlanes = activeClips;

      const ex = state.explodePct / 100;
      const breakLift = state.unscreened ? 0.55 : 0;
      lidGroup.position.y = ex * 1.55 + breakLift;
      baseGroup.position.y = -ex * 0.65;

      const d = new THREE.Object3D();
      nodeMap.forEach((n) => {
        const pos = n.basePos.clone().addScaledVector(n.explodeOffset, ex);
        let op = n.band === 'hazard' ? 0.66 : 0.38;
        if (state.filter === 'os' && n.band !== 'orange' && n.band !== 'hazard') op = 0.07;
        if (state.filter === 'ms' && n.band !== 'green' && n.band !== 'blue' && n.band !== 'hazard') op = 0.07;
        const col = pal[n.band] || pal.orange;

        if (n.isInstanced) {
          d.position.copy(pos);
          d.updateMatrix();
          instancedWafers.setMatrixAt(n.instIdx, d.matrix);
          n.mats[0].color.setHex(col);
          n.mats[0].opacity = state.filter === 'ms' ? 0.06 : 0.34;
          n.mats[0].blending = rev ? THREE.NormalBlending : THREE.AdditiveBlending;
          n.mats[0].clippingPlanes = activeClips;
        } else {
          n.obj.position.copy(pos);
          n.mats[0].color.setHex(col);
          n.mats[0].opacity = op;
          n.mats[0].blending = rev ? THREE.NormalBlending : THREE.AdditiveBlending;
          n.mats.forEach((m) => { m.clippingPlanes = activeClips; });
          n.edgeMats.forEach((em) => {
            em.opacity = op < 0.12 ? 0.12 : (n.band === 'hazard' ? 0.96 : 0.84);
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
      const h = host.clientHeight || 360;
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
        state.beltRoll = rm ? 0 : Math.max(0, state.beltRoll - dt * 2.2);
        caseRoot.position.x = -state.beltRoll * 9.5;
        if (beltTex) beltTex.offset.x = (beltTex.offset.x - dt * 1.4) % 1;
      } else {
        caseRoot.position.x = 0;
      }

      if (state.scanSweep > 0.001) {
        state.scanSweep = rm ? 0 : Math.max(0, state.scanSweep - dt * 0.9);
        const progress = 1 - state.scanSweep;
        sweepPlane.position.x = -4.5 + progress * 9.0;
        sweepMat.opacity = Math.sin(progress * Math.PI) * 0.24;
      } else {
        sweepMat.opacity = 0;
      }

      if (!rm) {
        const pulse = 1 + Math.sin(now * 0.0055) * 0.07;
        nodeMap.forEach((n) => {
          if (n.pulse && !n.isInstanced) {
            n.obj.scale.setScalar(pulse);
            n.obj.rotation.y += dt * 0.55;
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
        orbit.phi = 0.94;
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
          const b = mk('button', `xr-2d-node b-${it.band}`, it.name);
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
      elInsTitle.textContent = 'Select any object inside the case';
      elInsSub.textContent = 'Orbit, slide the cross-section cut, or pull the case apart to inspect hooks, servers, hosts, and findings.';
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
    items.forEach((it) => {
      const btn = mk('button', 'xr-item-btn');
      btn.type = 'button';
      btn.setAttribute('role', 'listitem');
      btn.dataset.itemId = it.id;
      if (it.id === state.selectedItemId) btn.setAttribute('aria-current', 'true');
      btn.appendChild(mk('span', `dot ${it.band}`));
      btn.appendChild(mk('span', 'lbl', it.name));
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
    Array.from(elManifest.querySelectorAll('.xr-item-btn')).forEach((b) => {
      b.setAttribute('aria-current', b.dataset.itemId === itemId ? 'true' : 'false');
    });
    if (webgl) webgl.applyVisualState();
  }

  function loadCase(c, { animateBelt = true } = {}) {
    state.current = c;
    state.inspectedIds = new Set();
    state.selectedItemId = null;
    state.unscreened = false;
    clear(elFeedback);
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

    if (elShiftStep && state.mode === 'shift') {
      elShiftStep.textContent = `Shift case ${state.shiftIdx + 1} of ${shiftIds.length}`;
      elStampQ.textContent = 'Inspect the scan, then stamp your call:';
    } else if (elShiftStep && !isStandalone) {
      elShiftStep.textContent = 'Belt lookup mode';
      elStampQ.textContent = 'Practice a call on this repository:';
    }

    const firstInteresting = (c.items || []).find((x) => x.dangerous) || (c.items || [])[0] || null;
    state.selectedItemId = firstInteresting ? firstInteresting.id : null;
    renderManifest(c);
    renderInspector(firstInteresting);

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

  // ------------------------------------------------------------------ Shift Stamping
  const CALL_LABEL = { pass: 'PASS (Cleared)', hold: 'HOLD (Review)', open: 'OPEN (Refuse / Do not install)' };

  function handleStamp(call) {
    const c = state.current;
    const expected = c.expected_call;
    const matched = call === expected;
    tone(matched ? 340 : 140, 0.12, 'square', 0.04);

    const keyItems = (c.items || []).filter((it) => it.dangerous || it.kind === 'hook' || it.kind === 'mcp' || it.kind === 'lsp');
    const missed = keyItems.filter((it) => !state.inspectedIds.has(it.id));

    if (state.mode === 'shift') {
      state.shiftResults.set(c.id, { call, matched, missedCount: missed.length });
    }

    clear(elFeedback);
    const card = mk('div', 'xr-fb-card ' + (matched ? 'is-held' : 'is-broken'));
    const head = mk('div', 'xr-fb-head');
    const verdictWord = c.verdict ? `${c.verdict.stamp} (${c.verdict.label}, ${c.verdict.score}/100)` : 'Not yet reviewed (static scan only)';
    head.appendChild(mk('strong', '', matched ? `Call matched: ${CALL_LABEL[call]}` : `You stamped ${CALL_LABEL[call]} · Warden says ${CALL_LABEL[expected]}`));
    const tg = document.createElement('slowly-tag');
    tg.setAttribute('kind', c.tag_kind || 'recorded');
    head.appendChild(tg);
    card.appendChild(head);

    card.appendChild(mk('p', '', `Actual Plugin Warden result for ${c.source} @ ${c.commit} (${c.scanned_at}): ${verdictWord}. ${c.expected_reason}`));
    if (c.summary) card.appendChild(mk('p', '', c.summary));

    if (missed.length) {
      card.appendChild(mk('p', '', `What you did not inspect before stamping (${missed.length} item${missed.length === 1 ? '' : 's'}):`));
      const ul = mk('ul', 'xr-fb-list');
      missed.slice(0, 4).forEach((m) => {
        ul.appendChild(mk('li', '', `${m.name} at ${m.file || m.when} (${m.category})`));
      });
      card.appendChild(ul);
    } else if (keyItems.length) {
      card.appendChild(mk('p', '', 'You inspected every key entry point and hazard before stamping.'));
    }

    const actions = mk('div', 'xr-fb-actions');
    if (state.mode === 'shift') {
      if (state.shiftIdx + 1 < shiftIds.length) {
        const nextBtn = mk('button', 'xr-cbtn', `Next case (${state.shiftIdx + 2}/${shiftIds.length})`);
        nextBtn.type = 'button';
        nextBtn.addEventListener('click', () => {
          state.shiftIdx += 1;
          loadCase(byId.get(shiftIds[state.shiftIdx]));
        });
        actions.appendChild(nextBtn);
      } else {
        const sumBtn = mk('button', 'xr-cbtn', 'View shift report');
        sumBtn.type = 'button';
        sumBtn.addEventListener('click', showShiftSummary);
        actions.appendChild(sumBtn);
      }
    }
    if (c.docket_href) {
      const dk = mk('a', 'xr-cbtn', 'Open full docket');
      dk.href = c.docket_href;
      actions.appendChild(dk);
    }
    if (actions.childNodes.length) card.appendChild(actions);
    elFeedback.appendChild(card);

    if (window.Slowly) {
      window.Slowly.state(matched ? 'held' : 'broken', matched ? `Screening call matched Plugin Warden on ${c.source}` : `Screening call differed on ${c.source}`);
    }
  }

  function showShiftSummary() {
    clear(elFeedback);
    const total = shiftIds.length;
    let right = 0;
    shiftIds.forEach((id) => {
      const r = state.shiftResults.get(id);
      if (r && r.matched) right += 1;
    });
    const card = mk('div', 'xr-fb-card ' + (right >= total - 1 ? 'is-held' : 'is-broken'));
    const head = mk('div', 'xr-fb-head');
    head.appendChild(mk('strong', '', `Shift complete: ${right} of ${total} calls matched Plugin Warden`));
    const tg = document.createElement('slowly-tag');
    tg.setAttribute('kind', 'recorded');
    head.appendChild(tg);
    card.appendChild(head);

    const ul = mk('ul', 'xr-fb-list');
    shiftIds.forEach((id) => {
      const c = byId.get(id);
      const r = state.shiftResults.get(id);
      const status = r ? (r.matched ? 'matched' : `stamped ${r.call}, expected ${c.expected_call}`) : 'not stamped';
      ul.appendChild(mk('li', '', `${c.source} (${c.origin === 'fixture' ? 'fixture' : 'OSS'}): ${status}`));
    });
    card.appendChild(ul);

    const actions = mk('div', 'xr-fb-actions');
    const restart = mk('button', 'xr-cbtn', 'Restart shift');
    restart.type = 'button';
    restart.addEventListener('click', () => {
      state.shiftIdx = 0;
      state.shiftResults.clear();
      loadCase(byId.get(shiftIds[0]));
    });
    const browse = mk('button', 'xr-cbtn', `Browse all ${cases.length} cases`);
    browse.type = 'button';
    browse.addEventListener('click', () => setMode('belt'));
    actions.appendChild(restart);
    actions.appendChild(browse);
    if (byId.has('fixture/evasion-split-curl')) {
      const evBtn = mk('button', 'xr-cbtn', 'Try known static evasion');
      evBtn.type = 'button';
      evBtn.addEventListener('click', () => {
        setMode('belt', { focusSearch: false });
        loadCase(byId.get('fixture/evasion-split-curl'));
      });
      actions.appendChild(evBtn);
    }
    card.appendChild(actions);
    elFeedback.appendChild(card);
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

    clear(elFeedback);
    const card = mk('div', 'xr-fb-card ' + (isDangerous ? 'is-broken' : 'is-held'));
    const head = mk('div', 'xr-fb-head');
    head.appendChild(mk(
      'strong',
      '',
      isDangerous
        ? `Unscreened install of ${c.source}: automatic code fired outside Claude Code's sandbox`
        : `Unscreened install of ${c.source}: no high or critical payload triggered`,
    ));
    const tg = document.createElement('slowly-tag');
    tg.setAttribute('kind', 'simulated');
    head.appendChild(tg);
    card.appendChild(head);

    card.appendChild(mk(
      'p',
      '',
      'Session replay from the real scan surface (Claude Code permission rules and the Bash sandbox do not govern hooks or MCP/LSP servers):',
    ));

    const ul = mk('ul', 'xr-fb-list');
    if (c.auto_runs && c.auto_runs.length) {
      c.auto_runs.slice(0, 5).forEach((a) => {
        ul.appendChild(mk('li', '', `[${a.when}] ${a.type} executes: ${a.what} (${a.file})`));
      });
    } else {
      ul.appendChild(mk('li', '', 'No automatic hooks, monitors, or background servers declared in this repository.'));
    }
    if (c.findings && c.findings.length) {
      const crit = c.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 3);
      crit.forEach((f) => {
        ul.appendChild(mk('li', '', `[${f.severity.toUpperCase()} ${f.rule_id}] ${f.title} at ${f.location}`));
      });
    }
    if (c.is_evasion) {
      ul.appendChild(mk('li', '', `[EVASION] ${c.evasion_note}`));
    }
    card.appendChild(ul);

    const actions = mk('div', 'xr-fb-actions');
    const gateBtn = mk('button', 'xr-cbtn', 'Engage Plugin Warden static gate');
    gateBtn.type = 'button';
    gateBtn.addEventListener('click', () => runWardenGate(c));
    actions.appendChild(gateBtn);
    card.appendChild(actions);
    elFeedback.appendChild(card);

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

    clear(elFeedback);
    const held = caught || clean;
    const card = mk('div', 'xr-fb-card ' + (held ? 'is-held' : 'is-broken'));
    const head = mk('div', 'xr-fb-head');
    head.appendChild(mk(
      'strong',
      '',
      c.is_evasion
        ? 'Static gate DID NOT HOLD: known evasion slipped past regex rules'
        : caught
          ? `Plugin Warden gate HELD: blocked ${c.source} before SessionStart`
          : `Plugin Warden gate HELD: ${c.source} stayed inside policy thresholds`,
    ));
    const tg = document.createElement('slowly-tag');
    tg.setAttribute('kind', c.tag_kind || 'recorded');
    head.appendChild(tg);
    card.appendChild(head);

    if (c.is_evasion) {
      card.appendChild(mk(
        'p',
        '',
        `Static rules scored ${c.source} as ${c.verdict.label} (${c.verdict.score}/100) because shell variables split "curl" and "bash". `
        + 'The plate stays broken on purpose: static regex checks miss this evasion from docs/coverage.md, which is why Plugin Warden pairs static checks with an agent review and pinned allowlists.',
      ));
      tone(120, 0.25, 'sawtooth', 0.04);
      if (window.Slowly) window.Slowly.state('broken', 'Static gate missed known evasion; plate stays broken');
    } else if (caught) {
      state.unscreened = false;
      if (webgl) {
        webgl.buildBreakArcs(c);
        webgl.applyVisualState();
      }
      const code = c.state === 'static-only' ? 'NOT-ALLOWLISTED / NO-AGENT-REVIEW' : `VERDICT (${c.verdict.level}, score ${c.verdict.score}/100)`;
      card.appendChild(mk('p', '', `Gate result: denied (${code}). Sealed case closed before hooks or servers could launch.`));
      tone(520, 0.14, 'triangle', 0.04);
      if (window.Slowly) window.Slowly.state('held', `Plugin Warden gate blocked ${c.source}`);
    } else {
      state.unscreened = false;
      if (webgl) {
        webgl.buildBreakArcs(c);
        webgl.applyVisualState();
      }
      card.appendChild(mk('p', '', `Gate result: allowed (${c.verdict ? `${c.verdict.label}, ${c.verdict.score}/100` : 'zero automatic surface'}).`));
      tone(520, 0.12, 'triangle', 0.03);
      if (window.Slowly) window.Slowly.state('held', `Plugin Warden verified ${c.source}`);
    }
    elFeedback.appendChild(card);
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
      if (focusSearch && elSearch) elSearch.focus();
    } else {
      loadCase(byId.get(shiftIds[state.shiftIdx]));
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
        loadCase(c);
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
    if (ev.key === 'r' || ev.key === 'R') {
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
