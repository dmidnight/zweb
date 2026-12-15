import {
  AdditiveBlending, BufferGeometry, Float32BufferAttribute, OrthographicCamera,
  Points, Scene, ShaderMaterial, WebGLRenderer
} from 'three'
import { fallback } from './hair-fallback.ts'

// Only the trailing half of the portrait needs a drawing buffer.
const width = 768, height = 1024
function particles(image: HTMLImageElement) {
  const sample = document.createElement('canvas')
  sample.width = width
  sample.height = height
  const ctx = sample.getContext('2d')!
  ctx.drawImage(image, -width, 0, width * 2, height)
  const pixels = ctx.getImageData(0, 0, width, height).data
  const positions: number[] = [], colors: number[] = []
  // Each 2x2 group contributes a point at its light-weighted centre.
  for (let y = 0; y < height; y += 2) {
    for (let x = 0; x < width; x += 2) {
      const i = (y * width + x) * 4
      let r = 0, g = 0, b = 0, dx = 0, dy = 0
      for (let j = 0; j < 4; j++) {
        const k = i + (j & 1) * 4 + (j >> 1) * width * 4
        r += pixels[k]
        g += pixels[k+1]
        b += pixels[k+2]
        dx += pixels[k+1] * (j & 1)
        dy += pixels[k+1] * (j >> 1)
      }
      if (g < 22) continue
      const depth = ((x * 73856093 ^ y * 19349663) >>> 0) / 4294967296
      positions.push(x + dx/g + .5, y + dy/g + .5, depth)
      colors.push(r/1020, g/1020, b/1020)
    }
  }
  const geometry = new BufferGeometry()
  geometry.setAttribute('position', new Float32BufferAttribute(positions, 3))
  geometry.setAttribute('tint', new Float32BufferAttribute(colors, 3))
  return geometry
}

function gpu(canvas: HTMLCanvasElement, image: HTMLImageElement, context: WebGL2RenderingContext, strokes: Float32Array) {
  const renderer = new WebGLRenderer({ canvas, context, alpha: false })
  renderer.setSize(width, height, false)
  const scene = new Scene()
  const camera = new OrthographicCamera(0, width, height, 0, .1, 100)
  camera.position.z = 10
  const time = { value: 0 }
  const material = new ShaderMaterial({
    uniforms: { time, strokes: { value: strokes } }, transparent: true, blending: AdditiveBlending, depthWrite: false,
    vertexShader: `
      uniform float time;
      uniform vec4 strokes[12];
      attribute vec3 tint;
      varying vec3 light;
      varying vec2 trail;
      varying float size;
      void main() {
        vec3 p = position;
        // Independent lifetimes keep the outline solid and the debris granular.
        float root = 157. + 67. * exp(-pow(abs(p.y - 438.) / 119., 2.));
        float free = smoothstep(root, 378., p.x);
        float seed = fract(p.z * 137.51);
        float life = fract(time * (.072 + .096 * seed) + p.z * 24.73);
        float fade = smoothstep(0., .18, life) * (1. - smoothstep(.65, 1., life));
        // Trace the path covered in the previous half-second, in portrait pixels.
        vec2 path = vec2(70. + 119. * seed, (fract(seed * 17.) - .5) * 104. - 12.);
        float spread = free * life * life;
        float earlier = max(0., life - .5 * (.072 + .096 * seed));
        trail = path * free * (life * life - earlier * earlier);
        p.xy += spread * path;
        p.z += spread * 2.;
        vec2 pull = vec2(0.);
        for (int i = 0; i < 12; ++i) {
          vec2 delta = p.xy - strokes[i].xy;
          float weight = max(0., 1. - dot(delta,delta) / 38025.);
          pull += weight * weight * strokes[i].zw;
        }
        pull *= 56. / (56. + length(pull));
        float grip = smoothstep(root, root + 125., position.x);
        float angle = seed * 6.283185;
        p.xy += grip * (.72 * pull + vec2(cos(angle), sin(angle)) * length(pull) * .37);
        float touch = grip * min(1., length(pull) / 42.);
        trail += .14 * grip * pull;
        light = tint * mix(1., fade * (.48 + .34 * seed), free) * (1. + .15 * touch);
        // Shift the sprite so its luminous tip stays at the current position.
        p.xy -= trail * .5;
        light *= 1. - smoothstep(370., 700., p.x);
        gl_Position = projectionMatrix * modelViewMatrix * vec4(p.x, 1024. - p.y, p.z, 1.);
        size = 4. + max(abs(trail.x), abs(trail.y));
        gl_PointSize = size;
      }`,
    fragmentShader: `
      varying vec3 light;
      varying vec2 trail;
      varying float size;
      void main() {
        vec2 d = (gl_PointCoord - .5) * size - .5 * trail;
        float age = clamp(-dot(d, trail) / max(.001, dot(trail, trail)), 0., 1.);
        vec2 offset = d + age * trail;
        float tip = exp(-dot(d,d));
        float tail = .21 * exp(-1.8 * dot(offset, offset)) * (1. - age);
        gl_FragColor = vec4(light, 1.31 * max(tip, tail));
      }`
  })
  const geometry = particles(image)
  scene.add(new Points(geometry, material))
  return {
    draw(seconds: number) {
      time.value = seconds
      renderer.render(scene, camera)
    },
    dispose() {
      geometry.dispose()
      material.dispose()
      renderer.dispose()
    }
  }
}

// Store motion in portrait coordinates so the brush follows the same particles
// at every zoom level. Sample distance, not raw device event frequency.
function brush(canvas: HTMLCanvasElement, signal: AbortSignal) {
  const strokes = new Float32Array(12 * 4)
  let cursor = 0
  const pointers = new Map<number, {x: number, y: number, time: number}>()
  function move(event: PointerEvent) {
    const rect = canvas.getBoundingClientRect()
    if (!rect.width || !rect.height) return
    const x = (event.clientX - rect.left) * width / rect.width
    const y = (event.clientY - rect.top) * height / rect.height
    const prev = pointers.get(event.pointerId)
    pointers.set(event.pointerId, {x, y, time: event.timeStamp})
    if (!prev || event.timeStamp - prev.time > 200) {
      strokes.set([x, y, 0, -13], cursor)
      cursor = (cursor + 4) % strokes.length
      return
    }
    const dx = x - prev.x, dy = y - prev.y
    const steps = Math.min(12, Math.ceil(Math.hypot(dx, dy) / 44))
    for (let step = 1; step <= steps; step++) {
      strokes.set([prev.x + dx * step / steps, prev.y + dy * step / steps,
        dx * .7 / steps, dy * .7 / steps], cursor)
      cursor = (cursor + 4) % strokes.length
    }
  }
  canvas.addEventListener('pointerdown', event => {
    canvas.setPointerCapture(event.pointerId)
    move(event)
  }, { signal })
  canvas.addEventListener('pointermove', move, { signal })
  for (const name of ['pointerup', 'pointercancel', 'pointerleave'] as const) {
    canvas.addEventListener(name, event => pointers.delete(event.pointerId), { signal })
  }
  return { strokes, decay(dt: number) {
    const damping = Math.exp(-1.85 * dt)
    for (let i = 0; i < strokes.length; i += 4) {
      strokes[i+2] *= damping
      strokes[i+3] *= damping
    }
  }}
}

export function animateParticles(image: HTMLImageElement, film: HTMLDialogElement, signal: AbortSignal) {
  const canvas = document.createElement('canvas')
  canvas.className = 'flow'
  canvas.width = width
  canvas.height = height
  const { strokes, decay } = brush(canvas, signal)
  const context = canvas.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'low-power' })
  const renderer = context ? gpu(canvas, image, context, strokes) : null
  const paint = renderer ? null : fallback(canvas, image)
  let visible = false, frame = 0, last = 0, seconds = 0
  function draw(now: number) {
    if (now - last >= (renderer ? 15 : 32)) {
      const dt = Math.min(now - last, 60) / 1000
      seconds += dt
      last = now
      if (renderer) renderer.draw(seconds)
      else paint?.(seconds, strokes)
      decay(dt)
      if (!canvas.isConnected) image.after(canvas)
    }
    frame = requestAnimationFrame(draw)
  }
  function sync() {
    cancelAnimationFrame(frame)
    if (visible && !document.hidden && !film.open && !context?.isContextLost()) {
      frame = requestAnimationFrame(draw)
    }
  }
  const viewport = new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting
    sync()
  })
  viewport.observe(image)
  const dialog = new MutationObserver(sync)
  dialog.observe(film, { attributes: true, attributeFilter: ['open'] })
  document.addEventListener('visibilitychange', sync, { signal })
  canvas.addEventListener('webglcontextlost', () => { canvas.hidden = true; sync() }, { signal })
  canvas.addEventListener('webglcontextrestored', () => { canvas.hidden = false; sync() }, { signal })
  signal.addEventListener('abort', () => {
    cancelAnimationFrame(frame)
    viewport.disconnect()
    dialog.disconnect()
    canvas.remove()
    renderer?.dispose()
  }, { once: true })
}
