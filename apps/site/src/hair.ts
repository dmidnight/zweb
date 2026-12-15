import {
  AdditiveBlending, BufferGeometry, Float32BufferAttribute, OrthographicCamera,
  Points, Scene, ShaderMaterial, WebGLRenderer
} from 'three'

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
      const strand = y + 45 * Math.sin(x / 140 + y / 86)
      const depth = Math.sin(strand * .046) + .36 * Math.sin(strand * .127)
      positions.push(x + dx/g + .5, y + dy/g + .5, depth)
      colors.push(r/1020, g/1020, b/1020)
    }
  }
  const geometry = new BufferGeometry()
  geometry.setAttribute('position', new Float32BufferAttribute(positions, 3))
  geometry.setAttribute('tint', new Float32BufferAttribute(colors, 3))
  return geometry
}

export function animateHair(image: HTMLImageElement, film: HTMLDialogElement, signal: AbortSignal) {
  const canvas = document.createElement('canvas')
  const context = canvas.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'low-power' })
  if (!context) return
  const renderer = new WebGLRenderer({ canvas, context, alpha: false })
  renderer.setSize(width, height, false)
  const scene = new Scene()
  const camera = new OrthographicCamera(0, width, height, 0, .1, 100)
  camera.position.z = 10
  const time = { value: 0 }
  const material = new ShaderMaterial({
    uniforms: { time }, transparent: true, blending: AdditiveBlending, depthWrite: false,
    vertexShader: `
      uniform float time;
      attribute vec3 tint;
      varying vec3 light;
      void main() {
        vec3 p = position;
        // Anchor the ear and neck. Travelling waves reach the outer strands last.
        float root = 178. + 44. * exp(-pow(abs(p.y - 438.) / 119., 2.));
        float freeEnd = smoothstep(root, 645., p.x);
        float wind = time * 1.46 - p.x * .012 + p.y * .005;
        float flutter = time * 2.1 - p.x * .019 + p.y * .024 + p.z;
        float lift = 37. * sin(wind) + 11. * sin(flutter) + 9. * p.z * cos(wind * .7);
        p.y += freeEnd * lift;
        p.x += freeEnd * (10. * cos(wind) + 6. * sin(flutter));
        p.z += freeEnd * sin(flutter);
        light = tint * (1. + freeEnd * (.12 * p.z + .13 * sin(wind * 2.)));
        gl_Position = projectionMatrix * modelViewMatrix * vec4(p.x, 1024. - p.y, p.z, 1.);
        gl_PointSize = 4.;
      }`,
    fragmentShader: `
      varying vec3 light;
      void main() {
        vec2 d = gl_PointCoord - .5;
        gl_FragColor = vec4(light, 1.31 * exp(-16. * dot(d,d)));
      }`
  })
  const geometry = particles(image)
  scene.add(new Points(geometry, material))
  let visible = false, frame = 0, last = 0
  function draw(now: number) {
    if (now - last >= 32) {
      time.value += Math.min(now - last, 60) / 1000
      last = now
      renderer.render(scene, camera)
      if (!canvas.isConnected) image.after(canvas)
    }
    frame = requestAnimationFrame(draw)
  }
  function sync() {
    cancelAnimationFrame(frame)
    if (visible && !document.hidden && !film.open && !context!.isContextLost()) {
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
    geometry.dispose()
    material.dispose()
    renderer.dispose()
  }, { once: true })
}
