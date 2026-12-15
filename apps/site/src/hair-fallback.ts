// Use half-resolution light samples for devices without WebGL 2. Keep the
// fixed portion of the portrait at full resolution, including the ear.
export function fallback(canvas: HTMLCanvasElement, image: HTMLImageElement) {
  const ctx = canvas.getContext('2d', { alpha: false })!
  const left = 120
  const w = (canvas.width - left) / 2, h = canvas.height / 2
  const layer = document.createElement('canvas')
  layer.width = w
  layer.height = h
  const brush = layer.getContext('2d')!
  ctx.drawImage(image, -canvas.width, 0)
  brush.drawImage(image, canvas.width + left, 0, w * 2, h * 2, 0, 0, w, h)
  const source = brush.getImageData(0, 0, w, h).data
  const frame = brush.createImageData(w, h)
  const dots: number[] = []
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = (y * w + x) * 4
      if (source[i + 1] < 6) continue
      const root = 22 + 34 * Math.exp(-(((y - 219) / 66) ** 2))
      const f = Math.min(1, Math.max(0, (x - root) / 128))
      dots.push(x, y, f * f * (3 - 2 * f), source[i + 1])
    }
  }
  const points = new Float32Array(dots)
  const seeds = new Float32Array(points.length / 4)
  for (let i = 0; i < seeds.length; i++) seeds[i] = ((i * 2654435761) >>> 0) / 4294967296
  const glow = new Float32Array(w * h)
  const active = new Float32Array(48)
  return (seconds: number, strokes: Float32Array) => {
    let n = 0
    for (let k = 0; k < strokes.length; k += 4) {
      if (Math.abs(strokes[k+2]) + Math.abs(strokes[k+3]) < .1) continue
      active[n++] = (strokes[k] - left) / 2
      active[n++] = strokes[k+1] / 2
      active[n++] = strokes[k+2] / 2
      active[n++] = strokes[k+3] / 2
    }
    glow.fill(0)
    for (let i = 0; i < points.length; i += 4) {
      const x = points[i], y = points[i+1], free = points[i+2]
      const seed = seeds[i / 4]
      const life = (seconds * (.072 + .096 * seed) + seed * 31.7) % 1
      const fade = Math.min(1, life / .18, (1 - life) / .35)
      const spread = free * life * life
      const vx = 35 + 59.5 * seed, vy = ((seed * 17) % 1 - .5) * 52 - 6
      const px = x + spread * vx
      const py = y + spread * vy
      let dx = 0, dy = 0
      for (let k = 0; k < n; k += 4) {
        const a = px - active[k], b = py - active[k+1]
        const weight = Math.max(0, 1 - (a*a + b*b) / 8100)
        dx += weight * weight * active[k+2]
        dy += weight * weight * active[k+3]
      }
      const pull = free / Math.sqrt(1 + (dx*dx + dy*dy) / 784)
      const scatter = Math.hypot(dx, dy) * pull * .37
      const u = px + .72 * dx * pull + scatter * Math.sin(seed * 37)
      const v = py + .72 * dy * pull + scatter * Math.cos(seed * 37)
      if (u < 0 || v < 0 || u >= w - 1 || v >= h - 1) continue
      const j = Math.floor(v) * w + Math.floor(u)
      const a = u - Math.floor(u), b = v - Math.floor(v), light = points[i+3] * (1 - free + free * fade * (.48 + .34 * seed))
      const earlier = Math.max(0, life - .5 * (.072 + .096 * seed))
      const elapsed = spread - free * earlier * earlier
      const tx = elapsed * vx + .14 * dx * pull, ty = elapsed * vy + .14 * dy * pull
      const length = Math.ceil(Math.hypot(tx, ty))
      for (let k = 1; k < length; k++) {
        const age = k / length
        const col = Math.floor(u - tx * age), row = Math.floor(v - ty * age)
        if (col >= 0 && col < w && row >= 0 && row < h) {
          glow[row*w + col] += .16 * light * (1 - age)
        }
      }
      glow[j] += light * (1-a) * (1-b)
      glow[j+1] += light * a * (1-b)
      glow[j+w] += light * (1-a) * b
      glow[j+w+1] += light * a * b
    }
    for (let i = 0; i < glow.length; i++) {
      const light = glow[i] * 1.12 * Math.min(1, (w - i % w) / 172)
      frame.data[i*4] = light * .82
      frame.data[i*4+1] = light
      frame.data[i*4+2] = light * .06
      frame.data[i*4+3] = 255
    }
    brush.putImageData(frame, 0, 0)
    ctx.drawImage(layer, left, 0, w * 2, h * 2)
  }
}
