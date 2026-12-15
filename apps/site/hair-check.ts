import { chromium } from 'playwright'
import { strict as assert } from 'node:assert'

const browser = await chromium.launch({args: [Bun.env.NO_WEBGL ? '--disable-webgl' : '--enable-unsafe-swiftshader']})

// Compare decoded pixels. PNG encoding and subpixel compositing can vary
// between captures even when the same source is displayed.
async function difference(a: Buffer, b: Buffer) {
  if (a.equals(b)) return 0
  const page = await browser.newPage()
  try {
    return await page.evaluate(async urls => {
      const pixels = await Promise.all(urls.map(async url => {
        const image = await createImageBitmap(await (await fetch(url)).blob())
        const ctx = new OffscreenCanvas(image.width, image.height).getContext('2d')!
        ctx.drawImage(image, 0, 0)
        return ctx.getImageData(0, 0, image.width, image.height).data
      }))
      if (pixels[0].length !== pixels[1].length) throw Error('Capture sizes differ')
      let delta = 0
      for (let i = 0; i < pixels[0].length; i++) delta += Math.abs(pixels[0][i] - pixels[1][i])
      return delta / pixels[0].length
    }, [a,b].map(file => 'data:image/png;base64,' + file.toString('base64')))
  } finally {
    await page.close()
  }
}

async function sample(width: number, stroke: boolean) {
  const touch = width === 390
  const page = await browser.newPage({
    viewport: { width, height: 900 }, reducedMotion: 'reduce', hasTouch: touch, isMobile: touch
  })
  const errors: string[] = []
  page.on('pageerror', e => errors.push(e.message))
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  // Step the same sequence of frames for both runs so idle motion cannot pass the input check.
  await page.addInitScript(() => {
    let id = 0, now = 0
    const queued = new Map<number, FrameRequestCallback>()
    window.requestAnimationFrame = callback => { queued.set(++id, callback); return id }
    window.cancelAnimationFrame = key => { queued.delete(key) }
    window.addEventListener('step-frame', () => {
      if (!queued.size) return
      now += 40
      const callbacks = [...queued.values()]
      queued.clear()
      for (const callback of callbacks) callback(now)
    })
  })
  const step = () => page.evaluate(() => window.dispatchEvent(new Event('step-frame')))
  await page.goto(Bun.env.ZWEB_SITE_URL ?? 'http://localhost:4181/')
  await page.evaluate(() => document.fonts.ready.then(() => {}))
  const canvas = page.locator('.head .flow')
  assert.equal(await canvas.count(), 0)
  await page.emulateMedia({ reducedMotion: 'no-preference' })
  for (let i = 0; i < 200 && !await canvas.count(); i++) {
    await step()
    await page.waitForTimeout(50)
  }
  assert.equal(await canvas.count(), 1, 'Expected portrait canvas')
  // Let the newly attached layers composite before measuring the first frame.
  for (let i = 0; i < 8; i++) {
    await step()
    await page.waitForTimeout(40)
  }
  const bounds = (await page.locator('.head').boundingBox())!
  // Crop a single full frame so fractional mobile clip origins cannot
  // change the browser's sampling of the high-frequency portrait texture.
  async function capture() {
    const data = (await page.screenshot()).toString('base64')
    const crops = await page.evaluate(async ({data, rect}) => {
      const bitmap = await createImageBitmap(await (await fetch('data:image/png;base64,' + data)).blob())
      return [[.2,.48],[.66,.80]].map(([start,end]) => {
        const crop = document.createElement('canvas')
        crop.width = Math.floor((end-start)*rect.width)
        crop.height = Math.floor(.4*rect.height)
        crop.getContext('2d')!.drawImage(bitmap, -Math.round(rect.x + start*rect.width), -Math.round(rect.y + .2*rect.height))
        return crop.toDataURL().split(',')[1]
      })
    }, {data, rect: bounds})
    return crops.map(c => Buffer.from(c, 'base64'))
  }
  const [face, before] = await capture()
  const client = await page.context().newCDPSession(page)
  for (let i = 0; i <= 8; i++) {
    if (stroke) {
      const x = bounds.x + (.675 + i * .013) * bounds.width
      const y = bounds.y + (.29 + i * .013) * bounds.height
      if (touch) {
        await client.send('Input.dispatchTouchEvent', {
          type: i ? 'touchMove' : 'touchStart', touchPoints: [{ x, y }]
        })
      } else await page.mouse.move(x, y)
    }
    await step()
  }
  if (touch && stroke) await client.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []})
  await step()
  const [endFace, after] = await capture()
  const drift = await difference(endFace, face)
  assert(drift < .1, 'Face should remain stationary, pixel delta ' + drift)
  if (stroke && Bun.env.PREVIEW_DIR) await page.screenshot({path: Bun.env.PREVIEW_DIR + '/hair-' + width + '.jpg'})
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await canvas.waitFor({state: 'detached'})
  assert.deepEqual(errors, [])
  await page.close()
  return {before, after}
}

try {
  for (const width of [1440, 390]) {
    const idle = await sample(width, false)
    assert(await difference(idle.before, idle.after) > 1, 'Idle particles should move')
    const brushed = await sample(width, true)
    assert(await difference(brushed.before, idle.before) < .1, 'Initial particle frames must match')
    assert(await difference(brushed.after, idle.after) > 1, 'Input should scatter particles independently of idle motion')
    console.log(width, width === 390 ? 'touch' : 'mouse', 'idle motion, scattering, stationary face and reduced motion passed')
  }
} finally {
  await browser.close()
}
