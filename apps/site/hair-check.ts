import { chromium } from 'playwright'
import { strict as assert } from 'node:assert'

const browser = await chromium.launch({args: ['--enable-unsafe-swiftshader']})
try {
  for (const width of [1440, 390]) {
    const page = await browser.newPage({ viewport: { width, height: 900 }, reducedMotion: 'reduce' })
    const errors: string[] = []
    page.on('pageerror', e => errors.push(e.message))
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
    await page.goto(Bun.env.ZWEB_SITE_URL ?? 'http://localhost:4181/')
    const canvas = page.locator('.head canvas')
    assert.equal(await canvas.count(), 0)
    await page.emulateMedia({ reducedMotion: 'no-preference' })
    await canvas.waitFor({ timeout: 10000 })
    const bounds = (await page.locator('.head').boundingBox())!
    const region = (start: number, end: number) => page.screenshot({clip: {
      x: bounds.x + start * bounds.width, y: bounds.y + bounds.height * .2,
      width: (end - start) * bounds.width, height: bounds.height * .4
    }})
    const face = await region(.2, .48)
    const hair = await region(.68, .82)
    await page.waitForTimeout(800)
    assert.deepEqual(await region(.2, .48), face)
    assert(!(await region(.68, .82)).equals(hair), 'Hair should move')
    if (Bun.env.PREVIEW_DIR) await page.screenshot({path: Bun.env.PREVIEW_DIR + '/hair-' + width + '.jpg'})
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await canvas.waitFor({state: 'detached'})
    assert.deepEqual(errors, [])
    console.log(width, 'moving hair, stationary face and reduced motion passed')
    await page.close()
  }
} finally {
  await browser.close()
}
