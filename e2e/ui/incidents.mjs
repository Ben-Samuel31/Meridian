// Dashboard check for the attribution end-to-end test (scripts/e2e.sh).
// Signs in, opens Incidents, and checks that the ranked causes recorded by
// e2e/attribution_test.go are shown; saves screenshots as evidence.
//
//   node e2e/ui/incidents.mjs <facts.json> <screenshot-dir>
import { readFileSync, mkdirSync } from 'node:fs'
import { chromium } from 'playwright'

const [factsPath, outDir] = process.argv.slice(2)
const facts = JSON.parse(readFileSync(factsPath, 'utf8'))
const dashboard = process.env.MERIDIAN_E2E_DASHBOARD || 'http://localhost:5173'
mkdirSync(outDir, { recursive: true })

const fail = (message) => { console.error(`UI check failed: ${message}`); process.exitCode = 1 }
const browser = await chromium.launch()
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 })
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.clock.install()
  await page.goto(dashboard)
  await page.getByLabel('Email').fill(process.env.MERIDIAN_E2E_ADMIN_EMAIL || 'admin@meridian.local')
  await page.getByLabel('Password').fill(process.env.MERIDIAN_E2E_ADMIN_PASSWORD || 'meridian-demo')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('button', { name: 'incidents' }).click()
  await page.locator('article.incident-card').first().waitFor({ timeout: 15000 })
  // Resolved incidents start folded.
  await page.locator('article.incident-card.resolved > details').evaluateAll((all) => all.forEach((one) => { one.open = true }))

  const cards = page.locator('article.incident-card')
  const card = (name, status) => cards.filter({ hasText: name }).filter({ has: page.locator(`.incident-state.${status}`) }).first()

  // Scenario: deployment then failure (resolved by now).
  const deploy = card(facts.checkout, 'resolved')
  const deployTop = deploy.locator('.likely-causes > ol > li').first()
  if (!(await deployTop.innerText()).includes(`Deployment ${facts.deployment_version}`)) fail('the deployment is not the top cause on the resolved checkout incident')
  // Scenario: failure with no deployment (resolved by now).
  const local = card(facts.search, 'resolved')
  if (!(await local.locator('.likely-causes > ol > li').first().innerText()).includes('Data assertions failed')) fail('the search data incident does not show its target-local cause')
  // Scenario: many targets failing at once (still open).
  const open = cards.filter({ has: page.locator('.incident-state.open') })
  const openCount = await open.count()
  if (openCount < 4) fail(`expected 4 open outage incidents, found ${openCount}`)
  for (let i = 0; i < openCount; i++) {
    const top = await open.nth(i).locator('.likely-causes > ol > li').first().innerText()
    if (!top.includes('Shared outage affecting several targets') || !top.includes('High confidence')) fail(`open incident ${i + 1} top cause: ${top.split('\n')[0]}`)
  }
  // The checkout outage card lists the earlier deployment as a weaker cause.
  const outage = card(facts.checkout, 'open')
  await outage.locator('.likely-causes summary').click()
  const others = await outage.locator('.likely-causes details').innerText()
  if (!others.includes(`Deployment ${facts.deployment_version}`) || !others.includes('less likely cause')) fail('the checkout outage card does not list the earlier deployment as a weaker cause')

  await page.screenshot({ path: `${outDir}/incidents.png`, fullPage: true })
  await outage.screenshot({ path: `${outDir}/outage-card.png` })
  await deploy.screenshot({ path: `${outDir}/deployment-card.png` })
  // The page picks up changes by itself: an empty list, then the real one again.
  await page.route('**/incidents', (route) => route.fulfill({ json: [], headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.clock.fastForward(61_000)
  await page.getByText('No incidents.').waitFor({ timeout: 5000 }).catch(() => fail('the incidents page does not refresh by itself'))
  await page.unroute('**/incidents')
  await page.clock.fastForward(61_000)

  // The failed run opens on the page that shows it, and the run list says what failed.
  await outage.getByRole('button', { name: 'View failed run' }).click()
  await page.getByRole('heading', { name: 'Run details' }).waitFor({ timeout: 5000 }).catch(() => fail('View failed run does not show the run'))
  await page.getByRole('button', { name: 'Back to runs' }).click({ timeout: 5000 }).catch(() => fail('the failed run cannot be closed'))
  const listed = await page.locator('.run.fail').first().innerText({ timeout: 5000 }).catch(() => '')
  if (!listed || listed.includes('did not complete')) fail(`the run list does not say what failed: ${listed}`)
  await page.screenshot({ path: `${outDir}/failed-run.png` })

  // A target whose agent went silent is not called healthy, whatever its last run says.
  const since = new Date(Date.now() - 3_600_000).toISOString()
  const silence = async (route, change) => { const response = await route.fetch(); await route.fulfill({ response, json: change(await response.json()) }) }
  await page.route('**/overview', (route) => silence(route, (body) => ({ ...body, totals: { ...body.totals, failing: 0, unmonitored: 1 }, targets: body.targets.map((t, i) => (i ? t : { ...t, latest_status: 'pass', unmonitored_since: since })) })))
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('button', { name: 'overview' }).click()
  await page.getByRole('heading', { name: '1 target not being monitored' }).waitFor({ timeout: 5000 }).catch(() => fail('the overview does not say that monitoring stopped'))
  if (await page.getByRole('img', { name: 'Not monitored' }).count() !== 1) fail('the silent target is not marked')
  if (errors.length) fail(`page errors: ${errors.join('; ')}`)
  if (!process.exitCode) console.log(`UI check passed: ${openCount} open outage incidents, deployment and data incidents shown; screenshots in ${outDir}`)
} finally {
  await browser.close()
}
