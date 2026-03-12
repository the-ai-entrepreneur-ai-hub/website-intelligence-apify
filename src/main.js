import { Actor, log } from 'apify';
import http from 'http';
import fetch from 'node-fetch';
import * as cheerio from 'cheerio';
import dns from 'dns';
import { promisify } from 'util';

const resolveCname = promisify(dns.resolveCname);
const resolveTxt = promisify(dns.resolveTxt);

// ===== TECHNOLOGY SIGNATURES =====
const TECH = {
  cms: [
    { name: 'WordPress', p: [/wp-content/i, /wp-includes/i, /wp-json/i], h: { 'x-powered-by': /wordpress/i }, m: { generator: /wordpress/i } },
    { name: 'Shopify', p: [/cdn\.shopify\.com/i, /myshopify/i], h: { 'x-shopify-stage': /./ } },
    { name: 'Wix', p: [/wix\.com/i, /wixstatic\.com/i, /parastorage\.com/i] },
    { name: 'Squarespace', p: [/squarespace\.com/i, /sqsp\.net/i] },
    { name: 'Webflow', p: [/webflow\.com/i, /assets\.website-files\.com/i] },
    { name: 'Drupal', p: [/drupal/i, /sites\/default\/files/i], m: { generator: /drupal/i } },
    { name: 'Joomla', p: [/joomla/i], m: { generator: /joomla/i } },
    { name: 'Ghost', p: [/ghost\.io/i], m: { generator: /ghost/i } },
    { name: 'HubSpot CMS', p: [/hubspot\.com/i, /hs-scripts\.com/i] },
    { name: 'Contentful', p: [/contentful\.com/i, /ctfassets\.net/i] },
    { name: 'Sanity', p: [/sanity\.io/i, /cdn\.sanity\.io/i] },
  ],
  frameworks: [
    { name: 'React', p: [/__NEXT_DATA__/i, /reactDOM/i, /_next\//i, /react\.production/i] },
    { name: 'Next.js', p: [/__NEXT_DATA__/i, /_next\/static/i] },
    { name: 'Vue.js', p: [/vue\.js/i, /vue\.min\.js/i, /__vue/i] },
    { name: 'Nuxt.js', p: [/__nuxt/i, /_nuxt\//i] },
    { name: 'Angular', p: [/angular/i, /ng-version/i] },
    { name: 'Svelte', p: [/svelte/i, /__svelte/i] },
    { name: 'Gatsby', p: [/gatsby/i, /gatsby-image/i] },
    { name: 'Astro', p: [/astro-island/i] },
    { name: 'jQuery', p: [/jquery/i, /jquery\.min\.js/i] },
    { name: 'Bootstrap', p: [/bootstrap/i, /bootstrap\.min\./i] },
    { name: 'Tailwind CSS', p: [/tailwindcss/i, /tailwind/i] },
  ],
  analytics: [
    { name: 'Google Analytics', p: [/google-analytics\.com/i, /googletagmanager\.com/i, /gtag/i] },
    { name: 'Google Tag Manager', p: [/googletagmanager\.com\/gtm\.js/i, /GTM-[A-Z0-9]+/i] },
    { name: 'Facebook Pixel', p: [/connect\.facebook\.net/i, /fbevents\.js/i] },
    { name: 'Hotjar', p: [/hotjar\.com/i, /static\.hotjar\.com/i] },
    { name: 'Mixpanel', p: [/mixpanel\.com/i] },
    { name: 'Segment', p: [/segment\.com/i, /cdn\.segment\.com/i] },
    { name: 'Amplitude', p: [/amplitude\.com/i] },
    { name: 'Plausible', p: [/plausible\.io/i] },
    { name: 'Intercom', p: [/intercom\.io/i, /widget\.intercom\.io/i] },
    { name: 'Drift', p: [/drift\.com/i, /js\.driftt\.com/i] },
    { name: 'Crisp', p: [/crisp\.chat/i] },
    { name: 'Zendesk', p: [/zendesk\.com/i, /zdassets\.com/i] },
    { name: 'HubSpot', p: [/hs-analytics/i, /hs-scripts/i] },
    { name: 'Klaviyo', p: [/klaviyo\.com/i] },
  ],
  infrastructure: [
    { name: 'Cloudflare', h: { server: /cloudflare/i, 'cf-ray': /./ } },
    { name: 'AWS CloudFront', h: { 'x-amz-cf-id': /./, via: /cloudfront/i } },
    { name: 'Vercel', h: { 'x-vercel-id': /./, server: /vercel/i } },
    { name: 'Netlify', h: { server: /netlify/i, 'x-nf-request-id': /./ } },
    { name: 'Fastly', h: { via: /fastly/i } },
    { name: 'Nginx', h: { server: /nginx/i } },
    { name: 'Apache', h: { server: /apache/i } },
    { name: 'LiteSpeed', h: { server: /litespeed/i } },
    { name: 'IIS', h: { server: /microsoft-iis/i } },
  ],
  ecommerce: [
    { name: 'Shopify', p: [/cdn\.shopify\.com/i] },
    { name: 'WooCommerce', p: [/woocommerce/i, /wc-/i] },
    { name: 'Magento', p: [/magento/i] },
    { name: 'BigCommerce', p: [/bigcommerce\.com/i] },
    { name: 'Stripe', p: [/js\.stripe\.com/i] },
    { name: 'PayPal', p: [/paypal\.com/i, /paypalobjects\.com/i] },
  ],
  security: [
    { name: 'reCAPTCHA', p: [/google\.com\/recaptcha/i] },
    { name: 'hCaptcha', p: [/hcaptcha\.com/i] },
    { name: 'Cloudflare Turnstile', p: [/challenges\.cloudflare\.com/i] },
  ],
};

async function detectTech(targetUrl) {
  const result = {
    url: targetUrl, domain: null, technologies: [], categories: {},
    meta: {}, server: null, ssl: targetUrl.startsWith('https'),
    response_time_ms: 0, status_code: null,
  };

  try { result.domain = new URL(targetUrl).hostname; } catch { return { error: 'Invalid URL' }; }

  const start = Date.now();
  try {
    const resp = await fetch(targetUrl, {
      timeout: 10000,
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' },
      redirect: 'follow',
    });
    result.response_time_ms = Date.now() - start;
    result.status_code = resp.status;
    const html = await resp.text();
    const headers = Object.fromEntries(resp.headers.entries());
    result.server = headers.server || null;

    const $ = cheerio.load(html);
    $('meta').each((_, el) => {
      const n = $(el).attr('name') || $(el).attr('property') || '';
      const c = $(el).attr('content') || '';
      if (n && c) result.meta[n.toLowerCase()] = c.substring(0, 200);
    });

    const seen = new Set();
    for (const [cat, techs] of Object.entries(TECH)) {
      result.categories[cat] = [];
      for (const t of techs) {
        let found = false;
        if (t.p) for (const pat of t.p) { if (pat.test(html)) { found = true; break; } }
        if (!found && t.h) for (const [hk, hv] of Object.entries(t.h)) { if (hv.test(headers[hk.toLowerCase()] || '')) { found = true; break; } }
        if (!found && t.m) for (const [mk, mv] of Object.entries(t.m)) { if (mv.test(result.meta[mk] || '')) { found = true; break; } }
        if (found && !seen.has(t.name)) {
          seen.add(t.name);
          result.categories[cat].push(t.name);
          result.technologies.push({ name: t.name, category: cat });
        }
      }
    }

    // DNS
    try {
      const txt = (await resolveTxt(result.domain).catch(() => [])).flat();
      const svc = [];
      if (txt.some(r => /google-site-verification/i.test(r))) svc.push('Google Search Console');
      if (txt.some(r => /v=spf1/i.test(r))) svc.push('SPF');
      if (txt.some(r => /v=DMARC/i.test(r))) svc.push('DMARC');
      if (txt.some(r => /ms=/i.test(r))) svc.push('Microsoft 365');
      if (svc.length) result.dns_services = svc;
    } catch {}

  } catch (err) {
    result.error = err.message;
    result.response_time_ms = Date.now() - start;
  }
  return result;
}

async function analyzeSEO(targetUrl) {
  try {
    const resp = await fetch(targetUrl, { timeout: 10000, headers: { 'User-Agent': 'Mozilla/5.0 (compatible; SEOBot/1.0)' }, redirect: 'follow' });
    const html = await resp.text();
    const $ = cheerio.load(html);
    const domain = new URL(targetUrl).hostname;

    const r = {
      url: targetUrl, status: resp.status,
      title: $('title').text().trim() || null,
      title_length: ($('title').text().trim() || '').length,
      description: $('meta[name="description"]').attr('content') || null,
      description_length: ($('meta[name="description"]').attr('content') || '').length,
      canonical: $('link[rel="canonical"]').attr('href') || null,
      og: { title: $('meta[property="og:title"]').attr('content') || null, description: $('meta[property="og:description"]').attr('content') || null, image: $('meta[property="og:image"]').attr('content') || null },
      h1_count: $('h1').length, h2_count: $('h2').length,
      h1_tags: [], images_without_alt: 0, total_images: 0,
      internal_links: 0, external_links: 0,
      has_favicon: !!$('link[rel="icon"], link[rel="shortcut icon"]').length,
      has_viewport: !!$('meta[name="viewport"]').length,
      language: $('html').attr('lang') || null,
      word_count: $('body').text().trim().split(/\s+/).length,
      score: 0, issues: [],
    };

    $('h1').each((_, el) => r.h1_tags.push($(el).text().trim().substring(0, 100)));
    $('img').each((_, el) => { r.total_images++; if (!$(el).attr('alt')) r.images_without_alt++; });
    $('a[href]').each((_, el) => { try { const u = new URL($(el).attr('href'), targetUrl); u.hostname === domain ? r.internal_links++ : r.external_links++; } catch { r.internal_links++; } });

    if (r.title) r.score += 10; else r.issues.push('Missing title');
    if (r.title_length >= 30 && r.title_length <= 60) r.score += 5;
    if (r.description) r.score += 10; else r.issues.push('Missing meta description');
    if (r.h1_count === 1) r.score += 10; else r.issues.push(`${r.h1_count} H1 tags (ideal: 1)`);
    if (r.canonical) r.score += 5; else r.issues.push('Missing canonical');
    if (r.og.title && r.og.description) r.score += 10; else r.issues.push('Missing OG tags');
    if (r.has_favicon) r.score += 5;
    if (r.has_viewport) r.score += 10; else r.issues.push('Missing viewport');
    if (r.language) r.score += 5;
    if (r.images_without_alt === 0 && r.total_images > 0) r.score += 10; else if (r.images_without_alt > 0) r.issues.push(`${r.images_without_alt} images missing alt`);
    if (r.word_count >= 300) r.score += 10;
    if (r.status === 200) r.score += 5;
    r.score += 5; // SSL bonus

    return r;
  } catch (err) { return { error: err.message }; }
}

async function getMetadata(targetUrl) {
  try {
    const resp = await fetch(targetUrl, { timeout: 8000, headers: { 'User-Agent': 'Mozilla/5.0 (compatible; MetadataBot/1.0)' }, redirect: 'follow' });
    const html = await resp.text();
    const $ = cheerio.load(html);
    return {
      url: targetUrl, final_url: resp.url, status: resp.status,
      title: $('title').text().trim() || null,
      description: $('meta[name="description"]').attr('content') || null,
      favicon: $('link[rel="icon"]').attr('href') || null,
      og: { title: $('meta[property="og:title"]').attr('content') || null, description: $('meta[property="og:description"]').attr('content') || null, image: $('meta[property="og:image"]').attr('content') || null, type: $('meta[property="og:type"]').attr('content') || null, site_name: $('meta[property="og:site_name"]').attr('content') || null },
      twitter: { card: $('meta[name="twitter:card"]').attr('content') || null, title: $('meta[name="twitter:title"]').attr('content') || null, image: $('meta[name="twitter:image"]').attr('content') || null },
      language: $('html').attr('lang') || null, canonical: $('link[rel="canonical"]').attr('href') || null,
      author: $('meta[name="author"]').attr('content') || null,
    };
  } catch (err) { return { error: err.message }; }
}

// ===== MAIN =====
await Actor.init();
const input = await Actor.getInput() || {};
const port = process.env.ACTOR_WEB_SERVER_PORT || process.env.APIFY_ACTOR_WEB_SERVER_PORT || 4321;

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Access-Control-Allow-Origin', '*');

  const url = new URL(req.url, `http://localhost:${port}`);
  const path = url.pathname;

  if (req.headers['x-apify-container-server-readiness-probe']) {
    res.writeHead(200); return res.end(JSON.stringify({ ready: true }));
  }

  if (path === '/' || path === '/health') {
    res.writeHead(200); return res.end(JSON.stringify({
      name: 'Website Intelligence API', version: '1.0.0',
      endpoints: ['/detect?url=...', '/seo?url=...', '/metadata?url=...', '/all?url=...'],
    }));
  }

  const targetUrl = url.searchParams.get('url');
  if (!targetUrl && path !== '/') { res.writeHead(400); return res.end(JSON.stringify({ error: 'Missing: url' })); }

  const normalized = targetUrl && !targetUrl.startsWith('http') ? 'https://' + targetUrl : targetUrl;

  try {
    if (path === '/detect') {
      const result = await detectTech(normalized);
      await Actor.charge({ eventName: 'site-analyzed', count: 1 }).catch(() => {});
      res.writeHead(200); return res.end(JSON.stringify(result));
    }
    if (path === '/seo') {
      const result = await analyzeSEO(normalized);
      await Actor.charge({ eventName: 'site-analyzed', count: 1 }).catch(() => {});
      res.writeHead(200); return res.end(JSON.stringify(result));
    }
    if (path === '/metadata') {
      const result = await getMetadata(normalized);
      await Actor.charge({ eventName: 'site-analyzed', count: 1 }).catch(() => {});
      res.writeHead(200); return res.end(JSON.stringify(result));
    }
    if (path === '/all') {
      const [tech, seo, meta] = await Promise.all([detectTech(normalized), analyzeSEO(normalized), getMetadata(normalized)]);
      await Actor.charge({ eventName: 'site-analyzed', count: 1 }).catch(() => {});
      res.writeHead(200); return res.end(JSON.stringify({ tech, seo, metadata: meta }));
    }
  } catch (err) { res.writeHead(500); return res.end(JSON.stringify({ error: err.message })); }

  res.writeHead(404); res.end(JSON.stringify({ error: 'Try /detect?url=stripe.com' }));
});

server.listen(port, () => log.info(`Website Intelligence API on port ${port}`));

// Regular actor mode — process input and exit
if (input.url) {
  const normalized = input.url.startsWith('http') ? input.url : 'https://' + input.url;
  const mode = input.mode || 'all';
  if (mode === 'detect') await Actor.pushData([await detectTech(normalized)]);
  else if (mode === 'seo') await Actor.pushData([await analyzeSEO(normalized)]);
  else if (mode === 'metadata') await Actor.pushData([await getMetadata(normalized)]);
  else {
    const [tech, seo, meta] = await Promise.all([detectTech(normalized), analyzeSEO(normalized), getMetadata(normalized)]);
    await Actor.pushData([{ tech, seo, metadata: meta }]);
  }
  await Actor.charge({ eventName: 'site-analyzed', count: 1 }).catch(() => {});
  log.info('Input processed, exiting.');
  server.close();
  await Actor.exit();
} else {
  log.info('Website Intelligence API ready in standby mode.');
}
