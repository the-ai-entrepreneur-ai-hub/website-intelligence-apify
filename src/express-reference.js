import express from 'express';
import fetch from 'node-fetch';
import * as cheerio from 'cheerio';
import dns from 'dns';
import { promisify } from 'util';

const app = express();
app.use(express.json());

const resolveCname = promisify(dns.resolveCname);
const resolveTxt = promisify(dns.resolveTxt);

// ===== TECHNOLOGY SIGNATURES =====
const TECH_SIGNATURES = {
  // CMS
  cms: [
    { name: 'WordPress', patterns: [/wp-content/i, /wp-includes/i, /wp-json/i, /wordpress/i], headers: { 'x-powered-by': /wordpress/i }, meta: { generator: /wordpress/i } },
    { name: 'Shopify', patterns: [/cdn\.shopify\.com/i, /shopify\.com/i, /myshopify/i], headers: { 'x-shopify-stage': /./ } },
    { name: 'Wix', patterns: [/wix\.com/i, /wixstatic\.com/i, /parastorage\.com/i] },
    { name: 'Squarespace', patterns: [/squarespace\.com/i, /sqsp\.net/i, /static\.squarespace/i] },
    { name: 'Webflow', patterns: [/webflow\.com/i, /assets\.website-files\.com/i, /webflow\.io/i] },
    { name: 'Drupal', patterns: [/drupal/i, /sites\/default\/files/i], meta: { generator: /drupal/i } },
    { name: 'Joomla', patterns: [/joomla/i, /\/media\/jui/i], meta: { generator: /joomla/i } },
    { name: 'Ghost', patterns: [/ghost\.io/i, /ghost\.org/i], meta: { generator: /ghost/i } },
    { name: 'Blogger', patterns: [/blogger\.com/i, /blogspot\.com/i] },
    { name: 'HubSpot CMS', patterns: [/hubspot\.com/i, /hs-scripts\.com/i, /hubs\.ly/i] },
    { name: 'Contentful', patterns: [/contentful\.com/i, /ctfassets\.net/i] },
    { name: 'Strapi', patterns: [/strapi/i], headers: { 'x-powered-by': /strapi/i } },
    { name: 'Prismic', patterns: [/prismic\.io/i] },
    { name: 'Sanity', patterns: [/sanity\.io/i, /cdn\.sanity\.io/i] },
  ],
  // JavaScript Frameworks
  frameworks: [
    { name: 'React', patterns: [/react/i, /__NEXT_DATA__/i, /reactDOM/i, /_next\//i] },
    { name: 'Next.js', patterns: [/__NEXT_DATA__/i, /_next\/static/i, /next\.config/i] },
    { name: 'Vue.js', patterns: [/vue\.js/i, /vue\.min\.js/i, /vue@/i, /__vue/i] },
    { name: 'Nuxt.js', patterns: [/__nuxt/i, /nuxt\.js/i, /_nuxt\//i] },
    { name: 'Angular', patterns: [/angular/i, /ng-version/i, /ng-app/i] },
    { name: 'Svelte', patterns: [/svelte/i, /__svelte/i] },
    { name: 'Gatsby', patterns: [/gatsby/i, /gatsby-image/i] },
    { name: 'Remix', patterns: [/remix/i, /__remix/i] },
    { name: 'Astro', patterns: [/astro/i, /astro-island/i] },
    { name: 'jQuery', patterns: [/jquery/i, /jquery\.min\.js/i] },
    { name: 'Bootstrap', patterns: [/bootstrap/i, /bootstrap\.min\./i] },
    { name: 'Tailwind CSS', patterns: [/tailwind/i] },
    { name: 'Material UI', patterns: [/material-ui/i, /mui/i, /MuiBox/i] },
  ],
  // Analytics & Marketing
  analytics: [
    { name: 'Google Analytics', patterns: [/google-analytics\.com/i, /googletagmanager\.com/i, /gtag/i, /UA-\d+/i, /G-[A-Z0-9]+/i] },
    { name: 'Google Tag Manager', patterns: [/googletagmanager\.com\/gtm\.js/i, /GTM-[A-Z0-9]+/i] },
    { name: 'Facebook Pixel', patterns: [/connect\.facebook\.net/i, /fbevents\.js/i, /fbq\(/i] },
    { name: 'Hotjar', patterns: [/hotjar\.com/i, /static\.hotjar\.com/i] },
    { name: 'Mixpanel', patterns: [/mixpanel\.com/i, /cdn\.mxpnl\.com/i] },
    { name: 'Segment', patterns: [/segment\.com/i, /cdn\.segment\.com/i, /analytics\.js/i] },
    { name: 'Amplitude', patterns: [/amplitude\.com/i, /cdn\.amplitude\.com/i] },
    { name: 'Heap', patterns: [/heap\.io/i, /heapanalytics\.com/i] },
    { name: 'Plausible', patterns: [/plausible\.io/i] },
    { name: 'Intercom', patterns: [/intercom\.io/i, /widget\.intercom\.io/i] },
    { name: 'Drift', patterns: [/drift\.com/i, /js\.driftt\.com/i] },
    { name: 'Crisp', patterns: [/crisp\.chat/i, /client\.crisp\.chat/i] },
    { name: 'Zendesk', patterns: [/zendesk\.com/i, /zdassets\.com/i] },
    { name: 'HubSpot', patterns: [/hubspot\.com/i, /hs-analytics/i, /hs-scripts/i] },
    { name: 'Mailchimp', patterns: [/mailchimp\.com/i, /chimpstatic\.com/i] },
    { name: 'Klaviyo', patterns: [/klaviyo\.com/i] },
  ],
  // Hosting & CDN
  infrastructure: [
    { name: 'Cloudflare', headers: { server: /cloudflare/i, 'cf-ray': /./ } },
    { name: 'AWS CloudFront', headers: { 'x-amz-cf-id': /./, via: /cloudfront/i } },
    { name: 'Vercel', headers: { 'x-vercel-id': /./, server: /vercel/i } },
    { name: 'Netlify', headers: { server: /netlify/i, 'x-nf-request-id': /./ } },
    { name: 'Heroku', headers: { via: /heroku/i } },
    { name: 'Fastly', headers: { via: /fastly/i, 'x-served-by': /cache/i } },
    { name: 'Akamai', headers: { server: /akamai/i, 'x-akamai-transformed': /./ } },
    { name: 'Google Cloud', headers: { server: /gws/i, via: /google/i } },
    { name: 'Nginx', headers: { server: /nginx/i } },
    { name: 'Apache', headers: { server: /apache/i } },
    { name: 'LiteSpeed', headers: { server: /litespeed/i } },
    { name: 'IIS', headers: { server: /microsoft-iis/i } },
    { name: 'Render', headers: { server: /render/i } },
    { name: 'Railway', headers: { server: /railway/i } },
    { name: 'Fly.io', headers: { server: /fly/i, 'fly-request-id': /./ } },
  ],
  // E-commerce
  ecommerce: [
    { name: 'Shopify', patterns: [/cdn\.shopify\.com/i, /myshopify\.com/i] },
    { name: 'WooCommerce', patterns: [/woocommerce/i, /wc-/i] },
    { name: 'Magento', patterns: [/magento/i, /mage\/cookies/i] },
    { name: 'BigCommerce', patterns: [/bigcommerce\.com/i] },
    { name: 'Stripe', patterns: [/stripe\.com/i, /js\.stripe\.com/i] },
    { name: 'PayPal', patterns: [/paypal\.com/i, /paypalobjects\.com/i] },
    { name: 'Square', patterns: [/squareup\.com/i, /square\.site/i] },
  ],
  // Security
  security: [
    { name: 'reCAPTCHA', patterns: [/recaptcha/i, /google\.com\/recaptcha/i] },
    { name: 'hCaptcha', patterns: [/hcaptcha\.com/i] },
    { name: 'Cloudflare Turnstile', patterns: [/challenges\.cloudflare\.com/i, /turnstile/i] },
    { name: 'SSL/TLS', check: 'https' },
  ],
};

// ===== DETECT ENDPOINT =====
app.get('/detect', async (req, res) => {
  const url = (req.query.url || '').trim();
  if (!url) {
    return res.status(400).json({ error: 'Missing required parameter: url' });
  }

  // Normalize URL
  let targetUrl = url;
  if (!targetUrl.startsWith('http')) targetUrl = 'https://' + targetUrl;

  const result = {
    url: targetUrl,
    domain: null,
    technologies: [],
    categories: {},
    meta: {},
    headers_analyzed: {},
    dns: {},
    ssl: false,
    response_time_ms: 0,
    status_code: null,
  };

  try {
    const parsedUrl = new URL(targetUrl);
    result.domain = parsedUrl.hostname;
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  const startTime = Date.now();

  try {
    // Fetch the page
    const response = await fetch(targetUrl, {
      timeout: 10000,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      },
      redirect: 'follow',
    });

    result.response_time_ms = Date.now() - startTime;
    result.status_code = response.status;
    result.ssl = targetUrl.startsWith('https');

    const html = await response.text();
    const headers = Object.fromEntries(response.headers.entries());
    result.headers_analyzed = {
      server: headers.server || null,
      'x-powered-by': headers['x-powered-by'] || null,
      'content-type': headers['content-type'] || null,
    };

    const $ = cheerio.load(html);

    // Extract meta tags
    $('meta').each((_, el) => {
      const name = $(el).attr('name') || $(el).attr('property') || '';
      const content = $(el).attr('content') || '';
      if (name && content) {
        result.meta[name.toLowerCase()] = content.substring(0, 200);
      }
    });

    // Detect technologies
    const detected = new Map();

    for (const [category, techs] of Object.entries(TECH_SIGNATURES)) {
      result.categories[category] = [];

      for (const tech of techs) {
        let found = false;

        // Check HTML patterns
        if (tech.patterns) {
          for (const pattern of tech.patterns) {
            if (pattern.test(html)) {
              found = true;
              break;
            }
          }
        }

        // Check response headers
        if (!found && tech.headers) {
          for (const [header, pattern] of Object.entries(tech.headers)) {
            const value = headers[header.toLowerCase()] || '';
            if (pattern.test(value)) {
              found = true;
              break;
            }
          }
        }

        // Check meta tags
        if (!found && tech.meta) {
          for (const [metaName, pattern] of Object.entries(tech.meta)) {
            const value = result.meta[metaName] || '';
            if (pattern.test(value)) {
              found = true;
              break;
            }
          }
        }

        // Check SSL
        if (!found && tech.check === 'https') {
          found = result.ssl;
        }

        if (found && !detected.has(tech.name)) {
          detected.set(tech.name, category);
          result.categories[category].push(tech.name);
          result.technologies.push({
            name: tech.name,
            category,
          });
        }
      }
    }

    // DNS checks
    try {
      const cnames = await resolveCname(result.domain).catch(() => []);
      if (cnames.length) result.dns.cname = cnames;
    } catch {}

    try {
      const txt = await resolveTxt(result.domain).catch(() => []);
      const txtRecords = txt.flat();
      // Check for common services in TXT records
      const services = [];
      if (txtRecords.some(r => /google-site-verification/i.test(r))) services.push('Google Search Console');
      if (txtRecords.some(r => /facebook-domain-verification/i.test(r))) services.push('Facebook Domain Verification');
      if (txtRecords.some(r => /v=spf1/i.test(r))) services.push('SPF (Email Authentication)');
      if (txtRecords.some(r => /v=DMARC/i.test(r))) services.push('DMARC (Email Authentication)');
      if (txtRecords.some(r => /ms=/i.test(r))) services.push('Microsoft 365');
      if (txtRecords.some(r => /docusign/i.test(r))) services.push('DocuSign');
      if (txtRecords.some(r => /stripe-verification/i.test(r))) services.push('Stripe');
      if (services.length) result.dns.services = services;
    } catch {}

  } catch (err) {
    result.error = `Failed to fetch: ${err.message}`;
    result.response_time_ms = Date.now() - startTime;
  }

  res.json(result);
});

// ===== SEO ANALYSIS ENDPOINT =====
app.get('/seo', async (req, res) => {
  const url = (req.query.url || '').trim();
  if (!url) return res.status(400).json({ error: 'Missing required parameter: url' });

  let targetUrl = url;
  if (!targetUrl.startsWith('http')) targetUrl = 'https://' + targetUrl;

  try {
    const response = await fetch(targetUrl, {
      timeout: 10000,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; SEOBot/1.0)' },
      redirect: 'follow',
    });

    const html = await response.text();
    const $ = cheerio.load(html);

    const result = {
      url: targetUrl,
      status_code: response.status,
      title: $('title').text().trim() || null,
      title_length: ($('title').text().trim() || '').length,
      description: $('meta[name="description"]').attr('content') || null,
      description_length: ($('meta[name="description"]').attr('content') || '').length,
      canonical: $('link[rel="canonical"]').attr('href') || null,
      robots: $('meta[name="robots"]').attr('content') || null,
      og_title: $('meta[property="og:title"]').attr('content') || null,
      og_description: $('meta[property="og:description"]').attr('content') || null,
      og_image: $('meta[property="og:image"]').attr('content') || null,
      twitter_card: $('meta[name="twitter:card"]').attr('content') || null,
      h1_tags: [],
      h2_tags: [],
      h3_tags: [],
      images_without_alt: 0,
      total_images: 0,
      internal_links: 0,
      external_links: 0,
      has_favicon: !!$('link[rel="icon"], link[rel="shortcut icon"]').length,
      has_viewport: !!$('meta[name="viewport"]').length,
      has_charset: !!$('meta[charset]').length || html.includes('charset='),
      language: $('html').attr('lang') || null,
      word_count: $('body').text().trim().split(/\s+/).length,
      score: 0,
      issues: [],
    };

    // Collect headings
    $('h1').each((_, el) => result.h1_tags.push($(el).text().trim().substring(0, 100)));
    $('h2').each((_, el) => { if (result.h2_tags.length < 10) result.h2_tags.push($(el).text().trim().substring(0, 100)); });
    $('h3').each((_, el) => { if (result.h3_tags.length < 10) result.h3_tags.push($(el).text().trim().substring(0, 100)); });

    // Count images
    $('img').each((_, el) => {
      result.total_images++;
      if (!$(el).attr('alt')) result.images_without_alt++;
    });

    // Count links
    const domain = new URL(targetUrl).hostname;
    $('a[href]').each((_, el) => {
      const href = $(el).attr('href') || '';
      try {
        const linkUrl = new URL(href, targetUrl);
        if (linkUrl.hostname === domain) result.internal_links++;
        else result.external_links++;
      } catch { result.internal_links++; }
    });

    // SEO scoring
    if (result.title) result.score += 10; else result.issues.push('Missing title tag');
    if (result.title_length >= 30 && result.title_length <= 60) result.score += 5; else if (result.title) result.issues.push(`Title length ${result.title_length} (ideal: 30-60)`);
    if (result.description) result.score += 10; else result.issues.push('Missing meta description');
    if (result.description_length >= 120 && result.description_length <= 160) result.score += 5; else if (result.description) result.issues.push(`Description length ${result.description_length} (ideal: 120-160)`);
    if (result.h1_tags.length === 1) result.score += 10; else result.issues.push(`${result.h1_tags.length} H1 tags (ideal: 1)`);
    if (result.canonical) result.score += 5; else result.issues.push('Missing canonical URL');
    if (result.og_title && result.og_description) result.score += 10; else result.issues.push('Missing Open Graph tags');
    if (result.has_favicon) result.score += 5; else result.issues.push('Missing favicon');
    if (result.has_viewport) result.score += 10; else result.issues.push('Missing viewport meta tag');
    if (result.language) result.score += 5; else result.issues.push('Missing lang attribute');
    if (result.images_without_alt === 0 && result.total_images > 0) result.score += 10; else if (result.images_without_alt > 0) result.issues.push(`${result.images_without_alt}/${result.total_images} images missing alt text`);
    if (result.word_count >= 300) result.score += 10; else result.issues.push(`Low word count: ${result.word_count} (ideal: 300+)`);
    if (result.status_code === 200) result.score += 5;
    if (result.twitter_card) result.score += 5;
    if (result.has_charset) result.score += 5;

    res.json(result);
  } catch (err) {
    res.status(500).json({ error: `Failed to analyze: ${err.message}` });
  }
});

// ===== URL METADATA ENDPOINT =====
app.get('/metadata', async (req, res) => {
  const url = (req.query.url || '').trim();
  if (!url) return res.status(400).json({ error: 'Missing required parameter: url' });

  let targetUrl = url;
  if (!targetUrl.startsWith('http')) targetUrl = 'https://' + targetUrl;

  try {
    const response = await fetch(targetUrl, {
      timeout: 8000,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; MetadataBot/1.0)' },
      redirect: 'follow',
    });

    const html = await response.text();
    const $ = cheerio.load(html);

    res.json({
      url: targetUrl,
      final_url: response.url,
      status: response.status,
      title: $('title').text().trim() || null,
      description: $('meta[name="description"]').attr('content') || null,
      favicon: $('link[rel="icon"]').attr('href') || $('link[rel="shortcut icon"]').attr('href') || null,
      og: {
        title: $('meta[property="og:title"]').attr('content') || null,
        description: $('meta[property="og:description"]').attr('content') || null,
        image: $('meta[property="og:image"]').attr('content') || null,
        type: $('meta[property="og:type"]').attr('content') || null,
        site_name: $('meta[property="og:site_name"]').attr('content') || null,
        url: $('meta[property="og:url"]').attr('content') || null,
      },
      twitter: {
        card: $('meta[name="twitter:card"]').attr('content') || null,
        title: $('meta[name="twitter:title"]').attr('content') || null,
        description: $('meta[name="twitter:description"]').attr('content') || null,
        image: $('meta[name="twitter:image"]').attr('content') || null,
        site: $('meta[name="twitter:site"]').attr('content') || null,
      },
      language: $('html').attr('lang') || null,
      canonical: $('link[rel="canonical"]').attr('href') || null,
      author: $('meta[name="author"]').attr('content') || null,
      keywords: $('meta[name="keywords"]').attr('content') || null,
      theme_color: $('meta[name="theme-color"]').attr('content') || null,
    });
  } catch (err) {
    res.status(500).json({ error: `Failed to fetch: ${err.message}` });
  }
});

// ===== HEALTH CHECK =====
app.get('/', (req, res) => {
  res.json({
    name: 'Website Intelligence API',
    version: '1.0.0',
    endpoints: {
      '/detect': 'GET - Detect website technology stack (query: url)',
      '/seo': 'GET - SEO analysis with score (query: url)',
      '/metadata': 'GET - Extract URL metadata, OG tags, Twitter cards (query: url)',
    },
    author: 'George The Developer',
  });
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`Website Intelligence API running on port ${PORT}`);
});
