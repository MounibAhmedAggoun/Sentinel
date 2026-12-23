import type { RuleId } from './ids.js';
import type { RuleDocContent } from './rule-docs.js';

/**
 * The written documentation for each rule. A rule without an entry here has no
 * page yet. Wording stays observational: it says what was seen and why it can
 * matter, never that a site is vulnerable.
 */
export const RULE_DOC_CONTENT: Partial<Record<RuleId, RuleDocContent>> = {
  'HTTP-001': {
    why: 'A Content-Security-Policy limits where a page may load scripts and other content from. Without one, the browser applies no such limit, so a script that gets injected into a page runs without restriction. It is one layer of defence against cross-site scripting, not a replacement for fixing the injection itself.',
    falsePositives:
      'Not every site gains much from one. A static site with no user input and no third-party content has less to protect. The header may also be sent only on some responses, or added by a proxy in front of the server. Sentinel reads one response: the last one of the HTTPS request after redirects, or of the plain HTTP request when HTTPS is unreachable.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# In the server block. Report-only mode logs what would be blocked
# without blocking anything, so start there.
add_header Content-Security-Policy-Report-Only "default-src 'self'" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Content-Security-Policy-Report-Only "default-src 'self'"`,
      },
      {
        server: 'Caddy',
        snippet: `header Content-Security-Policy-Report-Only "default-src 'self'"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy-Report-Only', "default-src 'self'");
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Content-Security-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
      },
    ],
  },

  'HTTP-002': {
    why: 'Strict-Transport-Security tells a browser to use HTTPS only for a site, for a set time. Without it, a request that starts as http:// goes over plain HTTP before any redirect, which leaves a window in which someone on the network path could interfere.',
    falsePositives:
      'The header only means something on HTTPS, so Sentinel does not judge plain HTTP responses. Browsers remember the header for the whole max-age, so it should be enabled only when every page works over HTTPS. Adding includeSubDomains extends that to all subdomains, and it should be added only when they all use HTTPS too.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Strict-Transport-Security "max-age=31536000" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Strict-Transport-Security "max-age=31536000"`,
      },
      {
        server: 'Caddy',
        snippet: `header Strict-Transport-Security "max-age=31536000"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Strict-Transport-Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      },
      {
        title: 'RFC 6797: HTTP Strict Transport Security',
        url: 'https://www.rfc-editor.org/rfc/rfc6797',
      },
    ],
  },

  'HTTP-003': {
    why: 'The value nosniff tells a browser to trust the content type the server declares, and not to guess a different one from the content. Without it, some browsers may treat a file as another type, which can reduce the protection that a correct content type gives.',
    falsePositives:
      'The practical effect on current browsers is small. The rule also reports a header that is present with a value other than nosniff, because only that exact value has the effect.',
    fixes: [
      { server: 'nginx', snippet: `add_header X-Content-Type-Options "nosniff" always;` },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set X-Content-Type-Options "nosniff"`,
      },
      { server: 'Caddy', snippet: `header X-Content-Type-Options nosniff` },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: X-Content-Type-Options',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
      },
    ],
  },

  'HTTP-004': {
    why: 'If other sites can put a page in a frame, a visitor can be tricked into clicking something the page shows underneath a hidden frame, which is called clickjacking. Either an X-Frame-Options header or a frame-ancestors directive in a Content-Security-Policy limits who may frame the page.',
    falsePositives:
      'Some pages are meant to be embedded, such as widgets or payment forms, and the fix for those is to list the specific sites that may frame them. Sentinel counts either header as protection, so a site with one of them does not get this finding.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Allow framing only by the same site.
add_header Content-Security-Policy "frame-ancestors 'self'" always;
# Older browsers read this header instead.
add_header X-Frame-Options "SAMEORIGIN" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Content-Security-Policy "frame-ancestors 'self'"
Header always set X-Frame-Options "SAMEORIGIN"`,
      },
      {
        server: 'Caddy',
        snippet: `header Content-Security-Policy "frame-ancestors 'self'"
header X-Frame-Options SAMEORIGIN`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "frame-ancestors 'self'");
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: CSP frame-ancestors',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors',
      },
      {
        title: 'MDN: X-Frame-Options',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
      },
    ],
  },

  'HTTP-005': {
    why: 'When a visitor follows a link, the browser decides how much of the current page address to send to the next site. Addresses can contain identifiers or tokens, so a Referrer-Policy makes that choice explicit.',
    falsePositives:
      'Current browsers already default to a fairly strict policy, so the real risk is smaller than it once was. Setting the header mostly makes the behaviour explicit and consistent across browsers.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Referrer-Policy "strict-origin-when-cross-origin"`,
      },
      { server: 'Caddy', snippet: `header Referrer-Policy strict-origin-when-cross-origin` },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Referrer-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
      },
    ],
  },
  'HTTP-006': {
    why: 'The Server header sometimes names the web server software together with its version. Knowing the exact version lets someone look up issues that were published for it, so removing the version detail gives away less. Keeping the software up to date matters more than hiding the version.',
    falsePositives:
      'The rule matches version-like text such as 2.4 or 1.18, not a confirmed software version, so a value that merely looks like a version can match. The header may come from a proxy or CDN in front of the server rather than from the origin server. Hiding the version does not change which version is running.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# In the http block.
server_tokens off;`,
      },
      {
        server: 'Apache',
        snippet: `# In the main server configuration, not in .htaccess.
ServerTokens Prod
ServerSignature Off`,
      },
      {
        server: 'Caddy',
        snippet: `# Inside the site block.
header -Server`,
      },
    ],
    references: [
      {
        title: 'nginx: server_tokens',
        url: 'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens',
      },
      {
        title: 'Apache: ServerTokens',
        url: 'https://httpd.apache.org/docs/current/mod/core.html#servertokens',
      },
    ],
  },

  'HTTP-007': {
    why: 'The X-Powered-By header is often added by an application framework and names it, sometimes with a version. It tells an outside observer which technology is in use and can help them look up issues for that exact version. Keeping the software up to date matters more than hiding the header.',
    falsePositives:
      'The rule matches version-like text, so a value that only looks like a version can match. The header may be added by a layer in front of the application. Removing the header does not change what software is running.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Hides the header when it comes from a proxied application.
proxy_hide_header X-Powered-By;
# For FastCGI backends such as PHP-FPM:
# fastcgi_hide_header X-Powered-By;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always unset X-Powered-By`,
      },
      {
        server: 'Caddy',
        snippet: `header -X-Powered-By`,
      },
      {
        server: 'Express',
        snippet: `app.disable('x-powered-by');`,
      },
    ],
    references: [
      {
        title: 'Express: Production best practices (security)',
        url: 'https://expressjs.com/en/advanced/best-practice-security.html',
      },
    ],
  },

  'HTTP-008': {
    why: 'A visitor who types a plain http:// address, or follows an old http:// link, reaches the site over an unencrypted connection first. If the server answers there without redirecting to HTTPS, the visitor can stay on plain HTTP. A redirect moves them to HTTPS, and an HSTS header then keeps later visits on HTTPS.',
    falsePositives:
      'Sentinel makes a separate request to the http:// address and follows redirects. The rule applies only when that request got a response and the last response was still plain HTTP. A host that does not answer on port 80 is skipped rather than judged. A service that is meant to be plain HTTP only, such as an internal tool, can match without being a problem.',
    fixes: [
      {
        server: 'nginx',
        snippet: `server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}`,
      },
      {
        server: 'Apache',
        snippet: `<VirtualHost *:80>
    ServerName example.com
    ServerAlias www.example.com
    Redirect permanent / https://example.com/
</VirtualHost>`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy redirects HTTP to HTTPS by default for a site with a hostname.
# This makes it explicit:
http://example.com {
    redir https://example.com{uri} permanent
}`,
      },
      {
        server: 'Express',
        snippet: `// Needs app.set('trust proxy', 1) when behind a proxy, so req.secure is correct.
app.use((req, res, next) => {
  if (req.secure) return next();
  res.redirect(301, 'https://example.com' + req.originalUrl);
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Redirections in HTTP',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections',
      },
    ],
  },

  'HTTP-009': {
    why: 'Strict-Transport-Security tells a browser to use HTTPS only for the length of its max-age. A short max-age means the browser forgets the instruction sooner, and a header with no max-age value may be ignored by browsers. A longer value keeps visitors on HTTPS for longer between visits.',
    falsePositives:
      'A max-age of 0 is sometimes set on purpose, to make browsers forget an earlier HSTS setting while a site is being moved back to HTTP. A short value is also a reasonable choice while HSTS is being rolled out. Sentinel flags values below 180 days and reads one response only.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Strict-Transport-Security "max-age=31536000" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Strict-Transport-Security "max-age=31536000"`,
      },
      {
        server: 'Caddy',
        snippet: `header Strict-Transport-Security "max-age=31536000"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Strict-Transport-Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      },
      {
        title: 'RFC 6797: HTTP Strict Transport Security',
        url: 'https://datatracker.ietf.org/doc/html/rfc6797',
      },
    ],
  },

  'HTTP-010': {
    why: 'A Content-Security-Policy limits where scripts may come from. Sources such as unsafe-inline, unsafe-eval or a bare * widen what the policy allows, so a script injected into a page may still be permitted to run. The policy is then present, but it gives less protection against cross-site scripting.',
    falsePositives:
      'Sentinel reads script-src, or default-src when script-src is absent. It ignores unsafe-inline when a nonce, a hash or strict-dynamic is also present, because browsers ignore it then. A policy set through a meta tag, or one sent only on some responses, is not seen. A site may accept these sources for a time while it moves to nonces or hashes.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Static hash of an inline script. Replace the placeholder with the real hash.
# A per-request nonce needs the application to generate it.
add_header Content-Security-Policy "script-src 'self' 'sha256-REPLACE_WITH_HASH'" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Content-Security-Policy "script-src 'self' 'sha256-REPLACE_WITH_HASH'"`,
      },
      {
        server: 'Caddy',
        snippet: `header Content-Security-Policy "script-src 'self' 'sha256-REPLACE_WITH_HASH'"`,
      },
      {
        server: 'Express',
        snippet: `import crypto from 'node:crypto';

app.use((req, res, next) => {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.locals.nonce = nonce;
  res.setHeader('Content-Security-Policy', "script-src 'self' 'nonce-" + nonce + "'");
  next();
});
// In a template: <script nonce="...the value of res.locals.nonce...">`,
      },
    ],
    references: [
      {
        title: 'MDN: Content-Security-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
      },
      {
        title: 'MDN: script-src',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src',
      },
      {
        title: 'CSP Evaluator',
        url: 'https://csp-evaluator.withgoogle.com/',
      },
    ],
  },
  'COOKIE-001': {
    why: 'The Secure flag tells a browser to send a cookie only over HTTPS. A cookie set over HTTPS without it may also be sent over an unencrypted http:// connection, where someone on the network path could read it. This matters most for session cookies.',
    falsePositives:
      'Sentinel makes anonymous requests, so it only sees cookies the site sets before any login. It checks cookies set on HTTPS responses and keeps the first one seen for each name. A cookie that carries no sensitive value, such as a language preference, can match without being a problem.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# For proxied applications. Needs nginx 1.19.3 or newer.
proxy_cookie_flags ~ secure;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Appends the flag to every cookie, so it can
# duplicate a flag the application already sets.
Header always edit Set-Cookie ^(.*)$ $1;Secure`,
      },
      {
        server: 'Express',
        snippet: `res.cookie('sid', value, { secure: true });
// Behind a proxy, also set app.set('trust proxy', 1).`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
      },
      {
        title: 'OWASP: Session Management Cheat Sheet',
        url: 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
      },
    ],
  },

  'COOKIE-002': {
    why: 'The HttpOnly flag keeps a cookie out of reach of scripts running in the page. Without it, a script that gets injected into the page, for example through cross-site scripting, can read the cookie. This matters most for session cookies.',
    falsePositives:
      'Some cookies are meant to be read by page scripts, such as a token that a script copies into a request header. For those, the missing flag is intentional. Sentinel cannot tell which cookies are session cookies, and it only sees cookies set on anonymous requests.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# For proxied applications. Needs nginx 1.19.3 or newer.
proxy_cookie_flags ~ httponly;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Appends the flag to every cookie, so it can
# duplicate a flag the application already sets.
Header always edit Set-Cookie ^(.*)$ $1;HttpOnly`,
      },
      {
        server: 'Express',
        snippet: `res.cookie('sid', value, { httpOnly: true });`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
      },
      {
        title: 'OWASP: Session Management Cheat Sheet',
        url: 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
      },
    ],
  },

  'COOKIE-003': {
    why: 'The SameSite attribute tells a browser whether to send a cookie with requests that start on other sites. Setting it to Lax or Strict limits that, which reduces some cross-site request forgery risks. Without the attribute, the browser applies its own default.',
    falsePositives:
      'Current browsers treat a cookie without SameSite as Lax, so the real difference is smaller than it once was. Older browsers may behave differently. Setting the attribute mostly makes the behaviour explicit. A cookie that must be sent cross-site, such as one used in an embedded widget, needs SameSite=None with Secure.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# For proxied applications. Needs nginx 1.19.3 or newer.
proxy_cookie_flags ~ samesite=lax;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Appends the attribute to every cookie, so it can
# duplicate one the application already sets.
Header always edit Set-Cookie ^(.*)$ $1;SameSite=Lax`,
      },
      {
        server: 'Express',
        snippet: `res.cookie('sid', value, { sameSite: 'lax' });`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie (SameSite)',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value',
      },
      {
        title: 'OWASP: SameSite cookie attribute',
        url: 'https://owasp.org/www-community/SameSite',
      },
    ],
  },

  'COOKIE-004': {
    why: 'A cookie with SameSite=None is sent with cross-site requests, and browsers that enforce the current rules only accept such a cookie when it also has the Secure flag. Without Secure, the browser may reject the cookie, so the feature that depends on it may silently not work.',
    falsePositives:
      'Browsers differ in how strictly they enforce this, and older ones may still store the cookie. Sentinel only sees cookies set on anonymous requests and keeps the first one seen for each name. If the cookie never needs to be sent cross-site, the fix is to change SameSite rather than add Secure.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# For proxied applications. Needs nginx 1.19.3 or newer.
proxy_cookie_flags ~ secure;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Appends the flag to every cookie, so it can
# duplicate a flag the application already sets.
Header always edit Set-Cookie ^(.*)$ $1;Secure`,
      },
      {
        server: 'Express',
        snippet: `res.cookie('widget', value, { sameSite: 'none', secure: true });`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie (SameSite)',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value',
      },
    ],
  },
  'TLS-001': {
    why: 'A certificate has an expiry date. After it passes, browsers show a full-page warning and many clients refuse to connect, so visitors cannot use the site normally.',
    falsePositives:
      'Sentinel compares the certificate date with the clock of the machine running the scan, so a wrong system clock can cause a false match. The server may also serve different certificates depending on the name or the IP address that was requested. Sentinel reads the certificate from one connection.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# With certbot, renew and reload:
sudo certbot renew
sudo systemctl reload nginx
# Check that automatic renewal works:
sudo certbot renew --dry-run`,
      },
      {
        server: 'Apache',
        snippet: `sudo certbot renew
sudo systemctl reload apache2
# Check that automatic renewal works:
sudo certbot renew --dry-run`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy obtains and renews certificates automatically for sites with a hostname.
# If a certificate expired, check the logs for the reason renewal failed:
journalctl -u caddy --no-pager | tail -n 50`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Documentation",
        url: 'https://letsencrypt.org/docs/',
      },
      {
        title: 'Certbot',
        url: 'https://certbot.eff.org/',
      },
    ],
  },

  'TLS-002': {
    why: 'A certificate that is close to its expiry date becomes an expired one if it is not renewed in time, and visitors then see browser warnings. A short remaining time is often the first sign that automatic renewal is not working.',
    falsePositives:
      'Some certificate authorities issue short-lived certificates on purpose, and renewal then happens close to the expiry date. A certificate with 25 days left can be normal for a setup that renews at 30 days. Sentinel uses the clock of the scanning machine and reads one certificate from one connection.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Check that automatic renewal works:
sudo certbot renew --dry-run
# List certificates and their expiry dates:
sudo certbot certificates`,
      },
      {
        server: 'Apache',
        snippet: `sudo certbot renew --dry-run
sudo certbot certificates`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy renews automatically. If a certificate is still near expiry,
# look for renewal errors in the logs:
journalctl -u caddy --no-pager | grep -i renew`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Documentation",
        url: 'https://letsencrypt.org/docs/',
      },
      {
        title: 'Certbot',
        url: 'https://certbot.eff.org/',
      },
    ],
  },

  'TLS-003': {
    why: 'A self-signed certificate is signed by its own key instead of by a certificate authority. Browsers and other clients have no reason to trust it, so they show a warning, and a visitor cannot tell it apart from a certificate that an attacker substituted.',
    falsePositives:
      'Self-signed certificates are expected on many internal services, development machines and test systems, and on devices that ship with one. Sentinel checks whether the subject and issuer match, so a certificate that is its own issuer by design is reported without being a mistake.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Replace the self-signed certificate with one from a trusted authority.
# With certbot, for a public name:
sudo certbot --nginx -d example.com -d www.example.com`,
      },
      {
        server: 'Apache',
        snippet: `sudo certbot --apache -d example.com -d www.example.com`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy uses a trusted authority by default for public hostnames.
# A self-signed certificate usually means tls internal or a manual
# certificate is configured. Remove it:
example.com {
    # tls internal   <- remove this line
}`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Getting started",
        url: 'https://letsencrypt.org/getting-started/',
      },
      {
        title: 'Certbot',
        url: 'https://certbot.eff.org/',
      },
    ],
  },

  'TLS-004': {
    why: 'A certificate lists the names it is valid for. When the scanned name is not among them, browsers show a warning, because the certificate does not vouch for that site. It often means the wrong certificate is served for the name, for example from a default virtual host.',
    falsePositives:
      'A server can pick its certificate from the name the client asks for. Sentinel asks with the scanned hostname, but a load balancer or CDN may still answer differently for another path or client. If the site is also reached under another name, that name may be the one the certificate covers.',
    fixes: [
      {
        server: 'nginx',
        snippet: `server {
    listen 443 ssl;
    server_name example.com www.example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
}`,
      },
      {
        server: 'Apache',
        snippet: `<VirtualHost *:443>
    ServerName example.com
    ServerAlias www.example.com
    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
</VirtualHost>`,
      },
      {
        server: 'Caddy',
        snippet: `# List every name the site answers to. Caddy obtains a certificate for each.
example.com, www.example.com {
    respond "ok"
}`,
      },
    ],
    references: [
      {
        title: 'RFC 6125: Service identity in TLS certificates',
        url: 'https://datatracker.ietf.org/doc/html/rfc6125',
      },
      {
        title: 'MDN: Transport Layer Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security',
      },
    ],
  },

  'TLS-005': {
    why: 'The scanning machine could not verify the certificate against its trusted root certificates. A common cause is a server that sends only its own certificate and not the intermediate certificate that links it to a trusted authority. Some clients can fetch the missing piece themselves, and others show an error.',
    falsePositives:
      'The verdict comes from the trust store of the machine that ran the scan, so a different system may reach a different result. A certificate from a private or internal authority is not trusted unless that authority is installed on the scanning machine. Sentinel reports this finding only when no more specific finding, such as expired, self-signed or hostname mismatch, already explains it.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Use the file that contains the leaf certificate and the intermediates.
ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;`,
      },
      {
        server: 'Apache',
        snippet: `# Use the full chain file as the certificate.
SSLCertificateFile    /etc/letsencrypt/live/example.com/fullchain.pem
SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy sends the full chain for certificates it manages.
# For a manual certificate, put the intermediates in the same file:
tls /path/to/fullchain.pem /path/to/privkey.pem`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Documentation",
        url: 'https://letsencrypt.org/docs/',
      },
      {
        title: 'MDN: Transport Layer Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security',
      },
    ],
  },

  'TLS-006': {
    why: 'TLS 1.0 and TLS 1.1 are old protocol versions with known weaknesses. The IETF formally deprecated them, and current browsers no longer use them. A server that still accepts them lets a client that supports nothing newer connect with weaker protection.',
    falsePositives:
      'This is checked only when Sentinel runs with --probe-legacy-tls. Sentinel tries a handshake pinned to each old version, and OpenSSL 3 may refuse old versions at its default security level, so the probe uses a lower level for those attempts only. An accepted handshake shows that the server allows the version, nothing more. A device that needs to serve old clients can accept it on purpose.',
    fixes: [
      {
        server: 'nginx',
        snippet: `ssl_protocols TLSv1.2 TLSv1.3;`,
      },
      {
        server: 'Apache',
        snippet: `SSLProtocol -all +TLSv1.2 +TLSv1.3`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy already allows TLS 1.2 and 1.3 only by default.
# To state it explicitly:
example.com {
    tls {
        protocols tls1.2 tls1.3
    }
}`,
      },
    ],
    references: [
      {
        title: 'RFC 8996: Deprecating TLS 1.0 and TLS 1.1',
        url: 'https://datatracker.ietf.org/doc/html/rfc8996',
      },
      {
        title: 'nginx: ssl_protocols',
        url: 'https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols',
      },
      {
        title: 'Apache: SSLProtocol',
        url: 'https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslprotocol',
      },
    ],
  },

  'TLS-007': {
    why: 'TLS 1.3 is the current protocol version. It removes older features that were a source of weaknesses and shortens the handshake. A server that does not accept it still works over TLS 1.2, which remains secure, so this is only a note.',
    falsePositives:
      'This is checked only when Sentinel runs with --probe-legacy-tls. A server whose software or library is too old to support TLS 1.3 matches, and so does one where TLS 1.3 was turned off on purpose. A failed probe can also come from a network problem rather than from missing support.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Needs nginx built with OpenSSL 1.1.1 or newer.
ssl_protocols TLSv1.2 TLSv1.3;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs Apache 2.4.36 or newer built with OpenSSL 1.1.1 or newer.
SSLProtocol -all +TLSv1.2 +TLSv1.3`,
      },
      {
        server: 'Caddy',
        snippet: `# TLS 1.3 is enabled by default. If it was restricted, allow it again:
example.com {
    tls {
        protocols tls1.2 tls1.3
    }
}`,
      },
    ],
    references: [
      {
        title: 'RFC 8446: The Transport Layer Security protocol version 1.3',
        url: 'https://datatracker.ietf.org/doc/html/rfc8446',
      },
      {
        title: 'nginx: ssl_protocols',
        url: 'https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols',
      },
    ],
  },
  'DNS-001': {
    why: 'SPF is a DNS record that lists which servers may send email for a domain. Receivers use it to spot forged mail. Without one, a receiver has no SPF information for the name, which matters most for domains that send or receive email.',
    falsePositives:
      'A name that never sends email, such as a host used only for a website, does not need an SPF record to work. Sentinel reads the TXT records of the scanned name only. A subdomain may send no mail while the organizational domain has a record. Sentinel skips this rule when the DNS server did not clearly answer, and for IP address targets.',
    fixes: [
      {
        server: 'DNS zone (domain sends mail)',
        snippet: `; List the servers that send mail. Replace the include with your provider.
example.com.  IN  TXT  "v=spf1 include:_spf.example.net ~all"`,
      },
      {
        server: 'DNS zone (domain sends no mail)',
        snippet: `example.com.  IN  TXT  "v=spf1 -all"`,
      },
    ],
    references: [
      {
        title: 'RFC 7208: Sender Policy Framework (SPF)',
        url: 'https://datatracker.ietf.org/doc/html/rfc7208',
      },
    ],
  },

  'DNS-002': {
    why: 'DMARC is a DNS record that tells receivers what to do with mail that fails SPF or DKIM checks, and where to send reports about it. Without one, receivers apply their own handling, and the domain owner gets no reports.',
    falsePositives:
      'Sentinel looks for a DMARC record at _dmarc.<name> and then at the organizational domain, so a subdomain that inherits the policy is not reported. A name that sends no mail may not need one. Sentinel skips this rule when the DNS server did not clearly answer, and for IP address targets.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Start with p=none to collect reports before enforcing anything.
_dmarc.example.com.  IN  TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 7489: DMARC',
        url: 'https://datatracker.ietf.org/doc/html/rfc7489',
      },
    ],
  },

  'DNS-003': {
    why: 'A CAA record lists which certificate authorities may issue certificates for a domain. Authorities check it before issuing, so it limits who can obtain a certificate for the name. Without one, any authority may issue.',
    falsePositives:
      'CAA is optional, and many sites work well without it, which is why this is informational. Sentinel checks the scanned name and its parent domains, and stops at the first record set it finds. Some DNS hosts do not support CAA records.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Allow only the authority you use. Letsencrypt.org is an example.
example.com.  IN  CAA  0 issue "letsencrypt.org"`,
      },
    ],
    references: [
      {
        title: 'RFC 8659: DNS Certification Authority Authorization (CAA)',
        url: 'https://datatracker.ietf.org/doc/html/rfc8659',
      },
    ],
  },

  'DNS-004': {
    why: 'An SPF record that ends in +all says that every server is allowed to send mail for the domain. That removes the point of SPF, because a receiver can no longer use it to tell real mail from forged mail.',
    falsePositives:
      'A +all ending is almost never intended. It can appear by mistake, for example from a template or a typo. Sentinel reads the final all mechanism of the record it found and does not follow include or redirect targets.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; End the record with -all or ~all and list only the servers that send mail.
example.com.  IN  TXT  "v=spf1 include:_spf.example.net -all"`,
      },
    ],
    references: [
      {
        title: 'RFC 7208: Sender Policy Framework (SPF)',
        url: 'https://datatracker.ietf.org/doc/html/rfc7208',
      },
    ],
  },

  'DNS-005': {
    why: 'A DMARC policy of p=none asks receivers to take no action on mail that fails the checks, and only to send reports. It is a common first step, because the reports show which mail would be affected before anything is enforced.',
    falsePositives:
      'This is an expected state while DMARC is being rolled out, which is why it is informational. Some domains keep p=none on purpose. Sentinel cannot see whether reports are being read or whether a stricter policy is planned.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; After the reports look clean, move to quarantine, then to reject.
_dmarc.example.com.  IN  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 7489: DMARC',
        url: 'https://datatracker.ietf.org/doc/html/rfc7489',
      },
    ],
  },

  'DNS-006': {
    why: 'An SPF record that ends in ?all, or that has neither an all mechanism nor a redirect, gives receivers no verdict for servers that are not listed. Mail from an unlisted server is then neither passed nor failed, so the record adds little protection.',
    falsePositives:
      'A neutral ending is sometimes used while SPF is being tested. A record with no all mechanism can be valid when it is meant to be combined with a redirect, and Sentinel checks for redirect= in the raw record. It does not follow include targets.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; End the record with -all (fail) or ~all (soft fail).
example.com.  IN  TXT  "v=spf1 include:_spf.example.net ~all"`,
      },
    ],
    references: [
      {
        title: 'RFC 7208: Sender Policy Framework (SPF)',
        url: 'https://datatracker.ietf.org/doc/html/rfc7208',
      },
    ],
  },
  'TCP-001': {
    why: 'An open port means a service accepted a TCP connection from the scanning host. An open port is not a weakness by itself. Whether it matters depends on which service is behind it and who is meant to reach it, so this is an inventory note: it shows what can be reached from where the scan ran.',
    falsePositives:
      'Ports 80 and 443 are normal for a web server, and the finding says so. Sentinel only tries a short allowlist of ports, from one machine, so a port that looks open may be closed to other networks, and a port that looks closed may be open to them. A firewall or load balancer in front of the host can also answer for ports that nothing listens on.',
    fixes: [
      {
        server: 'ufw (Linux firewall)',
        snippet: `# Allow only what should be public, then deny the rest.
sudo ufw default deny incoming
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable`,
      },
      {
        server: 'iptables',
        snippet: `# Drop inbound traffic to a port that should not be public.
sudo iptables -A INPUT -p tcp --dport 8080 -j DROP`,
      },
      {
        server: 'Docker',
        snippet: `# Bind a published port to localhost only, instead of all interfaces.
docker run -p 127.0.0.1:8080:8080 your-image`,
      },
    ],
    references: [
      {
        title: 'Ubuntu: UFW',
        url: 'https://help.ubuntu.com/community/UFW',
      },
      {
        title: 'Docker: Port publishing and mapping',
        url: 'https://docs.docker.com/engine/network/port-publishing/',
      },
    ],
  },

  'TCP-002': {
    why: 'FTP, Telnet, RDP and several data stores (MySQL, PostgreSQL, Redis, MongoDB) are services that are usually meant to be reached only from a private network, or that send data without encryption. When one of their ports accepts a connection from the scanning host, it is reachable from there. Sentinel reports reachability only. It does not log in, send commands or check the service.',
    falsePositives:
      'The service may be meant to be reachable from this network, for example a database shared between servers, or a remote desktop behind a VPN that the scan ran from. Sentinel scans from one machine, so the result describes that path only. An open port does not show that the service is misconfigured or has been accessed.',
    fixes: [
      {
        server: 'ufw (Linux firewall)',
        snippet: `# Allow a trusted address only, then block everyone else.
sudo ufw allow from 203.0.113.10 to any port 5432 proto tcp
sudo ufw deny 5432/tcp`,
      },
      {
        server: 'iptables',
        snippet: `# Accept one trusted address, drop the rest.
sudo iptables -A INPUT -p tcp --dport 3306 -s 203.0.113.10 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 3306 -j DROP`,
      },
      {
        server: 'Docker',
        snippet: `# Bind the published port to localhost only.
docker run -p 127.0.0.1:6379:6379 redis`,
      },
      {
        server: 'Redis',
        snippet: `# redis.conf: listen on localhost only.
bind 127.0.0.1 -::1`,
      },
      {
        server: 'PostgreSQL',
        snippet: `# postgresql.conf: listen on localhost only.
listen_addresses = 'localhost'`,
      },
    ],
    references: [
      {
        title: 'Ubuntu: UFW',
        url: 'https://help.ubuntu.com/community/UFW',
      },
      {
        title: 'Docker: Port publishing and mapping',
        url: 'https://docs.docker.com/engine/network/port-publishing/',
      },
      {
        title: 'Redis: Security',
        url: 'https://redis.io/docs/latest/operate/oss_and_stack/management/security/',
      },
    ],
  },
  'HTTP-011': {
    why: 'Without includeSubDomains, the Strict-Transport-Security header applies to the host that sent it and not to its subdomains. A browser then treats a subdomain as an ordinary site, so a first visit to it can still start over plain HTTP. Adding the directive extends the HTTPS-only rule to every subdomain.',
    falsePositives:
      'Leaving it out is correct when some subdomains do not work over HTTPS, because browsers would refuse to load them. Adding it is a commitment for the whole max-age, so it should wait until every subdomain, including old or internal ones, serves HTTPS. Sentinel reads one response, and judges this only when max-age is already at least 180 days.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"`,
      },
      {
        server: 'Caddy',
        snippet: `header Strict-Transport-Security "max-age=31536000; includeSubDomains"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Strict-Transport-Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      },
      {
        title: 'RFC 6797: HTTP Strict Transport Security',
        url: 'https://datatracker.ietf.org/doc/html/rfc6797',
      },
    ],
  },

  'HTTP-012': {
    why: 'The preload directive signals that the site wants to be included in the HSTS preload lists that browsers ship with. A site on those lists is treated as HTTPS-only even on the very first visit, before the browser has seen the header. Without the directive, that first visit is not covered.',
    falsePositives:
      'Preloading is optional and is a long-term commitment. It normally needs a long max-age and includeSubDomains, and getting removed from the lists later is slow. Many well-run sites leave it out on purpose, which is why this is informational. Sentinel only sees the header. It cannot tell whether the site is already on a preload list. It judges this only when max-age is already at least 180 days.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`,
      },
      {
        server: 'Caddy',
        snippet: `header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: Strict-Transport-Security',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      },
      {
        title: 'HSTS Preload List',
        url: 'https://hstspreload.org/',
      },
    ],
  },
  'HTTP-013': {
    why: "The object-src directive limits where plugin content, such as <object> and <embed> elements, may load from. When a policy has neither object-src nor default-src, nothing limits it, so a page that gets injected content may still load a plugin resource. Most sites no longer need plugins, and object-src 'none' says so.",
    falsePositives:
      'object-src falls back to default-src, so Sentinel reports this only when neither directive is present. A site that really uses plugin content needs a more specific value than none. Sentinel reads one response, and a policy set through a meta tag is not seen. Browsers have dropped most plugins, so the practical difference is smaller than it once was.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Add the directive to your existing policy. Do not send a second header.
add_header Content-Security-Policy "default-src 'self'; object-src 'none'" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Add the directive to your existing policy.
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'"`,
      },
      {
        server: 'Caddy',
        snippet: `header Content-Security-Policy "default-src 'self'; object-src 'none'"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'");
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: object-src',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/object-src',
      },
      {
        title: 'MDN: Content-Security-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
      },
    ],
  },

  'HTTP-014': {
    why: 'A <base> tag sets the address that relative links and script paths in a page are resolved against. The base-uri directive limits which addresses it may use. When it is absent, content injected into a page could add a <base> tag that points relative paths to another site, even if the script sources are restricted. The directive has no fallback, so default-src does not cover it.',
    falsePositives:
      'Many sites never use a <base> tag, so the practical effect depends on whether injection is possible in the first place. A site that does use <base> needs a value that matches it, not none. Sentinel reads one response and does not see a policy set through a meta tag.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Add the directive to your existing policy. Do not send a second header.
add_header Content-Security-Policy "default-src 'self'; base-uri 'self'" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Add the directive to your existing policy.
Header always set Content-Security-Policy "default-src 'self'; base-uri 'self'"`,
      },
      {
        server: 'Caddy',
        snippet: `header Content-Security-Policy "default-src 'self'; base-uri 'self'"`,
      },
      {
        server: 'Express',
        snippet: `app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; base-uri 'self'");
  next();
});`,
      },
    ],
    references: [
      {
        title: 'MDN: base-uri',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri',
      },
      {
        title: 'MDN: Content-Security-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
      },
    ],
  },
  'DNS-007': {
    why: 'A domain may publish only one SPF record. When the TXT records of a name contain two or more, the SPF standard treats it as a permanent error, and receivers may fail every SPF check for that domain, including mail from senders that were meant to be allowed. It often happens when a second service asks for its own record and it is added next to the first one.',
    falsePositives:
      'Sentinel counts TXT values that start with v=spf1 at the scanned name. A TXT record split into several strings is joined by the resolver, so it counts as one. The records are read from one lookup, and a stale answer from a resolver cache can show a record that was already removed. Receivers differ in how they handle the error.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Two records at the same name, which is the error:
;   example.com.  IN  TXT  "v=spf1 include:_spf.example.net ~all"
;   example.com.  IN  TXT  "v=spf1 include:mail.example.org ~all"
; Replace them with one record that combines the mechanisms:
example.com.  IN  TXT  "v=spf1 include:_spf.example.net include:mail.example.org ~all"`,
      },
    ],
    references: [
      {
        title: 'RFC 7208: Sender Policy Framework (SPF)',
        url: 'https://datatracker.ietf.org/doc/html/rfc7208',
      },
    ],
  },

  'DNS-008': {
    why: 'The SPF standard allows at most 10 mechanisms that need a DNS lookup while a record is evaluated. The terms include, a, mx, ptr, exists and redirect each count. A record that goes over the limit is a permanent error, and receivers may fail SPF checks for the domain. A long list of included senders reaches the limit quickly.',
    falsePositives:
      'Sentinel counts only the terms written in the record it fetched. It does not follow include or redirect targets, so the real total can be higher than the number it reports, and a record under the limit here can still go over it once the included records are expanded. Some receivers apply a different limit. The lookups of a, mx and include are counted together, but nested ones are not counted here.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Replace includes of senders you no longer use, and where a sender has
; fixed addresses, list them directly. ip4 and ip6 need no lookup.
example.com.  IN  TXT  "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net ~all"`,
      },
    ],
    references: [
      {
        title: 'RFC 7208: Sender Policy Framework (SPF)',
        url: 'https://datatracker.ietf.org/doc/html/rfc7208',
      },
    ],
  },
  'DNS-009': {
    why: 'The rua tag in a DMARC record names an address that receives aggregate reports. The reports list which servers sent mail for the domain and whether it passed the SPF and DKIM checks. Without them, the domain owner has no view of legitimate mail that would fail a stricter policy, or of mail from servers they do not know about.',
    falsePositives:
      'Some domains leave reports off on purpose, for example when they use a reporting service that publishes the address elsewhere. Sentinel reads the first rua tag in the record it found, and it cannot tell whether reports arrive some other way. It checks the record at the scanned name, or at the organizational domain when the scanned name has none. This is informational for that reason.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Add a rua tag. Aggregate reports are sent to this address.
_dmarc.example.com.  IN  TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 7489: DMARC',
        url: 'https://datatracker.ietf.org/doc/html/rfc7489',
      },
    ],
  },

  'DNS-010': {
    why: 'The pct tag sets the share of failing mail that the DMARC policy applies to. With p=quarantine or p=reject and a pct below 100, the rest of the failing mail is handled as if the policy were one step weaker. The tag is meant for a gradual rollout, so a value below 100 that stays in place leaves part of the mail outside the policy.',
    falsePositives:
      'A partial pct is normal while a policy is being rolled out, and some domains keep it for a while on purpose. Sentinel does not judge pct when p=none, because pct changes nothing there and DNS-005 already covers that policy. It reads one DNS answer and cannot tell how long the value has been in place.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Once the reports look clean, apply the policy to all mail.
; pct=100 is the default, so the tag can also be removed.
_dmarc.example.com.  IN  TXT  "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 7489: DMARC',
        url: 'https://datatracker.ietf.org/doc/html/rfc7489',
      },
    ],
  },

  'DNS-011': {
    why: 'The sp tag sets the DMARC policy for subdomains, and the p tag sets it for the domain itself. When sp ranks below p, for example p=reject with sp=none, mail that claims to come from a subdomain is handled less strictly than mail from the main domain. Without an sp tag, subdomains inherit p.',
    falsePositives:
      'A weaker subdomain policy is sometimes chosen on purpose, for example when some subdomains send mail through services that are not yet set up for DMARC. A subdomain that publishes its own DMARC record overrides sp. Sentinel reads the record found at the scanned name or the organizational domain, and does not check each subdomain separately.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Remove sp so subdomains inherit p, or set it equal to p.
_dmarc.example.com.  IN  TXT  "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 7489: DMARC',
        url: 'https://datatracker.ietf.org/doc/html/rfc7489',
      },
    ],
  },
  'COOKIE-005': {
    why: 'A cookie whose name starts with __Secure- asks the browser to accept it only if it also has the Secure flag and was set over HTTPS. Browsers that support prefixes reject a __Secure- cookie without Secure, so the cookie may never be stored and the feature that relies on it may silently not work.',
    falsePositives:
      'Sentinel judges this only for cookies set on HTTPS responses, and it sees only cookies set on anonymous requests. Names are matched case-sensitively, as browsers do, and only at the start of the name. A cookie that merely contains the text elsewhere in its name is not judged. Very old browsers ignore prefixes and may still store the cookie.',
    fixes: [
      {
        server: 'Express',
        snippet: `res.cookie('__Secure-sid', value, { secure: true });
// Behind a proxy, also set app.set('trust proxy', 1).`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Appends the flag to every cookie, so it can
# duplicate a flag the application already sets.
Header always edit Set-Cookie ^(.*)$ $1;Secure`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
      },
    ],
  },

  'COOKIE-006': {
    why: 'A cookie whose name starts with __Host- asks for the strictest scope. The browser accepts it only if it has the Secure flag, was set over HTTPS, has Path=/ and has no Domain attribute. That ties the cookie to one exact host. A __Host- cookie that misses one of these rules is rejected by browsers that support prefixes, so it may never be stored.',
    falsePositives:
      'Sentinel judges this only for cookies set on HTTPS responses, and it sees only cookies set on anonymous requests. It records whether Path is exactly / and whether a Domain attribute is present, and it does not store the Path or Domain text. Names are matched case-sensitively, and only at the start of the name. Very old browsers ignore prefixes and may still store the cookie.',
    fixes: [
      {
        server: 'Express',
        snippet: `// Secure, Path=/ and no domain option.
res.cookie('__Host-sid', value, { secure: true, path: '/' });
// Behind a proxy, also set app.set('trust proxy', 1).`,
      },
    ],
    references: [
      {
        title: 'MDN: Set-Cookie',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
      },
    ],
  },
  'TLS-008': {
    why: 'The strength of an RSA key depends on its length. Keys shorter than 2048 bits are no longer considered strong enough, and certificate authorities and browsers expect at least 2048. A short key makes it cheaper for someone with enough computing power to recover the private key from the public one.',
    falsePositives:
      'Sentinel reads the key of the certificate the server presented first, the leaf, and not the keys further up the chain. A key that is not RSA, such as an ECDSA key, is not judged here, because key sizes are not comparable between types. The server may also present different certificates for different names or addresses, and Sentinel reads one connection.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Create a new RSA 2048 key and a certificate request, then install the new certificate.
openssl req -new -newkey rsa:2048 -nodes -keyout example.com.key -out example.com.csr
# Or let certbot issue a new certificate, which uses a strong key by default:
sudo certbot --nginx -d example.com`,
      },
      {
        server: 'Apache',
        snippet: `openssl req -new -newkey rsa:2048 -nodes -keyout example.com.key -out example.com.csr
# Or:
sudo certbot --apache -d example.com`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Documentation",
        url: 'https://letsencrypt.org/docs/',
      },
      {
        title: 'Certbot',
        url: 'https://certbot.eff.org/',
      },
    ],
  },

  'TLS-009': {
    why: 'A certificate signature proves that a certificate authority issued the certificate. SHA-1 and MD5 are hash functions with known weaknesses, so a signature made with them is easier to forge than one made with SHA-256 or stronger. Browsers no longer trust certificates signed with SHA-1 or MD5.',
    falsePositives:
      'Sentinel reads the signature of the certificate the server presented first, the leaf, and not the certificates further up the chain. It matches the words SHA-1 and MD5 in the algorithm name that Node reports. A certificate from a private authority on an internal system can still use an old algorithm on purpose.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Replace the certificate with one signed with SHA-256 or stronger.
sudo certbot --nginx -d example.com`,
      },
      {
        server: 'Apache',
        snippet: `sudo certbot --apache -d example.com`,
      },
    ],
    references: [
      {
        title: "Let's Encrypt: Documentation",
        url: 'https://letsencrypt.org/docs/',
      },
      {
        title: 'Certbot',
        url: 'https://certbot.eff.org/',
      },
    ],
  },

  'TLS-010': {
    why: 'During the TLS handshake a client lists the application protocols it speaks, and the server picks one. HTTP/2 sends many requests over one connection, which can make pages load faster than HTTP/1.1. When the server picks something else, or nothing, it does not offer HTTP/2 to this client.',
    falsePositives:
      'HTTP/1.1 is fully supported and is not a weakness, which is why this is informational. A server may offer HTTP/3 through another route that Sentinel does not look at. Some proxies and load balancers pick the protocol per connection. Sentinel offers h2 and http/1.1, sends no request, and reads the choice from one handshake.',
    fixes: [
      {
        server: 'nginx',
        snippet: `server {
    listen 443 ssl;
    http2 on;   # nginx 1.25.1 or newer. On older versions use: listen 443 ssl http2;
}`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_http2.
Protocols h2 http/1.1`,
      },
      {
        server: 'Caddy',
        snippet: `# Caddy enables HTTP/2 by default for HTTPS sites.
# If it was restricted, allow it again in the global options:
{
    servers {
        protocols h1 h2 h3
    }
}`,
      },
    ],
    references: [
      {
        title: 'RFC 9113: HTTP/2',
        url: 'https://datatracker.ietf.org/doc/html/rfc9113',
      },
      {
        title: 'MDN: Evolution of HTTP',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Evolution_of_HTTP',
      },
    ],
  },

  'TLS-011': {
    why: 'Publicly trusted certificate authorities follow the CA/Browser Forum Baseline Requirements, which cap how long a certificate may be valid. For certificates issued on or after 2026-03-15 the cap is 200 days, from 2027-03-15 it is 100 days, and from 2029-03-15 it is 47 days. Shorter lifetimes limit how long a stolen key or a wrong certificate stays usable. A certificate valid for longer than the cap on its issue date is unusual for a public CA.',
    falsePositives:
      'The cap does not apply to private or internal certificate authorities, which can issue longer certificates. Sentinel skips self-signed certificates and certificates the system trust store did not accept, but a private CA that happens to be trusted on the scanning machine can still be reported. Certificates issued before 2026-03-15 are not checked, because their cap was 398 days. Sentinel reads the dates from the leaf certificate only.',
    fixes: [
      {
        server: 'certbot',
        snippet: `# Public CAs issue short-lived certificates, so renew automatically.
certbot renew --dry-run`,
      },
    ],
    references: [
      {
        title: 'DigiCert: public TLS certificate validity in 2026, 2027 and 2029',
        url: 'https://knowledge.digicert.com/alerts/public-tls-certificates-199-day-validity',
      },
    ],
  },

  'HTTP-015': {
    why: 'A security.txt file tells researchers how to report a security problem. RFC 9116 asks sites to serve it at /.well-known/security.txt over HTTPS as plain text. Without it, someone who finds a problem may not know who to tell. Sentinel counts the file as observed only when the answer is 200 with a text/plain content type, so a web page that answers every path with 200 does not count.',
    falsePositives:
      'Not publishing the file is not a weakness, which is why this is informational. A site can have its contact details somewhere else, for example a page or a bug bounty program. The RFC also allows the older location /security.txt for compatibility, and Sentinel does not check it. The file may be served on a different name, such as the www name instead of the bare domain. A file served with another content type, such as application/octet-stream, counts as not observed. Sentinel follows redirects with the same address checks as every other request. If the HTTPS request itself failed, this rule is not reported at all.',
    fixes: [
      {
        server: 'security.txt',
        snippet: `# Serve this file at https://example.com/.well-known/security.txt
# as text/plain. Contact and Expires are required.
Contact: mailto:security@example.com
# Use a date less than a year ahead, and update the file before it passes.
Expires: 2027-06-30T00:00:00Z`,
      },
    ],
    references: [
      {
        title: 'RFC 9116: A File Format to Aid in Security Vulnerability Disclosure',
        url: 'https://www.rfc-editor.org/rfc/rfc9116',
      },
    ],
  },

  'HTTP-016': {
    why: 'RFC 9116 says a security.txt file must have a Contact field and exactly one Expires field. Contact says where to report a problem. Expires says when the information goes stale. A file with no Contact is of no use to a researcher. A file with a missing, repeated or past Expires may be ignored, and the RFC notes that having no file can be better than having stale information in it.',
    falsePositives:
      'Sentinel reads only the first 64 KB of the file and looks at the field names, not at the values of Contact. It does not check the OpenPGP signature of a signed file, and it does not follow Policy or Encryption links. An Expires value is read as a date, so a value Sentinel cannot read is reported even if another tool accepts it. A date that was valid when the scan started can have passed by the time you read the report.',
    fixes: [
      {
        server: 'security.txt',
        snippet: `Contact: mailto:security@example.com
# Exactly one Expires field, less than a year ahead.
Expires: 2027-06-30T00:00:00Z`,
      },
    ],
    references: [
      {
        title: 'RFC 9116: A File Format to Aid in Security Vulnerability Disclosure',
        url: 'https://www.rfc-editor.org/rfc/rfc9116',
      },
    ],
  },

  'HTTP-017': {
    why: 'A Permissions-Policy header lets a site switch off browser features it does not use, such as the camera, the microphone or location, for its own pages and for any frames it embeds. If a page is ever abused, or embeds third-party content, the features that are switched off cannot be used from it.',
    falsePositives:
      'Not setting the header is common and is not a weakness, which is why this is informational. Browsers already ask the visitor before using the most sensitive features. Sentinel reads the final response of the HTTPS scan only, so a policy set on other pages, or by a different header, is not seen. Sentinel only checks that the header is present, not what it says.',
    fixes: [
      {
        server: 'nginx',
        snippet: `add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers.
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"`,
      },
      {
        server: 'Caddy',
        snippet: `header Permissions-Policy "camera=(), microphone=(), geolocation=()"`,
      },
    ],
    references: [
      {
        title: 'MDN: Permissions-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
      },
    ],
  },

  'HTTP-018': {
    why: 'Three headers let a site control how other sites interact with it. Cross-Origin-Opener-Policy decides whether a page that opens this one, or that this one opens, can keep a reference to it. Cross-Origin-Embedder-Policy can require that resources from other sites opt in before this page loads them. Cross-Origin-Resource-Policy lets a resource say which sites may load it. Setting the first two to same-origin and require-corp also unlocks some powerful browser features.',
    falsePositives:
      'These headers are opt-in hardening, and most sites work without them, which is why this is informational. Turning them on can break pop-ups, sign-in windows and embedded content from other sites, so a site should test before enabling them. A site that only serves public files may not want Cross-Origin-Resource-Policy at all. Sentinel reads the final HTTPS response only and checks that each header is present, not what it says.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Test first. These can break pop-ups and embedded content.
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;`,
      },
      {
        server: 'Apache',
        snippet: `# Needs mod_headers. Test first.
Header always set Cross-Origin-Opener-Policy "same-origin"
Header always set Cross-Origin-Resource-Policy "same-origin"`,
      },
      {
        server: 'Caddy',
        snippet: `# Test first.
header Cross-Origin-Opener-Policy "same-origin"
header Cross-Origin-Resource-Policy "same-origin"`,
      },
    ],
    references: [
      {
        title: 'MDN: Cross-Origin-Opener-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy',
      },
      {
        title: 'MDN: Cross-Origin-Embedder-Policy',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy',
      },
    ],
  },

  'HTTP-019': {
    why: 'CORS lets a server say which other sites may read its responses. The value null is the origin that sandboxed pages and data: or file: pages send, and any site can create such a page. A server that allows null can therefore let any site read the response. It matters most when the server also sends Access-Control-Allow-Credentials: true, because then the response may be one that belongs to a signed-in visitor.',
    falsePositives:
      'Some servers send null on purpose, for example for local development or an embedded widget. The response Sentinel sees is the one for a plain request without an Origin header, so a server that only answers with null when it is asked from a particular origin is not seen. A plain Access-Control-Allow-Origin: * is not reported, because browsers refuse it on requests with credentials and public content often serves it on purpose. Only the final HTTPS response is checked.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Answer only with exact origins that need access.
map $http_origin $cors_origin {
    default "";
    "https://app.example.com" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary Origin always;`,
      },
    ],
    references: [
      {
        title: 'MDN: Access-Control-Allow-Origin',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin',
      },
      {
        title: 'OWASP: CORS Security Cheat Sheet',
        url: 'https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html',
      },
    ],
  },

  'HTTP-020': {
    why: 'HTTP/3 runs HTTP over QUIC and can load pages faster on poor or changing networks. A browser usually learns that a site offers it from an Alt-Svc response header that lists the h3 protocol, and uses it on later connections. Without that header, a browser has no hint from the response that HTTP/3 is available.',
    falsePositives:
      'A server can also advertise HTTP/3 through a DNS HTTPS record, which Sentinel does not look at, so a site can offer HTTP/3 and still be reported. HTTP/2 and HTTP/1.1 work well for most sites, which is why this is informational. A server may send Alt-Svc only on some responses or paths, and Sentinel reads the final response of one request. Sentinel reads the header text, and does not try to connect over HTTP/3.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Needs nginx 1.25 or newer built with QUIC support.
server {
    listen 443 ssl;
    listen 443 quic reuseport;
    http3 on;
    add_header Alt-Svc 'h3=":443"; ma=86400';
}`,
      },
      {
        server: 'Caddy',
        snippet: `# Recent Caddy versions enable HTTP/3 and send Alt-Svc by default.
# If it was restricted, allow it again in the global options:
{
    servers {
        protocols h1 h2 h3
    }
}`,
      },
    ],
    references: [
      {
        title: 'MDN: Alt-Svc',
        url: 'https://developer.mozilla.org/docs/Web/HTTP/Reference/Headers/Alt-Svc',
      },
      {
        title: 'RFC 9114: HTTP/3',
        url: 'https://www.rfc-editor.org/rfc/rfc9114',
      },
    ],
  },

  'HTTP-021': {
    why: 'A visitor who types the http:// address, or follows an old link, is redirected to HTTPS. A permanent redirect (301 or 308) can be remembered by a browser, so later visits can go straight to HTTPS. A temporary redirect (302, 303 or 307) is not meant to be remembered, so each such visit may start on plain HTTP again. The Strict-Transport-Security header is the stronger fix, and a permanent redirect works well with it.',
    falsePositives:
      'A temporary redirect is not a weakness by itself, which is why this is informational. Some sites use one on purpose, for example while testing. A server can still make a temporary redirect cacheable with explicit caching headers, and Sentinel does not look at those. Only a redirect that stays on the same host name is reported. Sentinel reads the first redirect of one plain-HTTP request.',
    fixes: [
      {
        server: 'nginx',
        snippet: `server {
    listen 80;
    return 301 https://$host$request_uri;
}`,
      },
      {
        server: 'Apache',
        snippet: `<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>`,
      },
      {
        server: 'Caddy',
        snippet: `http://example.com {
    redir https://example.com{uri} permanent
}`,
      },
    ],
    references: [
      {
        title: 'RFC 9110: HTTP Semantics, redirection status codes',
        url: 'https://www.rfc-editor.org/rfc/rfc9110',
      },
    ],
  },

  'HTTP-022': {
    why: 'A site is often reachable under two names, the bare domain (example.com) and the www name (www.example.com). Visitors and old links use both. If one of the two has no address in DNS, anyone who types or follows that form of the name gets an error instead of the site.',
    falsePositives:
      'Many sites use only one of the two names on purpose, so this is informational and not a problem on its own. Sentinel only adds or removes the www prefix on the registrable domain, so it does not look at other names such as mail.example.com. A name that exists only in a DNS server Sentinel cannot reach would also be reported. Sentinel checks whether the name has an address, not whether the DNS record is wrong in some other way.',
    fixes: [
      {
        server: 'DNS',
        snippet: `; Point the www name at the bare domain.
www    IN    CNAME    example.com.`,
      },
    ],
    references: [
      {
        title: 'MDN: Redirections in HTTP',
        url: 'https://developer.mozilla.org/docs/Web/HTTP/Guides/Redirections',
      },
    ],
  },

  'HTTP-023': {
    why: 'When both the bare domain and the www name answer with the full site and neither redirects to the other, the same content lives on two addresses. Links, cookies and search results can then be split between them. Redirecting one name to the other with a permanent redirect (301 or 308) gives the site a single address, and search engines treat a permanent redirect as a strong sign of which address is the main one.',
    falsePositives:
      'The two names can be two different sites on purpose, or one can be a test copy. Some sites serve both names deliberately and set a canonical link in the page instead, which Sentinel does not read. Sentinel makes one HTTPS request to the other name and looks at the final answer. A redirect that Sentinel cannot see, such as one made by script in the page, is not counted. It is informational, and Sentinel does not say which of the two names should be the main one.',
    fixes: [
      {
        server: 'nginx',
        snippet: `# Redirect the www name to the bare domain. Use the same certificate as the main server.
server {
    listen 443 ssl;
    server_name www.example.com;
    return 301 https://example.com$request_uri;
}`,
      },
      {
        server: 'Apache',
        snippet: `<VirtualHost *:443>
    ServerName www.example.com
    Redirect permanent / https://example.com/
</VirtualHost>`,
      },
      {
        server: 'Caddy',
        snippet: `www.example.com {
    redir https://example.com{uri} permanent
}`,
      },
    ],
    references: [
      {
        title: 'MDN: Redirections in HTTP',
        url: 'https://developer.mozilla.org/docs/Web/HTTP/Guides/Redirections',
      },
      {
        title: 'Google Search Central: Redirects and Google Search',
        url: 'https://developers.google.com/search/docs/advanced/crawling/301-redirects',
      },
    ],
  },

  'DNS-012': {
    why: 'MTA-STS (RFC 8461) lets a domain tell sending mail servers to use TLS when they deliver mail to it, and which mail servers are valid. It has two parts: a TXT record at _mta-sts on the domain, and a policy file served over HTTPS at https://mta-sts.<domain>/.well-known/mta-sts.txt. Without it, a sending server may fall back to unencrypted delivery if a TLS connection fails, and it has no published list to check the receiving server against.',
    falsePositives:
      'It matters only for names that receive mail, and a domain can handle mail security in other ways, so this is informational. Sentinel judges it only when the MX lookup answered with at least one record that names a mail server. A null MX record (RFC 7505: one record with preference 0 and an empty exchange) means the domain accepts no mail, so such a name is not judged. It looks only at the TXT record on the scanned name itself and does not check a parent domain. A lookup that failed, for example a timeout, is never reported as not observed. Sentinel checks only the TXT record in this version, not the policy file.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; The id is 1 to 32 letters or digits. Change it every time the policy file changes.
_mta-sts.example.com.  IN  TXT  "v=STSv1; id=20261202000000Z"
; The policy file must also be served at
; https://mta-sts.example.com/.well-known/mta-sts.txt`,
      },
    ],
    references: [
      {
        title: 'RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)',
        url: 'https://www.rfc-editor.org/rfc/rfc8461',
      },
    ],
  },

  'DNS-013': {
    why: 'TLS-RPT (RFC 8460) lets a domain ask sending mail servers to send it reports about problems with TLS when they deliver mail to it. It is a TXT record at _smtp._tls on the domain, with a version tag and a rua address that says where reports go (a mailto: or https: address). Without it, the domain owner may not learn that mail to the domain is failing to use TLS.',
    falsePositives:
      'It matters only for names that receive mail, so this is informational. Sentinel judges it only when the MX lookup answered with at least one record that names a mail server. A null MX record (RFC 7505: one record with preference 0 and an empty exchange) means the domain accepts no mail, so such a name is not judged. It looks only at the TXT record on the scanned name itself and does not check a parent domain. A lookup that failed, for example a timeout, is never reported as not observed. A domain can have a TLS-RPT record without MTA-STS, and the other way round.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `_smtp._tls.example.com.  IN  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 8460: SMTP TLS Reporting',
        url: 'https://www.rfc-editor.org/rfc/rfc8460',
      },
    ],
  },

  'DNS-014': {
    why: 'A record exists at _mta-sts or _smtp._tls, but it cannot be used as published. An MTA-STS record needs the version tag v=STSv1 and an id of 1 to 32 letters or digits. A TLS-RPT record needs the version tag v=TLSRPTv1 and a rua with at least one mailto: or https: address. A sending server may ignore a record that does not follow these rules, so the domain gets none of the protection or reports it expects.',
    falsePositives:
      'Sentinel reads only the TXT record text. It does not fetch the MTA-STS policy file, and it does not check that a rua address accepts reports. A name with no record at all is reported by DNS-012 or DNS-013 and not here. MTA-STS and TLS-RPT version tags are case-sensitive as defined by RFC 8461 and RFC 8460, so differently-cased tags are not accepted. Only the scanned name itself is checked.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `_mta-sts.example.com.    IN  TXT  "v=STSv1; id=20261202000000Z"
_smtp._tls.example.com.  IN  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@example.com"`,
      },
    ],
    references: [
      {
        title: 'RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)',
        url: 'https://www.rfc-editor.org/rfc/rfc8461',
      },
      {
        title: 'RFC 8460: SMTP TLS Reporting',
        url: 'https://www.rfc-editor.org/rfc/rfc8460',
      },
    ],
  },

  'DNS-015': {
    why: 'A wildcard record is a DNS record whose name starts with "*". The name server uses it to answer for names that were never published (RFC 4592). Sentinel looks up one random made-up name under the scanned name. When that name gets an address, a wildcard is answering. A wildcard makes every typed name resolve, so a mistyped name, or a name made up by someone else, reaches whatever the wildcard points to. It also means that finding subdomains by checking which names resolve does not work on this domain.',
    falsePositives:
      'A wildcard is often intended, for example for sites that give each customer a subdomain, and it is not a weakness by itself, which is why this is informational. The wildcard may be on the scanned name or on a parent domain, and Sentinel cannot tell which. A resolver that rewrites failed lookups into an address, as some networks and DNS providers do, can also make a made-up name resolve, even when the domain has no wildcard. Sentinel checks only A and AAAA for one random name. A wildcard that exists for other record types only, such as TXT or MX, is not seen. A lookup that failed, for example a timeout, is never reported.',
    fixes: [
      {
        server: 'DNS zone',
        snippet: `; Replace the wildcard with records for the names that exist.
; Remove this line:
*.example.com.    IN  A  203.0.113.10
; and add the names you use:
www.example.com.  IN  A  203.0.113.10
app.example.com.  IN  A  203.0.113.10`,
      },
    ],
    references: [
      {
        title: 'RFC 4592: The Role of Wildcards in the Domain Name System',
        url: 'https://www.rfc-editor.org/rfc/rfc4592',
      },
    ],
  },

  'DNS-016': {
    why: 'MTA-STS uses an HTTPS policy file at mta-sts.<domain>/.well-known/mta-sts.txt as the second half of policy discovery. A DNS TXT record alone is not sufficient for a sending server to apply the published policy.',
    falsePositives:
      'The policy host or file may be temporarily unavailable, and Sentinel reports an HTTP/request failure or an unsuccessful response separately from a missing policy. The check is limited to the policy file and may not be applicable for a name that does not receive mail.',
    fixes: [
      {
        server: 'HTTPS',
        snippet: `# Serve text/plain at:
# https://mta-sts.example.com/.well-known/mta-sts.txt
version: STSv1
mode: testing
mx: mail.example.com
max_age: 604800`,
      },
    ],
    references: [
      {
        title: 'RFC 8461: SMTP MTA-STS',
        url: 'https://www.rfc-editor.org/rfc/rfc8461',
      },
    ],
  },

  'DNS-017': {
    why: 'An MTA-STS policy must contain a supported version, mode, maximum age and the required MX patterns. Missing or invalid fields can make sending servers ignore or reject the policy.',
    falsePositives:
      'Policy syntax and site configuration can change; a policy in mode none has no MX entries by design. Sentinel should be compared with the RFC and the policy host after an observed result.',
    fixes: [
      {
        server: 'MTA-STS policy',
        snippet: `version: STSv1
mode: enforce
mx: mail.example.com
max_age: 604800`,
      },
    ],
    references: [
      {
        title: 'RFC 8461: SMTP MTA-STS',
        url: 'https://www.rfc-editor.org/rfc/rfc8461',
      },
    ],
  },

  'TLS-012': {
    why: 'Certificate Transparency is a system of public, append-only logs of issued TLS certificates. Anyone can search them (RFC 6962, since obsoleted). Each certificate lists its hostnames, so the logs reveal which names a domain has had certificates for, including names that are not linked from the main site. Sentinel asks crt.sh, a public search of the logs, for names at or under the scanned domain. For the owner this shows what the world can already see. For a security researcher it is a list of names that may be worth a look, if the program they work under allows them in scope.',
    falsePositives:
      'A listed name may no longer exist, may point somewhere else now, or may belong to a different owner, so a name in the logs says nothing about whether a service is running. Certificates are kept in the logs after they expire. Sentinel keeps only names that are valid hostnames at or under the registrable domain, and drops email addresses and free text. It keeps at most 1000 names. crt.sh is a free service whose JSON answer is not documented as a stable interface, and it can be slow or fail. The list may be incomplete, and a failed lookup is shown as a scan error and not as a finding. Sentinel does not connect to any of the names.',
    fixes: [
      {
        server: 'certbot',
        snippet: `# A wildcard certificate lists "*.example.com" instead of each name.
# It needs the DNS challenge. Check the certbot documentation for your DNS provider.
sudo certbot certonly --manual --preferred-challenges dns -d '*.example.com'`,
      },
    ],
    references: [
      {
        title: 'RFC 6962: Certificate Transparency',
        url: 'https://www.rfc-editor.org/rfc/rfc6962',
      },
      {
        title: 'crt.sh',
        url: 'https://crt.sh/',
      },
    ],
  },
};
