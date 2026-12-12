# Security

fwscope runs entirely in your browser. Logs, GeoIP databases and firewall configs are read locally and never uploaded. The page makes no network requests of its own, and its Content-Security-Policy lets it reach nothing but itself and the two DNS services below, with one opt-in exception: if you turn on **Hostnames**, the public addresses on screen are sent to the DNS-over-HTTPS service you pick (Cloudflare or Google) for reverse DNS. It's off by default and asks before it starts. The only other outside links (AbuseIPDB, RDAP) open when you click them.

## Reporting a problem

If you find a security issue, for example a crafted log line that runs script in the page, or anything that sends data somewhere it shouldn't, please report it privately:

- **GitHub:** [Report a vulnerability](https://github.com/magikh0e/fwscope/security/advisories/new) (private to the maintainer)

Please don't open a public issue for it. I'll reply as soon as I can and credit you in the fix unless you'd rather I didn't.

## Supported versions

Only the latest version on `main` gets fixes.
