# StackSentry

![Category](https://img.shields.io/badge/RECON-STACKSENTRY-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/StackSentry?style=for-the-badge&color=gold)](https://github.com/araizcorp/StackSentry/stargazers)

> ⭐ **If StackSentry helped your workflow, please leave a Star on [StackSentry](https://github.com/araizcorp/StackSentry)!**

```text
     _              _      _____             S T A C K S E N T R Y
    / \   _ __ __ _(_)____/ ____|___  _ __ _ __
   / _ \ | '__/ _` | |_  / |   / _ \| '__| '_ \
  / ___ \| | | (_| | |/ /| |__| (_) | |  | |_) |
 /_/   \_\_|  \__,_|_/___|\_____\___/|_|  | .__/
                                            |_|
        Evidence-driven reconnaissance · AraizCorp Security Research
```

**StackSentry** is a web reconnaissance tool for Kali Linux that identifies technologies, preserves the exact evidence behind every detection, and correlates observed versions with known vulnerabilities without turning every banner into a false critical alert.

Detecting a technology does not prove it is vulnerable. Detecting a version inside an affected range does not prove the vulnerability is exploitable in the analyzed configuration either.

StackSentry is the public reconnaissance module of **RedHarpoon**, AraizCorp Security Research's private offensive-security suite. While RedHarpoon is not publicly available, StackSentry shares its verifiable-evidence philosophy and is released as a free standalone tool.

---

## Why StackSentry

Classic fingerprinting tools mainly answer: *"what does this site appear to be running?"*. StackSentry adds the questions an actual audit needs:

- What exact evidence produced the detection?
- What confidence level does it deserve and why?
- Was an exact version observed?
- Does the version actually fall within the affected range?
- Could distribution-backported patches apply?
- What defensive controls are externally observable?
- What should be manually verified before reporting a vulnerability?

---

## Features

- Asynchronous HTTP engine powered by `httpx`.
- Bounded redirect following and response timing measurement.
- Initial catalog of **63 technologies** (including cloud signatures for AWS, Azure, and GCP).
- Readable, extensible YAML signatures.
- Detection across headers, cookies, HTML, scripts, and final URL.
- Regex-based version extraction.
- Individual evidence trail and weight per match.
- Confidence levels: `LOW`, `MEDIUM`, and `HIGH`.
- Conservative correlation against local CVE rules.
- Site observations: title, author, emails, and IP.
- Security posture checks: CSP, HSTS, MIME sniffing protection, browser policies, banners, and cookies.
- Rich terminal output plus JSON and HTML report export.
- Concurrent scanning of target lists.
- Passive mode by default.

---

## Included Technologies

| Group | Technologies |
|---|---|
| **Servers & Proxies** | Apache, nginx, Microsoft IIS, OpenResty, LiteSpeed, Caddy, HAProxy, Varnish |
| **CDN & WAF** | Cloudflare, AWS CloudFront, Google Hosted Libraries |
| **Backend** | PHP, ASP.NET, Node.js, Express, Laravel, Django, Ruby on Rails |
| **CMS & Commerce** | WordPress, Drupal, Joomla, Ghost, Magento, Shopify, WooCommerce |
| **Frontend** | jQuery, Bootstrap, React, Vue.js, AngularJS, Modernizr, Tailwind CSS, Font Awesome |
| **Operations** | GitLab, Jenkins, Grafana, Kibana, Prometheus |
| **API & Analytics** | Swagger UI, OpenAPI, Google Analytics, Matomo |
| **Cloud (AWS/Azure/GCP)** | Amazon S3, AWS CloudFront, AWS ALB/ELB, AWS API Gateway, AWS WAF, Azure App Service, Azure Front Door, Azure CDN, Azure Application Gateway, Azure Blob Storage, Azure API Management, Google Cloud Load Balancer, Google Cloud Storage, Google App Engine, Google Cloud CDN, Firebase Hosting, Google Cloud Run |

The goal is not to inflate signature counts, but to maintain verifiable rules with a low false-positive rate.

---

## Installation on Kali Linux

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip
git clone https://github.com/araizcorp/StackSentry.git StackSentry
cd StackSentry
chmod +x install.sh
./install.sh
```

The installer creates an isolated environment in `~/.local/share/stacksentry/venv` and links the binary to `~/.local/bin/stacksentry`. It does not use `sudo pip` or modify Kali's system Python.

If the command is not in your `PATH`, add to `~/.zshrc`:

```bash
export PATH="$HOME/.local/bin:$PATH"
source ~/.zshrc
```

### Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make test
```

---

## Usage

```bash
# Basic scan
stacksentry scan https://example.com

# Show exact evidence trail
stacksentry scan https://example.com --evidence

# Export results
stacksentry scan https://example.com --json result.json --html report.html

# Scan a target list
stacksentry scan targets.txt --concurrency 10

# Hide banner
stacksentry scan https://example.com --no-banner

# List installed signatures
stacksentry signatures

# Update local vulnerability database (NVD + OSV + CISA KEV)
stacksentry update-cves
# With NVD API key (recommended for higher rate limit): NVD_API_KEY=... stacksentry update-cves
# Specific sources: stacksentry update-cves --skip-nvd --skip-osv
```

Example `targets.txt`:

```text
https://app.example.com
https://portal.example.com
http://10.10.10.10
```

---

## Example Output

```text
Technology              Version  Confidence  Evidence
Apache HTTP Server      2.4.41   HIGH        2
Bootstrap               3.0.0    HIGH        2
jQuery                  1.10.2   HIGH        2
Ubuntu Linux            unknown  MEDIUM      1
PHP                     unknown  LOW         1

Potential exposures
CONFIRMED  MEDIUM  CVE-2020-11022  jQuery
Observed version 1.10.2 satisfies <3.5.0.
```

With `--evidence`, StackSentry adds the source, key, weight, and observed content for every match.

---

## Vulnerability Database (Offline-First)

StackSentry is **offline-first**: scanning never reaches out to the internet. CVE correlation always runs against a local database in two tiers:

1. **Bundled JSON** (`src/stacksentry/data/vulnerabilities.json`) — minimal hand-reviewed rules used as fallback before the cache is populated.
2. **SQLite Cache** (`stacksentry update-cves`) — updated local database queried on every offline scan once created.

| Source | Contribution |
|---|---|
| **NVD (API 2.0)** | Broad technology coverage. Without a normalized version range, findings remain conservative. |
| **OSV** | Clean `introduced`/`fixed` version ranges converted to PEP 440 syntax, enabling `CONFIRMED` status. |
| **CISA KEV** | Actively exploited vulnerabilities catalog; tags matching entries with `[KEV]`. |

The cache is stored at `~/.local/share/stacksentry/vulns.sqlite3` (Linux) or `%APPDATA%\stacksentry\vulns.sqlite3` (Windows), and can be relocated via `STACKSENTRY_CACHE`.

---

## Screenshots

Real scan against an authorized lab target (`stacksentry scan http://10.130.150.73 --evidence`):

![Technology detection](docs/images/scan-output.png)

![Evidence trail](docs/images/evidence-trail.png)

![Security posture](docs/images/security-posture.png)

![Potential exposures](docs/images/potential-exposures.png)

---

## Responsible Use

Use StackSentry only against systems, laboratories, or assets for which you have explicit authorization. StackSentry does not execute exploits and should not be used as sole proof that a target is vulnerable or secure.

---

> ⭐ **If StackSentry helped your workflow, please leave a Star on [StackSentry](https://github.com/araizcorp/StackSentry)!**
